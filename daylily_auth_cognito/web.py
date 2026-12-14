"""Synchronous FastAPI dependencies and Starlette response adapters.

Use in def routes, or dispatch these calls to a worker thread from async routes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from .browser import AcceptedIdentity, Login
from .errors import AccessDenied, AuthError, InvalidCredentials, Unavailable
from .runtime import VerifiedAccess, VerifiedMachine
from .sessions import _COOKIE_LIMIT, Session, SessionContext, Sessions, SignedCookieSessions, Subject


def auth_error(request: Request, exc: AuthError) -> JSONResponse:
    """Register on the app for errors from browser, store and provider operations."""
    if isinstance(exc, InvalidCredentials):
        return JSONResponse({"detail": "Sign-in required"}, status_code=401)
    if isinstance(exc, AccessDenied):
        return JSONResponse({"detail": "Access denied"}, status_code=403)
    return JSONResponse({"detail": "Authentication unavailable"}, status_code=503)


def bearer_dependency[T: (VerifiedAccess, VerifiedMachine)](
    verify: Callable[[str], T],
) -> Callable[[Request], T]:
    """Bind one purpose-specific verifier and the service's required scopes."""

    def dependency(request: Request) -> T:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            if scheme.lower() != "bearer" or not token:
                raise InvalidCredentials("Bearer token required")
            result = verify(token)
            if not isinstance(result, (VerifiedAccess, VerifiedMachine)):
                raise InvalidCredentials("Access token required")
            return result
        except InvalidCredentials:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"}) from None
        except AccessDenied:
            raise HTTPException(403, "Insufficient scope") from None
        except Unavailable:
            raise HTTPException(503, "Authentication unavailable") from None

    return dependency


@dataclass(frozen=True, slots=True, kw_only=True)
class Browser:
    """Select exactly one session backend at application startup."""

    sessions: Sessions | SignedCookieSessions
    cookie: str

    def __post_init__(self) -> None:
        if not isinstance(self.sessions, (Sessions, SignedCookieSessions)):
            raise TypeError("Select Sessions with a store or SignedCookieSessions with a signing key")
        if not re.fullmatch(r"__Host-[a-zA-Z0-9_-]+", self.cookie):
            raise ValueError("Select a service-specific __Host- cookie name")

    def _check_login(self, login: Login) -> None:
        if isinstance(self.sessions, SignedCookieSessions) and login.credential_handler is not None:
            raise ValueError("Retaining provider credentials requires server-side sessions")

    def _revoke_stored_session(self, request: Request) -> None:
        if isinstance(self.sessions, Sessions):
            handle = request.cookies.get(self.cookie)
            if handle:
                self.sessions.logout(handle)

    def _transaction_cookie(self, state: str) -> str:
        return self.cookie + "." + hashlib.sha256(state.encode()).hexdigest()

    @staticmethod
    def _set(response: Response, name: str, value: str, seconds: int) -> None:
        if len(name) + 1 + len(value) > _COOKIE_LIMIT:
            raise ValueError("Session cookie name and value exceed the cookie size limit")
        response.set_cookie(name, value, max_age=seconds, path="/", secure=True, httponly=True, samesite="lax")
        response.headers["Cache-Control"] = "no-store"

    def start(self, login: Login, *, return_path: str, login_hint: str | None = None) -> RedirectResponse:
        self._check_login(login)
        pending = login.start(return_path=return_path, login_hint=login_hint)
        response = RedirectResponse(pending.url, status_code=303)
        self._set(response, self._transaction_cookie(pending.state), pending.binding, login.lifetime)
        return response

    def finish(self, request: Request, login: Login) -> RedirectResponse:
        self._check_login(login)
        if str(request.url).partition("?")[0] != login.callback_url.partition("?")[0]:
            raise InvalidCredentials("Wrong callback origin or path")
        state = request.query_params.get("state", "")
        name = self._transaction_cookie(state)
        result = login.finish(
            state=state,
            binding=request.cookies.get(name, ""),
            code=request.query_params.get("code", ""),
        )
        response = RedirectResponse(result.return_path, status_code=303)
        response.headers["Referrer-Policy"] = "no-referrer"
        response.delete_cookie(name, secure=True, httponly=True, samesite="lax")
        self.establish_login(request, response, result)
        return response

    def establish_login(self, request: Request, response: Response, result: AcceptedIdentity) -> None:
        """Complete a verified password or browser login with managed grant ownership."""
        if result.requires_store and isinstance(self.sessions, SignedCookieSessions):
            raise ValueError("Retaining provider credentials requires server-side sessions")
        cookie = result.issue(
            lambda reference: self._create_cookie(
                request, result.subject, reference, result.context, result.valid_until
            )
        )
        self._attach(response, cookie)

    def establish(
        self,
        request: Request,
        response: Response,
        identity: Subject,
        *,
        grant_reference: str | None = None,
        context: SessionContext | None = None,
        valid_until: int | None = None,
    ) -> None:
        """Call after a trusted broker handoff. The application owns any manually supplied reference."""
        cookie = self._create_cookie(request, identity, grant_reference, context, valid_until)
        self._attach(response, cookie)

    def _create_cookie(
        self,
        request: Request,
        identity: Subject,
        reference: str | None,
        context: SessionContext | None,
        deadline: int | None,
    ) -> str:
        staged = Response()
        previous = request.cookies.get(self.cookie) if isinstance(self.sessions, Sessions) else None
        self.sessions.create_cookie(
            identity,
            grant_reference=reference,
            context=context,
            valid_until=deadline,
            replace_handle=previous or None,
            prepare_cookie=lambda value, seconds: self._set(staged, self.cookie, value, seconds),
        )
        return staged.headers["set-cookie"]

    @staticmethod
    def _attach(response: Response, cookie: str) -> None:
        response.headers.append("set-cookie", cookie)
        response.headers["Cache-Control"] = "no-store"

    def replace_context(
        self,
        request: Request,
        response: Response,
        *,
        context: SessionContext,
        valid_until: int | None = None,
    ) -> None:
        """Issue a complete application snapshot with the same identity and no extra lifetime."""
        handle, seconds = self.sessions.replace_context(
            request.cookies.get(self.cookie, ""), context=context, valid_until=valid_until
        )
        self._set(response, self.cookie, handle, seconds)

    def current(self, request: Request) -> Session:
        return self.sessions.load(request.cookies.get(self.cookie, ""))

    def renew(self, request: Request, response: Response) -> None:
        handle, seconds = self.sessions.renew_cookie(request.cookies.get(self.cookie, ""))
        self._set(response, self.cookie, handle, seconds)

    def logout(self, request: Request, response: Response) -> None:
        """Clear this browser. Only the server-side backend can revoke other copies."""
        self._revoke_stored_session(request)
        response.delete_cookie(self.cookie, secure=True, httponly=True, samesite="lax")
        response.headers["Cache-Control"] = "no-store"
