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

from .browser import Login
from .errors import AccessDenied, AuthError, InvalidCredentials, Unavailable
from .runtime import VerifiedAccess, VerifiedMachine
from .sessions import Session, Sessions, Subject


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
    sessions: Sessions
    cookie: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"__Host-[a-zA-Z0-9_-]+", self.cookie):
            raise ValueError("Select a service-specific __Host- cookie name")

    def _transaction_cookie(self, state: str) -> str:
        return self.cookie + "." + hashlib.sha256(state.encode()).hexdigest()

    @staticmethod
    def _set(response: Response, name: str, value: str, seconds: int) -> None:
        response.set_cookie(name, value, max_age=seconds, path="/", secure=True, httponly=True, samesite="lax")
        response.headers["Cache-Control"] = "no-store"

    def start(self, login: Login, *, return_path: str) -> RedirectResponse:
        pending = login.start(return_path=return_path)
        response = RedirectResponse(pending.url, status_code=303)
        self._set(response, self._transaction_cookie(pending.state), pending.binding, login.lifetime)
        return response

    def finish(self, request: Request, login: Login) -> RedirectResponse:
        if str(request.url).partition("?")[0] != login.callback_url.partition("?")[0]:
            raise InvalidCredentials("Wrong callback origin or path")
        state = request.query_params.get("state", "")
        name = self._transaction_cookie(state)
        result = login.finish(
            state=state, binding=request.cookies.get(name, ""), code=request.query_params.get("code", ""),
        )
        response = RedirectResponse(result.return_path, status_code=303)
        response.headers["Referrer-Policy"] = "no-referrer"
        response.delete_cookie(name, secure=True, httponly=True, samesite="lax")
        self.establish(request, response, result.subject, grant_reference=result.grant_reference)
        return response

    def establish(
        self, request: Request, response: Response, identity: Subject, *, grant_reference: str | None = None,
    ) -> None:
        """Call after the application has authenticated the broker handoff or direct login."""
        previous = request.cookies.get(self.cookie)
        if previous:
            self.sessions.logout(previous)
        handle = self.sessions.create(identity, grant_reference=grant_reference)
        self._set(response, self.cookie, handle, self.sessions.lifetime)

    def current(self, request: Request) -> Session:
        return self.sessions.load(request.cookies.get(self.cookie, ""))

    def renew(self, request: Request, response: Response) -> None:
        handle = self.sessions.renew(request.cookies.get(self.cookie, ""))
        self._set(response, self.cookie, handle, self.sessions.lifetime)

    def logout(self, request: Request, response: Response) -> None:
        handle = request.cookies.get(self.cookie)
        if handle:
            self.sessions.logout(handle)
        response.delete_cookie(self.cookie, secure=True, httponly=True, samesite="lax")
        response.headers["Cache-Control"] = "no-store"
