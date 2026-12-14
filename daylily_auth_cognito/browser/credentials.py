"""Explicit access to provider credentials, with a single handoff to session storage."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from threading import Lock
from typing import Any, Literal

from ..errors import AccessDenied, AuthError, InvalidCredentials, Unavailable
from ..runtime import VerifiedLogin
from ..sessions import SessionContext, SessionProfile, Subject, _deadline


@dataclass(frozen=True, slots=True)
class AccessCredentials:
    provider: tuple[str, ...]
    access_token: str = field(repr=False)
    expires_at: int


@dataclass(frozen=True, slots=True)
class RenewableCredentials(AccessCredentials):
    refresh_token: str = field(repr=False)


type FetchUserInfo = Callable[[AccessCredentials], Mapping[str, Any]]
type Resolver = Callable[[VerifiedLogin], Subject | SessionProfile]


@dataclass(frozen=True, slots=True, kw_only=True)
class CredentialHandler:
    """Save a fresh private reference. Discard must be idempotent even after a partial save."""

    mode: Literal["access", "renewable"]
    save: Callable[[str, VerifiedLogin, Subject, AccessCredentials | RenewableCredentials], None] = field(repr=False)
    discard: Callable[[str], None] = field(repr=False)

    def __post_init__(self) -> None:
        if self.mode not in ("access", "renewable"):
            raise ValueError("Select access or renewable credentials")
        if not callable(self.save) or not callable(self.discard):
            raise TypeError("Supply grant save and discard operations")


def _credential_call[T](operation: Callable[..., T], *args: object) -> T:
    try:
        return operation(*args)
    except AuthError:
        raise
    except Exception:
        raise Unavailable("Provider credential operation unavailable") from None


class _PendingGrant:
    """Defer persistence until issue(). Release the only retained credentials after one attempt."""

    def __init__(
        self, handler: CredentialHandler, evidence: VerifiedLogin, subject: Subject, credentials: AccessCredentials
    ):
        self._lock = Lock()
        self._pending: tuple[CredentialHandler, VerifiedLogin, Subject, AccessCredentials] | None = (
            handler,
            evidence,
            subject,
            credentials,
        )

    def issue[T](self, write: Callable[[str | None], T]) -> T:
        with self._lock:
            if self._pending is None:
                raise InvalidCredentials("Provider grant already consumed")
            handler, evidence, subject, credentials = self._pending
            self._pending = None
        if credentials.expires_at <= time.time():
            raise InvalidCredentials("Provider credentials expired")
        reference = secrets.token_urlsafe(32)
        try:
            _credential_call(handler.save, reference, evidence, subject, credentials)
            return write(reference)
        except BaseException:
            _credential_call(handler.discard, reference)
            raise


@dataclass(frozen=True, slots=True, kw_only=True)
class AcceptedIdentity:
    subject: Subject
    context: SessionContext = field(default_factory=dict, repr=False, hash=False)
    valid_until: int | None = None
    _grant: _PendingGrant | None = field(default=None, repr=False)

    @property
    def requires_store(self) -> bool:
        return self._grant is not None

    def issue[T](self, write: Callable[[str | None], T]) -> T:
        """Invoke a synchronous session writer. Returning transfers ownership, raising rolls back the grant."""
        if self.valid_until is not None:
            if type(self.valid_until) is not int:
                raise ValueError("valid_until must be a Unix timestamp in seconds")
            if self.valid_until <= time.time():
                raise InvalidCredentials("Session deadline has passed")
        return write(None) if self._grant is None else self._grant.issue(write)


def _accept(
    evidence: VerifiedLogin,
    tokens: dict[str, Any],
    provider: tuple[str, ...],
    resolve: Resolver,
    credential_handler: CredentialHandler | None,
    fetch_userinfo: FetchUserInfo | None,
    received_at: int,
) -> AcceptedIdentity:
    access = None
    renewable = credential_handler is not None and credential_handler.mode == "renewable"
    refresh = tokens.get("refresh_token") if renewable else None
    if renewable and (not isinstance(refresh, str) or not refresh.strip()):
        raise InvalidCredentials("Missing renewable credentials")
    if fetch_userinfo is not None or credential_handler is not None:
        lifetime = tokens.get("expires_in")
        if type(lifetime) is not int or lifetime <= 0:
            raise InvalidCredentials("Missing access credential lifetime")
        expiry = received_at + lifetime
        if evidence.access is not None:
            expiry = min(expiry, evidence.access.expires_at)
        if expiry <= time.time():
            raise InvalidCredentials("Provider credentials expired")
        access = AccessCredentials(provider, tokens["access_token"], expiry)

    if fetch_userinfo is not None and access is not None:
        info = _credential_call(fetch_userinfo, access)
        if not isinstance(info, Mapping):
            raise InvalidCredentials("Missing UserInfo response")
        evidence = replace(evidence, userinfo=info)

    resolved = resolve(evidence)
    profile = resolved if isinstance(resolved, SessionProfile) else SessionProfile(resolved)
    if not isinstance(profile.subject, Subject):
        raise AccessDenied("No local subject")

    grant = None
    deadline = profile.valid_until
    if credential_handler is not None and access is not None:
        if refresh is not None:
            access = RenewableCredentials(provider, access.access_token, access.expires_at, refresh)
        else:
            deadline = _deadline(access.expires_at, deadline)
        grant = _PendingGrant(credential_handler, evidence, profile.subject, access)
    return AcceptedIdentity(subject=profile.subject, context=profile.context, valid_until=deadline, _grant=grant)
