"""Provider-neutral, server-side browser sessions. Store implementations belong to applications."""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from .errors import AccessDenied, AuthError, InvalidCredentials, Unavailable


@dataclass(frozen=True, slots=True)
class Subject:
    """Stable application identity after direct verification or trusted broker redemption."""

    issuer: str
    subject: str

    def __post_init__(self) -> None:
        if not self.issuer.strip() or not self.subject.strip():
            raise ValueError("An issuer and stable subject are required")


@dataclass(frozen=True, slots=True)
class Session:
    identity: Subject
    issued_at: int
    expires_at: int
    grant_reference: str | None = field(default=None, repr=False)


class SessionStore(Protocol):
    """Scope keys to one service. Never recreate a deleted session on reads or rotations."""

    def create(self, key: str, record: Session) -> None:
        """Insert a new record with expiry. Raise on failure."""
        ...

    def get(self, key: str) -> Session | None:
        """Return the current record or None if absent."""
        ...

    def rotate(self, old_key: str, new_key: str, record: Session) -> bool:
        """Atomically replace a live old key. Return False if revoked, expired or already rotated."""
        ...

    def delete(self, key: str) -> None:
        """Invalidate the key across workers. Missing keys are already invalid."""
        ...


def _key(handle: str) -> str:
    if not isinstance(handle, str) or not handle:
        raise InvalidCredentials("Missing session")
    return hashlib.sha256(handle.encode()).hexdigest()


def _store_call[T](operation: Callable[..., T], *args: object) -> T:
    try:
        return operation(*args)
    except AuthError:
        raise
    except Exception:
        raise Unavailable("Session store unavailable") from None


@dataclass(frozen=True, slots=True, kw_only=True)
class Sessions:
    store: SessionStore
    lifetime: int
    authorize: Callable[[Session], bool] = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.lifetime) is not int or self.lifetime <= 0:
            raise ValueError("Session lifetime must be a positive number of seconds")

    def _authorize(self, record: Session) -> None:
        try:
            allowed = self.authorize(record)
        except AuthError:
            raise
        except Exception:
            raise Unavailable("Session authorization unavailable") from None
        if allowed is not True:
            raise AccessDenied("Session no longer authorized")

    def create(self, identity: Subject, *, grant_reference: str | None = None) -> str:
        if not isinstance(identity, Subject):
            raise TypeError("Resolve a verified identity to a Subject first")
        if grant_reference is not None and (not isinstance(grant_reference, str) or not grant_reference):
            raise ValueError("A grant reference must be a nonempty identifier")
        now = int(time.time())
        record = Session(identity, now, now + self.lifetime, grant_reference)
        self._authorize(record)
        handle = secrets.token_urlsafe(32)
        _store_call(self.store.create, _key(handle), record)
        return handle

    def load(self, handle: str) -> Session:
        key = _key(handle)
        record = _store_call(self.store.get, key)
        if record is None or record.expires_at <= time.time():
            raise InvalidCredentials("Session missing or expired")
        try:
            self._authorize(record)
        except AccessDenied:
            _store_call(self.store.delete, key)
            raise
        return record

    def renew(self, handle: str) -> str:
        old = self.load(handle)
        new = secrets.token_urlsafe(32)
        now = int(time.time())
        record = Session(old.identity, now, now + self.lifetime, old.grant_reference)
        if not _store_call(self.store.rotate, _key(handle), _key(new), record):
            raise InvalidCredentials("Session no longer active")
        return new

    def logout(self, handle: str) -> None:
        _store_call(self.store.delete, _key(handle))
