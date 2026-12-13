"""Provider-neutral server-side and signed-cookie sessions.

Choose Sessions with a service-owned store or SignedCookieSessions with a
dedicated signing key. A request never selects its own backend.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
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
        if not all(isinstance(value, str) and value.strip() for value in (self.issuer, self.subject)):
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
class _SessionPolicy:
    lifetime: int
    authorize: Callable[[Session], bool] = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.lifetime) is not int or self.lifetime <= 0:
            raise ValueError("Session lifetime must be a positive number of seconds")
        if not callable(self.authorize):
            raise TypeError("An application authorization callback is required")

    def _authorize(self, record: Session) -> None:
        try:
            allowed = self.authorize(record)
        except AuthError:
            raise
        except Exception:
            raise Unavailable("Session authorization unavailable") from None
        if allowed is not True:
            raise AccessDenied("Session no longer authorized")

    def _new(self, identity: Subject, grant_reference: str | None) -> Session:
        if not isinstance(identity, Subject):
            raise TypeError("Resolve a verified identity to a Subject first")
        if grant_reference is not None and (not isinstance(grant_reference, str) or not grant_reference):
            raise ValueError("A grant reference must be a nonempty identifier")
        now = int(time.time())
        record = Session(identity, now, now + self.lifetime, grant_reference)
        self._authorize(record)
        return record


@dataclass(frozen=True, slots=True, kw_only=True)
class Sessions(_SessionPolicy):
    """Server-side sessions. A random handle is the only value sent to the browser."""

    store: SessionStore

    def __post_init__(self) -> None:
        _SessionPolicy.__post_init__(self)
        if not all(callable(getattr(self.store, method, None)) for method in ("create", "get", "rotate", "delete")):
            raise TypeError("Server-side sessions require a SessionStore")

    def create(self, identity: Subject, *, grant_reference: str | None = None) -> str:
        record = self._new(identity, grant_reference)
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

    def renew_cookie(self, handle: str) -> tuple[str, int]:
        """Rotate the server-side session and return the handle and Max-Age."""
        return self.renew(handle), self.lifetime

    def logout(self, handle: str) -> None:
        _store_call(self.store.delete, _key(handle))


_COOKIE_LIMIT = 4096
_PURPOSE = b"daylily-auth-cognito/signed-session/v1\x00"


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True, kw_only=True)
class SignedCookieSessions(_SessionPolicy):
    """Readable, authenticated cookies with a fixed upper bound on renewal.

    Use a unique key and scope per service and environment. Only the issuer,
    subject, timing and a random nonce travel in the cookie. Clearing it cannot
    invalidate copies. Use Sessions for individual revocation or grant references.
    """

    signing_key: bytes = field(repr=False)
    scope: str
    absolute_lifetime: int

    def __post_init__(self) -> None:
        _SessionPolicy.__post_init__(self)
        if not isinstance(self.signing_key, bytes) or len(self.signing_key) < 32:
            raise ValueError("Supply a dedicated signing key of at least 32 random bytes")
        if not isinstance(self.scope, str) or not self.scope.strip() or "\x00" in self.scope:
            raise ValueError("Set a nonempty service-specific signing scope")
        if type(self.absolute_lifetime) is not int or self.absolute_lifetime < self.lifetime:
            raise ValueError("Absolute lifetime must be at least the cookie lifetime in seconds")

    def _tag(self, body: str) -> str:
        # A worker with a different lifetime policy must not extend an older cookie.
        policy = f"{self.scope}\x00{self.lifetime}\x00{self.absolute_lifetime}\x00".encode("utf-8")
        message = _PURPOSE + policy + body.encode("ascii")
        return _encode(hmac.digest(self.signing_key, message, "sha256"))

    def _seal(self, record: Session) -> str:
        payload = {
            "iss": record.identity.issuer,
            "sub": record.identity.subject,
            "iat": record.issued_at,
            "exp": record.expires_at,
            "nonce": secrets.token_urlsafe(16),
        }
        body = _encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        value = f"v1.{body}.{self._tag(body)}"
        if len(value) > _COOKIE_LIMIT:
            raise ValueError("Signed session exceeds the cookie size limit")
        return value

    def create(self, identity: Subject, *, grant_reference: str | None = None) -> str:
        if grant_reference is not None:
            raise ValueError("Grant references require server-side sessions")
        return self._seal(self._new(identity, None))

    def load(self, handle: str) -> Session:
        if not isinstance(handle, str) or len(handle) > _COOKIE_LIMIT or not handle.isascii():
            raise InvalidCredentials("Invalid signed session")
        version, _, rest = handle.partition(".")
        body, _, tag = rest.partition(".")
        if version != "v1" or not body or not hmac.compare_digest(self._tag(body), tag):
            raise InvalidCredentials("Invalid signed session")
        # Authenticate the exact wire bytes before parsing any browser-supplied data.
        try:
            payload = json.loads(base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True))
            if not isinstance(payload, dict) or payload.keys() != {"iss", "sub", "iat", "exp", "nonce"}:
                raise ValueError
            if not isinstance(payload["nonce"], str) or not payload["nonce"]:
                raise ValueError
            identity = Subject(payload["iss"], payload["sub"])
            issued, expires = payload["iat"], payload["exp"]
            if type(issued) is not int or type(expires) is not int:
                raise ValueError
        except (ValueError, RecursionError):
            raise InvalidCredentials("Invalid signed session") from None
        now = int(time.time())
        if not issued <= now < expires <= issued + self.absolute_lifetime:
            raise InvalidCredentials("Invalid or expired signed session")
        record = Session(identity, issued, expires)
        self._authorize(record)
        return record

    def renew_cookie(self, handle: str) -> tuple[str, int]:
        """Return the replacement and its remaining Max-Age. Preserve the original sign-in time."""
        old = self.load(handle)
        now = int(time.time())
        if now >= old.expires_at:
            raise InvalidCredentials("Expired signed session")
        expires = min(now + self.lifetime, old.issued_at + self.absolute_lifetime)
        return self._seal(Session(old.identity, old.issued_at, expires)), expires - now

    def renew(self, handle: str) -> str:
        """Reissue within the absolute lifetime. Earlier copies keep their own expiry."""
        return self.renew_cookie(handle)[0]
