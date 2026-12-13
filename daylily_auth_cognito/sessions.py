"""Provider-neutral server-side and signed-cookie sessions.

Choose Sessions with a service-owned store or SignedCookieSessions with a
dedicated signing key. A request never selects its own backend.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field, replace
from typing import ClassVar, Protocol

from .errors import AccessDenied, AuthError, InvalidCredentials, Unavailable


@dataclass(frozen=True, slots=True)
class Subject:
    """Stable application identity after direct verification or trusted broker redemption."""

    issuer: str
    subject: str

    def __post_init__(self) -> None:
        if not all(isinstance(value, str) and value.strip() for value in (self.issuer, self.subject)):
            raise ValueError("An issuer and stable subject are required")


type ContextValue = str | int | float | bool | None | list[ContextValue] | dict[str, ContextValue]
type SessionContext = dict[str, ContextValue]


@dataclass(frozen=True, slots=True)
class SessionProfile:
    """Optional direct-login resolver result. Only include data suitable for the selected backend."""

    subject: Subject
    context: SessionContext = field(default_factory=dict, repr=False, hash=False)
    valid_until: int | None = None


@dataclass(frozen=True, slots=True)
class Session:
    identity: Subject
    issued_at: int
    expires_at: int
    grant_reference: str | None = field(default=None, repr=False)
    context: SessionContext = field(default_factory=dict, repr=False, hash=False)
    valid_until: int | None = None


class SessionStore(Protocol):
    """Store the full record, including context and valid_until. Never recreate deleted sessions."""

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


# The application chooses its public projection. Also reject common credential
# fields inside nested objects, including SDK spellings such as AccessToken.
_PRIVATE_NAMES = frozenset(
    {
        "authorization",
        "credentials",
        "credential",
        "tokens",
        "token",
        "bearer",
        "grantreference",
        "codeverifier",
        "pkceverifier",
        "authorizationcode",
        "oauthcode",
        "cognitochallengesession",
        "challengesession",
        "secret",
        "apikey",
        "secretaccesskey",
        "sessionsecretkey",
        "signingkey",
        "privatekey",
        "clientassertion",
        "cookiesecret",
    }
)
_PRIVATE_SUFFIXES = (
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "sessiontoken",
    "bearertoken",
    "clientsecret",
    "password",
    "passwordhash",
    "grantreference",
    "challengesession",
    "codeverifier",
    "privatekey",
    "secretaccesskey",
    "apikey",
)


def _field_name(name: str) -> None:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Session context requires nonempty string keys")
    normalized = "".join(ch for ch in name.casefold() if ch.isalnum())
    if normalized in _PRIVATE_NAMES or normalized.endswith(_PRIVATE_SUFFIXES):
        raise ValueError("Credentials and private grant references do not belong in session context")


def _copy_value(value: ContextValue) -> ContextValue:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            _field_name(key)
            result[key] = _copy_value(item)
        return result
    if isinstance(value, list):
        return [_copy_value(item) for item in value]
    if value is None or type(value) in (bool, str, int) or (type(value) is float and math.isfinite(value)):
        return value
    raise ValueError("Session context requires finite JSON values")


def _deadline(expiry: int, valid_until: int | None) -> int:
    if valid_until is None:
        return expiry
    if type(valid_until) is not int:
        raise ValueError("valid_until must be a Unix timestamp in seconds")
    return min(expiry, valid_until)


@dataclass(frozen=True, slots=True, kw_only=True)
class _SessionPolicy(ABC):
    lifetime: int
    authorize: Callable[[Session], bool] = field(repr=False)
    context_fields: frozenset[str] = frozenset()
    _supports_grants: ClassVar[bool]

    def __post_init__(self) -> None:
        if type(self.lifetime) is not int or self.lifetime <= 0:
            raise ValueError("Session lifetime must be a positive number of seconds")
        if not callable(self.authorize):
            raise TypeError("An application authorization callback is required")
        if not isinstance(self.context_fields, (set, frozenset)):
            raise TypeError("context_fields must be a set of permitted top-level names")
        for name in self.context_fields:
            _field_name(name)
        object.__setattr__(self, "context_fields", frozenset(self.context_fields))

    def _context(self, data: SessionContext) -> SessionContext:
        if not isinstance(data, dict) or not self.context_fields.issuperset(data):
            raise ValueError("Supply an object containing only explicitly configured context_fields")
        try:
            return _copy_value(data)
        except RecursionError:
            raise ValueError("Session context must be an acyclic JSON object") from None

    def _authorize(self, record: Session) -> None:
        # Policy callbacks cannot modify what will be persisted or signed.
        try:
            allowed = self.authorize(deepcopy(record))
        except AuthError:
            raise
        except Exception:
            raise Unavailable("Session authorization unavailable") from None
        if allowed is not True:
            raise AccessDenied("Session no longer authorized")

    @abstractmethod
    def load(self, handle: str) -> Session:
        """Authenticate the session and check current application authorization."""

    @abstractmethod
    def _write(self, record: Session, previous: str | None) -> str:
        """Issue a new cookie value, replacing a stored session when applicable."""

    def _issue(self, record: Session, previous: str | None = None) -> tuple[str, int]:
        remaining = record.expires_at - int(time.time())
        if remaining <= 0:
            raise InvalidCredentials("Session missing or expired")
        return self._write(record, previous), remaining

    def create_cookie(
        self,
        identity: Subject,
        *,
        grant_reference: str | None = None,
        context: SessionContext | None = None,
        valid_until: int | None = None,
    ) -> tuple[str, int]:
        """Issue a session and its effective cookie Max-Age. valid_until caps all future renewals."""
        if not isinstance(identity, Subject):
            raise TypeError("Resolve a verified identity to a Subject first")
        if grant_reference is not None:
            if not self._supports_grants:
                raise ValueError("Grant references require server-side sessions")
            if not isinstance(grant_reference, str) or not grant_reference:
                raise ValueError("A grant reference must be a nonempty identifier")
        now = int(time.time())
        expiry = _deadline(now + self.lifetime, valid_until)
        if expiry <= now:
            raise InvalidCredentials("Session deadline has passed")
        data = {} if context is None else self._context(context)
        record = Session(identity, now, expiry, grant_reference, data, valid_until)
        self._authorize(record)
        return self._issue(record)

    def create(
        self,
        identity: Subject,
        *,
        grant_reference: str | None = None,
        context: SessionContext | None = None,
        valid_until: int | None = None,
    ) -> str:
        return self.create_cookie(identity, grant_reference=grant_reference, context=context, valid_until=valid_until)[
            0
        ]

    def replace_context(
        self, handle: str, *, context: SessionContext, valid_until: int | None = None
    ) -> tuple[str, int]:
        """Reauthorize a full replacement. Return the new value and remaining Max-Age, without renewal."""
        old = self.load(handle)
        if old.valid_until is not None:
            valid_until = _deadline(old.valid_until, valid_until)
        expiry = _deadline(old.expires_at, valid_until)
        if expiry <= time.time():
            raise InvalidCredentials("Session deadline has passed")
        new = replace(old, context=self._context(context), expires_at=expiry, valid_until=valid_until)
        self._authorize(new)
        return self._issue(new, handle)

    @abstractmethod
    def renew_cookie(self, handle: str) -> tuple[str, int]:
        """Return the replacement and the exact remaining cookie Max-Age."""

    def renew(self, handle: str) -> str:
        return self.renew_cookie(handle)[0]


@dataclass(frozen=True, slots=True, kw_only=True)
class Sessions(_SessionPolicy):
    """Server-side sessions. A random handle is the only value sent to the browser."""

    store: SessionStore
    _supports_grants: ClassVar[bool] = True

    def __post_init__(self) -> None:
        _SessionPolicy.__post_init__(self)
        if not all(callable(getattr(self.store, method, None)) for method in ("create", "get", "rotate", "delete")):
            raise TypeError("Server-side sessions require a SessionStore")

    def _write(self, record: Session, previous: str | None) -> str:
        handle = secrets.token_urlsafe(32)
        if previous is None:
            _store_call(self.store.create, _key(handle), record)
        elif not _store_call(self.store.rotate, _key(previous), _key(handle), record):
            raise InvalidCredentials("Session no longer active")
        return handle

    def load(self, handle: str) -> Session:
        key = _key(handle)
        record = _store_call(self.store.get, key)
        if record is None or _deadline(record.expires_at, record.valid_until) <= time.time():
            raise InvalidCredentials("Session missing or expired")
        try:
            record = replace(record, context=self._context(record.context))
        except ValueError:
            raise InvalidCredentials("Invalid stored session context") from None
        try:
            self._authorize(record)
        except AccessDenied:
            _store_call(self.store.delete, key)
            raise
        return record

    def renew_cookie(self, handle: str) -> tuple[str, int]:
        old = self.load(handle)
        now = int(time.time())
        expiry = _deadline(now + self.lifetime, old.valid_until)
        return self._issue(replace(old, issued_at=now, expires_at=expiry), handle)

    def logout(self, handle: str) -> None:
        _store_call(self.store.delete, _key(handle))


_COOKIE_LIMIT = 4096
_PURPOSE = b"daylily-auth-cognito/signed-session/v1\x00"


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True, kw_only=True)
class SignedCookieSessions(_SessionPolicy):
    """Readable, authenticated cookies with a fixed upper bound on renewal.

    Use a unique key and scope per service and environment. Explicitly select
    readable application context with context_fields. Clearing the cookie cannot
    invalidate copies. Use Sessions for individual revocation or grant references.
    """

    _supports_grants: ClassVar[bool] = False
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

    def _write(self, record: Session, previous: str | None) -> str:
        payload = {
            "iss": record.identity.issuer,
            "sub": record.identity.subject,
            "iat": record.issued_at,
            "exp": record.expires_at,
            "nonce": secrets.token_urlsafe(16),
        }
        if record.context:
            payload["ctx"] = record.context
        if record.valid_until is not None:
            payload["until"] = record.valid_until
        body = _encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        value = f"v1.{body}.{self._tag(body)}"
        if len(value) > _COOKIE_LIMIT:
            raise ValueError("Signed session exceeds the cookie size limit")
        return value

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
            if not isinstance(payload, dict) or payload.keys() - {"ctx", "until"} != {
                "iss",
                "sub",
                "iat",
                "exp",
                "nonce",
            }:
                raise ValueError
            context = self._context(payload.get("ctx", {}))
            until = payload.get("until")
            if "until" in payload and type(until) is not int:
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
        if not issued <= now < expires <= _deadline(issued + self.absolute_lifetime, until):
            raise InvalidCredentials("Invalid or expired signed session")
        record = Session(identity, issued, expires, context=context, valid_until=until)
        self._authorize(record)
        return record

    def renew_cookie(self, handle: str) -> tuple[str, int]:
        """Return the replacement and its remaining Max-Age. Preserve the original sign-in time."""
        old = self.load(handle)
        now = int(time.time())
        if now >= old.expires_at:
            raise InvalidCredentials("Expired signed session")
        expires = _deadline(min(now + self.lifetime, old.issued_at + self.absolute_lifetime), old.valid_until)
        return self._issue(replace(old, expires_at=expires), handle)
