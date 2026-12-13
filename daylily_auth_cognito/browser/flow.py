"""One-use, browser-bound login transactions shared across application workers."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import unquote, urlsplit

from ..errors import AccessDenied, AuthError, InvalidCredentials, Unavailable
from ..runtime import VerifiedIdentity
from ..sessions import SessionContext, SessionProfile, Subject, _store_call
from .google import Google
from .oauth import Cognito, _https_url


@dataclass(frozen=True, slots=True)
class Transaction:
    flow: str
    provider: tuple[str, ...]
    callback_url: str
    renewable: bool
    verifier: str = field(repr=False)
    nonce: str = field(repr=False)
    return_path: str
    expires_at: int


class TransactionStore(Protocol):
    def put(self, key: str, transaction: Transaction) -> None:
        """Insert until expires_at. Never expose the transaction in a cookie."""
        ...

    def take(self, key: str) -> Transaction | None:
        """Atomically remove and return once, across all workers."""
        ...


@dataclass(frozen=True, slots=True)
class Credentials:
    provider: tuple[str, ...]
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int


@dataclass(frozen=True, slots=True)
class PendingLogin:
    url: str = field(repr=False)
    state: str = field(repr=False)
    binding: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class CompletedLogin:
    subject: Subject
    return_path: str
    grant_reference: str | None = field(repr=False)
    context: SessionContext = field(default_factory=dict, repr=False, hash=False)
    valid_until: int | None = None


def _transaction_key(state: str, binding: str) -> str:
    if not state or not binding:
        raise InvalidCredentials("Missing login transaction")
    return hashlib.sha256(f"{state}:{binding}".encode()).hexdigest()


def _local(path: str) -> str:
    decoded = unquote(path)
    if (
        not path.startswith("/")
        or not decoded.startswith("/")
        or decoded.startswith("//")
        or "\\" in decoded
        or any(ord(c) < 32 or ord(c) == 127 for c in decoded)
        or urlsplit(decoded).netloc
        or urlsplit(decoded).scheme
    ):
        raise ValueError("Return path must be local")
    return path


@dataclass(frozen=True, slots=True, kw_only=True)
class Login:
    """Configure once per trusted flow. The request never chooses credential retention."""

    name: str
    provider: Cognito | Google
    callback_url: str
    transactions: TransactionStore
    lifetime: int
    scopes: tuple[str, ...]
    resolve: Callable[[VerifiedIdentity], Subject | SessionProfile] = field(repr=False)
    credential_handler: Callable[[VerifiedIdentity, Subject, Credentials], str] | None = field(
        default=None,
        repr=False,
    )

    def __post_init__(self) -> None:
        _https_url(self.callback_url)
        if not self.name.strip() or type(self.lifetime) is not int or self.lifetime <= 0:
            raise ValueError("Set a flow name and a positive login lifetime in seconds")
        if not isinstance(self.scopes, tuple) or "openid" not in self.scopes:
            raise ValueError("Specify a tuple of scopes including openid")

    def start(self, *, return_path: str) -> PendingLogin:
        state, binding = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        txn = Transaction(
            self.name,
            self.provider.binding,
            self.callback_url,
            self.credential_handler is not None,
            verifier,
            nonce,
            _local(return_path),
            int(time.time()) + self.lifetime,
        )
        url = self.provider._authorize(
            {
                "client_id": self.provider.client_id,
                "redirect_uri": self.callback_url,
                "response_type": "code",
                "scope": " ".join(self.scopes),
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge.rstrip(b"=").decode("ascii"),
                "code_challenge_method": "S256",
            },
            renewable=txn.renewable,
        )
        _store_call(self.transactions.put, _transaction_key(state, binding), txn)
        return PendingLogin(url, state, binding)

    def finish(self, *, state: str, binding: str, code: str) -> CompletedLogin:
        txn = _store_call(self.transactions.take, _transaction_key(state, binding))
        if (
            txn is None
            or not code
            or txn.expires_at <= time.time()
            or txn.flow != self.name
            or txn.provider != self.provider.binding
            or txn.callback_url != self.callback_url
            or txn.renewable != (self.credential_handler is not None)
        ):
            raise InvalidCredentials("Invalid, expired or consumed login transaction")
        tokens = self.provider._redeem(
            {
                "client_id": self.provider.client_id,
                "code": code,
                "redirect_uri": txn.callback_url,
                "code_verifier": txn.verifier,
                "grant_type": "authorization_code",
            }
        )
        raw_id, access = tokens.get("id_token"), tokens.get("access_token")
        if not isinstance(raw_id, str) or not raw_id or not isinstance(access, str) or not access:
            raise InvalidCredentials("Missing token pair")
        identity = self.provider._verify(raw_id, access)
        if identity.claims.get("nonce") != txn.nonce:
            raise InvalidCredentials("Login nonce mismatch")
        accepted = _accept(
            identity,
            tokens,
            self.provider.binding,
            self.resolve,
            self.credential_handler,
        )
        return CompletedLogin(
            accepted.subject, txn.return_path, accepted.grant_reference, accepted.context, accepted.valid_until
        )


@dataclass(frozen=True, slots=True)
class AcceptedIdentity:
    subject: Subject
    grant_reference: str | None = field(repr=False)
    context: SessionContext = field(default_factory=dict, repr=False, hash=False)
    valid_until: int | None = None


def _accept(
    identity: VerifiedIdentity,
    tokens: dict,
    provider: tuple[str, ...],
    resolve: Callable[[VerifiedIdentity], Subject | SessionProfile],
    credential_handler: Callable[[VerifiedIdentity, Subject, Credentials], str] | None,
) -> AcceptedIdentity:
    access, raw_id = tokens["access_token"], tokens["id_token"]
    resolved = resolve(identity)
    profile = resolved if isinstance(resolved, SessionProfile) else SessionProfile(resolved)
    subject = profile.subject
    if not isinstance(subject, Subject):
        raise AccessDenied("No local subject")
    reference = None
    if credential_handler is not None:
        refresh, lifetime = tokens.get("refresh_token"), tokens.get("expires_in")
        if not isinstance(refresh, str) or not refresh or type(lifetime) is not int or lifetime <= 0:
            raise InvalidCredentials("Missing renewable credentials")
        credentials = Credentials(provider, access, refresh, lifetime)
        try:
            reference = credential_handler(identity, subject, credentials)
        except AuthError:
            raise
        except Exception:
            raise Unavailable("Credential storage unavailable") from None
        if not isinstance(reference, str) or not reference.strip() or reference in (access, raw_id, refresh):
            raise Unavailable("Credential handler must return an opaque grant reference")
    return AcceptedIdentity(subject, reference, profile.context, profile.valid_until)
