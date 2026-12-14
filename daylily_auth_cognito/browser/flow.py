"""One-use, browser-bound login transactions shared across application workers."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import unquote, urlsplit

from ..errors import InvalidCredentials
from ..sessions import _store_call
from .credentials import AcceptedIdentity, CredentialHandler, FetchUserInfo, Resolver, _accept
from .google import Google
from .oauth import Cognito, _https_url


@dataclass(frozen=True, slots=True)
class Transaction:
    flow: str
    provider: tuple[str, ...]
    callback_url: str
    credential_mode: str
    userinfo: bool
    scopes: tuple[str, ...]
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
class PendingLogin:
    url: str = field(repr=False)
    state: str = field(repr=False)
    binding: str = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class CompletedLogin(AcceptedIdentity):
    return_path: str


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
    resolve: Resolver = field(repr=False)
    credential_handler: CredentialHandler | None = field(default=None, repr=False)
    fetch_userinfo: FetchUserInfo | None = field(default=None, repr=False)

    @property
    def _mode(self) -> str:
        return "none" if self.credential_handler is None else self.credential_handler.mode

    def __post_init__(self) -> None:
        _https_url(self.callback_url)
        if not self.name.strip() or type(self.lifetime) is not int or self.lifetime <= 0:
            raise ValueError("Set a flow name and a positive login lifetime in seconds")
        if not isinstance(self.scopes, tuple) or "openid" not in self.scopes:
            raise ValueError("Specify a tuple of scopes including openid")
        if self.credential_handler is not None and not isinstance(self.credential_handler, CredentialHandler):
            raise TypeError("Supply an explicit CredentialHandler")
        if self.fetch_userinfo is not None and not callable(self.fetch_userinfo):
            raise TypeError("Supply a UserInfo callback")

    def start(self, *, return_path: str, login_hint: str | None = None) -> PendingLogin:
        if login_hint is not None and (
            not isinstance(login_hint, str) or not login_hint.strip() or not login_hint.isprintable()
        ):
            raise ValueError("Supply a nonempty printable login hint")
        state, binding = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        txn = Transaction(
            self.name,
            self.provider.binding,
            self.callback_url,
            self._mode,
            self.fetch_userinfo is not None,
            self.scopes,
            verifier,
            nonce,
            _local(return_path),
            int(time.time()) + self.lifetime,
        )
        url = self.provider._authorize(
            {
                **({"login_hint": login_hint} if login_hint is not None else {}),
                "client_id": self.provider.client_id,
                "redirect_uri": self.callback_url,
                "response_type": "code",
                "scope": " ".join(self.scopes),
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge.rstrip(b"=").decode("ascii"),
                "code_challenge_method": "S256",
            },
            renewable=txn.credential_mode == "renewable",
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
            or txn.credential_mode != self._mode
            or txn.userinfo != (self.fetch_userinfo is not None)
            or txn.scopes != self.scopes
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
        received_at = int(time.time())
        evidence = self.provider._verify(raw_id, access)
        if evidence.identity.claims.get("nonce") != txn.nonce:
            raise InvalidCredentials("Login nonce mismatch")
        accepted = _accept(
            evidence,
            tokens,
            self.provider.binding,
            self.resolve,
            self.credential_handler,
            self.fetch_userinfo,
            received_at,
        )
        return CompletedLogin(
            subject=accepted.subject,
            return_path=txn.return_path,
            context=accepted.context,
            valid_until=accepted.valid_until,
            _grant=accepted._grant,
        )
