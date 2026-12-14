"""Verified Cognito ID, delegated access and client-credentials evidence."""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from jose import jwt
from jose.exceptions import JOSEError

from .._context import SessionContext, _copy_value, _field_name
from ..errors import AccessDenied, InvalidCredentials
from .jwks import JWKSCache, issuer_keys


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    issuer: str
    subject: str
    client_id: str
    expires_at: int
    claims: Mapping[str, Any] = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerifiedAccess:
    issuer: str
    subject: str
    client_id: str
    expires_at: int
    scopes: frozenset[str]
    claims: Mapping[str, Any] = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerifiedLogin:
    """Separate sources for a single sign-in. Direct Google access tokens are opaque."""

    identity: VerifiedIdentity
    access: VerifiedAccess | None
    userinfo: Mapping[str, Any] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        identity, access = self.identity, self.access
        if access is not None and (
            identity.issuer != access.issuer
            or identity.client_id != access.client_id
            or identity.subject != access.subject
        ):
            raise InvalidCredentials("Login tokens must describe the same issuer, client and subject")
        if self.userinfo is not None:
            if not isinstance(self.userinfo, Mapping) or self.userinfo.get("sub") != identity.subject:
                raise InvalidCredentials("UserInfo subject mismatch")
            object.__setattr__(self, "userinfo", _freeze(self.userinfo))


@dataclass(frozen=True, slots=True)
class VerifiedMachine:
    issuer: str
    client_id: str
    expires_at: int
    scopes: frozenset[str]
    claims: Mapping[str, Any] = field(repr=False)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(map(_freeze, value))
    if value is None or type(value) in (str, bool, int, float):
        return value
    raise InvalidCredentials("Invalid claim value")


def project_claims(claims: Mapping[str, Any], *, fields: set[str] | frozenset[str]) -> SessionContext:
    """Copy selected required claims into detached JSON values without combining sources."""
    if not isinstance(fields, (set, frozenset)) or not fields:
        raise ValueError("Select a nonempty set of required claim names")
    for name in fields:
        _field_name(name)
        if name not in claims:
            raise InvalidCredentials("Required claim is missing")
    return {name: _copy_value(claims[name], frozen=True) for name in sorted(fields)}


def _decode(
    token: str,
    keys: JWKSCache,
    *,
    audience: str | None,
    access_token: str | None = None,
) -> Mapping[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
            raise InvalidCredentials("Invalid token header")
        claims = jwt.decode(
            token,
            keys.get_key(kid),
            algorithms=["RS256"],
            issuer=keys.issuer,
            audience=audience,
            access_token=access_token,
            options={"require_exp": True, "require_iss": True, "require_sub": True, "verify_aud": audience is not None},
        )
    except (JOSEError, TypeError, ValueError, AttributeError, OverflowError, KeyError, IndexError):
        raise InvalidCredentials("Invalid or expired token") from None
    if type(claims["exp"]) is not int or claims["exp"] <= time.time():
        raise InvalidCredentials("Invalid token expiry")
    if not isinstance(claims["sub"], str) or not claims["sub"].strip():
        raise InvalidCredentials("Missing subject")
    if claims.get("aud") != audience or ("aud" in claims and audience is None):
        raise InvalidCredentials("Unexpected token audience")
    return _freeze(claims)


def _scopes(claims: Mapping[str, Any], required: frozenset[str]) -> frozenset[str]:
    if not isinstance(required, frozenset) or any(
        not isinstance(s, str) or not s or len(s.split()) != 1 or s != s.strip() for s in required
    ):
        raise ValueError("required_scopes must be a frozenset of scope names")
    value = claims.get("scope", "")
    if not isinstance(value, str):
        raise InvalidCredentials("Invalid scope claim")
    granted = frozenset(value.split())
    if not granted.issuperset(required):
        raise AccessDenied("Insufficient scope")
    return granted


@dataclass(frozen=True, slots=True, kw_only=True)
class CognitoVerifier:
    region: str
    user_pool_id: str
    client_id: str
    resource: str | None = None
    keys: JWKSCache = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]+", self.region) or not re.fullmatch(
            re.escape(self.region) + r"_[A-Za-z0-9]+", self.user_pool_id
        ):
            raise ValueError("Supply the pool ID and its region")
        if not self.client_id.strip() or self.client_id != self.client_id.strip():
            raise ValueError("Supply the registered client ID")
        if self.resource is not None and not self.resource.strip():
            raise ValueError("An explicit resource must be nonempty")
        issuer = f"https://cognito-idp.{self.region}.amazonaws.com/{self.user_pool_id}"
        object.__setattr__(self, "keys", issuer_keys(issuer, issuer + "/.well-known/jwks.json"))

    def verify_id(self, token: str, *, access_token: str | None = None) -> VerifiedIdentity:
        claims = _decode(token, self.keys, audience=self.client_id, access_token=access_token)
        if claims.get("token_use") != "id":
            raise InvalidCredentials("ID token required")
        return VerifiedIdentity(self.keys.issuer, claims["sub"], self.client_id, claims["exp"], claims)

    def _access(self, token: str) -> Mapping[str, Any]:
        claims = _decode(token, self.keys, audience=self.resource)
        if claims.get("token_use") != "access" or claims.get("client_id") != self.client_id:
            raise InvalidCredentials("Wrong token use or client")
        return claims

    def verify_access(self, token: str, *, required_scopes: frozenset[str]) -> VerifiedAccess:
        claims = self._access(token)
        if claims["sub"] == self.client_id:
            raise InvalidCredentials("User access token required")
        return VerifiedAccess(
            self.keys.issuer,
            claims["sub"],
            self.client_id,
            claims["exp"],
            _scopes(claims, required_scopes),
            claims,
        )

    def verify_login(
        self, id_token: str, access_token: str, *, required_scopes: frozenset[str]
    ) -> VerifiedLogin:
        """Verify both token purposes and bind their evidence to one principal."""
        return VerifiedLogin(
            self.verify_id(id_token, access_token=access_token),
            self.verify_access(access_token, required_scopes=required_scopes),
        )

    def verify_machine(self, token: str, *, required_scopes: frozenset[str]) -> VerifiedMachine:
        if not required_scopes:
            raise ValueError("At least one machine scope is required")
        claims = self._access(token)
        if claims["sub"] != self.client_id:
            raise InvalidCredentials("Machine access token required")
        return VerifiedMachine(
            self.keys.issuer,
            self.client_id,
            claims["exp"],
            _scopes(claims, required_scopes),
            claims,
        )
