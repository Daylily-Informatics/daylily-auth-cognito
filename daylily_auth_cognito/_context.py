"""Shared JSON and private-field rules for claims and session context."""

import math
from collections.abc import Mapping
from typing import Any

type ContextValue = str | int | float | bool | None | list[ContextValue] | dict[str, ContextValue]
type SessionContext = dict[str, ContextValue]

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


def _copy_value(value: Any, *, frozen: bool = False) -> ContextValue:
    if isinstance(value, dict) or (frozen and isinstance(value, Mapping)):
        result = {}
        for key, item in value.items():
            _field_name(key)
            result[key] = _copy_value(item, frozen=frozen)
        return result
    if isinstance(value, list) or (frozen and isinstance(value, tuple)):
        return [_copy_value(item, frozen=frozen) for item in value]
    if value is None or type(value) in (bool, str, int) or (type(value) is float and math.isfinite(value)):
        return value
    raise ValueError("Session context requires finite JSON values")
