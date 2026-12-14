"""Direct Google OpenID Connect. Google federation via Cognito uses Cognito instead."""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from ..errors import InvalidCredentials
from ..runtime import VerifiedIdentity, VerifiedLogin
from ..runtime.jwks import issuer_keys
from ..runtime.verifier import _decode
from .oauth import _exchange

_ISSUER = "https://accounts.google.com"


@dataclass(frozen=True, slots=True, kw_only=True)
class Google:
    client_id: str
    client_secret: str = field(repr=False)

    def __post_init__(self) -> None:
        if not self.client_id.strip() or not self.client_secret.strip():
            raise ValueError("Direct Google login requires a client ID and secret")

    @property
    def binding(self) -> tuple[str, ...]:
        return (_ISSUER, self.client_id)

    def _authorize(self, params: dict[str, str], *, renewable: bool) -> str:
        if renewable:
            params.update(access_type="offline", prompt="consent")
        return _ISSUER + "/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)

    def _redeem(self, fields: dict[str, str]) -> dict[str, Any]:
        fields["client_secret"] = self.client_secret
        return _exchange("https://oauth2.googleapis.com/token", fields)

    def _verify(self, id_token: str, access_token: str) -> VerifiedLogin:
        keys = issuer_keys(_ISSUER, "https://www.googleapis.com/oauth2/v3/certs")
        claims = _decode(id_token, keys, audience=self.client_id, access_token=access_token)
        if "azp" in claims and claims["azp"] != self.client_id:
            raise InvalidCredentials("Wrong authorized party")
        identity = VerifiedIdentity(_ISSUER, claims["sub"], self.client_id, claims["exp"], claims)
        return VerifiedLogin(identity, access=None)
