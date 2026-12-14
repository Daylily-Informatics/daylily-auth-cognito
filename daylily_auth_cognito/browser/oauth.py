"""Confidential token transport and the Cognito authorization-code provider."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Literal

from ..errors import InvalidCredentials, Unavailable
from ..runtime import CognitoVerifier, VerifiedLogin


def _https_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or "\\" in url
        or any(c.isspace() for c in url)
    ):
        raise ValueError("Expected a registered absolute HTTPS URL without user info or fragment")


def _exchange(endpoint: str, fields: dict[str, str]) -> dict[str, Any]:
    request = urllib.request.Request(
        endpoint,
        data=urllib.parse.urlencode(fields).encode("ascii"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            data = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 403):
            raise InvalidCredentials("Provider rejected the login exchange") from None
        raise Unavailable("Provider token endpoint unavailable") from None
    except (OSError, ValueError):
        raise Unavailable("Provider token endpoint unavailable") from None
    if not isinstance(data, dict):
        raise Unavailable("Invalid provider response")
    return data


@dataclass(frozen=True, slots=True, kw_only=True)
class Cognito:
    verifier: CognitoVerifier
    domain: str
    client_secret: str | None = field(default=None, repr=False)
    identity_provider: str | None = None
    prompt: Literal["login", "none", "consent", "select_account"] | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9-]+(?:[.][A-Za-z0-9-]+)+", self.domain):
            raise ValueError("domain must be a bare hostname")
        if self.identity_provider is not None and not self.identity_provider.strip():
            raise ValueError("Missing identity provider")
        if self.client_secret is not None and not self.client_secret.strip():
            raise ValueError("Missing confidential client secret")
        if self.prompt not in (None, "login", "none", "consent", "select_account"):
            raise ValueError("Unsupported Cognito prompt")
        if self.verifier.resource is not None:
            _https_url(self.verifier.resource)

    @property
    def client_id(self) -> str:
        return self.verifier.client_id

    @property
    def binding(self) -> tuple[str, ...]:
        return (
            self.verifier.keys.issuer,
            self.domain,
            self.client_id,
            self.identity_provider or "",
            self.prompt or "",
            self.verifier.resource or "",
        )

    def _authorize(self, params: dict[str, str], *, renewable: bool) -> str:
        if self.identity_provider:
            params["identity_provider"] = self.identity_provider
        if self.prompt is not None:
            params["prompt"] = self.prompt
        if self.verifier.resource is not None:
            params["resource"] = self.verifier.resource
        return f"https://{self.domain}/oauth2/authorize?" + urllib.parse.urlencode(params)

    def _redeem(self, fields: dict[str, str]) -> dict[str, Any]:
        if self.client_secret is not None:
            fields["client_secret"] = self.client_secret
        return _exchange(f"https://{self.domain}/oauth2/token", fields)

    def _verify(self, id_token: str, access_token: str) -> VerifiedLogin:
        return self.verifier.verify_login(id_token, access_token, required_scopes=frozenset())

    def logout_url(self, *, logout_uri: str) -> str:
        """Use a fixed registered sign-out destination supplied by the application."""
        _https_url(logout_uri)
        query = urllib.parse.urlencode({"client_id": self.client_id, "logout_uri": logout_uri})
        return f"https://{self.domain}/logout?{query}"
