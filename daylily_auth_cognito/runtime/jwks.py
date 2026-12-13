"""Issuer-bound key sets, shared by all verifiers for the same issuer."""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from functools import cache
from typing import Any

from ..errors import InvalidCredentials, Unavailable


class JWKSCache:
    """One key set per trusted issuer. Never select the endpoint from a token."""

    def __init__(self, *, issuer: str, url: str, ttl: int = 3600, refresh_interval: int = 30):
        if not issuer.startswith("https://") or not url.startswith("https://"):
            raise ValueError("issuer and JWKS endpoint must use HTTPS")
        if not 0 < refresh_interval <= ttl:
            raise ValueError("require 0 < refresh_interval <= ttl")
        self.issuer = issuer
        self.url = url
        self.ttl = ttl
        self.refresh_interval = refresh_interval
        self._keys: dict[str, dict[str, Any]] = {}
        self._expires = 0.0
        self._next_refresh = 0.0
        self._failed = False
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        try:
            with urllib.request.urlopen(self.url, timeout=10) as response:
                keys = json.load(response)["keys"]
            updated = {
                k["kid"]: k
                for k in keys
                if k["kty"] == "RSA"
                and k.get("use", "sig") == "sig"
                and k.get("alg", "RS256") == "RS256"
                and k["n"]
                and k["e"]
            }
            if not updated:
                raise ValueError("empty signing key set")
        except (OSError, KeyError, ValueError, TypeError, AttributeError):
            self._failed = True
            raise Unavailable("Signing keys unavailable") from None
        finally:
            self._next_refresh = time.monotonic() + self.refresh_interval
        self._keys = updated
        self._expires = time.monotonic() + self.ttl
        self._failed = False

    def get_key(self, kid: str) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            if now >= self._expires or kid not in self._keys:
                if now >= self._next_refresh:
                    self._refresh()
                elif self._failed or now >= self._expires:
                    raise Unavailable("Signing keys unavailable")
            if kid not in self._keys:
                raise InvalidCredentials("Unknown signing key")
            return self._keys[kid].copy()


@cache
def issuer_keys(issuer: str, url: str) -> JWKSCache:
    return JWKSCache(issuer=issuer, url=url)
