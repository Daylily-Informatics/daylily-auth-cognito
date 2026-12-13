import io
import json
from unittest.mock import Mock

import pytest

from daylily_auth_cognito.errors import InvalidCredentials, Unavailable
from daylily_auth_cognito.runtime import JWKSCache


def test_rotation_and_unknown_keys_share_refresh(monkeypatch):
    now = [100]
    monkeypatch.setattr("daylily_auth_cognito.runtime.jwks.time.monotonic", lambda: now[0])

    def keys(kid):
        data = {"keys": [{"kid": kid, "kty": "RSA", "n": "n", "e": "AQAB"}]}
        return io.BytesIO(json.dumps(data).encode())

    fetch = Mock(side_effect=[keys("a"), keys("b"), TimeoutError()])
    monkeypatch.setattr("urllib.request.urlopen", fetch)
    cache = JWKSCache(issuer="https://issuer.test", url="https://issuer.test/keys")
    assert cache.get_key("a")["kid"] == "a"
    for kid in ["c", "d"]:
        with pytest.raises(InvalidCredentials):
            cache.get_key(kid)
    assert fetch.call_count == 1
    now[0] += 31
    assert cache.get_key("b")["kid"] == "b"
    now[0] += 3601
    with pytest.raises(Unavailable):
        cache.get_key("b")
