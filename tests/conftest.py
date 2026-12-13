"""Local signing fixture for the product's identity, access and machine contracts."""

import time
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwt

from daylily_auth_cognito.runtime import CognitoVerifier


@pytest.fixture
def signed(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    verifier = CognitoVerifier(region="us-west-2", user_pool_id="us-west-2_Example", client_id="client")
    monkeypatch.setattr(verifier.keys, "get_key", Mock(return_value=public))

    def issue(*, access_token=None, **fields):
        claims = {"sub": "person", "exp": int(time.time()) + 300, "iss": verifier.keys.issuer, **fields}
        return jwt.encode(claims, private, algorithm="RS256", headers={"kid": "offline"}, access_token=access_token)

    return verifier, issue
