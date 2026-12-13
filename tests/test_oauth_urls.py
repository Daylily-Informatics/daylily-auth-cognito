from urllib.parse import parse_qs, urlsplit

import pytest

from daylily_auth_cognito.browser import Cognito, Login
from daylily_auth_cognito.errors import InvalidCredentials
from docs.examples.stores import Store


def test_host_and_logout_contract(signed):
    verifier, _ = signed
    with pytest.raises(ValueError):
        Cognito(verifier=verifier, domain="https://login.example.test")
    provider = Cognito(verifier=verifier, domain="login.example.test")
    url = provider.logout_url(logout_uri="https://app.example.test/signed-out")
    assert parse_qs(urlsplit(url).query) == {
        "client_id": ["client"],
        "logout_uri": ["https://app.example.test/signed-out"],
    }


def test_browser_binding_return_path_and_fresh_challenge(signed, tmp_path):
    verifier, _ = signed
    login = Login(
        name="native",
        provider=Cognito(verifier=verifier, domain="login.example.test"),
        transactions=Store(tmp_path / "app.db"),
        lifetime=60,
        callback_url="https://app.example.test/callback",
        scopes=("openid",),
        resolve=lambda identity: None,
    )
    for path in ("//other.test", "https://other.test", "/%2fother.test", "/%5cother.test"):
        with pytest.raises(ValueError):
            login.start(return_path=path)
    one, two = login.start(return_path="/"), login.start(return_path="/")
    assert parse_qs(urlsplit(one.url).query)["code_challenge"] != parse_qs(urlsplit(two.url).query)["code_challenge"]
    with pytest.raises(InvalidCredentials):
        login.finish(binding=two.binding, state=one.state, code="example")
