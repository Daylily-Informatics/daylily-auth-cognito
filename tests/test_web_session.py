"""Direct sign-in across two workers with a real signed token pair."""

from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from daylily_auth_cognito.browser import Cognito, Login
from daylily_auth_cognito.errors import AuthError, InvalidCredentials, Unavailable
from daylily_auth_cognito.sessions import Sessions, Subject
from daylily_auth_cognito.web import Browser, auth_error
from docs.examples.stores import Store


def test_verified_sign_in_and_revocation(signed, monkeypatch, tmp_path):
    verifier, issue = signed
    first = Store(tmp_path / "data.db")
    other = Store(tmp_path / "data.db")
    provider = Cognito(verifier=verifier, domain="auth.example.test", identity_provider="Google")
    grants = {}

    def retain(identity, subject, credentials):
        assert subject.subject == identity.subject
        grants["reference"] = credentials
        return "reference"

    login = Login(
        name="recipient", provider=provider, callback_url="https://app.example.test/callback",
        transactions=first, lifetime=120, scopes=("openid", "email"),
        resolve=lambda verified: Subject(verified.issuer, verified.subject), credential_handler=retain,
    )
    sessions = Sessions(store=first, lifetime=900, authorize=lambda row: row.grant_reference in grants)
    web = Browser(sessions=sessions, cookie="__Host-example")
    app = FastAPI()
    app.add_exception_handler(AuthError, auth_error)

    @app.get("/login")
    def start():
        return web.start(login, return_path="/account")

    @app.get("/callback")
    def finish(request: Request):
        return web.finish(request, replace(login, transactions=other))

    browser = TestClient(app, base_url="https://app.example.test", follow_redirects=False)
    begin = browser.get("/login")
    params = parse_qs(urlsplit(begin.headers["location"]).query)
    assert params["identity_provider"] == ["Google"]
    assert params["code_challenge_method"] == ["S256"]
    access = issue(client_id="client", token_use="access")
    token = issue(token_use="id", aud="client", nonce=params["nonce"][0], access_token=access)

    def redeem(self, fields):
        assert fields["code_verifier"]
        return {"access_token": access, "id_token": token, "refresh_token": "private", "expires_in": 60}

    monkeypatch.setattr(Cognito, "_redeem", redeem)
    args = {"code": "code", "state": params["state"][0]}
    completed = browser.get("/callback", params=args)
    assert completed.headers["location"] == "/account"
    assert grants["reference"].refresh_token == "private"
    handle = browser.cookies[web.cookie]
    worker = replace(sessions, store=other)
    record = worker.load(handle)
    assert record.identity.subject == "person" and record.grant_reference == "reference"
    assert "private" not in repr(record)
    assert browser.get("/callback", params=args).status_code == 401
    renewed = worker.renew(handle)
    with pytest.raises(InvalidCredentials):
        sessions.load(handle)
    sessions.logout(renewed)
    with pytest.raises(InvalidCredentials):
        worker.load(renewed)


def test_broker_and_store_outage(tmp_path, monkeypatch):
    store = Store(tmp_path / "service.db")
    sessions = Sessions(store=store, lifetime=900, authorize=lambda record: True)
    identity = Subject("https://broker.example.test", "local-subject")
    handle = sessions.create(identity)
    assert sessions.load(handle).identity == identity

    def unavailable(key):
        raise OSError

    monkeypatch.setattr(store, "get", unavailable)
    with pytest.raises(Unavailable):
        sessions.load(handle)
