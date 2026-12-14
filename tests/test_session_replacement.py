"""A failed sign-in must leave the existing session intact and retire any uncommitted grant."""

import sqlite3
import time
from dataclasses import replace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import Request, Response

from daylily_auth_cognito.browser import AccessCredentials, Cognito, CredentialHandler, Login
from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials, Unavailable
from daylily_auth_cognito.sessions import SessionProfile, Sessions, SignedCookieSessions, Subject
from daylily_auth_cognito.web import Browser
from docs.examples.stores import Store

COOKIE = "__Host-reports"
ACTOR = Subject("https://example.org", "original")


def request(handle):
    return Request({"type": "http", "headers": [(b"cookie", f"{COOKIE}={handle}".encode())]})


@pytest.mark.parametrize(
    "case,expected",
    [
        ("context", ValueError),
        ("expired", InvalidCredentials),
        ("policy", AccessDenied),
        ("store", Unavailable),
        ("save", Unavailable),
        ("cookie", ValueError),
        ("signed", ValueError),
        ("success", None),
    ],
)
def test_replacement_and_grant_ownership(signed, tmp_path, monkeypatch, case, expected):
    verifier, issue = signed
    store = Store(tmp_path / "app.db")
    grants = {"previous": object()}
    sessions = Sessions(
        lifetime=900,
        authorize=lambda row: row.grant_reference in grants and (case != "policy" or row.identity == ACTOR),
        store=store,
    )
    old = sessions.create(ACTOR, grant_reference="previous")
    web = Browser(cookie=COOKIE, sessions=sessions)
    response = Response()
    saved = []

    def save(reference, evidence, subject, credentials):
        assert type(credentials) is AccessCredentials
        grants[reference] = credentials
        saved.append(reference)
        if case == "save":
            raise OSError

    handler = CredentialHandler(mode="access", save=save, discard=lambda ref: grants.pop(ref, None))
    flow = Login(
        name="reports",
        provider=Cognito(domain="auth.example.org", verifier=verifier),
        callback_url="https://reports.example.org/callback",
        transactions=store,
        lifetime=120,
        scopes=("openid",),
        resolve=lambda evidence: SessionProfile(
            Subject(evidence.identity.issuer, evidence.identity.subject),
            context={"unknown": "field"} if case == "context" else {},
            valid_until=int(time.time()) - 1 if case == "expired" else None,
        ),
        credential_handler=handler,
    )
    pending = flow.start(return_path="/reports")
    nonce = parse_qs(urlsplit(pending.url).query)["nonce"][0]
    access = issue(client_id="client", token_use="access")
    token = issue(token_use="id", aud="client", nonce=nonce, access_token=access)
    reply = {"access_token": access, "id_token": token, "refresh_token": "ignored", "expires_in": 90}
    monkeypatch.setattr(Cognito, "_redeem", Mock(return_value=reply))
    result = flow.finish(binding=pending.binding, state=pending.state, code="code")
    assert not saved
    if case == "store":
        # Abort the deletion after the new row has been inserted, inside the same transaction.
        with sqlite3.connect(store.path) as db:
            db.execute("CREATE TRIGGER fail BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT,'unavailable'); END")
    if case == "cookie":
        monkeypatch.setattr(Browser, "_set", Mock(side_effect=ValueError("cookie")))
    if case == "signed":
        web = replace(
            web,
            sessions=SignedCookieSessions(
                lifetime=120, absolute_lifetime=120, signing_key=b"x" * 32, scope="reports", authorize=lambda _: True
            ),
        )
    if expected is not None:
        with pytest.raises(expected):
            web.establish_login(request(old), response, result)
        assert "set-cookie" not in response.headers
        assert sessions.load(old).identity == ACTOR
        assert set(grants) == {"previous"}
        assert len(saved) == (0 if case in ("expired", "signed") else 1)
        return

    web.establish_login(request(old), response, result)
    handle = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)[1]
    replacement = sessions.load(handle)
    assert replacement.grant_reference == saved[0] and saved[0] not in handle
    assert replacement.valid_until == replacement.expires_at == grants[saved[0]].expires_at
    with pytest.raises(InvalidCredentials):
        sessions.load(old)
    with pytest.raises(OSError):
        store.retire_expired_and_discard(Mock(side_effect=OSError))
    store.retire_expired_and_discard(handler.discard)
    assert set(grants) == set(saved)
    assert sessions.load(sessions.renew(handle)).expires_at == replacement.valid_until


def test_denied_and_expired_sessions_queue_cleanup(tmp_path, monkeypatch):
    store = Store(tmp_path / "app.db")
    sessions = Sessions(store=store, lifetime=60, authorize=lambda _: True)
    denied = sessions.create(ACTOR, grant_reference="denied")
    sessions.create(ACTOR, grant_reference="expired")
    with pytest.raises(AccessDenied):
        replace(sessions, authorize=lambda _: False).load(denied)
    retired = []
    store.retire_expired_and_discard(retired.append)
    assert retired == ["denied"]
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 61)
    store.retire_expired_and_discard(retired.append)
    assert retired == ["denied", "expired"]


def test_server_store_requires_new_contract(tmp_path):
    store = Store(tmp_path / "app.db")
    store.replace = None
    with pytest.raises(TypeError, match="atomic replace"):
        Sessions(store=store, lifetime=60, authorize=lambda _: True)
