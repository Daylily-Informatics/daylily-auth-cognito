"""Contracts for explicit session selection, signed-cookie lifetime and browser behavior."""

import base64
import json
import secrets
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fastapi import Request, Response
from fastapi.testclient import TestClient

from daylily_auth_cognito import sessions
from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials, Unavailable
from daylily_auth_cognito.sessions import Sessions, SignedCookieSessions, Subject
from daylily_auth_cognito.web import Browser
from docs.examples.routes import broker_app
from docs.examples.stores import Store

ACTOR = Subject("https://broker.example.test", "person")
COOKIE = "__Host-reports"


@pytest.fixture
def backend():
    return SignedCookieSessions(
        signing_key=secrets.token_bytes(32),
        scope="reports.staff",
        lifetime=60,
        absolute_lifetime=100,
        authorize=lambda record: record.identity == ACTOR,
    )


def test_explicit_configuration(backend):
    with pytest.raises(TypeError):
        Browser(cookie=COOKIE, sessions=None)
    with pytest.raises(TypeError):
        Sessions(store=None, lifetime=60, authorize=lambda record: True)
    for change in (
        {"signing_key": b"short"},
        {"signing_key": "not-bytes"},
        {"scope": " "},
        {"lifetime": 0},
        {"absolute_lifetime": 59},
        {"absolute_lifetime": True},
    ):
        with pytest.raises(ValueError):
            replace(backend, **change)
    assert repr(backend.signing_key) not in repr(backend)
    with pytest.raises(ValueError, match="Grant references"):
        backend.create(ACTOR, grant_reference="server-only")
    with pytest.raises(ValueError, match="size"):
        replace(backend, authorize=lambda record: True).create(Subject(ACTOR.issuer, "x" * 5000))


def test_identity_only_cross_worker_and_policy_binding(backend, tmp_path):
    value = backend.create(ACTOR)
    worker = replace(backend)
    record = worker.load(value)
    assert record.identity == ACTOR and record.grant_reference is None
    version, data, tag = value.split(".")
    payload = json.loads(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))
    assert set(payload) == {"iss", "sub", "iat", "exp", "nonce"}
    assert payload["sub"] == ACTOR.subject
    assert payload["iss"] == ACTOR.issuer
    for change in (
        {"scope": "other"},
        {"signing_key": secrets.token_bytes(32)},
        {"lifetime": 55},
        {"absolute_lifetime": 150},
    ):
        with pytest.raises(InvalidCredentials):
            replace(backend, **change).load(value)
    server = Sessions(store=Store(tmp_path / "service.db"), lifetime=60, authorize=lambda record: True)
    with pytest.raises(InvalidCredentials):
        server.load(value)
    for bad in (
        "",
        "old.signed.cookie",
        "☃",
        "a" * 4097,
        server.create(ACTOR),
        f"v2.{data}.{tag}",
        f"{version}.{data}x.{tag}",
        value[:-1],
        value + "!",
    ):
        with pytest.raises(InvalidCredentials):
            backend.load(bad)


def test_signed_renewal_never_extends_absolute_deadline(backend, monkeypatch):
    now = 1000
    monkeypatch.setattr(sessions, "time", SimpleNamespace(time=lambda: now))
    original = backend.create(ACTOR)
    now = 1050
    web = Browser(cookie=COOKIE, sessions=backend)
    request = Request({"type": "http", "headers": [(b"cookie", f"{COOKIE}={original}".encode())]})
    response = Response()
    web.renew(request, response)
    assert "Max-Age=50" in response.headers["set-cookie"]
    renewed = response.headers["set-cookie"].split(";", 1)[0].split("=", 1)[1]
    assert renewed != original
    assert backend.load(original).expires_at == 1060
    assert backend.load(renewed).issued_at == 1000
    now = 1060
    with pytest.raises(InvalidCredentials):
        backend.load(original)
    assert backend.load(backend.renew(renewed)).expires_at == 1100
    now = 1100
    with pytest.raises(InvalidCredentials):
        backend.renew(renewed)


def test_signed_cookie_authorization_is_live(backend):
    handle = backend.create(ACTOR)
    denied = replace(backend, authorize=lambda record: False)
    with pytest.raises(AccessDenied):
        denied.create(ACTOR)
    with pytest.raises(AccessDenied):
        denied.load(handle)
    with pytest.raises(AccessDenied):
        denied.renew(handle)

    def offline(record):
        raise OSError

    with pytest.raises(Unavailable):
        replace(backend, authorize=offline).load(handle)


def test_broker_cookie_security_and_local_logout(backend):
    web = Browser(cookie=COOKIE, sessions=backend)
    app = broker_app(web, lambda request: ACTOR, lambda: None)
    browser = TestClient(app, base_url="https://reports.example.test", follow_redirects=False)
    response = browser.get("/broker/callback")
    cookie = response.headers["set-cookie"]
    assert all(attr in cookie for attr in ("Secure", "HttpOnly", "SameSite=lax", "Path=/", "Max-Age=60"))
    assert "Domain=" not in cookie
    assert response.headers["cache-control"] == "no-store"
    saved = browser.cookies[COOKIE]
    assert browser.get("/me").json() == {"subject": ACTOR.subject}
    assert browser.post("/logout").status_code == 204
    assert browser.get("/me").status_code == 401
    # Removing the local cookie cannot revoke a previously copied value.
    assert backend.load(saved).identity == ACTOR
