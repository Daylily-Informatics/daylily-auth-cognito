"""Application data must survive real worker, cookie and storage boundaries."""

import base64
import json
import secrets
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fastapi import Request, Response
from fastapi.testclient import TestClient

from daylily_auth_cognito import sessions
from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials
from daylily_auth_cognito.sessions import SessionProfile, Sessions, SignedCookieSessions, Subject
from daylily_auth_cognito.web import Browser
from docs.examples.routes import broker_app
from docs.examples.stores import Store

PERSON = Subject("https://broker.example.test", "local-user")
COOKIE = "__Host-reports"
STAFF = {
    "email": "example@example.test",
    "name": "Renée",
    "roles": ["reviewer", "staff"],
    "cognito_groups": ["workforce"],
    "authenticated_at": "2026-01-01T12:00:00Z",
    "server_instance_id": "instance",
    "auth_mode": "broker",
    "app_context": {
        "tenant_id": "tenant",
        "verified_workforce_email": "example@example.test",
        "actor_issuer": PERSON.issuer,
        "actor_subject": PERSON.subject,
        "principal_euid": None,
        "user_data": {
            "user_id": 13,
            "role": "reviewer",
            "permissions": ["report:read"],
            "service_groups": ["staff"],
            "identity_groups": ["workforce"],
        },
        "token_euid": None,
        "token_scope": "read",
        "client_registration_euid": None,
        "organization": "team",
        "site": "west",
        "service_principal": False,
    },
    "_last_db_validated": 123.5,
    "receiving_station": [PERSON.subject, "reviewer", None],
    "_csrf_session_id": "csrf-binding",
}
GUEST = {
    "app_context": {
        "canonical_user": {"canonical_user_id": PERSON.subject},
        "recipient_only": True,
        "recipient_identity": {
            "grant_id": "invitation",
            "revision": 4,
            "expires_at": "2026-01-02T12:00:00Z",
            "kind": "download",
            "audience": "reports",
            "canonical_user_id": PERSON.subject,
            "recipient_only": True,
            "provider_subject": "broker-user",
            "email": "recipient@example.test",
            "email_verified": True,
            "active": True,
            "checked_at": 100,
            "cache_until": 120,
        },
    },
}
BUYER = {
    "buyer": {
        "issuer": PERSON.issuer,
        "subject": PERSON.subject,
        "email": "buyer@example.test",
        "tenant": "team",
        "broker_subject": "broker-user",
        "authenticated_at": 100,
        "buyer_identity": {"pool_id": "pool", "subject": "buyer-user"},
        "test_customer": False,
        "test_site": None,
    },
}


@pytest.fixture
def clock(monkeypatch):
    # The example SQLite store checks the wall clock independently.
    now = SimpleNamespace(value=int(time.time()) + 30)
    monkeypatch.setattr(sessions, "time", SimpleNamespace(time=lambda: now.value))
    return now


@pytest.fixture
def signed():
    return SignedCookieSessions(
        lifetime=60,
        absolute_lifetime=200,
        scope="reports.staff",
        signing_key=secrets.token_bytes(32),
        authorize=lambda record: record.identity == PERSON,
    )


@pytest.fixture(params=["signed", "stored"])
def backend(request, signed, tmp_path):
    if request.param == "signed":
        return signed
    return Sessions(store=Store(tmp_path / "sessions.db"), lifetime=60, authorize=signed.authorize)


@pytest.mark.parametrize("data", [STAFF, GUEST, BUYER], ids=["staff", "recipient", "buyer"])
def test_application_snapshots_survive_renewal(backend, data):
    writer = replace(backend, context_fields=set(data))
    value = writer.create(PERSON, context=data)
    worker = replace(writer)
    first = worker.load(value)
    assert first.identity == PERSON
    assert first.context == data
    assert "@example.test" not in repr(first)
    first.context.clear()
    assert worker.load(worker.renew(value)).context == data


def test_context_is_opt_in_and_old_identity_only_values_still_load(signed):
    with pytest.raises(ValueError, match="context_fields"):
        signed.create(PERSON, context=GUEST)
    with pytest.raises(TypeError, match="set"):
        replace(signed, context_fields="app_context")
    allowed = {"app_context"}
    writer = replace(signed, context_fields=allowed)
    allowed.add("roles")
    with pytest.raises(ValueError):
        writer.create(PERSON, context=STAFF)
    assert writer.load(signed.create(PERSON)).context == {}
    with pytest.raises(InvalidCredentials):
        signed.load(writer.create(PERSON, context=GUEST))
    with pytest.raises(ValueError, match="size"):
        writer.create(PERSON, context={"app_context": "x" * 4096})


def test_cookie_authenticates_application_fields_and_deadline(signed, clock):
    writer = replace(signed, context_fields={"roles"})
    value = writer.create(PERSON, context={"roles": ["reader"]}, valid_until=clock.value + 45)
    version, body, tag = value.split(".")
    data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert data["ctx"] == {"roles": ["reader"]}
    assert data["until"] == clock.value + 45
    for update in ({"ctx": {"roles": ["other"]}}, {"until": clock.value + 100}):
        modified = base64.urlsafe_b64encode(json.dumps(data | update).encode()).decode().rstrip("=")
        with pytest.raises(InvalidCredentials):
            writer.load(f"{version}.{modified}.{tag}")


@pytest.mark.parametrize(
    "key",
    [
        "refresh_token",
        "idToken",
        "CognitoAccessToken",
        "Authorization",
        "grant_reference",
        "cognito_challenge_session",
        "client-secret",
        "password",
    ],
)
def test_reject_credential_keys_at_any_depth(signed, key):
    with pytest.raises(ValueError, match="Credentials"):
        replace(signed, context_fields={key})
    backend = replace(signed, context_fields={"app_context"})
    with pytest.raises(ValueError, match="Credentials"):
        backend.create(PERSON, context={"app_context": [{"fields": {key: "private"}}]})


def test_only_json_objects_and_valid_future_deadlines(signed, clock):
    writer = replace(signed, context_fields={"metadata"})
    cycle = []
    cycle.append(cycle)
    for item in [cycle, object(), ("role",), {1: "item"}, {" ": 1}, float("inf"), float("nan"), b"bytes"]:
        with pytest.raises(ValueError):
            writer.create(PERSON, context={"metadata": item})
    with pytest.raises(ValueError):
        writer.create(PERSON, context=[])
    for invalid in (True, 1.5, "2026-01-01"):
        with pytest.raises(ValueError):
            writer.create(PERSON, valid_until=invalid)
    with pytest.raises(InvalidCredentials):
        writer.create(PERSON, valid_until=clock.value)


def test_policy_cannot_mutate_cookie_and_caller_cannot_mutate_store(backend):
    def check(record):
        record.context["extra"] = True
        if "roles" in record.context:
            record.context["roles"].append("other")
        return True

    writer = replace(backend, context_fields={"roles"}, authorize=check)
    assert writer.load(writer.create(PERSON)).context == {}
    data = {"roles": ["reader"]}
    value = writer.create(PERSON, context=data)
    data["roles"].clear()
    assert writer.load(value).context == {"roles": ["reader"]}


def test_replace_context_rechecks_policy_and_rotates_without_renewing(backend, clock):
    def active(record):
        return record.context["app_context"]["recipient_identity"]["active"]

    service = replace(backend, context_fields={"app_context", "binding"}, authorize=active)
    start = clock.value
    reference = "stored-grant" if isinstance(service, Sessions) else None
    original = service.create(PERSON, context=GUEST, valid_until=start + 100, grant_reference=reference)
    clock.value += 20
    with pytest.raises(AccessDenied):
        service.replace_context(original, context={"app_context": {"recipient_identity": {"active": False}}})
    with pytest.raises(InvalidCredentials):
        service.replace_context(original, context=GUEST, valid_until=clock.value)
    updated, seconds = service.replace_context(original, context=GUEST | {"binding": "report"}, valid_until=start + 200)
    assert updated != original and seconds == 40
    current = service.load(updated)
    assert current.identity == PERSON and current.issued_at == start
    assert current.context["binding"] == "report"
    assert current.grant_reference == reference and current.valid_until == start + 100
    if isinstance(service, Sessions):
        with pytest.raises(InvalidCredentials):
            service.load(original)
    else:
        assert service.load(original).context == GUEST
    shorter, _ = service.replace_context(updated, context=GUEST, valid_until=start + 75)
    clock.value += 20
    renewed, seconds = service.renew_cookie(shorter)
    assert seconds == 35 and service.load(renewed).context == GUEST
    clock.value = start + 75
    with pytest.raises(InvalidCredentials):
        service.load(renewed)


def test_broker_context_and_earlier_deadline_on_response(signed, clock):
    service = replace(signed, context_fields={"app_context", "binding"})
    web = Browser(sessions=service, cookie=COOKIE)
    profile = SessionProfile(PERSON, GUEST, clock.value + 50)
    app = broker_app(web, lambda request: profile, lambda: None)
    client = TestClient(app, base_url="https://reports.example.test", follow_redirects=False)
    assert "Max-Age=50" in client.get("/broker/callback").headers["set-cookie"]
    request = Request({"type": "http", "headers": [(b"cookie", f"{COOKIE}={client.cookies[COOKIE]}".encode())]})
    current = web.current(request)
    assert current.context == GUEST
    response = Response()
    clock.value += 10
    web.replace_context(
        request, response, context=current.context | {"binding": "report"}, valid_until=clock.value + 30
    )
    cookie = response.headers["set-cookie"]
    assert "Max-Age=30" in cookie and "HttpOnly" in cookie and "Secure" in cookie
    updated = cookie.split(";", 1)[0].split("=", 1)[1]
    assert service.load(updated).context["binding"] == "report"
