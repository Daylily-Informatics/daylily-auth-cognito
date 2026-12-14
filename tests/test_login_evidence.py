"""Resolver contracts shared by managed login, password authentication and direct Google."""

import json
import time
from dataclasses import replace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest

from daylily_auth_cognito.admin.passwords import PasswordFlow
from daylily_auth_cognito.browser import AccessCredentials, Cognito, CredentialHandler, Google, Login
from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials, Unavailable
from daylily_auth_cognito.runtime import project_claims
from daylily_auth_cognito.sessions import Subject
from docs.examples.stores import Store


def resolve(evidence):
    return Subject(evidence.identity.issuer, evidence.identity.subject)


@pytest.fixture
def login(signed, tmp_path):
    verifier, _ = signed
    return Login(
        name="staff",
        provider=Cognito(verifier=verifier, domain="signin.example.org"),
        callback_url="https://reports.example.org/callback",
        transactions=Store(tmp_path / "app.db"),
        lifetime=120,
        scopes=("openid", "email"),
        resolve=resolve,
    )


def test_pair_and_json_projection(signed):
    verifier, issue = signed
    access = issue(client_id="client", token_use="access", scope="read", **{"cognito:groups": ["operators"]})
    token = issue(token_use="id", aud="client", access_token=access, identities=[{"nested": ["first"]}])
    evidence = verifier.verify_login(token, access, required_scopes=frozenset({"read"}))
    assert "cognito:groups" not in evidence.identity.claims
    assert project_claims(evidence.access.claims, fields={"cognito:groups"}) == {"cognito:groups": ["operators"]}
    copy = project_claims(evidence.identity.claims, fields={"identities"})
    assert json.loads(json.dumps(copy)) == {"identities": [{"nested": ["first"]}]}
    copy["identities"][0]["nested"].clear()
    assert evidence.identity.claims["identities"][0]["nested"] == ("first",)
    with pytest.raises(TypeError):
        evidence.identity.claims["identities"][0]["nested"] = []
    with pytest.raises(InvalidCredentials):
        project_claims(evidence.identity.claims, fields={"cognito:groups"})
    with pytest.raises(AccessDenied):
        verifier.verify_login(token, access, required_scopes=frozenset({"write"}))
    mismatch = issue(token_use="id", aud="client", sub="other", access_token=access)
    with pytest.raises(InvalidCredentials, match="same issuer"):
        verifier.verify_login(mismatch, access, required_scopes=frozenset())


@pytest.mark.parametrize("bad", [{"AccessToken": "private"}, {"secret": "private"}, {2: "bad"}, float("nan")])
def test_projection_rejects_private_or_non_json_subtrees(bad):
    with pytest.raises(ValueError):
        project_claims({"selected": [bad]}, fields={"selected"})
    with pytest.raises(ValueError):
        project_claims({}, fields=set())


def test_managed_parameters_and_worker_binding(login, signed):
    verifier, _ = signed
    resource = "https://api.example.org/reports"
    provider = replace(login.provider, prompt="login", verifier=replace(verifier, resource=resource))
    flow = replace(login, provider=provider)
    hint = "operator+lab@example.org&state=changed"
    start = flow.start(return_path="/", login_hint=hint)
    params = parse_qs(urlsplit(start.url).query)
    assert params["prompt"] == ["login"]
    assert params["login_hint"] == [hint]
    assert params["state"] == [start.state]
    assert params["resource"] == [resource]
    with pytest.raises(InvalidCredentials, match="transaction"):
        login.finish(state=start.state, binding=start.binding, code="code")
    with pytest.raises(ValueError):
        replace(provider, prompt="login&client_id=other")
    with pytest.raises(ValueError):
        replace(provider, verifier=replace(verifier, resource="unregistered"))
    with pytest.raises(ValueError):
        flow.start(return_path="/", login_hint="name\nother")


@pytest.mark.parametrize("change", ["userinfo", "mode", "scopes"])
def test_consume_rejects_different_flow_policy(login, change):
    pending = login.start(return_path="/")
    updated = {
        "userinfo": {"fetch_userinfo": Mock()},
        "mode": {"credential_handler": CredentialHandler(mode="access", save=Mock(), discard=Mock())},
        "scopes": {"scopes": ("openid",)},
    }
    with pytest.raises(InvalidCredentials, match="transaction"):
        replace(login, **updated[change]).finish(state=pending.state, binding=pending.binding, code="code")


@pytest.mark.parametrize("case", ["ok", "wrong-sub", "no-response", "outage", "bad-nonce"])
def test_userinfo_before_resolve_without_retention(login, signed, monkeypatch, case):
    _, issue = signed
    profile = {"sub": "other" if case == "wrong-sub" else "person", "organization": {"teams": ["alpha"]}}
    fetch = Mock(return_value=None if case == "no-response" else profile)
    if case == "outage":
        fetch.side_effect = OSError
    resolver = Mock(side_effect=resolve)
    flow = replace(login, fetch_userinfo=fetch, resolve=resolver)
    start = flow.start(return_path="/")
    nonce = parse_qs(urlsplit(start.url).query)["nonce"][0]
    access = issue(client_id="client", token_use="access", scope="openid")
    token = issue(token_use="id", aud="client", access_token=access, nonce="other" if case == "bad-nonce" else nonce)
    tokens = {"id_token": token, "access_token": access, "expires_in": 60, "refresh_token": "private"}
    monkeypatch.setattr(Cognito, "_redeem", Mock(return_value=tokens))
    params = dict(state=start.state, binding=start.binding, code="code")
    if case != "ok":
        with pytest.raises(Unavailable if case == "outage" else InvalidCredentials):
            flow.finish(**params)
        resolver.assert_not_called()
        if case == "bad-nonce":
            fetch.assert_not_called()
        return
    result = flow.finish(**params)
    credential = fetch.call_args.args[0]
    assert type(credential) is AccessCredentials and credential.access_token == access
    assert not hasattr(credential, "refresh_token") and access not in repr(credential)
    evidence = resolver.call_args.args[0]
    assert evidence.access.scopes == {"openid"}
    assert evidence.userinfo["organization"]["teams"] == ("alpha",)
    assert result.subject.subject == "person" and not result.requires_store
    assert result.issue(lambda reference: reference) is None


def test_google_only_requests_offline_for_renewal(login, monkeypatch):
    provider = Google(client_id="client", client_secret="private")
    for mode in ("access", "renewable"):
        handler = CredentialHandler(mode=mode, save=Mock(), discard=Mock())
        flow = replace(login, provider=provider, credential_handler=handler)
        params = parse_qs(urlsplit(flow.start(return_path="/").url).query)
        assert ("access_type" in params) == (mode == "renewable")
    monkeypatch.setattr("daylily_auth_cognito.browser.google._decode", Mock(return_value={"sub": "id", "exp": 100}))
    assert provider._verify("id", "access").access is None


def test_password_access_without_refresh_or_grant_until_issue(signed):
    verifier, issue = signed
    admin = Mock(region=verifier.region, app_client_secret=None)
    admin.require_app_client_id.return_value = verifier.client_id
    admin.require_user_pool_id.return_value = verifier.user_pool_id
    deadline = int(time.time()) + 120
    access = issue(client_id="client", token_use="access", exp=deadline)
    token = issue(token_use="id", aud="client", access_token=access)
    admin.cognito.admin_initiate_auth.return_value = {
        "AuthenticationResult": {"IdToken": token, "AccessToken": access, "ExpiresIn": 600}
    }
    handler = CredentialHandler(mode="access", save=Mock(), discard=Mock())
    flow = PasswordFlow(admin=admin, resolve=resolve, credential_handler=handler)
    result = flow.authenticate(email="person@example.org", password="example")
    assert result.valid_until == deadline and result.requires_store
    handler.save.assert_not_called()
    reference = result.issue(lambda ref: ref)
    key, evidence, subject, credentials = handler.save.call_args.args
    assert reference == key and credentials.expires_at == deadline
    assert evidence.access.subject == subject.subject
    assert type(credentials) is AccessCredentials
    assert access not in repr(result)
    with pytest.raises(InvalidCredentials, match="consumed"):
        result.issue(lambda ref: ref)
    with pytest.raises(InvalidCredentials, match="renewable"):
        replace(flow, credential_handler=replace(handler, mode="renewable")).authenticate(
            email="person@example.org", password="example"
        )
