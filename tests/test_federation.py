"""Browser and service scope are independent of the broker's storage engine."""

from dataclasses import replace

import pytest

from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials
from daylily_auth_cognito.federation import BrowserSession, issue_child, require_child, revoke_sessions
from daylily_auth_cognito.sessions import Subject

USER = Subject("https://login.example.org", "staff")
OTHER = Subject("https://other.example.org", "staff")
FIRST = BrowserSession("first", USER, 100, 300)
SECOND = BrowserSession("second", USER, 110, 400)


def issue(parent=FIRST, **changes):
    options = dict(
        identity=USER,
        service="reports",
        child_id="one",
        now=150,
        expires_at=350,
        allow_reuse=True,
        proof_time=None,
        revoked_at=None,
    )
    return issue_child(parent, **(options | changes))


def test_silent_entry_preserves_proof_time_and_parent_deadline():
    silent = issue(max_age=50)
    assert silent.expires_at == FIRST.expires_at
    assert silent.authenticated_at == FIRST.authenticated_at
    assert require_child(FIRST, silent, identity=USER, service="reports", now=299) is silent
    fresh = issue(child_id="two", service="review", allow_reuse=False, fresh_since=145, proof_time=146, max_age=0)
    assert fresh.authenticated_at == 146
    assert fresh.parent_id == silent.parent_id
    assert FIRST.authenticated_at == 100


@pytest.mark.parametrize(
    "changes",
    [
        {"allow_reuse": False},
        {"max_age": 49},
        {"max_age": 0, "proof_time": 149},
        {"max_age": 5, "proof_time": 144},
        {"fresh_since": 120},
        {"fresh_since": 120, "proof_time": 119},
        {"proof_time": 151},
        {"expires_at": 150},
        {"now": 99},
        {"now": 300},
    ],
)
def test_expired_or_insufficient_proof(changes):
    with pytest.raises(InvalidCredentials):
        issue(**changes)


def test_revocation_blocks_reuse_and_an_inflight_callback():
    with pytest.raises(InvalidCredentials):
        issue(revoked_at=140)
    for started in (120, 140):
        with pytest.raises(InvalidCredentials):
            issue(revoked_at=140, fresh_since=started, proof_time=149)
    with pytest.raises(InvalidCredentials):
        issue(revoked_at=140, fresh_since=141, proof_time=140)
    returned = issue(child_id="new", revoked_at=140, fresh_since=141, proof_time=145)
    assert returned.authenticated_at == 145


def test_child_is_bound_to_exact_issuer_subject_service_and_browser():
    child = issue()
    with pytest.raises(AccessDenied):
        issue(identity=OTHER)
    with pytest.raises(AccessDenied):
        require_child(FIRST, child, identity=OTHER, service="reports", now=151)
    with pytest.raises(AccessDenied):
        require_child(FIRST, child, identity=USER, service="review", now=151)
    with pytest.raises(AccessDenied):
        require_child(SECOND, child, identity=USER, service="reports", now=151)
    with pytest.raises(AccessDenied):
        require_child(FIRST, replace(child, identity=OTHER), identity=USER, service="reports", now=151)


def test_protected_requests_use_the_current_pair_even_when_the_service_cookie_is_live():
    child = issue(expires_at=200)
    ended = replace(FIRST, revoked_at=155)
    with pytest.raises(InvalidCredentials):
        issue(parent=ended, now=160, proof_time=159)
    for parent, candidate in [
        (None, child),
        (FIRST, None),
        (ended, child),
        (FIRST, replace(child, revoked_at=155)),
        (FIRST, replace(child, expires_at=350)),
    ]:
        with pytest.raises(InvalidCredentials):
            require_child(parent, candidate, identity=USER, service="reports", now=160)
    with pytest.raises(InvalidCredentials):
        require_child(FIRST, child, identity=USER, service="reports", now=200)


@pytest.mark.parametrize(
    "scope,target,parent_ids,child_ids",
    [
        ("child", "one", [], ["one"]),
        ("browser", "first", ["first"], ["one", "two"]),
        ("service", "reports", [], ["one", "three"]),
        ("account", None, ["first", "second"], ["one", "two", "three"]),
        ("child", "other-child", [], []),
    ],
)
def test_retire_only_selected_records_for_one_identity(scope, target, parent_ids, child_ids):
    other = BrowserSession("other", OTHER, 120, 400)
    parents = [FIRST, SECOND, other]
    children = [
        issue(),
        issue(service="review", child_id="two"),
        issue(parent=SECOND, child_id="three"),
        issue(parent=other, identity=OTHER, child_id="other-child"),
    ]
    changed, retired = revoke_sessions(parents, children, identity=USER, scope=scope, target=target, now=160)
    assert [s.parent_id for s in changed] == parent_ids
    assert [s.child_id for s in retired] == child_ids
    assert all(s.revoked_at == 160 for s in (*changed, *retired))
    assert revoke_sessions(changed, retired, identity=USER, scope=scope, target=target, now=165) == ((), ())


@pytest.mark.parametrize("scope,target", [("account", "first"), ("child", None), ("service", " "), ("all", None)])
def test_invalid_scope_cannot_broaden_the_effect(scope, target):
    with pytest.raises(ValueError):
        revoke_sessions([FIRST], [issue()], identity=USER, scope=scope, target=target, now=151)


@pytest.mark.parametrize(
    "changes",
    [
        {"allow_reuse": 1},
        {"child_id": ""},
        {"service": " reports"},
        {"max_age": -1},
        {"proof_time": False},
        {"now": 150.5},
    ],
)
def test_reject_malformed_issuance_context(changes):
    with pytest.raises((ValueError, TypeError)):
        issue(**changes)
