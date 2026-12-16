"""Browser and service sessions for a broker with authoritative server-side state.

These functions operate on the broker's locked snapshot. The broker authenticates the
caller, selects policy, and commits changes with its handoff and grant operations.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Literal

from .errors import AccessDenied, InvalidCredentials
from .sessions import Subject

RevokeScope = Literal["child", "browser", "service", "account"]


def _identifier(value: str | None) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("A nonempty session identifier or service name is required")


def _seconds(value: int) -> None:
    if type(value) is not int or value < 0:
        raise ValueError("Time must be a nonnegative integer in seconds")


def _validate(record: BrowserSession | ServiceSession) -> None:
    _identifier(record.parent_id)
    if not isinstance(record.identity, Subject):
        raise TypeError("A verified Subject is required")
    _seconds(record.authenticated_at)
    _seconds(record.expires_at)
    if record.expires_at <= record.authenticated_at:
        raise ValueError("Expiry must follow authentication")
    if record.revoked_at is not None:
        _seconds(record.revoked_at)
        if record.revoked_at < record.authenticated_at:
            raise ValueError("Revocation cannot predate authentication")


@dataclass(frozen=True, slots=True)
class BrowserSession:
    """One browser profile's session with the broker. Times are Unix seconds."""

    parent_id: str = field(repr=False)
    identity: Subject
    authenticated_at: int
    expires_at: int
    revoked_at: int | None = None

    def __post_init__(self) -> None:
        _validate(self)


@dataclass(frozen=True, slots=True)
class ServiceSession:
    """One authenticated service visit under a browser session."""

    child_id: str = field(repr=False)
    parent_id: str = field(repr=False)
    identity: Subject
    service: str
    authenticated_at: int
    expires_at: int
    revoked_at: int | None = None

    def __post_init__(self) -> None:
        _validate(self)
        _identifier(self.child_id)
        _identifier(self.service)


def _require_live(record: BrowserSession | ServiceSession, identity: Subject, now: int) -> None:
    if record.identity != identity:
        raise AccessDenied("Session subject mismatch")
    if record.revoked_at is not None or not record.authenticated_at <= now < record.expires_at:
        raise InvalidCredentials("Session no longer active")


def issue_child(
    parent: BrowserSession,
    *,
    identity: Subject,
    service: str,
    child_id: str,
    now: int,
    expires_at: int,
    allow_reuse: bool,
    proof_time: int | None,
    revoked_at: int | None,
    max_age: int | None = None,
    fresh_since: int | None = None,
) -> ServiceSession:
    """Issue under a live parent after the broker has authorized the service.

    Supply verified proof_time for a new sign-in or None for implicit admission.
    Pass the transaction start as fresh_since when new proof is required. A pending
    revocation requires both an attempt started after it and proof from that attempt.
    """
    _seconds(now)
    _seconds(expires_at)
    _require_live(parent, identity, now)
    if type(allow_reuse) is not bool:
        raise TypeError("An explicit reuse policy is required")
    if max_age is not None:
        _seconds(max_age)
    if fresh_since is not None:
        _seconds(fresh_since)
    if revoked_at is not None:
        _seconds(revoked_at)
        if fresh_since is None or fresh_since <= revoked_at:
            raise InvalidCredentials("Start a new sign-in after revocation")
    if max_age == 0 and fresh_since is None:
        raise InvalidCredentials("Fresh authentication required")

    if proof_time is None:
        if not allow_reuse or fresh_since is not None:
            raise InvalidCredentials("Explicit sign-in required")
        proof_time = parent.authenticated_at
    else:
        _seconds(proof_time)
        if proof_time > now or (fresh_since is not None and proof_time < fresh_since):
            raise InvalidCredentials("Authentication time outside the sign-in window")
    if max_age is not None and max_age > 0 and now - proof_time > max_age:
        raise InvalidCredentials("Authentication is too old")
    if expires_at <= now:
        raise InvalidCredentials("Service session deadline has passed")
    return ServiceSession(child_id, parent.parent_id, identity, service, proof_time, min(expires_at, parent.expires_at))


def require_child(
    parent: BrowserSession | None,
    child: ServiceSession | None,
    *,
    identity: Subject,
    service: str,
    now: int,
) -> ServiceSession:
    """Bind the current child to its live parent and the authenticated caller."""
    _seconds(now)
    if parent is None or child is None:
        raise InvalidCredentials("Missing session")
    _require_live(parent, identity, now)
    _require_live(child, identity, now)
    if child.parent_id != parent.parent_id or child.service != service:
        raise AccessDenied("Session binding mismatch")
    if child.expires_at > parent.expires_at:
        raise InvalidCredentials("Service session exceeds browser lifetime")
    return child


def revoke_sessions(
    parents: Iterable[BrowserSession],
    children: Iterable[ServiceSession],
    *,
    identity: Subject,
    scope: RevokeScope,
    target: str | None,
    now: int,
) -> tuple[tuple[BrowserSession, ...], tuple[ServiceSession, ...]]:
    """Return only changed parents and children for the authorized target identity.

    Select the child ID, parent ID, service name, or None for the entire account.
    Repeated retirement is idempotent. The broker commits both sets atomically.
    """
    _seconds(now)
    if not isinstance(identity, Subject):
        raise TypeError("A verified Subject is required")
    if scope == "account":
        if target is not None:
            raise ValueError("Account revocation takes no target")
    elif scope in ("child", "browser", "service"):
        _identifier(target)
    else:
        raise ValueError("Unknown revocation scope")

    def selected(child: ServiceSession) -> bool:
        if scope == "child":
            return child.child_id == target
        if scope == "browser":
            return child.parent_id == target
        if scope == "service":
            return child.service == target
        return True

    return (
        tuple(
            replace(parent, revoked_at=now)
            for parent in parents
            if parent.identity == identity
            and parent.revoked_at is None
            and (scope == "account" or (scope == "browser" and parent.parent_id == target))
        ),
        tuple(
            replace(child, revoked_at=now)
            for child in children
            if child.identity == identity and child.revoked_at is None and selected(child)
        ),
    )
