# Federated browser and service sessions

The broker owns one parent session for each authenticated browser profile. The broker issues a child for each admitted service. A service can end its own child without signing the user out of a sibling. The broker can also end one browser or every browser for a selected account.

```mermaid
flowchart TD
    U[Canonical account] --> C[Browser session in Chrome]
    U --> S[Browser session in Safari]
    C --> A[Reports in Chrome]
    C --> B[Review in Chrome]
    S --> D[Reports in Safari]
```

## Issue and authorize a child

`daylily_auth_cognito.federation` operates on immutable records. The broker owns storage, access policy and the transaction that writes them. All times use whole Unix seconds. Use a verified, canonical `Subject` and opaque, unique identifiers generated on the server. Treat IDs as references and authenticate the caller independently.

```python
from daylily_auth_cognito.federation import BrowserSession, issue_child, require_child, revoke_sessions


def start_browser(parent_id, subject, verified_auth_time, deadline):
    return BrowserSession(parent_id, subject, verified_auth_time, deadline)


def enter_reports(parent, subject, new_id, now, deadline, last_reset, reuse_permitted, proof_time, fresh_since):
    return issue_child(
        parent,
        identity=subject,
        service="reports",
        child_id=new_id,
        now=now,
        expires_at=deadline,
        allow_reuse=reuse_permitted,
        proof_time=proof_time,
        revoked_at=last_reset,
        fresh_since=fresh_since,
    )


def check_reports(parent, child, subject, now):
    return require_child(parent, child, identity=subject, service="reports", now=now)
```

* On a new sign-in, pass the provider's verified authentication time as `proof_time`. To require fresh authentication, pass the transaction start time as `fresh_since`. Proof from before that attempt or after `now` fails. A fresh proof for one child leaves the parent's proof time and deadline unchanged.
* For prompt-free admission, pass `proof_time=None` only when the service and subject qualify for reuse. The child then inherits the parent's proof time. `allow_reuse=False` or a required `fresh_since` prevents this path.
* Set `max_age` to a positive number of seconds to limit proof age on admission. Zero requires fresh authentication for the current attempt. Omit it when policy imposes no additional age limit.
* Pass the applicable pending revocation time as `revoked_at`, or `None` when no reset is pending. After a reset, start a deliberate sign-in strictly after the cutoff and supply fresh proof. The cutoff wins when both events fall within the same second.
* Supply the service deadline, including any earlier grant expiry. The child expires at the earlier of that deadline and the parent deadline. Tie service-specific browser grants to the child and keep independently issued personal credentials under their own policy.

For each protected request, authenticate the service and load the current pair by the child reference and its parent ID. Call `require_child` with the trusted service name and the canonical subject bound to the request. The application still checks its own tenant, role and resource rules. A local signed cookie alone cannot establish that the pair remains active.

## Revoke an authorized scope

The broker authorizes the actor, target subject and scope before calling `revoke_sessions`. A service acting for itself must establish that the child belongs to that service and subject. Reserve broader operations for the authenticated account holder or an explicitly authorized administrator.

| `scope` | `target` | Effect within the selected identity |
| --- | --- | --- |
| `child` | Child ID | Ends one service visit in one browser. |
| `browser` | Parent ID | Ends that browser and its children. |
| `service` | Service name | Ends that service's children across browsers. |
| `account` | `None` | Ends every browser and child for this broker subject. |

```python
def end_browser(parents, children, subject, parent_id, now):
    return revoke_sessions(parents, children, identity=subject, scope="browser", target=parent_id, now=now)
```

The result is a pair of tuples containing only changed parents and children, in input order. Merge these replacements by ID into the current state. Empty tuples mean no matching record needs a change. Repeating a revocation preserves its original time. This operation affects only the supplied broker records. Upstream identity provider sign-out and service-specific grant cleanup belong to their respective owners.

## Commit the result

Serialize issuance, handoff redemption, renewal and revocation for each subject. Read the authoritative records and current reset cutoffs inside that transaction. Include every browser when changing a service across devices or ending an account. Bind pending transactions to the original parent. Reject a late callback if the parent ended or a reset superseded that attempt.

Commit the replacements, applicable reset cutoffs, grant retirement and audit outcome together. Persist a new child with its single-use handoff. A new ID must never overwrite an existing record. Clear a pending reset only when the explicit return succeeds. Recheck the current pair before accepting a handoff or renewing a local cookie. Never restore a revoked snapshot.

`InvalidCredentials` indicates missing or ended sessions or insufficient authentication proof. `AccessDenied` indicates a binding mismatch. Invalid record fields or policy arguments raise `TypeError` or `ValueError`. The broker must report storage outages as unavailable and deny protected access until it can establish session state.

See [session scope and revocation examples](../tests/test_federation.py) for concrete outcomes.
