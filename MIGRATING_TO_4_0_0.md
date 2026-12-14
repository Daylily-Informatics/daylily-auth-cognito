# Migrate to daylily-auth-cognito 4.0.0

**Upgrade every direct login resolver and server-side store before moving traffic to 4.0.0.** The package still supports both explicit session backends. Python 3.12 or later is required.

| If you use | What changes |
| --- | --- |
| API verification only | Existing `verify_id`, `verify_access` and `verify_machine` remain available. `verify_login` checks a pair for the same principal. |
| Hosted sign-in or `PasswordFlow` | `resolve` now receives `VerifiedLogin`. Read `evidence.identity`, `evidence.access` and any subject-checked `evidence.userinfo` separately. Return a `Subject` or `SessionProfile`. |
| Login transactions | Replace the `renewable` boolean with `credential_mode`, `userinfo` and `scopes`. The provider binding has changed. Start new transactions under a separate namespace and restart outstanding sign-ins. |
| Private credentials | Replace the old callable and `Credentials` with `CredentialHandler(mode=..., save=..., discard=...)`. The library supplies the reference. Grant creation moves to session issuance. |
| Server sessions | Implement `SessionStore.replace` and durable retirement of grants with the session. Keep live-key comparison for `rotate`. |
| Signed sessions | The 3.2 wire format, scope, size and authorization rules are unchanged. Keep the same key, scope, lifetime settings and supported context fields to accept existing cookies. |
| CLI | Pin `daylily-auth-cognito[cli]==4.0.0` and align direct constraints on `cli-core-yo==3.0.3`. Use `[web,cli]` if the same environment serves FastAPI. |

## 1. Select explicit evidence

`Login` and `PasswordFlow` verify the Cognito ID and access tokens before resolution. A direct Google login has `access=None` because the Google access token is opaque. A Google identity federated through Cognito has Cognito evidence. A trusted broker handoff uses the broker’s verified local identity and `Browser.establish`.

```python
from daylily_auth_cognito.errors import AccessDenied
from daylily_auth_cognito.runtime import VerifiedLogin, project_claims
from daylily_auth_cognito.sessions import SessionProfile, Subject


def resolve_staff(evidence: VerifiedLogin) -> SessionProfile:
    # This flow requires groups specifically from the verified Cognito access token.
    if evidence.access is None:
        raise AccessDenied("Cognito access evidence required")
    data = project_claims(evidence.access.claims, fields={"cognito:groups"})
    groups = data["cognito:groups"]
    if not isinstance(groups, list) or not all(isinstance(item, str) for item in groups):
        raise AccessDenied("Invalid groups")
    if "report-readers" not in groups:
        raise AccessDenied("Membership required")
    actor = Subject(evidence.identity.issuer, evidence.identity.subject)
    return SessionProfile(actor, context={"roles": ["reader"]})
```

Configure `context_fields={"roles"}` and check current membership in the service. Projection requires every named field. Decide explicitly how to handle optional fields and which source can grant access. [Claims and scopes](docs/verification.md)

## 2. Configure the authorization request

Set `prompt="login"` on a dedicated `Cognito` instance for fresh managed sign-in. Pass `login_hint=` to `Login.start` or `Browser.start` for that attempt. Keep verifying the authenticated subject and the required `auth_time` in application policy. Set `CognitoVerifier.resource` to the registered HTTPS resource when an access-token audience is required. The same value goes into the authorization request and access-token verifier.

## 3. Choose a credential lifetime

* For an ordinary login, omit the handler. To look up a profile once, set `Login.fetch_userinfo`. It receives an access-only credential after verification and the nonce check. The library compares `sub` before calling `resolve`. A signed session can use this lookup.
* For later use of the current access token, select `CredentialHandler(mode="access", ...)` and `Sessions`. The session deadline cannot exceed the access expiry. The handler never receives a refresh token.
* For refresh custody, select `mode="renewable"` and `Sessions`. Supply a vault with an independent grant lifetime and provider refresh policy. Missing refresh credentials reject the login.

`Browser.finish` completes issuance automatically. After a successful `PasswordFlow` or a custom `Login.finish`, pass the result to `Browser.establish_login(request, response, result)`. Keep challenges private. A low-level caller should use a synchronous writer as shown below.

```python
def issue_session(result, sessions, prior_handle):
    def write(reference):
        return sessions.create_cookie(
            result.subject,
            grant_reference=reference,
            context=result.context,
            valid_until=result.valid_until,
            replace_handle=prior_handle,
        )

    return result.issue(write)
```

The writer must raise on failure. A normal return commits the grant to the session owner. A result with pending credentials is single-use, process-local and sensitive. Never serialize, cache or log it. An abandoned result has no stored grant. [Vault callbacks and failure behavior](docs/browser.md#provider-credentials)

## 4. Replace sessions transactionally

Use `replace(old_key, new_key, record)` after fresh authentication. Insert the accepted session and retire any old record and its grant in a single transaction. A missing old key contributes no authority. A failed transaction leaves the original record untouched. For renewal or context changes, `rotate` must require an existing live key and carry the same grant.

Grant storage and session storage may be separate systems. The handler compensates failed saves and session writes. The session store owns cleanup on successful replacement, logout, denial and expiry. Give grants bounded lifetimes for process crashes and interrupted delivery. The [SQLite example](docs/examples/stores.py) queues retirement in the deleting transaction.

## 5. Cut over by application

1. Select `daylily-auth-cognito==4.0.0` with the needed `web`, `admin` or `cli` extras. Update constraints and locks together. [CLI Core 3.0.3](https://github.com/Daylily-Informatics/cli-core-yo/blob/3.0.3/docs/migration-v3.md) requires a successful JSON command to emit exactly one document through its output API.
2. Deploy the new transaction schema, resolver, credential policy and session store together. Separate old and new callback traffic during a rolling deployment. Keep the previous release and its matching configuration available as a unit.
3. For 2.x, start with the [historical 2.x API replacements](MIGRATING_TO_3_0_0.md#from-2x) and apply the 4.0 contracts above directly. Require fresh authentication when leaving 2.x, switching backend or changing trust policy. Never reinterpret old cookies as fresh evidence.
4. Keep account linking, tenant membership, authorization, protected handoffs, CSRF and provider revocation under application control. [Browser and storage contracts](docs/browser.md)
