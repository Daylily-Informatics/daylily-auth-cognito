# Which identity reaches the application?

Use the evidence for the request you are handling. A successful provider login can establish a person’s identity. An API call can instead represent a registered machine client. The service owns access to the requested resource in both cases.

## Select the integration point

| Input | Library entry point | What the service receives |
| --- | --- | --- |
| User access token | `CognitoVerifier.verify_access` with the route’s required scopes | `VerifiedAccess` for a person |
| Machine access token | `CognitoVerifier.verify_machine` with at least one required scope | `VerifiedMachine` for the configured client |
| ID token | `CognitoVerifier.verify_id` | `VerifiedIdentity` for identity resolution |
| Paired sign-in tokens | `CognitoVerifier.verify_login` | `VerifiedLogin` binding ID and access evidence to one principal |
| Trusted browser handoff | The application redeems the handoff, resolves a local subject and calls the browser adapter | A local session using the backend selected by the application |

For a FastAPI bearer route, bind one verifier to `bearer_dependency`. The dependency accepts `VerifiedAccess` or `VerifiedMachine`. An identity record alone cannot authorize a bearer request. The [verification guide](verification.md) covers trusted verifier settings and scope selection.

## How do local and federated sessions relate?

Consider a browser signed in to two tools, Reports and Review. Each service has a separate child record under the same broker browser session. A service can also use a local cookie to locate or represent its application session.

1. The broker stores the parent and issues a child for the admitted service using `issue_child`. The child’s lifetime ends at the earlier of the parent and service deadlines.
2. For a protected request the broker uses the current records, subject and service name with `require_child`. Each application applies its own resource policy.
3. Ending the Reports child leaves Review active. Ending the browser parent ends both children in that browser. The broker persists the records returned by `revoke_sessions` together.

Local logout has a different scope. `Browser.logout` clears the browser cookie and revokes a stored handle when using server-side sessions. A previously copied signed cookie can retain its expiry. Local logout does not perform a broker-wide revocation. Use the [federation guide](federation.md) to choose a scope and the [browser guide](browser.md) to choose the backend.

## Where did the request stop?

These responses describe the library’s FastAPI helpers. Applications can have their own resource errors after authentication.

| HTTP status | Bearer dependency | Browser error handler |
| --- | --- | --- |
| 401 | Missing or invalid credentials | Sign-in required |
| 403 | Insufficient scope | Access denied |
| 503 | Authentication unavailable | Authentication unavailable |

An unavailable authentication dependency leaves the identity decision unresolved. Report that condition separately from a denied request. When diagnosing an incident, identify the route, verifier purpose and returned status. Keep credentials, handoff values and cookies out of reports.

[FastAPI adapter](../daylily_auth_cognito/web.py) · [Verifier](../daylily_auth_cognito/runtime/verifier.py) · [Federation functions](../daylily_auth_cognito/federation.py) · [Administrator guide](operators.md)
