# Verification contracts

Instantiate `daylily_auth_cognito.runtime.CognitoVerifier` once per configured pool and client. Only use identifiers supplied by trusted configuration. A service accepting several clients must select from its own registration policy. A client ID read from an unverified token carries no authority.

| Method | Required evidence | Result |
| --- | --- | --- |
| `verify_id(token, access_token=paired)` | ID use, exact client audience, nonempty subject and matching access token when the ID token asserts `at_hash` | `VerifiedIdentity` |
| `verify_access(token, required_scopes=...)` | Access use, registered client, user subject and all required scopes | `VerifiedAccess` |
| `verify_login(id_token, access_token, required_scopes=...)` | ID and user access checks, matching issuer, client and subject | `VerifiedLogin` |
| `verify_machine(token, required_scopes=...)` | Access use, registered client, subject equal to that client and all required scopes. Specify at least one scope. | `VerifiedMachine` |

Each operation verifies RS256, the pool issuer and a required future integer expiry. A resource-bound access token requires `resource=` on the verifier matching the token’s `aud`. Leave it unset for access tokens without that claim. Pass a `frozenset` of exact scope strings. An empty set is permitted only for user access when the application requires no scopes.

Results have typed attributes and an immutable claims mapping. Nested JSON arrays are tuples. Resolve a human by the stable issuer and subject pair. Keep tenant membership, account status and per-resource permission in application policy.

## Resolve paired evidence

`Login` and `PasswordFlow` give the resolver a `VerifiedLogin`. Cognito populates both `identity` and `access`. Google direct login sets `access=None`. A configured profile lookup adds `userinfo` after comparing the UserInfo subject with the verified ID token. Each source remains separate. Requested OAuth scopes are distinct from verified scope grants. Check `evidence.access.scopes` for any scope required by the service.

```python
from daylily_auth_cognito.runtime import project_claims


def sign_in_sources(verifier, id_token, access_token):
    evidence = verifier.verify_login(id_token, access_token, required_scopes=frozenset({"openid"}))
    providers = project_claims(evidence.identity.claims, fields={"identities"})
    groups = project_claims(evidence.access.claims, fields={"cognito:groups"})
    return providers["identities"], groups["cognito:groups"]
```

This example requires both fields. For optional fields, decide whether the field is present before selecting it. A missing required claim raises `InvalidCredentials`. An empty selection, a non-JSON value or a recognized private field raises `ValueError`. Projection copies complete selected subtrees into independent dictionaries and lists. Inspect the contents before using a value in a session. No groups are merged, inferred or granted by projection.

## FastAPI bearer dependency

```python
from functools import partial
from fastapi import Depends, FastAPI
from daylily_auth_cognito.web import bearer_dependency


def register_reports(app: FastAPI, verifier, authorize_report):
    authenticate = bearer_dependency(partial(verifier.verify_machine, required_scopes=frozenset({"reports/read"})))

    @app.get("/reports/{report_id}")
    def report(report_id: str, machine=Depends(authenticate)):
        # This application function must enforce client, tenant and report access.
        return authorize_report(machine.client_id, report_id)
```

## Key lifecycle and failure handling

Verifiers in a process share a key set for the configured issuer and endpoint. A synchronized refresh serves concurrent callers. Keys expire after an hour. A missing key can cause one refresh per 30-second interval. During that interval an unknown key is rejected, so rotation can briefly reject a newly issued token. A failed fetch does not turn an expired cache into a valid one. A fresh, already known key remains usable until expiry.

| Domain exception | HTTP adapter | Application response |
| --- | --- | --- |
| `InvalidCredentials` | 401 | Require fresh authentication. |
| `AccessDenied` | 403 | Deny the operation. |
| `Unavailable` | 503 | Surface temporary provider or storage unavailability. |

The runtime has no FastAPI dependency. For browser routes register `app.add_exception_handler(AuthError, auth_error)` using `daylily_auth_cognito.errors.AuthError` and `daylily_auth_cognito.web.auth_error`. Keep credentials, authorization codes, callback query strings and request cookies out of logs.

See [Cognito token verification](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html) and [Cognito access tokens](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html).
