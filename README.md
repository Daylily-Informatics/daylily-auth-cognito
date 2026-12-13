# daylily-auth-cognito

Verify Cognito tokens, run a browser login, or manage sessions from a trusted external broker. Version 3.1.1 requires Python 3.12 or later. The application decides who may act on a resource.

**Upgrading?** Existing 3.0 server sessions keep their constructor. Moving from 2.x or switching backends requires a fresh sign-in. See the [migration guide](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.1.1/MIGRATING_TO_3_0_0.md).

## Install by capability

| Requirement | Includes |
| --- | --- |
| `daylily-auth-cognito==3.1.1` | Token verification, browser protocols, both session backends and email policy |
| `daylily-auth-cognito[web]==3.1.1` | FastAPI dependencies and Starlette cookie and redirect helpers |
| `daylily-auth-cognito[admin]==3.1.1` | Cognito user, pool, password and app-client operations via boto3 |
| `daylily-auth-cognito[cli]==3.1.1` | Administration, `daycog` and YAML configuration |

Combine extras in one requirement, for example `python -m pip install 'daylily-auth-cognito[web,admin]==3.1.1'`. The console script is present in all installations. It exits with an installation instruction if its CLI dependencies are missing.

The 3.1.1 release pins [cli-core-yo 3.0.2](https://pypi.org/project/cli-core-yo/3.0.2/) in the CLI extra. Applications with a direct CLI Core constraint must use the matching version.

## Verify a user access token

```python
from daylily_auth_cognito.runtime import CognitoVerifier


def user_api(region, pool_id, client_id):
    verifier = CognitoVerifier(region=region, user_pool_id=pool_id, client_id=client_id)

    def authenticate(token):
        return verifier.verify_access(token, required_scopes=frozenset({"reports/read"}))

    return authenticate
```

Construct the verifier from trusted application settings. Use `verify_id` for sign-in and `verify_machine` for a registered machine client. A scope check is only one part of a resource decision.

## Choose a session backend

Pass exactly one backend to `Browser(sessions=..., cookie=...)`. The application selects it at startup. Both require `authorize(session)` on creation, lookup and renewal.

| Constructor in `daylily_auth_cognito.sessions` | Use when |
| --- | --- |
| `Sessions(store=..., lifetime=..., authorize=...)` | The service needs immediate invalidation, atomic rotation or an opaque reference to a server-held grant. |
| `SignedCookieSessions(signing_key=..., scope=..., lifetime=..., absolute_lifetime=..., authorize=...)` | A readable issuer and subject are acceptable. The service can tolerate previously issued copies remaining valid after local logout. No session store is required. |

Direct provider login still needs a one-use transaction store with either backend. A broker consumer can establish a local session after redeeming a trusted handoff.

```mermaid
flowchart LR
    O[Provider callback] --> V[State, PKCE and verified tokens]
    V --> A[Application resolves identity]
    B[Trusted broker] --> R[Service redeems handoff]
    R --> A
    A -->|Store selected| S[Server-side session]
    A -->|Signing selected| C[Signed identity and expiry]
    V -->|Renewal flow only, after acceptance| H[Credential handler]
    H -->|Opaque grant reference| S
    S -->|Opaque cookie| W[Browser]
    C -->|Readable signed cookie| W
```

[Browser and session guide](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.1.1/docs/browser.md) · [Token contracts](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.1.1/docs/verification.md) · [Admin and CLI](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.1.1/docs/operators.md) · [Examples](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.1.1/docs/README.md) · [Release notes](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.1.1/CHANGELOG.md)
