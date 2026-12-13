# daylily-auth-cognito

Verify Cognito tokens, run a browser login, or manage sessions from a trusted external broker. Version 3.0.0 requires Python 3.12 or later. The application decides who may act on a resource.

**Upgrading from 2.x?** Read the [migration guide](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.0.0/MIGRATING_TO_3_0_0.md) before changing your pin. Browser sessions now require server storage and a fresh login.

## Install by capability

| Requirement | Includes |
| --- | --- |
| `daylily-auth-cognito==3.0.0` | Token verification, browser protocols, provider-neutral sessions and email policy |
| `daylily-auth-cognito[web]==3.0.0` | FastAPI dependencies and Starlette cookie and redirect helpers |
| `daylily-auth-cognito[admin]==3.0.0` | Cognito user, pool, password and app-client operations via boto3 |
| `daylily-auth-cognito[cli]==3.0.0` | Administration plus the `daycog` command and YAML configuration |

Combine extras in one requirement, for example `python -m pip install 'daylily-auth-cognito[web,admin]==3.0.0'`. The console script is present in all installations. It exits with an installation instruction if its CLI dependencies are missing.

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

## Choose a browser path

```mermaid
flowchart LR
    O[Provider callback] --> V[State, PKCE and verified tokens]
    V --> A[Application resolves identity]
    B[Trusted broker] --> R[Service redeems handoff]
    R --> A
    A --> S[Server-side session]
    V -->|Renewal flow only, after acceptance| H[Credential handler]
    H -->|Opaque grant reference| S
    S -->|Opaque cookie| W[Browser]
```

[Browser and session guide](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.0.0/docs/browser.md) · [Token contracts](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.0.0/docs/verification.md) · [Admin and CLI](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.0.0/docs/operators.md) · [Examples](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.0.0/docs/README.md) · [Release notes](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/3.0.0/CHANGELOG.md)
