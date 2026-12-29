# daylily-auth-cognito

Verify Cognito tokens, run a browser login, or manage sessions from a trusted external broker. Version 4.1.0 requires Python 3.12 or later. The application decides who may act on a resource.

**4.0 breaks the resolver, transaction, credential handler and server store interfaces.** The 3.2 signed-cookie format stays the same. See the [migration guide](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/MIGRATING_TO_4_0_0.md).

Start with [Which identity reaches the application?](docs/dayhoff-guide.md) to select a verifier, distinguish local logout from broker revocation and interpret authentication errors.

## Install by capability

| Requirement | Includes |
| --- | --- |
| `daylily-auth-cognito==4.1.0` | Token verification, browser protocols, both session backends and email policy |
| `daylily-auth-cognito[web]==4.1.0` | FastAPI dependencies and Starlette cookie and redirect helpers |
| `daylily-auth-cognito[admin]==4.1.0` | Cognito user, pool, password and app-client operations via boto3 |
| `daylily-auth-cognito[cli]==4.1.0` | Administration, `daycog` and YAML configuration |

Combine extras in one requirement, for example `python -m pip install 'daylily-auth-cognito[web,admin]==4.1.0'`. The console script is present in all installations. It exits with an installation instruction if its CLI dependencies are missing.

The 4.1.0 release pins [cli-core-yo 3.0.3](https://pypi.org/project/cli-core-yo/3.0.3/) in the CLI extra. Applications with a direct CLI Core constraint must use the matching version.

## Verify a user access token

```python
from daylily_auth_cognito.runtime import CognitoVerifier


def user_api(region, pool_id, client_id):
    verifier = CognitoVerifier(region=region, user_pool_id=pool_id, client_id=client_id)

    def authenticate(token):
        return verifier.verify_access(token, required_scopes=frozenset({"reports/read"}))

    return authenticate
```

Construct the verifier from trusted application settings. Use `verify_login` for paired ID and user access tokens and `verify_id` for a standalone identity. Use `verify_machine` for a registered machine client and specify at least one required scope. A scope check is only one part of a resource decision.

## Resolve a sign-in

`Login` and `PasswordFlow` pass `VerifiedLogin` to your resolver. Read ID and access evidence separately. `project_claims` copies explicitly chosen claims into plain JSON objects and lists. For managed login, set a trusted `prompt` and resource, and pass a per-attempt `login_hint` when needed.

Use `Login.fetch_userinfo` for a one-time lookup before account resolution. To retain credentials, select an access-only or renewable `CredentialHandler` and a server-side session. A failed sign-in discards an uncommitted grant. The store must support atomic replacement and retire grants owned by ended sessions.

## Choose a session backend

Pass exactly one backend to `Browser(sessions=..., cookie=...)`. The application selects it at startup. Both require `authorize(session)` on creation, lookup and renewal.

| Constructor in `daylily_auth_cognito.sessions` | Use when |
| --- | --- |
| `Sessions(store=..., lifetime=..., authorize=...)` | The service needs immediate invalidation, atomic rotation or an opaque reference to a server-held grant. |
| `SignedCookieSessions(signing_key=..., scope=..., lifetime=..., absolute_lifetime=..., authorize=...)` | A readable issuer and subject are acceptable. The service can tolerate previously issued copies remaining valid after local logout. No session store is required. |

Either backend can keep selected profile fields, role lists and nested application data. Declare `context_fields` at startup, supply `context` at sign-in and read `session.context`. Use `replace_context` after revalidation and `valid_until` to cap renewal at an earlier grant deadline. [See examples and limits](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/docs/browser.md#application-context).

Signed cookies are readable and limited to 4096 bytes for the name, equals sign and value in the web adapter. Keep credentials and confidential data server-side. Check current permissions even when a signed cookie contains roles.

Direct provider login still needs a one-use transaction store with either backend. A broker consumer can establish a local session after redeeming a trusted handoff.

The [federated session API](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/docs/federation.md) in 4.1.0 lets a broker bind individual service sessions to a browser session and end them at different scopes. It requires authoritative broker storage and an active-session decision on each protected request.

```mermaid
flowchart LR
    O[Provider callback] --> V[State, PKCE and verified tokens]
    V --> P[Optional subject-checked UserInfo]
    P --> A[Application resolves identity]
    B[Trusted broker] --> R[Service redeems handoff]
    R --> A
    A -->|Store selected| S[Server-side session]
    A -->|Signing selected| C[Signed identity and expiry]
    A -->|Access or renewable| H[Credential handler]
    H -->|Opaque grant reference| S
    S -->|Opaque cookie| W[Browser]
    C -->|Readable signed cookie| W
```

[Browser and session guide](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/docs/browser.md) · [Token contracts](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/docs/verification.md) · [Admin and CLI](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/docs/operators.md) · [Examples](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/docs/README.md) · [Release notes](https://github.com/Daylily-Informatics/daylily-auth-cognito/blob/4.1.0/CHANGELOG.md)
