# Migrate from 2.x to 3.0.0

Replace retired imports and deploy the new session storage contract together. There is no alias layer. Keep each service’s package pins compatible with the new major version.

## Select dependencies

Install `daylily-auth-cognito==3.0.0` for token verification and provider-neutral sessions. Use `[web]` for FastAPI and Starlette, `[admin]` for boto3, and `[cli]` for `daycog` and the flat YAML loader. The CLI extra includes admin and pins [cli-core-yo 3.0.0](https://github.com/Daylily-Informatics/cli-core-yo/blob/3.0.0/docs/migration-v3.md). Remove incompatible 2.x CLI pins in the same environment. Applications using the CLI and HTTP adapters together need `daylily-auth-cognito[web,cli]==3.0.0`.

## Replace public entry points

All imports below are under `daylily_auth_cognito`. The root exports only `__version__`.

| 2.x | 3.0.0 |
| --- | --- |
| `CognitoTokenVerifier` | `runtime.CognitoVerifier(region=..., user_pool_id=..., client_id=...)`. Use named arguments. |
| `verify_id_token` | `verify_id` returns `VerifiedIdentity`. Pass the paired access token to validate a provider’s `at_hash`. |
| `verify_token`, `verify_jwt_claims` and generic key decoding | `verify_access` for a user access token. Choose the correct use, expected client, resource if applicable and required scopes. |
| `verify_m2m_token_with_jwks` | `verify_machine` returns `VerifiedMachine` and requires the registered machine client and explicit nonempty scopes. |
| Unsigned token mode and unverified claim helpers | Removed. Authorize only from verified results. |
| `create_auth_dependency` | `web.bearer_dependency` bound to an access or machine verifier with explicit scopes. See [examples](docs/verification.md). |
| `CognitoWebSessionConfig` and `configure_session_middleware` | `sessions.Sessions` for storage and policy, `web.Browser` for cookies, and a separate `browser.Login` for each direct flow. |
| `start_cognito_login` and `complete_cognito_callback` | `Browser.start` and `Browser.finish`. Supply a transaction store. Bind PKCE, state and nonce per attempt. |
| Raw token callback resolver | `resolve(VerifiedIdentity) -> Subject`. Only the registered `credential_handler` receives renewable credentials. |
| `SessionPrincipal` and arbitrary `app_context` | `sessions.Subject(issuer, subject)` and an optional opaque grant reference. Store service-specific data and check live permissions in the application. |
| `store_session_principal`, `load_session_principal` and `clear_session_principal` | `Browser.establish`, `current` and `logout`, or `Sessions.create`, `load` and `logout`. Use `renew` for atomic rotation. |
| Google authorization, exchange and user-info helpers | `browser.Google` for direct Google login or `browser.Cognito(identity_provider="Google", ...)` for federation. Obtain claims from the verified result. |
| `build_logout_url` | `Cognito.logout_url(logout_uri=...)` for a registered sign-out destination. Begin another sign-in explicitly. |
| `admin.passwords.authenticate` and `respond_to_new_password_challenge` | Configure `admin.passwords.PasswordFlow`. Results are `Challenge` or `AcceptedIdentity`. Store challenge state server-side. |
| FastAPI errors raised by core methods | Catch `errors.InvalidCredentials`, `AccessDenied` and `Unavailable` or install the [web handler](docs/examples/routes.py). |
| Creating clients modifies the active admin credentials | Read the returned client ID explicitly. A secret-generating call requires a handler. Existing client descriptions exclude the secret. |

## Browser cutover

1. Choose a service namespace and an absolute expiry policy. Implement `SessionStore` with shared, atomic invalidation and rotation. Direct login also requires a shared `TransactionStore` with one-use retrieval. [Example storage](docs/examples/stores.py).
2. Supply a stable local subject resolver and `authorize(session)`. Reject inactive accounts or revoked grants. Make the service’s permission freshness policy explicit. A browser session never proves resource access by itself.
3. Bind each direct login to a fixed registered callback and trusted provider. Choose a unique `__Host-` cookie name. For a broker, validate and redeem the handoff before calling `establish`. A broker consumer needs no local Cognito settings.
4. Configure renewable flows separately. The handler receives the accepted local subject, verified identity and private credentials. Persist them securely and return only a reference. See [credential handling](docs/browser.md).
5. Retire the old signed cookie and in-flight login state. Users must sign in again. A rollback to 2.x also requires a new login. Keep the old and new stores isolated.

## Operator changes

Use explicit profile and region flags or a selected flat file. Shell variables have no config precedence. Use `--secret-file` for new client secrets and `--password-file` for generated temporary passwords. Choose `--email-verified` or `--email-unverified` when creating a user. Configure Google attribute mapping explicitly. See [administration and CLI](docs/operators.md) for examples and issue dispositions.
