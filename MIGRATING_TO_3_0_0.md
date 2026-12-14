# Migrate to daylily-auth-cognito 3.2.0

> Historical guide for the 3.x releases. For current resolver, credential and storage contracts, follow [Migrate to 4.0.0](MIGRATING_TO_4_0_0.md).

## From 3.1.x

The 3.2 reader accepts 3.1 cookies when the key, scope and lifetimes are unchanged. Existing constructors issue identity-only cookies until you opt in. First upgrade every reader. Older workers reject cookies containing application context or a deadline. For a custom server store, persist and restore `Session.context` and `Session.valid_until` on both creation and rotation.

1. Set `context_fields` on each backend to the top-level fields this service accepts. Check any required values, types, tenant binding and current permissions in the application. Reauthenticate sessions that lack required data.
2. Return `SessionProfile(subject, context, valid_until)` from a login resolver, or pass `context=` and an optional `valid_until=` to `Browser.establish` for a verified broker handoff.
3. Read `Browser.current(request).context`. Use `Browser.replace_context` for a complete replacement after revalidation. Keep the original grant deadline or shorten it. [Application context examples](docs/browser.md#application-context).

## From 3.1.0

The 3.2.0 CLI extra requires [cli-core-yo 3.0.2](https://github.com/Daylily-Informatics/cli-core-yo/blob/3.0.2/docs/migration-v3.md). If you pin both packages, update them together and regenerate the application lockfile. Existing 3.1.0 sessions and command registrations require no migration.

## From 3.0.0

Existing `Sessions(store=..., lifetime=..., authorize=...)` consumers keep their server-side API, store and session handles. To move to signed cookies, select `SignedCookieSessions` at startup, provision a dedicated key and scope, set both lifetimes and use a new cookie name. Require fresh sign-in and retire the old sessions in their original store. See the [backend comparison and constructors](docs/browser.md#select-the-backend).

## From 2.x

Remove the old principal middleware and require fresh sign-in. The 3.2 reader rejects 2.x cookies. Map verified `user_sub` and the trusted issuer to `Subject`. Select the profile fields the service actually reads, including `app_context` if needed. Convert tuples and sets to lists, dates to strings and identifiers to their canonical wire representation. Derive duplicate UI fields after loading. Never copy an entire request session or provider response into the cookie.

## Select dependencies

Install `daylily-auth-cognito==3.2.0` for token verification and both provider-neutral session backends. Use `[web]` for FastAPI and Starlette, `[admin]` for boto3, and `[cli]` for `daycog` and the flat YAML loader. The CLI extra includes admin. Applications using the CLI and HTTP adapters together need `daylily-auth-cognito[web,cli]==3.2.0`.

| Cognito release with the `cli` extra | Required CLI Core |
| --- | --- |
| 3.2.0, 3.1.1 | `cli-core-yo==3.0.2` |
| 3.1.0 | `cli-core-yo==3.0.1` |
| 3.0.0 | `cli-core-yo==3.0.0` |

## Replace public entry points

All imports below are under `daylily_auth_cognito`. The root exports only `__version__`.

| 2.x | 3.2.0 |
| --- | --- |
| `CognitoTokenVerifier` | `runtime.CognitoVerifier(region=..., user_pool_id=..., client_id=...)`. Use named arguments. |
| `verify_id_token` | `verify_id` returns `VerifiedIdentity`. Pass the paired access token to validate a provider’s `at_hash`. |
| `verify_token`, `verify_jwt_claims` and generic key decoding | `verify_access` for a user access token. Choose the correct use, expected client, resource if applicable and required scopes. |
| `verify_m2m_token_with_jwks` | `verify_machine` returns `VerifiedMachine` and requires the registered machine client and explicit nonempty scopes. |
| Unsigned token mode and unverified claim helpers | Removed. Authorize only from verified results. |
| `create_auth_dependency` | `web.bearer_dependency` bound to an access or machine verifier with explicit scopes. See [examples](docs/verification.md). |
| `CognitoWebSessionConfig` and `configure_session_middleware` | Select `sessions.Sessions` or `sessions.SignedCookieSessions`, pass it to `web.Browser`, and configure a separate `browser.Login` for each direct flow. |
| `start_cognito_login` and `complete_cognito_callback` | `Browser.start` and `Browser.finish`. Supply a transaction store. Bind PKCE, state and nonce per attempt. |
| Raw token callback resolver | `resolve(VerifiedIdentity)` returns a `Subject` or `SessionProfile`. Only the registered `credential_handler` receives renewable credentials. |
| `SessionPrincipal` and `app_context` | Use `sessions.Subject(issuer, subject)` and configured `Session.context` fields. Only server-side sessions can hold a separate opaque grant reference. |
| `store_session_principal`, `load_session_principal` and `clear_session_principal` | `Browser.establish`, `current` and `logout`. Only server-side `renew` atomically invalidates the old handle. |
| Google authorization, exchange and user-info helpers | `browser.Google` for direct Google login or `browser.Cognito(identity_provider="Google", ...)` for federation. Obtain claims from the verified result. |
| `build_logout_url` | `Cognito.logout_url(logout_uri=...)` for a registered sign-out destination. Begin another sign-in explicitly. |
| `admin.passwords.authenticate` and `respond_to_new_password_challenge` | Configure `admin.passwords.PasswordFlow`. Results are `Challenge` or `AcceptedIdentity`. Store challenge state server-side. |
| FastAPI errors raised by core methods | Catch `errors.InvalidCredentials`, `AccessDenied` and `Unavailable` or install the [web handler](docs/examples/routes.py). |
| Creating clients modifies the active admin credentials | Read the returned client ID explicitly. A secret-generating call requires a handler. Existing client descriptions exclude the secret. |

## Browser cutover

1. Choose a backend explicitly. Server-side sessions need a shared `SessionStore` with atomic invalidation and rotation. Signed cookies need a service-specific key, scope, lifetime and absolute lifetime. Direct login always needs a shared `TransactionStore` with one-use retrieval. [Example storage](docs/examples/stores.py).
2. Supply a stable local subject resolver and `authorize(session)`. Reject inactive accounts or revoked grants. Make the service’s permission freshness policy explicit. A browser session never proves resource access by itself.
3. Bind each direct login to a fixed registered callback and trusted provider. Choose a unique `__Host-` cookie name. For a broker, validate and redeem the handoff before calling `establish`. A broker consumer needs no local Cognito settings.
4. Choose server-side sessions for renewable provider flows. The handler receives the accepted local subject, verified identity and private credentials. Persist them securely and return only a reference. See [credential handling](docs/browser.md#provider-credential-renewal).
5. Retire 2.x cookies and in-flight login state. A rollback to 2.x also requires a new login. When leaving signed mode, stop accepting the old key on every worker. Clearing a browser cookie alone leaves previously copied values usable until expiry if a worker still accepts the key.

## Operator changes

Use explicit profile and region flags or a selected flat file. Shell variables have no config precedence. Use `--secret-file` for new client secrets and `--password-file` for generated temporary passwords. Choose `--email-verified` or `--email-unverified` when creating a user. Configure Google attribute mapping explicitly. See [administration and CLI](docs/operators.md) for examples and issue dispositions.
