# Changelog

## 4.1.0 (unreleased)

* The new `daylily_auth_cognito.federation` module provides immutable browser and service session records, proof freshness checks and scoped revocation. The [broker integration guide](docs/federation.md) describes atomic persistence and handling sign-ins that overlap logout. The existing `Sessions` and `SignedCookieSessions` interfaces stay unchanged.

## 4.0.0

* Direct and password resolvers receive `VerifiedLogin` with separate ID and access evidence. `project_claims` copies selected nested values into JSON lists and objects.
* Direct login supports subject-checked UserInfo before account resolution. Choose access-only or renewable credential retention explicitly. Both require server-side sessions.
* Cognito managed login accepts a fixed prompt and a per-attempt login hint. The configured access-token resource also goes into the authorization request.
* Server stores must implement atomic `replace` for fresh authentication. Failed session issuance discards the newly staged grant. Existing signed-cookie format and live authorization requirements are unchanged.
* The CLI extra pins `cli-core-yo==3.0.3`. See the [breaking changes and migration steps](MIGRATING_TO_4_0_0.md).

## 3.2.0

* Both session backends accept opt-in application fields, including nested JSON objects, lists, booleans and nulls. Existing identity-only 3.1 cookies remain readable. Upgrade all workers before issuing the new fields.
* Direct and password login resolvers can return a `SessionProfile`. Broker consumers pass the verified subject and selected context to `Browser.establish`. Use `replace_context` after profile or grant revalidation. It preserves the identity and cannot extend the session.
* An optional `valid_until` Unix timestamp bounds the session and any renewals. Cookie Max-Age follows the effective expiry. Signed copies keep their original expiry even after replacement or logout. Keep credentials, provider challenges and private grant references out of application context.
* The CLI extra continues to require `cli-core-yo==3.0.2`. See the [upgrade steps](MIGRATING_TO_3_0_0.md) and [session examples](docs/browser.md#application-context).

## 3.1.1

* The `cli` extra pins [cli-core-yo 3.0.2](https://pypi.org/project/cli-core-yo/3.0.2/). Update matching direct constraints together. The session backends and `daycog` command interfaces are unchanged.

## 3.1.0

* Choose the session backend at startup. `Sessions(store=...)` keeps the 3.0 server-side contract. `SignedCookieSessions(...)` signs a minimal, readable identity and bounds renewal by the original sign-in time. Both require live authorization.
* Both backends support direct login and broker handoffs. Direct login still requires a one-use transaction store. Grant references, renewable provider flows and individual session revocation require the server-side backend.
* Signed-cookie logout clears this browser only. Previously copied cookies can remain usable. The 3.1 reader rejects 2.x cookies. See the [migration guide](MIGRATING_TO_3_0_0.md).

* The `cli` extra now pins `cli-core-yo==3.0.1` to correct how `daycog` handles requests for JSON output on commands that do not support it.

## 3.0.0

* Split core verification and sessions from the web, admin and CLI dependencies. Python 3.12 or newer is required.
* Replaced generic and unsigned verification with signed, purpose-specific results. Shared issuer key sets distinguish dependency outages from invalid credentials.
* Bound browser logins to fresh PKCE, state and nonce. Replaced signed session payloads with opaque IDs and service-owned storage. Renewable credentials go only to the configured handler.
* Made email verification, provider mappings and secret delivery explicit. Paginated client discovery, preserved unrelated client settings and added confidential-client password recovery.
* Adopted `cli-core-yo` 3.0.0. Removed ambient CLI profile and region selection. Restored JSON listings and separated confidential values from normal output.

Read the [3.0.0 migration guide](MIGRATING_TO_3_0_0.md) before upgrading.

## 2.0.0

- Published the standalone `daylily-auth-cognito` distribution and `daylily_auth_cognito` package.
- Split the codebase into `runtime/`, `browser/`, `admin/`, `cli/`, and `policy/`.
- Moved Hosted UI session storage to a token-free normalized-principal model.
- Made browser callback token exchange asynchronous in the web path.
- Separated CLI config handling from runtime modules and kept it under `daylily_auth_cognito.cli.config`.
- Curated the top-level export surface and removed the monolith-style package root API.
- Updated docs, tests, and consumer repos to the new boundary model.

## 0.1.13

- Added `DomainValidator` class for CSV-string allowed/blocked domain validation
- Added domain validation to Google SSO auto-create path
- Implemented JWKS-based JWT signature verification (replaces `verify_signature=False`)
- Fail-closed security: raises error if JWKS cache unavailable
- Added timeouts (10s) to all HTTP calls (JWKS, Google OAuth)
- Fixed URLError-wrapped timeout handling for connection/DNS timeouts
- Added `httpx` to dev dependencies for FastAPI TestClient
- 175 tests passing across Python 3.9–3.13

## 0.1.11 and earlier

- See git history for previous changes
