# Browser login and session storage

The `sessions` module has no provider, database or web framework dependency. Choose exactly one backend for each `Browser` when the application starts. The request cannot select a backend. A failed lookup, configuration error or unavailable store never switches the reader. The optional `web` adapter makes synchronous calls. Use regular `def` routes as in the [example apps](examples/routes.py), or dispatch blocking operations to a worker from an async route.

## Select the backend

| Decision | Server-side `Sessions` | `SignedCookieSessions` |
| --- | --- | --- |
| Browser holds | Random handle | Readable issuer, subject, timestamps, nonce and any selected application fields, authenticated by HMAC-SHA256 |
| Application context | Stored with the session | Visible to anyone holding the cookie |
| Shared across workers | Service-specific session store | Dedicated signing key, scope and lifetime settings |
| On explicit renewal | Atomically replace the handle and restart its lifetime | Reissue up to the original absolute deadline. Earlier copies keep their expiry. |
| On logout or replacing a session | Revoke the prior handle across workers | Clear or replace this browser’s cookie. Other copies can remain valid. |
| On authorization denial | Delete the stored record | Reject the request. A retained copy can work again if the policy later allows it. |
| Retained access or renewable credentials | Server-side handler saves credentials under a library-issued private reference | Unsupported. Use server-side sessions for these flows. |

Choose server-side storage for confidential data, large profiles or immediate revocation of a particular session. Signing works for a compact, readable snapshot when the service can tolerate earlier copies remaining in circulation. Both modes require the service to check current authorization. See [Django’s discussion of cookie-based sessions](https://docs.djangoproject.com/en/5.2/topics/http/sessions/#using-cookie-based-sessions).

```python
from daylily_auth_cognito.sessions import Sessions, SignedCookieSessions
from daylily_auth_cognito.web import Browser


def server_browser(store, still_authorized):
    return Browser(
        cookie="__Host-reports",
        sessions=Sessions(store=store, lifetime=1800, authorize=still_authorized),
    )


def signed_browser(signing_key: bytes, still_authorized):
    return Browser(
        cookie="__Host-reports-signed",
        sessions=SignedCookieSessions(
            signing_key=signing_key,
            scope="reports.production.staff",
            lifetime=900,
            absolute_lifetime=3600,
            authorize=still_authorized,
        ),
    )
```

Pass the chosen browser to [either example app](examples/routes.py). For a signed session, provision at least 32 random bytes once in a secret manager. Load the raw bytes on each worker. Keep keys separate across services, environments and purposes. Set a stable scope specific to the service and login population. Never derive either setting from the request. A key, scope or lifetime change invalidates prior signatures. Coordinate the change across workers and require a fresh login. There is no previous-key reader.

In the example, a sign-in at 10:00 expires at 10:15. Explicit renewal at 10:10 issues a cookie expiring at 10:25. Repeated early renewals can extend it only to 11:00. Reading the cookie leaves the deadline unchanged. The signed session’s `issued_at` stays at 10:00. A service can deny earlier sign-ins using its own revocation timestamp in `authorize`.

Keep the issuer and subject short and non-sensitive. Use a stable opaque identifier. Never substitute a token or email address for that identifier.

## Application context

Both backends default to an empty `Session.context`. Set `context_fields` to a set or frozenset of permitted **top-level** names. The service constructs every nested object from verified data and decides which fields are required. The library accepts dictionaries with nonempty string keys, lists, strings, integers, finite floats, booleans and `None`. It rejects unconfigured fields and common credential names even inside nested lists or objects.

For signed cookies, include only data the user may read. A name check cannot recognize a credential hidden in an unrelated field. Never copy the provider response, unfiltered claims, request body, challenge state, private grant references or secrets. Keep any personal data to the minimum the service permits. A role or grant snapshot can go stale. Check current account status, tenant membership, grant revision and access to the requested resource at the service.

```python
from daylily_auth_cognito.sessions import SessionProfile, SignedCookieSessions, Subject
from daylily_auth_cognito.web import Browser


def make_browser(key, still_authorized):
    return Browser(
        cookie="__Host-reports-staff",
        sessions=SignedCookieSessions(
            signing_key=key,
            scope="reports.production.staff",
            lifetime=900,
            absolute_lifetime=3600,
            authorize=still_authorized,
            context_fields=frozenset({"name", "roles", "app_context"}),
        ),
    )


def staff_profile(account):
    # The service has checked the account and its tenant membership.
    return SessionProfile(
        Subject(account.issuer, account.subject),
        context={
            "name": account.display_name,
            "roles": list(account.role_names),
            "app_context": {"tenant_id": account.tenant_id, "groups": list(account.groups)},
        },
        valid_until=account.grant_expiry_seconds_since_epoch,
    )
```

Return this profile from the `Login` or `PasswordFlow` resolver after resolving the verified identity to the local account. A plain `Subject` still works. `Browser.finish` passes the result through. A caller handling the final response uses `Browser.establish_login(request, response, result)` for a `CompletedLogin` or `AcceptedIdentity`. For a broker, build the same profile after redemption.

```python
def establish_staff(web, request, response, verified_account):
    profile = staff_profile(verified_account)
    web.establish(request, response, profile.subject, context=profile.context, valid_until=profile.valid_until)


def bind_report(web, request, response, reports):
    current = web.current(request)
    app = current.context["app_context"]
    binding = reports.authorize_and_bind(current.identity, app["tenant_id"])
    snapshot = {**current.context, "app_context": {**app, "binding_id": binding.public_id}}
    web.replace_context(request, response, context=snapshot, valid_until=binding.expires_at_epoch)
```

Here `reports` is the application’s authorization service. The binding identifier must convey no access by itself. Use this update on a subsequent, CSRF-protected request. If the binding is created during the login callback, assemble the final context **before** `establish`. Browser operations read the incoming request cookie, so write the session once per response.

| Operation | Effect |
| --- | --- |
| Establish | Check authorization and store or sign a copy. `valid_until` is an optional absolute Unix timestamp in whole seconds. An `expires_at` string inside context has no enforcement effect. |
| Read | Authenticate the session, check its lifetime and call `authorize`. In-place edits to the returned context do not persist. |
| Replace | Authorize the current and proposed records. Supply the entire new context. Omitted fields disappear. Keep the same identity, issuance time and grant reference. The deadline may only shorten. |
| Renew | Keep the current context and any `valid_until` cap. Signed sessions also retain their original absolute lifetime. |

Replacement and renewal rotate a stored handle atomically. In signed mode, a copied older cookie keeps its original data and expiry. **Shortening a new cookie does not revoke an old copy.** If a grant or binding changes, reject stale copies through live authorization or use server-side storage. Start a new session for a different identity.

The web adapter enforces a 4096-byte limit on the cookie name, equals sign and encoded value combined. Encoding and the signature use some of that space. Oversize data raises `ValueError`. The library never truncates, splits or switches storage. Keep one copy of each field, derive display aliases on read and use service lookups or server-side sessions for larger records. See [nested staff, buyer and recipient test cases](../tests/test_session_context.py).

## Start with a verified broker handoff

```python
from daylily_auth_cognito.sessions import Subject


def redeem(request, response, browser, broker):
    # The application redeems the browser-bound code on its authenticated server channel.
    actor = broker.redeem_once(request, destination="reports", purpose="staff")
    browser.establish(request, response, Subject(actor.issuer, actor.stable_subject))
```

The broker client is application code. It must validate state, destination, expiry, identity provenance and purpose before creating a `Subject`. Pass a short-lived opaque reference through the browser. Signing a readable identity payload leaves the contents visible. Use the broker’s canonical identifier, never a substituted email address. Store application grants and refresh credentials separately. A `Subject` is a typed input, not proof that a broker call succeeded.

## Direct sign-in with Cognito

```python
from daylily_auth_cognito.browser import Cognito, Login
from daylily_auth_cognito.runtime import CognitoVerifier


def make_login(settings, transactions, resolve_user):
    verifier = CognitoVerifier(
        region=settings.region,
        user_pool_id=settings.pool_id,
        client_id=settings.client_id,
    )
    return Login(
        name="staff",
        provider=Cognito(verifier=verifier, domain=settings.login_host, client_secret=settings.client_secret),
        callback_url="https://reports.example.org/callback",
        transactions=transactions,
        lifetime=300,
        scopes=("openid", "email", "profile"),
        resolve=resolve_user,
    )
```

`login_host` is a bare host. Register the exact HTTPS callback. The service must establish the external scheme, host and path from trusted proxy configuration. Configure a fixed callback route per flow. Explicitly pass `None` for a public client secret. For Cognito federation select `identity_provider="Google"` on `Cognito`. For direct Google OpenID Connect supply `Google(client_id=..., client_secret=...)` from `daylily_auth_cognito.browser` in place of the Cognito provider.

1. `Browser.start` creates fresh state, a separate browser binding, nonce and [S256 PKCE verifier](https://docs.aws.amazon.com/cognito/latest/developerguide/using-pkce-in-authorization-code.html). The verifier, provider and local return path stay in the transaction store. A per-attempt cookie allows parallel tabs.
2. `Browser.finish` requires the callback origin and path, state and browser binding. The store atomically consumes the transaction before code redemption. A missing, expired, mismatched or already used transaction cannot create a session. Start a fresh login after failure.
3. The provider verifies identity and nonce. Cognito also verifies the paired access token and matching subject. Direct Google uses the signed Google ID token and checks the access-token hash when present.
4. An optional UserInfo callback runs before resolution. `resolve_user(evidence)` receives a `VerifiedLogin` with separate `identity`, `access` and `userinfo` properties. It must return an application `Subject` or `SessionProfile`, or raise `AccessDenied`. Check application-specific provider eligibility, email verification, account status and linking policy here.
5. The web adapter replaces the browser cookie using the selected backend and redirects to the saved local path. Server-side sessions also revoke the former handle.

## Authorization parameters

Set `prompt="login"` on the `Cognito` provider for a flow that requests fresh managed sign-in. Other supported single values are `none`, `select_account` and `consent`. Provider support varies. Pass a per-attempt hint with `browser.start(flow, return_path="/account", login_hint=account_name)`. It appears in the redirect URL. Keep secrets out of it. Cognito does not forward hints to federated Google. Check the verified subject, `auth_time` and eligibility independently.

Set `CognitoVerifier(resource="https://api.example.org/reports", ...)` for an audience-bound flow. The Cognito provider sends that exact HTTPS URL and the verifier requires the same access audience. Leave it unset for tokens without `aud`. The application cannot override state, nonce, client, PKCE or callback through a parameter map. See the [Cognito authorization endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html).

## Provider credentials

Every direct login needs a one-use transaction store. Choose which credential operations the flow needs at startup. A request cannot turn a profile-only login into a retained grant. Omit both callbacks for a login that only needs verified evidence.

| Need | Configuration | Session backend |
| --- | --- | --- |
| A single profile lookup | `Login(fetch_userinfo=...)` | Either |
| Keep a provider access token until it expires | `CredentialHandler(mode="access", ...)` | Server only |
| Keep access and refresh credentials | `CredentialHandler(mode="renewable", ...)` | Server only |

### UserInfo before resolution

The service supplies a synchronous HTTPS client for the configured provider’s [UserInfo endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/userinfo-endpoint.html). For Cognito request `openid` and the profile scopes you require. Pass the access token to the trusted endpoint only. The profile client must raise on failure and return a JSON mapping on success.

```python
from dataclasses import replace


def with_profile(base, provider_client):
    def fetch(credentials):
        return provider_client.userinfo(access_token=credentials.access_token)

    return replace(base, fetch_userinfo=fetch)
```

The callback gets `AccessCredentials` only after provider verification and the login nonce check. Returning a missing or different `sub` fails the login before `resolve`, as required by [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse). Read `evidence.userinfo` in your resolver. No token is passed to the resolver or saved by this lookup. The lookup can be combined with a separate handler.

### Retaining credentials

```python
from dataclasses import replace
from daylily_auth_cognito.browser import CredentialHandler, RenewableCredentials


def with_grant(base, vault, *, mode):
    def save(reference, evidence, subject, credentials):
        vault.insert_encrypted(
            reference=reference,
            owner=subject,
            provider=credentials.provider,
            provider_subject=evidence.identity.subject,
            access_token=credentials.access_token,
            access_expires_at=credentials.expires_at,
            refresh_token=credentials.refresh_token if isinstance(credentials, RenewableCredentials) else None,
        )

    handler = CredentialHandler(mode=mode, save=save, discard=vault.discard_if_present)
    return replace(base, credential_handler=handler)
```

Use a distinct trusted flow and callback for each policy. The vault is application code. Its synchronous `save` inserts under the supplied reference and raises on failure. Its `discard` removes the private grant idempotently, including after a partial save. Application auth errors propagate. Unexpected provider callback or vault failures raise `Unavailable`.

An access-only flow passes `AccessCredentials` even if the provider issued a refresh token. `expires_at` is an absolute Unix timestamp based on the positive provider lifetime and bounded by verified access expiry when available. The session and renewal share that upper bound. A renewable flow requires a refresh token and passes `RenewableCredentials`. Direct Google requests offline consent only for renewable flows. The service owns refresh, lifetime, rotation and provider revocation. Session renewal never refreshes provider credentials.

`Browser.start` and `Browser.finish` reject either retention mode on signed cookies. `Browser.establish_login` rejects a pending grant on that backend before saving it. Never put credentials or grant references into context.

### Session and grant ownership

```mermaid
flowchart TD
    A[Resolve account] --> B[Stage private grant if configured]
    B --> C[Authorize new session and prepare cookie]
    C --> D[Commit insert or atomic replacement]
    D --> E[Send cookie]
    B -->|Save failed| F[Discard new grant]
    C -->|Rejected| F
    D -->|Rolled back| F
    D -->|Previous record retired| G[Store queues previous grant cleanup]
```

`Login.finish` and a successful `PasswordFlow` return an in-process result. No grant is persisted until `Browser.establish_login` or the low-level [result.issue writer](../MIGRATING_TO_4_0_0.md#3-choose-a-credential-lifetime) runs. `Browser.finish` handles both steps. A result holding credentials permits one issuance attempt. Dropping it before issuance writes nothing.

A failed save, invalid context, denied authorization, cookie preparation failure or failed store transaction leaves the previous session untouched and calls `discard` for a staged reference. An already expired deadline can fail before save. After commit the session store owns the grant. A failed cleanup surfaces as an error. A crash, ambiguous remote commit or lost HTTP response cannot be rolled back by the web adapter. Use bounded vault lifetimes and service-owned reconciliation. For manual references supplied to `Browser.establish`, the caller owns failed-issuance cleanup.

## Store and cookie contract

| Operation | Required behavior |
| --- | --- |
| `TransactionStore.put / take` | Persist the full transaction with expiry. Restore `provider` and `scopes` as tuples. Consume once atomically across workers. |
| `SessionStore.create / get` | Store the entire record, including context and deadline, by the supplied digest in a service-specific namespace. Return a `Session` or `None`. Raise on unavailability. |
| `SessionStore.replace` | After fresh authentication, atomically insert the new session and retire the presented key if present. Failure leaves the previous session intact. |
| `SessionStore.rotate` | On renewal or context change, rotate a live key atomically with its existing grant. Return false if the former key is no longer live. |
| `SessionStore.delete` | Invalidate across workers. An absent key is already invalid. Retire grants on logout, replacement, denial and expiry. |

See the [SQLite implementation](examples/stores.py) for single-host applications. Its delete trigger queues private references in the same transaction. Call `store.retire_expired_and_discard(handler.discard)` from application maintenance. The queue retains failed discards. Use a vault namespace shared by the sessions in that store. Protect the stores you use, expire abandoned records and share them across workers. Never put a PKCE verifier or raw provider credentials in the browser. A service must supply `authorize(session)`. It runs at creation and on lookup, including before renewal. Return exactly `True` for current authorization. Invalid or expired cookies raise `InvalidCredentials` (401), a denied session raises `AccessDenied` (403) and an unavailable dependency raises `Unavailable` (503). Each service checks the caller’s right to each resource separately.

Use a unique `__Host-` cookie name. The web adapter sets Secure, HttpOnly, SameSite=Lax and path `/`, with no Domain. Serve over HTTPS. Protect state-changing endpoints, including logout and renewal, using application CSRF protection. Use `Browser.renew` and `Browser.logout` for both modes. Local logout ends the stored session and retires its private reference. Provider token revocation and SSO sign-out are separate operations.

Outside FastAPI, call `create` to issue a value and `load` to recover a `Session`. Use `create_cookie(subject, context=..., valid_until=...)`, `replace_context(value, context=...)` or `renew_cookie(value)` for a pair of cookie value and remaining Max-Age in seconds. Clear the cookie on logout. Only the server-side backend exposes `logout(value)`, which must also be called to delete the stored record.

To end Cognito SSO, redirect to `provider.logout_url(logout_uri=registered_destination)` after local logout. Select a trusted registered sign-out destination. The [managed sign-out endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/logout-endpoint.html) uses `logout_uri` for that destination. `redirect_uri` starts a new sign-in. Begin a separate login for fresh state and PKCE when another login is wanted.
