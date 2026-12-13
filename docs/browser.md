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
| Renewable provider credentials | Server-side handler returns an opaque grant reference | Unsupported. Use server-side sessions for these flows. |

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

Return this profile from the `Login` or `PasswordFlow` resolver after resolving the verified identity to the local account. A plain `Subject` still works. `Browser.finish` passes the result through. A caller managing the final response itself receives the subject, context, deadline and any server-side grant reference on `CompletedLogin` or `AcceptedIdentity`. For a broker, build the same profile after redemption.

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
4. `resolve_user(verified)` must return an application `Subject` or `SessionProfile`, or raise `AccessDenied`. Check application-specific provider eligibility, email verification, account status and linking policy here.
5. The web adapter replaces the browser cookie using the selected backend and redirects to the saved local path. Server-side sessions also revoke the former handle.

## Provider credential renewal

For either backend, a direct login uses the same one-use server-side transaction store. This store is separate from session storage. A signed-cookie broker consumer can omit both local stores when its broker redeems the handoff. Session renewal never refreshes provider credentials.

Use `Sessions(store=...)` for a flow with a `credential_handler`. The signed-cookie adapter rejects this configuration at both login entry points, before issuing or consuming a transaction. Its `create` method also rejects `grant_reference`.

```python
from dataclasses import replace


def renewable_flow(base, vault):
    def retain(identity, subject, credentials):
        return vault.store_encrypted(
            owner=subject,
            provider=credentials.provider,
            access_token=credentials.access_token,
            refresh_token=credentials.refresh_token,
            expires_in=credentials.expires_in,
        )

    return replace(
        base, name="recipient", callback_url="https://reports.example.org/recipient", credential_handler=retain
    )
```

Register the handler on the trusted flow at startup. The application supplies the vault, binds the grant to the accepted subject, protects the credentials at rest and returns an opaque identifier. The handler runs after verification and local resolution. Required credentials or storage missing means no session. Keep the grant lifetime independent of session renewal. The service owns cleanup of orphaned grants if session creation fails after storage, as well as refresh, rotation and revocation.

## Store and cookie contract

| Operation | Required behavior |
| --- | --- |
| `TransactionStore.put / take` | Persist a private record with expiry. Consume once atomically, including across workers. |
| `SessionStore.create / get` | Store the entire record, including context and deadline, by the supplied digest in a service-specific namespace. Return a `Session` or `None`. Raise on unavailability. |
| `SessionStore.rotate` | Replace a live key in one atomic operation. Return false if the former key is no longer live. |
| `SessionStore.delete` | Invalidate across workers. An absent key is already invalid. |

See the [SQLite implementation](examples/stores.py) for single-host applications. Protect the stores you use, expire abandoned records and share them across workers. Never put a PKCE verifier or raw provider credentials in the browser. A service must supply `authorize(session)`. It runs at creation and on lookup, including before renewal. Return exactly `True` for current authorization. Invalid or expired cookies raise `InvalidCredentials` (401), a denied session raises `AccessDenied` (403) and an unavailable dependency raises `Unavailable` (503). Each service checks the caller’s right to each resource separately.

Use a unique `__Host-` cookie name. The web adapter sets Secure, HttpOnly, SameSite=Lax and path `/`, with no Domain. Serve over HTTPS. Protect state-changing endpoints, including logout and renewal, using application CSRF protection. Use `Browser.renew` and `Browser.logout` for both modes. A local logout does not revoke credentials or end provider SSO.

Outside FastAPI, call `create` to issue a value and `load` to recover a `Session`. Use `create_cookie(subject, context=..., valid_until=...)`, `replace_context(value, context=...)` or `renew_cookie(value)` for a pair of cookie value and remaining Max-Age in seconds. Clear the cookie on logout. Only the server-side backend exposes `logout(value)`, which must also be called to delete the stored record.

To end Cognito SSO, redirect to `provider.logout_url(logout_uri=registered_destination)` after local logout. Select a trusted registered sign-out destination. The [managed sign-out endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/logout-endpoint.html) uses `logout_uri` for that destination. `redirect_uri` starts a new sign-in. Begin a separate login for fresh state and PKCE when another login is wanted.
