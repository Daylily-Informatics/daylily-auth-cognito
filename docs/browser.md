# Browser login and server-side sessions

The `sessions` module has no provider, database or web framework dependency. Your service supplies the storage and authorization policy. The optional `web` adapter makes synchronous calls. Use regular `def` routes as in the [example apps](examples/routes.py), or dispatch the blocking operation to a worker from an async route.

## Start with a verified broker handoff

```python
from daylily_auth_cognito.sessions import Sessions, Subject
from daylily_auth_cognito.web import Browser

def make_browser(store, still_authorized):
    return Browser(
        cookie="__Host-reports",
        sessions=Sessions(store=store, lifetime=1800, authorize=still_authorized),
    )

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
        region=settings.region, user_pool_id=settings.pool_id, client_id=settings.client_id,
    )
    return Login(
        name="staff", provider=Cognito(verifier=verifier, domain=settings.login_host,
                                       client_secret=settings.client_secret),
        callback_url="https://reports.example.org/callback",
        transactions=transactions, lifetime=300, scopes=("openid", "email", "profile"),
        resolve=resolve_user,
    )
```

`login_host` is a bare host. Register the exact HTTPS callback. The service must establish the external scheme, host and path from trusted proxy configuration. Configure a fixed callback route per flow. Explicitly pass `None` for a public client secret. For Cognito federation select `identity_provider="Google"` on `Cognito`. For direct Google OpenID Connect supply `Google(client_id=..., client_secret=...)` from `daylily_auth_cognito.browser` in place of the Cognito provider.

1. `Browser.start` creates fresh state, a separate browser binding, nonce and [S256 PKCE verifier](https://docs.aws.amazon.com/cognito/latest/developerguide/using-pkce-in-authorization-code.html). The verifier, provider and local return path stay in the transaction store. A per-attempt cookie allows parallel tabs.
2. `Browser.finish` requires the callback origin and path, state and browser binding. The store atomically consumes the transaction before code redemption. A missing, expired, mismatched or already used transaction cannot create a session. Start a fresh login after failure.
3. The provider verifies identity and nonce. Cognito also verifies the paired access token and matching subject. Direct Google uses the signed Google ID token and checks the access-token hash when present.
4. `resolve_user(verified)` must return an application `Subject` or raise `AccessDenied`. Check application-specific provider eligibility, email verification, account status and linking policy here.
5. The web adapter invalidates any prior browser session and issues a fresh opaque session cookie. It redirects to the saved local path.

## Renewal is an explicit server capability

```python
from dataclasses import replace

def renewable_flow(base, vault):
    def retain(identity, subject, credentials):
        return vault.store_encrypted(
            owner=subject, provider=credentials.provider,
            access_token=credentials.access_token, refresh_token=credentials.refresh_token,
            expires_in=credentials.expires_in,
        )

    return replace(base, name="recipient", callback_url="https://reports.example.org/recipient",
                   credential_handler=retain)
```

Register the handler on the trusted flow at startup. The application supplies the vault, binds the grant to the accepted subject, protects the credentials at rest and returns an opaque identifier. The handler runs after verification and local resolution. Required credentials or storage missing means no session. Keep the grant lifetime independent of session renewal. The service owns cleanup of orphaned grants if session creation fails after storage, as well as refresh, rotation and revocation.

## Store and cookie contract

| Operation | Required behavior |
| --- | --- |
| `TransactionStore.put / take` | Persist a private record with expiry. Consume once atomically, including across workers. |
| `SessionStore.create / get` | Store by the supplied digest in a service-specific namespace. Return a `Session` or `None`. Raise on unavailability. |
| `SessionStore.rotate` | Replace a live key in one atomic operation. Return false if the former key is no longer live. |
| `SessionStore.delete` | Invalidate across workers. An absent key is already invalid. |

See the [SQLite implementation](examples/stores.py) for single-host applications. Protect both stores, expire abandoned records and share them across workers. Never put a PKCE verifier or raw provider credentials in the browser. A service must supply `authorize(session)`. It runs at creation and on lookup, including before renewal. Return exactly `True` for current authorization. Denial invalidates the session. An outage denies access with an availability error. Each service defines permission freshness and checks the caller’s right to each resource separately.

Use a unique `__Host-` cookie name. The web adapter sets Secure, HttpOnly, SameSite=Lax and path `/`, with no Domain. Serve over HTTPS. Protect state-changing endpoints, including logout and renewal, using application CSRF protection. `Browser.renew` rotates the session ID and expiry. `Browser.logout` deletes the session and clears the cookie. A local logout does not revoke credentials or end provider SSO.

To end Cognito SSO, redirect to `provider.logout_url(logout_uri=registered_destination)` after local logout. Select a trusted registered sign-out destination. The [managed sign-out endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/logout-endpoint.html) uses `logout_uri` for that destination. `redirect_uri` starts a new sign-in. Begin a separate login for fresh state and PKCE when another login is wanted.
