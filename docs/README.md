# Developer guide

| Task | Start here |
| --- | --- |
| Choose the request identity and interpret the response | [Integration paths, session ownership and HTTP outcomes](dayhoff-guide.md) |
| Upgrade a service | [Breaking changes and replacements](../MIGRATING_TO_4_0_0.md) |
| Verify user access, application access or identity | [Verification](verification.md) |
| Choose a server-side store or signed cookies | [Backend comparison and constructors](browser.md#select-the-backend) |
| Carry a profile, update nested fields or limit a grant | [Application context](browser.md#application-context) and [worker and browser examples](../tests/test_session_context.py) |
| Integrate a provider, broker or credential handler | [Sessions and browser login](browser.md) |
| Keep service sessions under a broker session and sign out selectively | [Federated sessions](federation.md) |
| Select access-only or renewable credentials | [Provider credentials](browser.md#provider-credentials) and [failure cases](../tests/test_session_replacement.py) |
| Project verified groups or request UserInfo | [Evidence examples](../tests/test_login_evidence.py) |
| Provision users and clients or configure daycog | [Administrator guide](operators.md) |

## Example application components

[Store](examples/stores.py) implements the two storage protocols with SQLite 3.38 or newer with JSON functions. It retires grants through a persistent queue. Applications with private grants must call `retire_expired_and_discard` from their own maintenance process with the vault’s idempotent discard function. Each operation opens a connection. Workers on the same host can share the same absolute database path. Use an owner-only directory for the disposable example database. For multiple hosts, implement the same atomic operations in the service’s shared store.

[Routes](examples/routes.py) wires a service-supplied account resolver, authorization policy and request protections into a FastAPI app. The examples live in this repository. The installed library never selects an example store automatically.

The [direct login fixture](../tests/test_web_session.py) shows both session backends with verified provider tokens, browser binding and a second worker. The [signed-cookie fixture](../tests/test_signed_cookie_sessions.py) illustrates key separation, a renewal deadline and the difference between clearing a cookie and revoking a session.
