# Developer guide

| Task | Start here |
| --- | --- |
| Upgrade a service | [Breaking changes and replacements](../MIGRATING_TO_3_0_0.md) |
| Verify user access, application access or identity | [Verification](verification.md) |
| Choose a server-side store or signed cookies | [Backend comparison and constructors](browser.md#select-the-backend) |
| Carry a profile, update nested fields or limit a grant | [Application context](browser.md#application-context) and [worker and browser examples](../tests/test_session_context.py) |
| Integrate a provider, broker or credential handler | [Sessions and browser login](browser.md) |
| Provision users and clients or configure daycog | [Administrator guide](operators.md) |

## Example application components

[Store](examples/stores.py) implements the two storage protocols with SQLite 3.35 or newer. Each operation opens a connection. Workers on the same host can share the same absolute database path. Use an owner-only directory for the disposable example database. For multiple hosts, implement the same atomic operations in the service’s shared store.

[Routes](examples/routes.py) wires a service-supplied account resolver, authorization policy and request protections into a FastAPI app. The examples live in this repository. The installed library never selects an example store automatically.

The [direct login fixture](../tests/test_web_session.py) shows both session backends with verified provider tokens, browser binding and a second worker. The [signed-cookie fixture](../tests/test_signed_cookie_sessions.py) illustrates key separation, a renewal deadline and the difference between clearing a cookie and revoking a session.
