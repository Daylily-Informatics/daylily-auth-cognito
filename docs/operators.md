# Administration and daycog

Use `daylily-auth-cognito[admin]` for programmatic administration. Install `daylily-auth-cognito[cli]` for the command line. Pass a named profile to `CognitoAdminClient` or inject a service-owned boto3 Cognito IDP client with `client=`. The caller owns the region, pool, client registration and credential source.

## Identify an account

```python
from daylily_auth_cognito.admin import CognitoAdminClient
from daylily_auth_cognito.admin.users import list_users


def candidates(cognito, region, pool_id):
    admin = CognitoAdminClient(region=region, user_pool_id=pool_id, client=cognito)
    return list_users(admin, filter_expression='email = "user@example.org"')
```

Treat zero matches as absent. For one result inspect the identity before acting. If several accounts share an email, present their usernames, subjects and provider metadata for explicit selection. Never silently prefer a federated identity. Email alone does not authorize account linking. Paginated search already supplies the candidates. A specialized typed lookup is deferred until consumers need a shared selection result. See [issue 14](https://github.com/Daylily-Informatics/daylily-auth-cognito/issues/14).

## Create and update clients

```python
from daylily_auth_cognito.admin.app_clients import create_m2m_app_client, update_app_client


def provision_machine(admin, vault):
    return create_m2m_app_client(
        admin,
        client_name="reports-worker",
        scopes=["reports/read"],
        secret_handler=vault.store_client_secret,
    )


def change_logout(admin, registered_client_id):
    return update_app_client(
        admin,
        client_id=registered_client_id,
        overrides={"LogoutURLs": ["https://reports.example.org/signed-out"]},
    )
```

Updates preserve other supported mutable fields by merging the current description with the supplied overrides. An explicit list replaces that field. Avoid competing updates to the same client. Select clients by ID when names are ambiguous. Specify `read_attributes` and `write_attributes` for the pool schema. The library no longer assumes a custom customer attribute. On new pools pass schema entries through `custom_attributes`. Google federation takes an explicit `attribute_mapping`. Only an absent provider triggers creation. A failed provider update propagates to the caller.

When a secret handler fails, the remote client may already exist. Resolve that operation before attempting another creation. Existing client descriptions cannot recover a secret through these helpers. See [issue 10](https://github.com/Daylily-Informatics/daylily-auth-cognito/issues/10) and the [sign-out distinction](browser.md).

## Password flows

```python
from daylily_auth_cognito.admin.passwords import forgot_password, confirm_forgot_password
from daylily_auth_cognito.admin.users import create_user


def invite(admin, email):
    return create_user(admin, email=email, email_verified=False, suppress_message=False)


def request_recovery(admin, email):
    forgot_password(admin, email=email)


def complete_recovery(admin, email, code, new_password):
    confirm_forgot_password(admin, email=email, confirmation_code=code, new_password=new_password)
```

Supply `app_client_id` and, for a confidential client, `app_client_secret` on the admin client. Recovery uses `SecretHash` for both operations. Password authentication and new-password challenge responses use `SECRET_HASH`. For `PasswordFlow` supply a resolver and, only if needed, a registered credential handler. A challenge is pending authentication. Do not treat it as a principal.

`PasswordFlow.resolve` takes `VerifiedLogin`. When the result is an `AcceptedIdentity`, call `browser.establish_login(request, response, result)`. For a later `change_password` operation, use [access-only retention](browser.md#provider-credentials). Load the current server session, use its private grant reference to retrieve the unexpired access token for that subject, and pass it to `change_password`. Require fresh sign-in when that grant expires.

Cognito’s [UserInfo endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/userinfo-endpoint.html) requires a token-endpoint access token with `openid`. Use the hosted authorization-code flow for that lookup. Pool API password authentication has no `fetch_userinfo` option.

## CLI Core 3

The CLI extra pins [cli-core-yo 3.0.3](https://github.com/Daylily-Informatics/cli-core-yo/blob/3.0.3/docs/migration-v3.md). If your service also pins CLI Core directly, use `cli-core-yo==3.0.3` in the same environment.

`daycog` uses the per-invocation settings, public command registry and explicit write policies. The entry point returns the runner status. Use global `--json` before the command. Consume one document and respect the command status. A CLI Core parent wrapping `daycog` must parse the successful child result and call `ccyo_out.emit_json` exactly once in the parent invocation. Forwarding raw stdout bypasses its JSON tracking. A provider error during `status` returns a failure even if it emitted a document. Mutations have no preview handler. CLI Core rejects unsupported `--dry-run` requests before dispatch.

## Select configuration

Choose a flat YAML file with root `--config` or inspect the selected location with `daycog config path`. Supply `COGNITO_REGION`, `COGNITO_USER_POOL_ID`, `COGNITO_APP_CLIENT_ID` and an explicit `AWS_PROFILE` for admin commands. Flags on commands that offer them override the file. Ambient `AWS_PROFILE` and `AWS_REGION` never supply missing values. See [issue 16](https://github.com/Daylily-Informatics/daylily-auth-cognito/issues/16).

```sh
daycog --config /srv/reports/daycog.yaml --json auth-config print
daycog --config /srv/reports/daycog.yaml --json list-pools
daycog --config /srv/reports/daycog.yaml --json list-apps --pool-name reports
```

List output contains `pools` with `pool_id` and `pool_name` or `clients` with `client_id` and `client_name`, plus `total`. App listings also include the selected `pool_id`. The config print command omits the Google client secret. Treat the underlying configuration file as confidential.

Use `auth-config create` with explicit pool and client identifiers for a new file. `auth-config update` refreshes an existing file. The CLI-only Python loader is `daylily_auth_cognito.cli.config.load_config_file(path)`.

## Secret delivery

These examples create resources. Select your own registered pool, verified status and private destination first.

```sh
daycog --config /srv/reports/daycog.yaml add-user user@example.org --email-unverified --password-file /run/private/reports-password
daycog --config /srv/reports/daycog.yaml add-m2m-app --pool-name reports --app-name reports-worker --scopes reports/read --secret-file /run/private/reports-client
```

Use an absolute, new file under an owner-only directory. The command opens it exclusively with mode 0600. Store and dispose of the file according to your credential policy. A failed command can leave a private file behind. Neither terminal output nor JSON is a credential delivery channel. Pass `--secret-file` to `add-app` or `setup` only when creating a confidential client. Use `--attribute-map 'email=email,email_verified=email_verified,username=sub'` for Google federation only if those mappings are supported by that pool. Prefer a protected Google web-client JSON file to command-line secret values.
