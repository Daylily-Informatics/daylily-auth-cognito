"""App-client admin helpers."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ..errors import Unavailable
from .client import CognitoAdminClient

MUTABLE_USER_POOL_CLIENT_FIELDS = (
    "ClientName",
    "RefreshTokenValidity",
    "AccessTokenValidity",
    "IdTokenValidity",
    "TokenValidityUnits",
    "ReadAttributes",
    "WriteAttributes",
    "ExplicitAuthFlows",
    "SupportedIdentityProviders",
    "CallbackURLs",
    "LogoutURLs",
    "DefaultRedirectURI",
    "AllowedOAuthFlows",
    "AllowedOAuthScopes",
    "AllowedOAuthFlowsUserPoolClient",
    "AnalyticsConfiguration",
    "PreventUserExistenceErrors",
    "EnableTokenRevocation",
    "EnablePropagateAdditionalUserContextData",
    "AuthSessionValidity",
    "RefreshTokenRotation",
    "PublishSecretsInAWSSecretsManager",
)

REQUIRED_AUTH_FLOWS = (
    "ALLOW_USER_PASSWORD_AUTH",
    "ALLOW_ADMIN_USER_PASSWORD_AUTH",
    "ALLOW_REFRESH_TOKEN_AUTH",
)


def merge_unique_strings(existing: Iterable[str], additions: Iterable[str]) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for item in [*existing, *additions]:
        if item and item not in seen:
            merged.append(item)
            seen.add(item)
    return merged


def build_user_pool_client_update_request(
    admin: CognitoAdminClient,
    *,
    user_pool_id: str,
    client_id: str,
    overrides: Mapping[str, Any],
) -> dict[str, Any]:
    response = admin.cognito.describe_user_pool_client(UserPoolId=user_pool_id, ClientId=client_id)
    client_config = response["UserPoolClient"]
    update_kwargs: dict[str, Any] = {"UserPoolId": user_pool_id, "ClientId": client_id}
    for field in MUTABLE_USER_POOL_CLIENT_FIELDS:
        if field in client_config:
            update_kwargs[field] = client_config[field]
    unknown = set(overrides).difference(MUTABLE_USER_POOL_CLIENT_FIELDS)
    if unknown:
        raise ValueError(f"Not editable: {', '.join(sorted(unknown))}")
    update_kwargs.update(overrides)
    return update_kwargs


def list_app_clients(admin: CognitoAdminClient, *, user_pool_id: str | None = None) -> list[dict[str, str]]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    paginator = admin.cognito.get_paginator("list_user_pool_clients")
    return [client for page in paginator.paginate(UserPoolId=pool_id) for client in page.get("UserPoolClients", [])]


class ClientNotFound(ValueError):
    """No matching client in the selected pool."""


def find_app_client(
    admin: CognitoAdminClient,
    *,
    user_pool_id: str | None = None,
    client_name: str | None = None,
    client_id: str | None = None,
) -> dict[str, str]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    clients = list_app_clients(admin, user_pool_id=pool_id)
    if not client_id and not client_name:
        raise ValueError("Supply an app client ID or name")
    matches = [
        item
        for item in clients
        if (not client_id or item["ClientId"] == client_id) and (not client_name or item["ClientName"] == client_name)
    ]
    if not matches:
        raise ClientNotFound(f"App client not found: {client_id or client_name}")
    if len(matches) != 1:
        raise ValueError("Ambiguous client name. Supply a client ID.")
    match = matches[0]
    return {"client_id": str(match["ClientId"]), "client_name": str(match["ClientName"])}


def _public_client(client: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in client.items() if k != "ClientSecret"}


def _deliver(client: dict[str, Any], handler: Callable[[str], None] | None) -> dict[str, Any]:
    if handler is not None:
        try:
            handler(client["ClientSecret"])
        except Exception:
            raise Unavailable("App client created but secret delivery failed") from None
    return _public_client(client)


def describe_app_client(
    admin: CognitoAdminClient,
    *,
    user_pool_id: str | None = None,
    client_name: str | None = None,
    client_id: str | None = None,
) -> dict[str, Any]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    found = find_app_client(admin, user_pool_id=pool_id, client_name=client_name, client_id=client_id)
    response = admin.cognito.describe_user_pool_client(UserPoolId=pool_id, ClientId=found["client_id"])
    details = dict(response["UserPoolClient"])
    details["ClientId"] = found["client_id"]
    details["ClientName"] = found["client_name"]
    return _public_client(details)


def create_app_client(
    admin: CognitoAdminClient,
    *,
    client_name: str,
    user_pool_id: str | None = None,
    generate_secret: bool = False,
    secret_handler: Callable[[str], None] | None = None,
    explicit_auth_flows: list[str] | None = None,
    allowed_oauth_flows: list[str] | None = None,
    allowed_oauth_scopes: list[str] | None = None,
    allowed_oauth_flows_user_pool_client: bool = True,
    callback_urls: list[str] | None = None,
    logout_urls: list[str] | None = None,
    supported_identity_providers: list[str] | None = None,
    read_attributes: list[str] | None = None,
    write_attributes: list[str] | None = None,
    reuse_if_exists: bool = False,
) -> dict[str, Any]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    matching = [item for item in list_app_clients(admin, user_pool_id=pool_id) if item["ClientName"] == client_name]
    if matching:
        if len(matching) != 1 or not reuse_if_exists:
            raise ValueError(f"App client already exists: {client_name}")
        if generate_secret or secret_handler is not None:
            raise ValueError("Cannot issue a new secret for an existing client")
        return _public_client(
            admin.cognito.describe_user_pool_client(
                UserPoolId=pool_id,
                ClientId=matching[0]["ClientId"],
            )["UserPoolClient"]
        )
    if generate_secret != (secret_handler is not None) or (generate_secret and not callable(secret_handler)):
        raise ValueError("Supply a secret handler exactly when generating a client secret")
    attributes = {}
    if read_attributes is not None:
        attributes["ReadAttributes"] = read_attributes
    if write_attributes is not None:
        attributes["WriteAttributes"] = write_attributes
    if explicit_auth_flows is not None:
        attributes["ExplicitAuthFlows"] = explicit_auth_flows
    response = admin.cognito.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=client_name,
        GenerateSecret=generate_secret,
        AllowedOAuthFlows=allowed_oauth_flows or ["code"],
        AllowedOAuthScopes=allowed_oauth_scopes or ["openid", "email", "profile"],
        AllowedOAuthFlowsUserPoolClient=allowed_oauth_flows_user_pool_client,
        CallbackURLs=callback_urls or [],
        LogoutURLs=logout_urls or [],
        SupportedIdentityProviders=supported_identity_providers or ["COGNITO"],
        **attributes,
    )
    return _deliver(response["UserPoolClient"], secret_handler)


def create_m2m_app_client(
    admin: CognitoAdminClient,
    *,
    client_name: str,
    scopes: list[str],
    secret_handler: Callable[[str], None],
    user_pool_id: str | None = None,
) -> dict[str, Any]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    if not scopes or not callable(secret_handler):
        raise ValueError("M2M requires scopes and a secret destination")
    response = admin.cognito.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=client_name,
        GenerateSecret=True,
        AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=scopes,
        AllowedOAuthFlowsUserPoolClient=True,
    )
    return _deliver(response["UserPoolClient"], secret_handler)


def update_app_client(
    admin: CognitoAdminClient,
    *,
    client_id: str | None = None,
    client_name: str | None = None,
    user_pool_id: str | None = None,
    overrides: Mapping[str, Any],
) -> dict[str, Any]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    found = find_app_client(admin, user_pool_id=pool_id, client_name=client_name, client_id=client_id)
    update_kwargs = build_user_pool_client_update_request(
        admin,
        user_pool_id=pool_id,
        client_id=found["client_id"],
        overrides=overrides,
    )
    admin.cognito.update_user_pool_client(**update_kwargs)
    return update_kwargs


def update_app_client_auth_flows(
    admin: CognitoAdminClient,
    *,
    user_pool_id: str | None = None,
    client_id: str | None = None,
) -> dict[str, Any]:
    pool_id = user_pool_id or admin.require_user_pool_id()
    resolved_client_id = client_id or admin.require_app_client_id()
    update_kwargs = build_user_pool_client_update_request(
        admin,
        user_pool_id=pool_id,
        client_id=resolved_client_id,
        overrides={},
    )
    update_kwargs["ExplicitAuthFlows"] = merge_unique_strings(
        update_kwargs.get("ExplicitAuthFlows", []),
        REQUIRED_AUTH_FLOWS,
    )
    admin.cognito.update_user_pool_client(**update_kwargs)
    return update_kwargs


def delete_app_client(
    admin: CognitoAdminClient,
    *,
    user_pool_id: str | None = None,
    client_id: str | None = None,
    client_name: str | None = None,
) -> bool:
    pool_id = user_pool_id or admin.require_user_pool_id()
    resolved_client_id = client_id
    if not resolved_client_id and client_name:
        resolved_client_id = find_app_client(admin, user_pool_id=pool_id, client_name=client_name)["client_id"]
    if not resolved_client_id:
        resolved_client_id = admin.require_app_client_id()
    admin.cognito.delete_user_pool_client(UserPoolId=pool_id, ClientId=resolved_client_id)
    return True
