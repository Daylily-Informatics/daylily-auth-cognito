"""Password and auth-challenge helpers."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..browser.credentials import AcceptedIdentity, CredentialHandler, Resolver, _accept
from ..errors import InvalidCredentials
from ..runtime import CognitoVerifier
from .client import CognitoAdminClient


def set_user_password(
    admin: CognitoAdminClient,
    *,
    email: str,
    password: str,
    permanent: bool,
) -> None:
    admin.validate_email_domain(email)
    admin.cognito.admin_set_user_password(
        UserPoolId=admin.require_user_pool_id(),
        Username=email,
        Password=password,
        Permanent=bool(permanent),
    )


@dataclass(frozen=True, slots=True)
class Challenge:
    name: str
    session: str = field(repr=False)
    parameters: dict[str, str] = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordFlow:
    """Programmatic password login. Challenge sessions remain on the calling server."""

    admin: CognitoAdminClient
    resolve: Resolver = field(repr=False)
    credential_handler: CredentialHandler | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.credential_handler is not None and not isinstance(self.credential_handler, CredentialHandler):
            raise TypeError("Supply an explicit CredentialHandler")

    def _result(self, response: dict[str, Any]) -> Challenge | AcceptedIdentity:
        if "ChallengeName" in response:
            return Challenge(response["ChallengeName"], response["Session"], response.get("ChallengeParameters", {}))
        data = response.get("AuthenticationResult", {})
        if not data.get("IdToken") or not data.get("AccessToken"):
            raise InvalidCredentials("Missing token pair")
        received_at = int(time.time())
        verifier = CognitoVerifier(
            region=self.admin.region,
            user_pool_id=self.admin.require_user_pool_id(),
            client_id=self.admin.require_app_client_id(),
        )
        evidence = verifier.verify_login(data["IdToken"], data["AccessToken"], required_scopes=frozenset())
        return _accept(
            evidence,
            {
                "access_token": data["AccessToken"],
                "refresh_token": data.get("RefreshToken"),
                "expires_in": data.get("ExpiresIn"),
            },
            (evidence.identity.issuer, verifier.client_id),
            self.resolve,
            self.credential_handler,
            fetch_userinfo=None,
            received_at=received_at,
        )

    def authenticate(self, *, email: str, password: str) -> Challenge | AcceptedIdentity:
        self.admin.validate_email_domain(email)
        params = {"USERNAME": email, "PASSWORD": password}
        if self.admin.app_client_secret:
            params["SECRET_HASH"] = self.admin.compute_secret_hash(email)
        return self._result(
            self.admin.cognito.admin_initiate_auth(
                UserPoolId=self.admin.require_user_pool_id(),
                ClientId=self.admin.require_app_client_id(),
                AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                AuthParameters=params,
            )
        )

    def respond_to_new_password_challenge(
        self,
        *,
        username: str,
        new_password: str,
        session: str,
    ) -> Challenge | AcceptedIdentity:
        answers = {"USERNAME": username, "NEW_PASSWORD": new_password}
        if self.admin.app_client_secret:
            answers["SECRET_HASH"] = self.admin.compute_secret_hash(username)
        return self._result(
            self.admin.cognito.admin_respond_to_auth_challenge(
                UserPoolId=self.admin.require_user_pool_id(),
                ClientId=self.admin.require_app_client_id(),
                ChallengeName="NEW_PASSWORD_REQUIRED",
                ChallengeResponses=answers,
                Session=session,
            )
        )


def _recovery(admin: CognitoAdminClient, email: str) -> dict[str, str]:
    admin.validate_email_domain(email)
    params = {"ClientId": admin.require_app_client_id(), "Username": email}
    if admin.app_client_secret:
        params["SecretHash"] = admin.compute_secret_hash(email)
    return params


def forgot_password(admin: CognitoAdminClient, *, email: str) -> None:
    admin.cognito.forgot_password(**_recovery(admin, email))


def confirm_forgot_password(
    admin: CognitoAdminClient,
    *,
    email: str,
    confirmation_code: str,
    new_password: str,
) -> None:
    admin.cognito.confirm_forgot_password(
        **_recovery(admin, email),
        ConfirmationCode=confirmation_code,
        Password=new_password,
    )


def change_password(
    admin: CognitoAdminClient,
    *,
    access_token: str,
    old_password: str,
    new_password: str,
) -> None:
    admin.cognito.change_password(
        AccessToken=access_token,
        PreviousPassword=old_password,
        ProposedPassword=new_password,
    )
