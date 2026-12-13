import pytest

from daylily_auth_cognito.errors import InvalidCredentials


@pytest.mark.parametrize(
    "changes",
    [
        {"client_id": "wrong"},
        {"token_use": "id"},
        {"exp": None},
        {"aud": "https://different-resource.example.test"},
        {"sub": None},
    ],
)
def test_access_claim_contract(signed, changes):
    verifier, issue = signed
    token = issue(**{"client_id": "client", "token_use": "access", **changes})
    with pytest.raises(InvalidCredentials):
        verifier.verify_access(token, required_scopes=frozenset())
