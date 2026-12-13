"""ID-token audience, use, subject, expiration and pair binding."""

import pytest

from daylily_auth_cognito.errors import InvalidCredentials


@pytest.mark.parametrize("other", [None, "other"])
def test_id_token_binds_access_token_when_asserted(signed, other):
    verifier, issue = signed
    token = issue(aud="client", token_use="id", access_token="paired")
    assert verifier.verify_id(token, access_token="paired").subject == "person"
    with pytest.raises(InvalidCredentials):
        verifier.verify_id(token, access_token=other)


@pytest.mark.parametrize(
    "change",
    [
        {"aud": "other"},
        {"aud": None},
        {"token_use": "access"},
        {"sub": ""},
        {"exp": 0},
        {"iss": "https://other.example.test"},
    ],
)
def test_wrong_identity_claims(signed, change):
    verifier, issue = signed
    token = issue(**{"aud": "client", "token_use": "id", **change})
    with pytest.raises(InvalidCredentials):
        verifier.verify_id(token)
