import pytest

from daylily_auth_cognito.errors import InvalidCredentials


def test_unsigned_claims_cannot_establish_identity(signed):
    verifier, _ = signed
    with pytest.raises(InvalidCredentials):
        verifier.verify_id("not-a-signed-token")
    with pytest.raises(TypeError):
        verifier.verify_id("diagnostic", verify_signature=False)
