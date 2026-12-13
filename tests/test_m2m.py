import pytest

from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials
from daylily_auth_cognito.runtime import VerifiedMachine


def test_machine_scopes_and_actor_type(signed):
    verifier, issue = signed
    token = issue(token_use="access", sub="client", client_id="client", scope="app/read app/write")
    read = frozenset({"app/read"})
    assert isinstance(verifier.verify_machine(token, required_scopes=read), VerifiedMachine)
    with pytest.raises(AccessDenied):
        verifier.verify_machine(token, required_scopes=frozenset({"app/read", "app/other"}))
    with pytest.raises(InvalidCredentials):
        verifier.verify_access(token, required_scopes=read)
    human = issue(token_use="access", client_id="client", scope="app/read")
    assert verifier.verify_access(human, required_scopes=read).subject == "person"
    with pytest.raises(InvalidCredentials):
        verifier.verify_machine(human, required_scopes=read)
