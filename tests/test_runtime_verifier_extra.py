from dataclasses import replace

from daylily_auth_cognito.runtime import VerifiedAccess


def test_resource_binding_and_shared_key_lifetime(signed):
    verifier, issue = signed
    api = replace(verifier, resource="https://resource.example.test")
    assert api.keys is verifier.keys
    value = issue(client_id="client", token_use="access", aud=api.resource)
    assert isinstance(api.verify_access(value, required_scopes=frozenset()), VerifiedAccess)
