import pytest


def test_machine_verification_requires_explicit_scopes(signed):
    verifier, _ = signed
    with pytest.raises(ValueError):
        verifier.verify_machine("unused", required_scopes=frozenset())
