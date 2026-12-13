from dataclasses import replace

import pytest

from daylily_auth_cognito.errors import AccessDenied, InvalidCredentials
from daylily_auth_cognito.sessions import Sessions, Subject
from docs.examples.stores import Store


def test_revocation_cannot_be_undone_by_renewal(tmp_path):
    sessions = Sessions(store=Store(tmp_path / "sessions.db"), lifetime=60, authorize=lambda row: True)
    handle = sessions.create(Subject("issuer", "actor"))
    with pytest.raises(AccessDenied):
        replace(sessions, authorize=lambda row: False).load(handle)
    with pytest.raises(InvalidCredentials):
        sessions.renew(handle)
