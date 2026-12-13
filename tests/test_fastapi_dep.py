from functools import partial

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from daylily_auth_cognito.errors import Unavailable
from daylily_auth_cognito.web import bearer_dependency


def test_bearer_errors(signed):
    verifier, issue = signed
    dep = bearer_dependency(partial(verifier.verify_access, required_scopes=frozenset({"read"})))

    def request(value):
        return Request({"type": "http", "headers": [(b"authorization", value.encode())]})

    with pytest.raises(HTTPException) as wrong:
        dep(request("Basic credentials"))
    assert wrong.value.status_code == 401
    token = issue(client_id="client", token_use="access", scope="write")
    with pytest.raises(HTTPException) as denied:
        dep(request("Bearer " + token))
    assert denied.value.status_code == 403

    def unavailable(value):
        raise Unavailable

    with pytest.raises(HTTPException) as down:
        bearer_dependency(unavailable)(request("Bearer " + token))
    assert down.value.status_code == 503
