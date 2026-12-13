from urllib.parse import parse_qs, urlsplit

from daylily_auth_cognito.browser import Google, Login
from docs.examples.stores import Store


def test_direct_google_and_federated_google_are_separate(tmp_path):
    login = Login(
        name="direct",
        provider=Google(client_id="web", client_secret="private"),
        callback_url="https://app.example.test/callback",
        lifetime=90,
        transactions=Store(tmp_path / "login.db"),
        scopes=("openid",),
        resolve=lambda _: None,
    )
    pending = login.start(return_path="/")
    parsed = urlsplit(pending.url)
    assert parsed.hostname == "accounts.google.com"
    assert parse_qs(parsed.query)["state"] == [pending.state]
    assert "private" not in pending.url
