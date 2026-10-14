import os
import sys
import tempfile
import threading
import urllib.request
import urllib.error

sys.path.insert(0, os.path.abspath("src"))

from looker_sdk.rtl.auth_token import AccessToken

from lkr_auth import (
    ApiKeyAuth,
    LkrAuthConfig,
    LookerApiKey,
    SqlLiteAuth,
    get_auth,
)
from lkr_auth.oauth import OAuthCallbackServer


def test_api_key_auth():
    api_key = LookerApiKey(
        client_id="test-id",
        client_secret="test-secret",
        base_url="https://example.looker.com",
    )
    config = LkrAuthConfig(api_key=api_key, use_production=False)
    assert config.use_sdk == "api_key"

    auth = get_auth(config)
    assert isinstance(auth, ApiKeyAuth)
    sdk = auth.get_current_sdk()
    assert sdk.auth.use_production is False
    assert sdk.auth.api_version == "4.0"


def test_sqlite_auth_lifecycle():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "auth.db")
        config = LkrAuthConfig(db_path=db_path, use_production=True)

        auth = get_auth(config)
        assert isinstance(auth, SqlLiteAuth)

        tok1 = AccessToken(
            access_token="acc-1",
            refresh_token="ref-1",
            token_type="Bearer",
            expires_in=3600,
        )
        auth.add_auth("inst1", "https://inst1.looker.com", tok1, use_production=False)
        assert auth.get_current_instance() == "inst1"

        # Re-adding the same instance_name must upsert cleanly without IntegrityError
        tok2 = AccessToken(
            access_token="acc-2",
            refresh_token="ref-2",
            token_type="Bearer",
            expires_in=3600,
        )
        auth.add_auth("inst1", "https://inst1.looker.com", tok2, use_production=False)
        instances = auth.list_auth()
        assert instances == [("inst1", "https://inst1.looker.com", True, False)]
        auth.close()

        # Verify SDK works and persists token refresh even after context manager exits
        with SqlLiteAuth(config) as auth_ctx:
            sdk = auth_ctx.get_current_sdk(prompt_refresh_invalid_token=False)
            assert sdk.auth.use_production is False
            assert sdk.transport is sdk.auth.transport

        # Trigger token callback after `with` block closed `auth_ctx.conn`
        tok3 = AccessToken(
            access_token="acc-3",
            refresh_token="ref-3",
            token_type="Bearer",
            expires_in=7200,
        )
        sdk.auth.new_token_callback(tok3)

        with SqlLiteAuth(config) as auth_verify:
            cur = auth_verify._get_current_auth()
            assert cur is not None
            assert cur.access_token == "acc-3"
            assert cur.refresh_token == "ref-3"
            auth_verify.delete_auth("inst1")
            assert auth_verify.list_auth() == []


def test_oauth_callback_server():
    server = OAuthCallbackServer(
        ("127.0.0.1", 0),
        callback_path="/callback",
        expected_state="expected-state-123",
    )
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    # 1. /favicon.ico should return 404 and NOT shut down the server
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/favicon.ico")
        assert False, "Expected 404 for /favicon.ico"
    except urllib.error.HTTPError as e:
        assert e.code == 404
    assert t.is_alive()

    # 2. Valid callback with matching state should record auth_code and shut down
    with urllib.request.urlopen(
        f"http://127.0.0.1:{port}/callback?code=my-auth-code&state=expected-state-123"
    ) as resp:
        assert resp.status == 200

    t.join(timeout=2.0)
    assert not t.is_alive()
    assert server.auth_code == "my-auth-code"
    server.server_close()


if __name__ == "__main__":
    test_api_key_auth()
    test_sqlite_auth_lifecycle()
    test_oauth_callback_server()
    print("All lkr-auth tests passed!")
