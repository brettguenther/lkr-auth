import json
import logging
import os
import sqlite3
from typing import List, Tuple, Union

from looker_sdk.rtl import serialize
from looker_sdk.rtl.api_settings import ApiSettings, SettingsConfig
from looker_sdk.rtl.auth_session import AuthSession, CryptoHash, OAuthSession
from looker_sdk.rtl.auth_token import AccessToken, AuthToken
from looker_sdk.rtl.requests_transport import RequestsTransport
from looker_sdk.rtl.transport import HttpMethod
from looker_sdk.sdk.api40.methods import Looker40SDK

from lkr_auth.models import CurrentAuth, LkrAuthConfig, LookerApiKey
from lkr_auth.types import NewTokenCallback
from lkr_auth.utils import MonkeyPatchTransport

logger = logging.getLogger(__name__)

__all__ = [
    "get_auth",
    "get_auth_session",
    "init_api_key_sdk",
    "init_oauth_sdk",
    "SqlLiteAuth",
    "ApiKeyAuth",
    "ApiKeyAuthSession",
    "DbOAuthSession",
]


def get_auth(config: LkrAuthConfig) -> Union["SqlLiteAuth", "ApiKeyAuth"]:
    if config.use_sdk == "api_key" and config.api_key:
        logger.info("Using API key authentication")
        return ApiKeyAuth(
            config.api_key,
            use_production=config.use_production,
            api_version=config.looker_api_version,
        )
    else:
        return SqlLiteAuth(config, db_path=config.db_path)


class ApiKeyApiSettings(ApiSettings):
    def __init__(self, api_key: LookerApiKey):
        self.api_key = api_key
        super().__init__()
        self.agent_tag = "lkr-auth-api-key"

    def read_config(self) -> SettingsConfig:
        return SettingsConfig(
            base_url=self.api_key.base_url,
            client_id=self.api_key.client_id,
            client_secret=self.api_key.client_secret,
        )


class OAuthApiSettings(ApiSettings):
    def __init__(self, base_url: str, config: LkrAuthConfig):
        self.base_url = base_url
        self.config = config
        super().__init__()
        self.agent_tag = "lkr-auth-oauth"

    def read_config(self) -> SettingsConfig:
        return SettingsConfig(
            base_url=self.base_url,
            looker_url=self.base_url,
            client_id=self.config.oauth_client_id,
            client_secret="",  # PKCE doesn't need client secret
            redirect_uri=self.config.oauth_redirect_uri,
        )


class ApiKeyAuthSession(AuthSession):
    def __init__(
        self,
        *args,
        use_production: bool,
        api_version: str = "4.0",
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.use_production = use_production
        if not getattr(self, "api_version", None):
            self.api_version = api_version

    def _login(self, *args, **kwargs):
        super()._login(*args, **kwargs)
        if not self.use_production:
            self._switch_to_dev_mode()

    def _switch_to_dev_mode(self):
        logger.debug("Switching to dev mode")
        config = self.settings.read_config()
        if "base_url" in config:
            url = f"{config['base_url']}/api/{self.api_version}/session"
            return self.transport.request(
                method=HttpMethod.PATCH,
                path=url,
                body=json.dumps({"workspace_id": "dev"}).encode("utf-8"),
                transport_options={
                    "headers": {
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {self.token.access_token}",
                    }
                },
            )
        else:
            raise ValueError("Base URL not found in settings")


class DbOAuthSession(OAuthSession):
    def __init__(
        self,
        *args,
        use_production: bool,
        api_version: str,
        new_token_callback: NewTokenCallback,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.new_token_callback = new_token_callback
        self.use_production = use_production
        self.api_version = api_version

    def _login(self, *args, **kwargs):
        super()._login(*args, **kwargs)
        if not self.use_production:
            self._switch_to_dev_mode()

        self.new_token_callback(self.token)

    def redeem_auth_code(self, *args, **kwargs):
        super().redeem_auth_code(*args, **kwargs)
        self.new_token_callback(self.token)

    def _switch_to_dev_mode(self):
        logger.debug("Switching to dev mode")
        config = self.settings.read_config()
        if "base_url" in config:
            url = f"{config['base_url']}/api/{self.api_version}/session"
            return self.transport.request(
                method=HttpMethod.PATCH,
                path=url,
                body=json.dumps({"workspace_id": "dev"}).encode("utf-8"),
                transport_options={
                    "headers": {
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {self.token.access_token}",
                    }
                },
            )
        else:
            raise ValueError("Base URL not found in settings")


def get_auth_session(
    config: LkrAuthConfig,
    base_url: str,
    new_token_callback: NewTokenCallback,
    *,
    access_token: AccessToken | None = None,
    use_production: bool | None = None,
) -> DbOAuthSession:
    settings = OAuthApiSettings(base_url, config)
    settings.is_configured()
    transport = MonkeyPatchTransport.configure(settings)
    auth = DbOAuthSession(
        settings=settings,
        transport=transport,
        deserialize=serialize.deserialize40,
        serialize=serialize.serialize40,
        crypto=CryptoHash(),
        version=config.looker_api_version,
        api_version=config.looker_api_version,
        new_token_callback=new_token_callback,
        use_production=config.use_production if use_production is None else use_production,
    )
    if access_token:
        auth.token.set_token(access_token)
    return auth


def init_api_key_sdk(
    api_key: LookerApiKey, use_production: bool, api_version: str = "4.0"
) -> Looker40SDK:
    settings = ApiKeyApiSettings(api_key)
    settings.is_configured()
    transport = RequestsTransport.configure(settings)
    return Looker40SDK(
        auth=ApiKeyAuthSession(
            settings,
            transport,
            serialize.deserialize40,  # type: ignore
            api_version,
            use_production=use_production,
        ),
        deserialize=serialize.deserialize40,  # type: ignore
        serialize=serialize.serialize40,  # type: ignore
        transport=transport,
        api_version=api_version,
    )


def init_oauth_sdk(
    config: LkrAuthConfig,
    base_url: str,
    new_token_callback: NewTokenCallback,
    *,
    access_token: AccessToken | None = None,
    use_production: bool | None = None,
) -> Looker40SDK:
    """Default dependency configuration"""
    auth = get_auth_session(
        config,
        base_url,
        new_token_callback,
        access_token=access_token,
        use_production=use_production,
    )
    return Looker40SDK(
        auth=auth,
        deserialize=serialize.deserialize40,  # type: ignore
        serialize=serialize.serialize40,  # type: ignore
        transport=auth.transport,
        api_version=config.looker_api_version,
    )


class SqlLiteAuth:
    def __init__(self, config: LkrAuthConfig, db_path: str | None = None):
        self.config = config
        self.db_path = os.path.expanduser(db_path or config.db_path)
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, mode=0o700, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        if os.name == "posix" and os.path.exists(self.db_path):
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        self._closed = False
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth (
                id INTEGER PRIMARY KEY AUTOINCREMENT, 
                instance_name TEXT, 
                access_token TEXT, 
                refresh_token TEXT, 
                refresh_expires_at TEXT, 
                token_type TEXT, 
                expires_at TEXT, 
                current_instance BOOLEAN, 
                base_url TEXT, 
                use_production BOOLEAN
            )
            """
        )
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_instance_name ON auth(instance_name)"
        )
        self.conn.commit()

    def close(self):
        if not self._closed:
            self.conn.close()
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def add_auth(
        self,
        instance_name: str,
        base_url: str,
        access_token: Union[AuthToken, AccessToken],
        use_production: bool,
    ):
        self.conn.execute("UPDATE auth SET current_instance = 0")
        CurrentAuth.from_access_token(
            access_token=access_token,
            instance_name=instance_name,
            base_url=base_url,
            use_production=use_production,
        ).set_token(self.conn, commit=False, new_token=access_token)
        self.conn.commit()

    def set_current_instance(self, instance_name: str):
        self.conn.execute(
            "UPDATE auth SET current_instance = CASE WHEN instance_name = ? THEN 1 ELSE 0 END",
            (instance_name,),
        )
        self.conn.commit()

    def _get_current_auth(self) -> CurrentAuth | None:
        cursor = self.conn.execute(
            "SELECT instance_name, access_token, refresh_token, refresh_expires_at, token_type, expires_at, base_url, use_production FROM auth WHERE current_instance = 1"
        )
        row = cursor.fetchone()
        if row:
            return CurrentAuth.from_db_row(row)
        return None

    def get_current_instance(self) -> str | None:
        current_auth = self._get_current_auth()
        if current_auth:
            return current_auth.instance_name
        return None

    def get_current_sdk(self, prompt_refresh_invalid_token: bool = True) -> Looker40SDK:
        current_auth = self._get_current_auth()
        if current_auth:
            if not current_auth.valid_refresh_token:
                if prompt_refresh_invalid_token:
                    return self._reauthenticate_expired_token(current_auth)
                else:
                    raise RuntimeError(
                        f"Refresh token for {current_auth.instance_name} is expired."
                    )

            def refresh_current_token(token: Union[AccessToken, AuthToken]):
                if self._closed:
                    with sqlite3.connect(self.db_path) as conn:
                        current_auth.set_token(conn, new_token=token, commit=True)
                else:
                    current_auth.set_token(self.conn, new_token=token, commit=True)

            return init_oauth_sdk(
                self.config,
                current_auth.base_url,
                new_token_callback=refresh_current_token,
                access_token=current_auth.to_access_token(),
                use_production=current_auth.use_production,
            )

        else:
            raise RuntimeError("No current instance found, please login")

    def _reauthenticate_expired_token(self, current_auth: CurrentAuth) -> Looker40SDK:
        from lkr_auth.oauth import OAuth2PKCE

        def update_auth(token: Union[AccessToken, AuthToken]):
            current_auth + token
            if self._closed:
                with sqlite3.connect(self.db_path) as conn:
                    current_auth.update_refresh_expires_at(conn, commit=False)
                    current_auth.set_token(conn, commit=True, new_token=token)
            else:
                current_auth.update_refresh_expires_at(self.conn, commit=False)
                current_auth.set_token(self.conn, commit=True, new_token=token)

        oauth = OAuth2PKCE(
            config=self.config,
            new_token_callback=update_auth,
            use_production=current_auth.use_production,
        )
        login_response = oauth.initiate_login(current_auth.base_url)
        if not login_response.get("auth_code"):
            raise RuntimeError(
                f"Refresh token for {current_auth.instance_name} is expired and re-authentication failed."
            )
        oauth.auth_code = login_response["auth_code"]
        token = oauth.exchange_code_for_token()
        if not token:
            raise RuntimeError(
                f"Refresh token for {current_auth.instance_name} is expired and token exchange failed."
            )
        logger.info(f"Successfully refreshed token for {current_auth.instance_name}")
        return self.get_current_sdk(prompt_refresh_invalid_token=False)

    def delete_auth(self, instance_name: str):
        self.conn.execute("DELETE FROM auth WHERE instance_name = ?", (instance_name,))
        self.conn.commit()

    def list_auth(self) -> List[Tuple[str, str, bool, bool]]:
        cursor = self.conn.execute(
            "SELECT instance_name, base_url, current_instance, use_production FROM auth ORDER BY instance_name ASC"
        )
        rows = cursor.fetchall()
        return [
            (
                row["instance_name"],
                row["base_url"],
                bool(row["current_instance"]),
                bool(row["use_production"]),
            )
            for row in rows
        ]


class ApiKeyAuth:
    def __init__(
        self,
        api_key: LookerApiKey,
        use_production: bool,
        api_version: str = "4.0",
    ):
        self.api_key = api_key
        self.use_production = use_production
        self.api_version = api_version

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        pass

    def add_auth(
        self,
        instance_name: str,
        base_url: str,
        access_token: Union[AuthToken, AccessToken],
        use_production: bool,
    ):
        raise NotImplementedError("ApiKeyAuth does not support adding auth")

    def delete_auth(self, instance_name: str):
        raise NotImplementedError("ApiKeyAuth does not support deleting auth")

    def list_auth(self) -> List[Tuple[str, str, bool, bool]]:
        raise NotImplementedError("ApiKeyAuth does not support listing auth")

    def set_current_instance(self, instance_name: str):
        raise NotImplementedError(
            "ApiKeyAuth does not support setting current instance"
        )

    def _get_current_auth(self) -> CurrentAuth | None:
        raise NotImplementedError("ApiKeyAuth does not support getting current auth")

    def get_current_sdk(self, **kwargs) -> Looker40SDK:
        return init_api_key_sdk(self.api_key, self.use_production, self.api_version)

    def get_current_instance(self) -> str | None:
        raise NotImplementedError(
            "ApiKeyAuth does not support getting current instance"
        )
