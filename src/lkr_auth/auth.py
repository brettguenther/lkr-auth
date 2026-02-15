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

__all__ = ["get_auth", "ApiKeyAuthSession", "DbOAuthSession"]


def get_auth(config: LkrAuthConfig) -> Union["SqlLiteAuth", "ApiKeyAuth"]:
    if config.use_sdk == "api_key" and config.api_key:
        logger.info("Using API key authentication")
        return ApiKeyAuth(config.api_key, use_production=config.use_production)
    else:
        return SqlLiteAuth(config)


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
    def __init__(self, *args, use_production: bool, api_version: str, **kwargs):
        super().__init__(*args, **kwargs)
        self.use_production = use_production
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
) -> DbOAuthSession:
    settings = OAuthApiSettings(base_url, config)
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
        use_production=config.use_production,
    )
    if access_token:
        auth.token.set_token(access_token)
    return auth


def init_api_key_sdk(api_key: LookerApiKey, use_production: bool, api_version: str = "4.0") -> Looker40SDK:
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
            api_version=api_version, # Pass to init twice? No, check signature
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
) -> Looker40SDK:
    """Default dependency configuration"""
    settings = OAuthApiSettings(base_url, config)
    settings.is_configured()
    transport = MonkeyPatchTransport.configure(settings)

    auth = get_auth_session(
        config,
        base_url,
        new_token_callback,
        access_token=access_token,
    )
    return Looker40SDK(
        auth=auth,
        deserialize=serialize.deserialize40,  # type: ignore
        serialize=serialize.serialize40,  # type: ignore
        transport=transport,
        api_version=config.looker_api_version,
    )


class SqlLiteAuth:
    def __init__(self, config: LkrAuthConfig, db_path: str = "~/.lkr/auth.db"):
        self.config = config
        self.db_path = os.path.expanduser(db_path)
        # Ensure the directory exists
        db_dir = os.path.dirname(self.db_path)
        os.makedirs(db_dir, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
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

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.conn.close()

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
                    # In a library, we can't easily prompt via CLI unless we inject a prompter.
                    # For now, we'll raise an error or rely on the user handling the exception/flow?
                    # original code used `self._cli_confirm_refresh_token(current_auth, quiet=True)`
                    # We should probably try to refresh automatically if possible, or fail.
                    # If we follow the original logic, it prompts.
                    # But here we want a library.
                    # Let's try to refresh automatically if we can?
                    # Or just try to refresh if we have a refresh token?
                    # The original check `valid_refresh_token` checks if it's expired.
                    # If it's expired, we can't refresh. We need to re-login.
                    raise RuntimeError(f"Refresh token for {current_auth.instance_name} is expired. Please re-login.")
                else:
                    raise RuntimeError(f"Refresh token for {current_auth.instance_name} is expired.")

            def refresh_current_token(token: Union[AccessToken, AuthToken]):
                current_auth.set_token(self.conn, new_token=token, commit=True)

            return init_oauth_sdk(
                self.config,
                current_auth.base_url,
                new_token_callback=refresh_current_token,
                access_token=current_auth.to_access_token(),
            )

        else:
            raise RuntimeError("No current instance found, please login")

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
                row["current_instance"],
                row["use_production"],
            )
            for row in rows
        ]


class ApiKeyAuth:
    def __init__(self, api_key: LookerApiKey, use_production: bool, api_version: str = "4.0"):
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
