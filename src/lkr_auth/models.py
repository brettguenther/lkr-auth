import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Literal, Union

from looker_sdk.rtl.auth_token import AccessToken, AuthToken
from pydantic import BaseModel, Field, computed_field


class LkrAuthConfig(BaseModel):
    oauth_client_id: str = "lkr-cli"
    oauth_redirect_uri: str = "http://localhost:8000/callback"
    looker_api_version: str = "4.0"
    db_path: str = "~/.lkr/auth.db"

    # Optional API key fallback
    api_key: Union["LookerApiKey", None] = None
    force_oauth: bool = False
    use_production: bool = True

    @property
    def use_sdk(self) -> Literal["oauth", "api_key"]:
        if self.force_oauth:
            return "oauth"
        return "api_key" if self.api_key else "oauth"


class LookerApiKey(BaseModel):
    client_id: str = Field(..., min_length=1)
    client_secret: str = Field(..., min_length=1)
    base_url: str = Field(..., min_length=1)

    @classmethod
    def from_env(cls) -> Union["LookerApiKey", None]:
        try:
            return cls(
                client_id=os.environ.get("LOOKERSDK_CLIENT_ID"),  # type: ignore
                client_secret=os.environ.get("LOOKERSDK_CLIENT_SECRET"),  # type: ignore
                base_url=os.environ.get("LOOKERSDK_BASE_URL"),  # type: ignore
            )
        except Exception:
            return None


class CurrentAuth(BaseModel):
    instance_name: str
    access_token: str
    refresh_token: str
    refresh_expires_at: str = Field(
        default_factory=lambda: (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).isoformat()
    )
    token_type: str
    expires_in: int
    base_url: str
    from_db: bool = False
    use_production: bool = False

    @property
    def valid_refresh_token(self) -> bool:
        if not self.refresh_expires_at:
            return False
        return datetime.fromisoformat(self.refresh_expires_at).replace(
            tzinfo=timezone.utc
        ) > (datetime.now(timezone.utc) + timedelta(hours=24))

    @computed_field
    @property
    def expires_at(self) -> str:
        return (
            datetime.now(timezone.utc) + timedelta(seconds=self.expires_in)
        ).isoformat()

    def __add__(self, other: Union[AccessToken, AuthToken]) -> "CurrentAuth":
        self.access_token = other.access_token or ""
        self.refresh_token = other.refresh_token or ""
        self.token_type = other.token_type or ""
        self.expires_in = other.expires_in or 0
        self.refresh_expires_at = (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).isoformat()
        return self

    @classmethod
    def from_access_token(
        cls,
        *,
        access_token: Union[AccessToken, AuthToken],
        instance_name: str,
        base_url: str,
        use_production: bool,
    ) -> "CurrentAuth":
        return cls(
            instance_name=instance_name,
            access_token=access_token.access_token or "",
            refresh_token=access_token.refresh_token or "",
            token_type=access_token.token_type or "",
            expires_in=access_token.expires_in or 0,
            base_url=base_url,
            from_db=False,
            use_production=use_production,
        )

    @classmethod
    def from_db_row(cls, row: sqlite3.Row) -> "CurrentAuth":
        expires_at_dt = datetime.fromisoformat(row["expires_at"])
        if expires_at_dt.tzinfo is None:
            expires_at_dt = expires_at_dt.replace(tzinfo=timezone.utc)
        now_utc = datetime.now(timezone.utc)
        expires_in = int((expires_at_dt - now_utc).total_seconds())
        return cls(
            instance_name=row["instance_name"],
            access_token=row["access_token"],
            refresh_token=row["refresh_token"],
            token_type=row["token_type"],
            expires_in=max(1, expires_in),
            refresh_expires_at=row["refresh_expires_at"],
            base_url=row["base_url"],
            from_db=True,
            use_production=bool(row["use_production"]),
        )

    def to_access_token(self) -> AccessToken:
        return AccessToken(
            access_token=self.access_token,
            refresh_token=self.refresh_token,
            token_type=self.token_type,
            expires_in=self.expires_in,
        )

    def update_refresh_expires_at(
        self, connection: sqlite3.Connection, commit: bool = True
    ):
        connection.execute(
            "UPDATE auth SET refresh_expires_at = ? WHERE instance_name = ?",
            (self.refresh_expires_at, self.instance_name),
        )
        if commit:
            connection.commit()

    def set_token(
        self,
        connection: sqlite3.Connection,
        *,
        new_token: Union[AccessToken, AuthToken] | None = None,
        commit: bool = True,
    ):
        if new_token:
            self.access_token = new_token.access_token or self.access_token
            self.token_type = new_token.token_type or self.token_type
            self.expires_in = new_token.expires_in or 0
            if new_token.refresh_token:
                self.refresh_token = new_token.refresh_token

        expires_at = (
            datetime.now(timezone.utc) + timedelta(seconds=self.expires_in)
        ).isoformat()
        refresh_expires_at = (
            datetime.fromisoformat(expires_at) + timedelta(days=30)
        ).isoformat()

        if self.from_db and new_token:
            if new_token.refresh_token:
                self.refresh_expires_at = refresh_expires_at
                connection.execute(
                    """
                    UPDATE auth
                    SET access_token = ?, token_type = ?, expires_at = ?, refresh_token = ?, refresh_expires_at = ?
                    WHERE instance_name = ?
                    """,
                    (
                        self.access_token,
                        self.token_type,
                        expires_at,
                        self.refresh_token,
                        self.refresh_expires_at,
                        self.instance_name,
                    ),
                )
            else:
                connection.execute(
                    "UPDATE auth SET access_token = ?, token_type = ?, expires_at = ? WHERE instance_name = ?",
                    (
                        self.access_token,
                        self.token_type,
                        expires_at,
                        self.instance_name,
                    ),
                )
        else:
            self.refresh_expires_at = refresh_expires_at
            connection.execute(
                """
                INSERT INTO auth (
                    instance_name, access_token, refresh_token, refresh_expires_at,
                    token_type, expires_at, current_instance, base_url, use_production
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(instance_name) DO UPDATE SET
                    access_token = excluded.access_token,
                    refresh_token = excluded.refresh_token,
                    refresh_expires_at = excluded.refresh_expires_at,
                    token_type = excluded.token_type,
                    expires_at = excluded.expires_at,
                    current_instance = excluded.current_instance,
                    base_url = excluded.base_url,
                    use_production = excluded.use_production
                """,
                (
                    self.instance_name,
                    self.access_token,
                    self.refresh_token,
                    self.refresh_expires_at,
                    self.token_type,
                    expires_at,
                    1,
                    self.base_url,
                    self.use_production,
                ),
            )
            self.from_db = True

        if commit:
            connection.commit()


LkrAuthConfig.model_rebuild()
