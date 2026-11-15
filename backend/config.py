"""Typed, validated settings. Everything comes from the environment; nothing
secret has a default, so a misconfigured deployment fails at boot, not at 3am."""
from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from keys import KeyStore, load_keystore


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    database_url: str
    redis_url: str

    jwt_private_key_path: str = "keys/jwt_private.pem"
    jwt_previous_public_key_path: str | None = None

    jwt_issuer: str = "http://localhost:8080"
    jwt_audience: str = "sentinelauth-api"
    # Short-lived access tokens bound the damage of a leak and keep the Redis
    # blocklist small: every revocation entry expires with its token.
    access_token_ttl_seconds: int = 900

    login_rate_limit: int = 10          # attempts per account per window
    login_rate_window_seconds: int = 300

    seed_demo_data: bool = False
    demo_password: SecretStr = SecretStr("")
    enable_docs: bool = False           # OpenAPI UI off unless explicitly enabled

    console_client_id: str = "sentinelauth-console"
    console_redirect_uri: str = "http://localhost:8080/callback"

    @field_validator("jwt_private_key_path")
    @classmethod
    def _validate_private_key_path(cls, v: str) -> str:
        p = Path(v)
        if not p.is_file():
            raise ValueError(
                f"JWT_PRIVATE_KEY_PATH '{v}' does not exist or is not a file. "
                "Generate a key using scripts/generate_keys.sh."
            )
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]


@lru_cache
def get_keystore() -> KeyStore:
    settings = get_settings()
    return load_keystore(
        settings.jwt_private_key_path, settings.jwt_previous_public_key_path
    )
