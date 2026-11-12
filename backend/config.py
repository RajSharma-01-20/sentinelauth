"""Typed, validated settings. Everything comes from the environment; nothing
secret has a default, so a misconfigured deployment fails at boot, not at 3am."""
from functools import lru_cache

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    database_url: str
    redis_url: str
    jwt_secret: SecretStr

    jwt_issuer: str = "sentinelauth"
    jwt_audience: str = "sentinelauth-api"
    # Short-lived access tokens bound the damage of a leak and keep the Redis
    # blocklist small: every revocation entry expires with its token.
    access_token_ttl_seconds: int = 900

    login_rate_limit: int = 10          # attempts per account per window
    login_rate_window_seconds: int = 300

    seed_demo_data: bool = False
    demo_password: SecretStr = SecretStr("")
    enable_docs: bool = False           # OpenAPI UI off unless explicitly enabled

    @field_validator("jwt_secret")
    @classmethod
    def _strong_secret(cls, v: SecretStr) -> SecretStr:
        # HS256 is only as strong as its key; refuse short secrets outright.
        if len(v.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
