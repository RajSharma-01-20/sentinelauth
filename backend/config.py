"""Typed, validated settings. Everything comes from the environment; nothing
secret has a default, so a misconfigured deployment fails at boot, not at 3am."""
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator, model_validator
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
    app_env: str = "development"
    # Short-lived access tokens bound the damage of a leak and keep the Redis
    # blocklist small: every revocation entry expires with its token.
    access_token_ttl_seconds: int = 900

    login_rate_limit: int = 10          # attempts per account per window
    login_rate_window_seconds: int = 300

    seed_demo_data: bool = False
    demo_password: SecretStr = SecretStr("")
    enable_docs: bool = False           # OpenAPI UI off unless explicitly enabled
    audit_retention_days: int = 30

    console_client_id: str = "sentinelauth-console"
    console_redirect_uri: str = "http://localhost:8080/callback"
    public_host: str | None = None

    @field_validator("app_env")
    @classmethod
    def _known_environment(cls, value: str) -> str:
        normalized = value.lower()
        if normalized not in {"development", "demo", "production", "prod"}:
            raise ValueError("APP_ENV must be development, demo, or production")
        return normalized

    @model_validator(mode="after")
    def _safe_deployment_defaults(self):
        environment = self.app_env.lower()
        if environment in {"prod", "production"} and self.seed_demo_data:
            raise ValueError("SEED_DEMO_DATA must be false in production")
        if environment == "demo" and self.seed_demo_data and len(self.demo_password.get_secret_value()) < 16:
            raise ValueError("DEMO_PASSWORD must be at least 16 characters for a seeded public demo")
        if self.audit_retention_days < 1:
            raise ValueError("AUDIT_RETENTION_DAYS must be at least 1")
        if environment in {"demo", "prod", "production"}:
            issuer = urlsplit(self.jwt_issuer)
            callback = urlsplit(self.console_redirect_uri)
            if issuer.scheme != "https" or not issuer.netloc or issuer.path or issuer.query or issuer.fragment:
                raise ValueError("JWT_ISSUER must be an HTTPS origin in demo/production")
            if (callback.scheme != "https" or callback.netloc != issuer.netloc
                    or callback.path != "/callback" or callback.query or callback.fragment
                    or callback.username or callback.password):
                raise ValueError("CONSOLE_REDIRECT_URI must be the same-origin HTTPS /callback URL")
            if not self.public_host or issuer.netloc.lower() != self.public_host.lower():
                raise ValueError("PUBLIC_HOST must exactly match the HTTPS issuer host")
            if self.enable_docs:
                raise ValueError("ENABLE_DOCS must be false in demo/production")
            db_password = urlsplit(self.database_url).password or ""
            redis_password = urlsplit(self.redis_url).password or ""
            for secret in (db_password, redis_password):
                if len(secret) < 32 or secret.lower() in {"change-me-url-safe", "password", "changeme"}:
                    raise ValueError("Demo/production database and Redis passwords must be strong, generated secrets")
        return self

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
