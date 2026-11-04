"""Application settings, loaded from environment variables or the repository .env file."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
_INSECURE_SECRETS = {"", "change-me", "changeme", "replace-with-a-long-random-string"}
_DEV_SECRET = "dev-only-secret-not-for-production-use-0123456789"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"), env_file_encoding="utf-8", extra="ignore"
    )

    environment: str = "development"  # development | test | production
    secret_key: str = _DEV_SECRET
    encryption_key: str = ""  # optional Fernet key; derived from SECRET_KEY when empty

    database_url: str = f"sqlite:///{(BACKEND_DIR / 'data' / 'sentinelcore.db').as_posix()}"
    data_dir: Path = BACKEND_DIR / "data"
    frontend_dist: Path = REPO_ROOT / "frontend" / "dist"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    session_cookie_name: str = "sc_session"
    session_idle_minutes: int = 120
    session_absolute_hours: int = 24
    cookie_secure: bool = False
    trust_proxy_headers: bool = False

    registration_enabled: bool = True
    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    expose_reset_token: bool = False  # development convenience, refused in production
    password_reset_minutes: int = 30

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""

    rate_limit_enabled: bool = True

    max_upload_mb: int = 25
    max_events_per_upload: int = 2000
    max_records_per_upload: int = 500_000

    # AI: "auto" picks the first provider that has a key, "none" forces demonstration mode.
    ai_provider: str = "auto"
    ai_timeout_seconds: int = 120
    ai_max_output_tokens: int = 16000
    ai_history_messages: int = 12
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-opus-5-5"
    openai_api_key: str = ""
    openai_model: str = "gpt-5"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"

    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    intel_timeout_seconds: int = 15
    intel_cache_minutes: int = 60

    seed_demo_account: bool = True
    demo_user_email: str = "demo@sentinelcore.example"
    demo_user_password: str = ""  # empty: the account can only be entered through demo login
    demo_login_enabled: bool | None = None  # default: on, except in production

    @field_validator("environment")
    @classmethod
    def _environment_known(cls, value: str) -> str:
        value = value.lower().strip()
        if value not in {"development", "test", "production"}:
            raise ValueError("ENVIRONMENT must be development, test or production")
        return value

    @model_validator(mode="after")
    def _production_guards(self) -> "Settings":
        if self.environment == "production":
            if self.secret_key in _INSECURE_SECRETS or self.secret_key == _DEV_SECRET or len(self.secret_key) < 32:
                raise ValueError("SECRET_KEY must be a random value of at least 32 characters in production")
            if self.expose_reset_token:
                raise ValueError("EXPOSE_RESET_TOKEN cannot be enabled in production")
            self.cookie_secure = True
        return self

    @property
    def demo_login_allowed(self) -> bool:
        if self.demo_login_enabled is None:
            return self.environment != "production"
        return self.demo_login_enabled

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()
