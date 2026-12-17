from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://cve_intel:cve_intel@localhost:5432/cve_intel"
    redis_url: str = "redis://localhost:6379/0"
    verify_ssl: bool = True
    http_timeout_seconds: float = Field(default=20.0, gt=0)
    http_max_retries: int = Field(default=3, ge=0)
    http_retry_backoff_seconds: float = Field(default=0.5, ge=0)
    cache_ttl_seconds: int = Field(default=3600, gt=0)
    nvd_request_interval_seconds: float = Field(default=6.0, ge=0)
    cvefeed_request_interval_seconds: float = Field(default=4.1, ge=0)
    nvd_api_key: str | None = None
    github_token: str | None = None
    risk_policy_path: str = "risk-policy.yaml"
    enable_scheduler: bool = False
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    greynoise_api_key: str | None = None
    shodan_api_key: str | None = None
    malwarebazaar_api_key: str | None = None
    threatfox_api_key: str | None = None
    urlscan_api_key: str | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_sender: str | None = None
    alert_email_recipient: str | None = None
    slack_webhook_url: str | None = None
    teams_webhook_url: str | None = None
    mattermost_webhook_url: str | None = None
    generic_webhook_url: str | None = None
    generic_webhook_secret: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()

