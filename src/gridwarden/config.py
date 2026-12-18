"""Runtime configuration, loaded from environment variables prefixed with ``GW_``.

Example: ``GW_STORAGE_BACKEND=s3 GW_S3_ENDPOINT_URL=http://minio:9000``.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GW_", env_file=".env", extra="ignore")

    # --- general ---------------------------------------------------------------------------
    data_dir: Path = Path("data")  # SQLite database, local storage, models live here
    model_dir: Path | None = None  # defaults to <data_dir>/models
    log_level: str = "INFO"

    # --- storage ---------------------------------------------------------------------------
    storage_backend: Literal["local", "s3"] = "local"
    local_storage_root: Path | None = None  # defaults to <data_dir>/objects
    s3_endpoint_url: str | None = None  # e.g. http://localhost:9000 for MinIO; None = AWS
    s3_region: str = "us-east-1"
    s3_access_key: SecretStr | None = None
    s3_secret_key: SecretStr | None = None
    s3_bucket_prefix: str = ""  # prepended to every bucket name on the backend

    # --- encryption at rest ----------------------------------------------------------------
    # Base64 url-safe encoded 32-byte key. Generate with `gridwarden keygen`.
    # When unset, a key is generated on first start and stored in <data_dir>/master.key.
    master_key: SecretStr | None = None

    # --- gateway / auth --------------------------------------------------------------------
    host: str = "0.0.0.0"  # noqa: S104 - container default; override in production
    port: int = 8080
    admin_token: SecretStr | None = None  # required for /admin/* and the dashboard
    trust_proxy_headers: bool = False  # honour X-Forwarded-For / X-Geo-Country
    max_object_size: int = 100 * 1024 * 1024  # bytes
    # Upper bound for request bodies buffered by all concurrent uploads together. Uploads
    # are buffered in memory (detection needs the whole payload before it is stored); peak
    # memory is roughly 3x this value. Uploads beyond the budget get 503 + Retry-After.
    max_buffered_upload_bytes: int = 512 * 1024 * 1024
    # Maximum time a client may take to send an upload body (seconds); 0 disables.
    upload_timeout_seconds: float = 300.0

    # --- detection -------------------------------------------------------------------------
    window_seconds: int = 300  # sliding window for behavioural features
    alert_threshold: float = 50.0  # risk score (0..100) at or above which we alert
    block_threshold: float = 80.0  # risk score at or above which we block
    auto_train: bool = True  # train models on synthetic data on first start if missing
    training_seed: int = 7
    training_hours: float = 24.0  # simulated hours of traffic used for bootstrap training
    training_users: int = 40

    # --- response --------------------------------------------------------------------------
    ban_ttl_seconds: int = 3600  # temporary ban duration; 0 = permanent
    revoke_keys_on_block: bool = True  # revoke an API key on high-confidence compromise
    lock_bucket_on_destructive_attack: bool = True  # read-only lockdown on ransomware/mass delete
    webhook_url: str | None = None  # POST alert JSON here (Slack/Teams/SIEM bridge)

    allowed_origins: list[str] = Field(default_factory=list)  # CORS for the dashboard

    @property
    def resolved_model_dir(self) -> Path:
        return self.model_dir or (self.data_dir / "models")

    @property
    def resolved_local_storage_root(self) -> Path:
        return self.local_storage_root or (self.data_dir / "objects")

    @property
    def database_path(self) -> Path:
        return self.data_dir / "gridwarden.db"

    @property
    def legacy_database_path(self) -> Path:
        """Database file name used by v0.1.0; renamed to :attr:`database_path` on startup."""
        return self.data_dir / "jyuneslymer.db"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
