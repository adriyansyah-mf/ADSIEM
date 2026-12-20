from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    DATABASE_URL: str = "postgresql+asyncpg://soc:soc@postgres:5432/soc_platform"
    REDIS_URL: str = "redis://redis:6379/0"
    JWT_SECRET: str  # required — must be set via JWT_SECRET environment variable
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7     # "Keep me signed in": a persistent cookie
    REFRESH_SESSION_HOURS: int = 12        # otherwise: a browser-session cookie, at most this long
    AGENT_ENROLLMENT_TOKEN: str = ""
    CORS_ORIGINS: str = ""  # comma-separated allow-list; empty = same-origin only
    ALLOW_PRIVATE_WEBHOOK_TARGETS: bool = False
    LOG_LEVEL: str = "info"
    # the worker's log archive, mounted read-only (services/log_archive.py)
    ARCHIVE_DIR: str = "/archive"
    # or the same archive in a bucket: "local" (ARCHIVE_DIR) or "s3"; same names as the worker's
    ARCHIVE_BACKEND: str = "local"
    ARCHIVE_S3_ENDPOINT: str = ""
    ARCHIVE_S3_BUCKET: str = ""
    ARCHIVE_S3_PREFIX: str = ""
    ARCHIVE_S3_REGION: str = "us-east-1"
    ARCHIVE_S3_ACCESS_KEY: str = ""
    ARCHIVE_S3_SECRET_KEY: str = ""
    ARCHIVE_S3_CA_BUNDLE: str = ""
    ARCHIVE_SPOOL_DIR: str = ""
    ARCHIVE_S3_OBJECT_LOCK_DAYS: int = 0
    EVIDENCE_INGEST_ENABLED: bool = False
    # Files agents detected as malware, one per SHA-256 (services/malware_samples.py):
    # the malware_samples volume in Docker, /var/lib/adsiem/malware-samples natively.
    MALWARE_SAMPLES_DIR: str = "/samples"
    # Agent self-update: base64 ed25519 public keys (comma separated). When set,
    # only packages they verify are offered; agents verify with their own keys
    # either way (services/agent_update.py).
    AGENT_UPDATE_PUBLIC_KEYS: str = ""
    # Per-group cap on stored evidence payloads; 0 (default) = no cap, never 429.
    # A cap turned agents away with 429 evidence_group_capacity, they fell behind
    # and dropped events once their own journals filled.
    EVIDENCE_GROUP_BUDGET_BYTES: int = Field(default=0, ge=0)
    # agents' heartbeat interval (agent config server.heartbeat_interval); evidence
    # health older than two of them is shown as stale
    AGENT_HEARTBEAT_INTERVAL_SECONDS: int = Field(default=30, gt=0)
    REDIS_STREAM_KEY: str = "siem:logs"
    # Hard cap on the log stream (approximate). The worker trims what it has
    # processed (worker/stream_maintenance.py); this only bites if the workers
    # are down for long, so Redis can't grow until it is killed.
    REDIS_STREAM_MAXLEN: int = 2_000_000
    # Above this many entries waiting in the stream, agents that can be pushed back
    # (X-Ingest-Backpressure) get 429 on the legacy log paths instead of the line
    # being queued: well before MAXLEN, which would trim unread lines silently.
    INGEST_BACKLOG_LIMIT: int = 1_000_000
    # Agent token rotation: agents that support it get a new token over the
    # heartbeat this often; the old one keeps working for the grace period.
    AGENT_TOKEN_ROTATE_DAYS: int = 30
    AGENT_TOKEN_GRACE_HOURS: int = 72
    # Refresh-token cookie: Secure flag (set true behind HTTPS)
    REFRESH_COOKIE_SECURE: bool = False
    INGEST_RETRY_AFTER_SECONDS: int = 30
    REDIS_CONSUMER_GROUP: str = "siem-workers"
    ELASTICSEARCH_URL: str = "http://elasticsearch:9200"
    ELASTICSEARCH_HOSTS: str = ""
    # scale: the private CA and the client credentials (empty on single: no change)
    ELASTICSEARCH_CA_CERTS: str = ""
    ELASTICSEARCH_USERNAME: str = ""
    ELASTICSEARCH_PASSWORD: SecretStr = SecretStr("")
    DATABASE_HOSTS: str = ""
    REDIS_SENTINELS: str = ""
    REDIS_SENTINEL_MASTER: str = "mymaster"
    NINEROUTER_BASE_URL: str = "http://9router:20128/v1"
    LANGGRAPH_ASSISTANT_MODEL: str = ""
    ASSISTANT_REASONING_EFFORT: str = ""

    @field_validator("JWT_SECRET")
    @classmethod
    def jwt_secret_must_not_be_default(cls, v: str) -> str:
        _insecure = {"change-me", "change-me-very-long-random-secret", ""}
        if not v or v in _insecure or v.startswith("change-me"):
            raise ValueError(
                "JWT_SECRET must be set to a strong random value via environment variable; "
                "generate one with: openssl rand -hex 32"
            )
        if len(v) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        return v

settings = Settings()
