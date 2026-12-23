# worker/worker/config.py
import os

DATABASE_URL: str = os.environ.get("DATABASE_URL", "postgresql+asyncpg://soc:soc@postgres:5432/soc_platform")
REDIS_URL: str = os.environ.get("REDIS_URL", "redis://redis:6379/0")
REDIS_STREAM_KEY: str = os.environ.get("REDIS_STREAM_KEY", "siem:logs")
REDIS_CONSUMER_GROUP: str = os.environ.get("REDIS_CONSUMER_GROUP", "siem-workers")
DECODERS_DIR: str = os.environ.get("DECODERS_DIR", "/app/decoders")
RULES_DIR: str = os.environ.get("RULES_DIR", "/app/rules")
# Files agents detected as malware (read-only here; server-api writes them). Central Intel
# sample upload reads from it.
MALWARE_SAMPLES_DIR: str = os.environ.get("MALWARE_SAMPLES_DIR", "/samples")
LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "info")
RELOAD_INTERVAL: int = int(os.environ.get("RELOAD_INTERVAL", "60"))
# Stream entries read per round, and how many source groups of them are processed
# at once (entries from one source IP/host stay in order). CONSUME_CONCURRENCY is
# the starting point; adaptive.py moves it between MIN and MAX with the stream lag
# and this container's CPU/memory. MAX is bounded by the DB pool (25).
CONSUME_BATCH: int = int(os.environ.get("CONSUME_BATCH", "100"))
CONSUME_CONCURRENCY: int = int(os.environ.get("CONSUME_CONCURRENCY", "8"))
CONSUME_CONCURRENCY_MIN: int = int(os.environ.get("CONSUME_CONCURRENCY_MIN", "4"))
CONSUME_CONCURRENCY_MAX: int = int(os.environ.get("CONSUME_CONCURRENCY_MAX", "16"))
ADAPT_INTERVAL: int = int(os.environ.get("ADAPT_INTERVAL", "10"))
LAG_HIGH: int = int(os.environ.get("LAG_HIGH", "2000"))  # entries waiting: climb
LAG_LOW: int = int(os.environ.get("LAG_LOW", "200"))     # caught up: ease back
WEBHOOK_RETRY_INTERVAL: int = int(os.environ.get("WEBHOOK_RETRY_INTERVAL", "30"))
MAX_WEBHOOK_ATTEMPTS: int = int(os.environ.get("MAX_WEBHOOK_ATTEMPTS", "5"))
NINEROUTER_BASE_URL: str = os.environ.get("NINEROUTER_BASE_URL", "http://9router:20128/v1")
# 9router always requires a real generated key for /v1/chat/completions (REQUIRE_API_KEY
# only affects other things, not this check) — there's no valid fixed/placeholder value.
# The key is generated once per environment via POST /api/keys against the 9router
# dashboard API (see docs/PROJECT_OVERVIEW.md) and stored in platform_settings, which
# always takes priority over this env var fallback.
NINEROUTER_API_KEY: str = os.environ.get("NINEROUTER_API_KEY", "")
NINEROUTER_MODEL: str = os.environ.get("NINEROUTER_MODEL", "combo")
# Provider/combo name for 9router's /v1/search — defaults to "searxng" (works
# out of the box, no dashboard setup needed). Switch to a "search-combo"
# configured in the 9router dashboard for multi-provider auto-fallback.
NINEROUTER_SEARCH_PROVIDER: str = os.environ.get("NINEROUTER_SEARCH_PROVIDER", "searxng")
SEARXNG_URL: str = os.environ.get("SEARXNG_URL", "http://searxng:8080")
AI_ANALYSIS_QUEUE: str = os.environ.get("AI_ANALYSIS_QUEUE", "siem:ai-analysis")
ELASTICSEARCH_URL: str = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200")
ELASTICSEARCH_HOSTS: str = os.environ.get("ELASTICSEARCH_HOSTS", "")
# scale: the private CA and the client credentials (unset on single: no change)
ELASTICSEARCH_CA_CERTS: str = os.environ.get("ELASTICSEARCH_CA_CERTS", "")
ELASTICSEARCH_USERNAME: str = os.environ.get("ELASTICSEARCH_USERNAME", "")
ELASTICSEARCH_PASSWORD: str = os.environ.get("ELASTICSEARCH_PASSWORD", "")
DATABASE_HOSTS: str = os.environ.get("DATABASE_HOSTS", "")
REDIS_SENTINELS: str = os.environ.get("REDIS_SENTINELS", "")
REDIS_SENTINEL_MASTER: str = os.environ.get("REDIS_SENTINEL_MASTER", "mymaster")
# Elasticsearch snapshot repository: "fs" (path.repo) or "s3". The S3 access keys
# are never configured here; Elasticsearch reads them from its keystore.
ES_SNAPSHOT_REPO: str = os.environ.get("ES_SNAPSHOT_REPO", "fs")
ES_SNAPSHOT_BUCKET: str = os.environ.get("ES_SNAPSHOT_BUCKET", "")
ES_SNAPSHOT_BASE_PATH: str = os.environ.get("ES_SNAPSHOT_BASE_PATH", "adsiem")

# Dead-letter queue for log lines that failed processing (consumer.py).
# Retries wait for Elasticsearch to be reachable, so an outage doesn't burn
# attempts; a line that still fails after DLQ_MAX_ATTEMPTS is a poison message.
DLQ_MAXLEN: int = int(os.environ.get("DLQ_MAXLEN", "200000"))
DLQ_MAX_ATTEMPTS: int = int(os.environ.get("DLQ_MAX_ATTEMPTS", "10"))
DLQ_RETRY_INTERVAL: int = int(os.environ.get("DLQ_RETRY_INTERVAL", "60"))
DLQ_RETRY_BATCH: int = int(os.environ.get("DLQ_RETRY_BATCH", "500"))
# /health reports "degraded" above these
HEALTH_DLQ_WARN: int = int(os.environ.get("HEALTH_DLQ_WARN", "1000"))
HEALTH_PENDING_WARN: int = int(os.environ.get("HEALTH_PENDING_WARN", "50000"))

# Agentless syslog receiver (python -m worker.syslog_receiver)
SYSLOG_UDP_PORT: int = int(os.environ.get("SYSLOG_UDP_PORT", "5514"))
SYSLOG_TCP_PORT: int = int(os.environ.get("SYSLOG_TCP_PORT", "5514"))
SYSLOG_BIND: str = os.environ.get("SYSLOG_BIND", "0.0.0.0")
SYSLOG_QUEUE_SIZE: int = int(os.environ.get("SYSLOG_QUEUE_SIZE", "50000"))
SYSLOG_METRICS_PORT: int = int(os.environ.get("SYSLOG_METRICS_PORT", "8002"))
NETFLOW_PORT: int = int(os.environ.get("NETFLOW_PORT", "2055"))
IPFIX_PORT: int = int(os.environ.get("IPFIX_PORT", "4739"))
NETFLOW_BIND: str = os.environ.get("NETFLOW_BIND", "0.0.0.0")
NETFLOW_METRICS_PORT: int = int(os.environ.get("NETFLOW_METRICS_PORT", "8003"))
REDIS_STREAM_MAXLEN: int = int(os.environ.get("REDIS_STREAM_MAXLEN", "2000000"))
# Evidence references are sent only while fewer unread log stream entries than
# this are queued; the rest wait in the database (evidence_inbox). Detection
# latency is roughly backlog / worker throughput, so keep this small (2000 is
# about 1-2 minutes at 20-40 entries/s; 20000 meant ~14 minutes).
DISPATCH_MAX_BACKLOG: int = int(os.environ.get("EVIDENCE_DISPATCH_MAX_BACKLOG", "2000"))
# The same per-group inbox budget server-api enforces (429 evidence_group_capacity);
# 0 (default) = no cap. With a cap, evidence_inbox releases completed payloads
# early as usage nears it.
EVIDENCE_GROUP_BUDGET_BYTES: int = int(os.environ.get("EVIDENCE_GROUP_BUDGET_BYTES", "0"))
# Completed evidence payloads are dropped from Postgres after this many hours.
EVIDENCE_PAYLOAD_RETENTION_HOURS: int = max(1, int(os.environ.get("EVIDENCE_PAYLOAD_RETENTION_HOURS", "24")))
ARCHIVE_DIR: str = os.environ.get("ARCHIVE_DIR", "/archive")

# Where the hash-chained archive lives: "local" (ARCHIVE_DIR) or "s3"
ARCHIVE_BACKEND: str = os.environ.get("ARCHIVE_BACKEND", "local")
ARCHIVE_S3_ENDPOINT: str = os.environ.get("ARCHIVE_S3_ENDPOINT", "")
ARCHIVE_S3_BUCKET: str = os.environ.get("ARCHIVE_S3_BUCKET", "")
ARCHIVE_S3_PREFIX: str = os.environ.get("ARCHIVE_S3_PREFIX", "")
ARCHIVE_S3_REGION: str = os.environ.get("ARCHIVE_S3_REGION", "us-east-1")
ARCHIVE_S3_ACCESS_KEY: str = os.environ.get("ARCHIVE_S3_ACCESS_KEY", "")
ARCHIVE_S3_SECRET_KEY: str = os.environ.get("ARCHIVE_S3_SECRET_KEY", "")
ARCHIVE_S3_CA_BUNDLE: str = os.environ.get("ARCHIVE_S3_CA_BUNDLE", "")
ARCHIVE_SPOOL_DIR: str = os.environ.get("ARCHIVE_SPOOL_DIR", "")  # "" = the system temp dir
ARCHIVE_S3_OBJECT_LOCK_DAYS: int = int(os.environ.get("ARCHIVE_S3_OBJECT_LOCK_DAYS", "0"))
# Key prefix for pg_dump uploads (worker.backup_upload), in the ARCHIVE_S3_BUCKET
BACKUP_S3_PREFIX: str = os.environ.get("BACKUP_S3_PREFIX", "backups/postgres")
