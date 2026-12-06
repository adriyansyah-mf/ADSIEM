"""API-owned inbox schema; caller holds the existing startup advisory lock."""
import structlog
from sqlalchemy import text

from app.core.database import engine
from app.models.models import EvidenceGroupUsage, EvidenceInbox

log = structlog.get_logger()

OPEN_INDEX = "idx_evidence_open"
_OPEN_INDEX_LOCK_KEY = 727501002  # one replica builds it; next to main._STARTUP_LOCK_KEY


async def migrate_evidence() -> None:
    async with engine.begin() as connection:
        for table in (EvidenceInbox.__table__, EvidenceGroupUsage.__table__):
            await connection.run_sync(lambda sync, table=table: table.create(sync, checkfirst=True))


async def ensure_open_index() -> None:
    """Add idx_evidence_open to an inbox created before it existed (create_all only
    indexes new tables). CONCURRENTLY, so ingest keeps writing while it reads a
    table that can hold millions of completed receipts; that takes minutes, so it
    runs in the background after startup instead of holding it up."""
    try:
        async with engine.connect() as conn:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            if not await conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": _OPEN_INDEX_LOCK_KEY}):
                return  # another replica is on it
            try:
                valid = await conn.scalar(text(
                    "SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)"),
                    {"name": OPEN_INDEX})
                if valid:
                    return
                if valid is False:  # an interrupted CONCURRENTLY build leaves an invalid index behind
                    await conn.execute(text(f"DROP INDEX CONCURRENTLY IF EXISTS {OPEN_INDEX}"))
                log.info("evidence_open_index_build_started")
                await conn.execute(text(
                    f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {OPEN_INDEX} "
                    "ON evidence_inbox (agent_id, status, received_at) WHERE status <> 'completed'"))
                log.info("evidence_open_index_built")
            finally:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _OPEN_INDEX_LOCK_KEY})
    except Exception as exc:  # the panel is only slower without it; the next start tries again
        log.warning("evidence_open_index_failed", error=str(exc))
