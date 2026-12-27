"""Central Intel schema steps that run at API startup. Kept apart from app.main so tests can
run them without importing the whole application (and its Prometheus metrics)."""
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine


async def migrate_content_source_columns(engine: AsyncEngine) -> None:
    """Central Intel provenance on decoders and yara_rules. Existing rows keep source NULL;
    decoders.name stays globally unique."""
    async with engine.begin() as conn:
        for table in ("decoders", "yara_rules"):
            await conn.execute(text(f"""
                ALTER TABLE {table}
                ADD COLUMN IF NOT EXISTS source TEXT,
                ADD COLUMN IF NOT EXISTS external_id TEXT,
                ADD COLUMN IF NOT EXISTS upstream_hash TEXT
            """))
            await conn.execute(text(f"""
                CREATE UNIQUE INDEX IF NOT EXISTS ux_{table}_cip_external_id
                ON {table}(source, external_id) WHERE source = 'cip'
            """))
