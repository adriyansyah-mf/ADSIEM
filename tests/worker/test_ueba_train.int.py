# tests/worker/test_ueba_train.int.py
"""UEBA snapshot loading against a real Postgres (worker/worker/ueba/trainer.py):
streamed in batches, only the columns training needs, idle hours dropped.

Needs TEST_DATABASE_URL naming a disposable PostgreSQL; the test gets its own
schema, dropped afterwards."""
import asyncio
import os
import sys
import tracemalloc
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402
from sqlalchemy import insert, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="needs disposable PostgreSQL TEST_DATABASE_URL")

N_IPS, HOURS = 400, 168  # 67,200 ip snapshots: a week of 400 addresses


async def _scenario():
    from worker.models import Base, UebaFeatureSnapshot
    from worker.ueba import trainer
    from worker.ueba.features import IP_FEATURE_KEYS

    schema = "ueba_train_test_" + uuid.uuid4().hex
    admin = create_async_engine(DB_URL)
    async with admin.begin() as c:
        await c.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(DB_URL, execution_options={"schema_translate_map": {None: schema}})
    sessions = trainer.AsyncSessionLocal
    try:
        async with engine.begin() as c:
            await c.run_sync(lambda conn: Base.metadata.create_all(conn, tables=[UebaFeatureSnapshot.__table__]))
        now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        rows = []
        for h in range(HOURS):
            hour = now - timedelta(hours=h)
            for i in range(N_IPS):
                rows.append({"id": uuid.uuid4(), "entity_type": "ip", "entity_value": f"10.0.{i // 250}.{i % 250}",
                             "group_id": "blue" if i % 2 else "red", "snapshot_hour": hour, "risk_score": 0.0,
                             "features": {"total_events": float((i + h) % 7), "failed_count": 1.0,
                                          "hour_of_day": float(hour.hour), "unique_users": 1.0}})
        # out of scope: too old, and another entity type
        rows.append({**rows[0], "id": uuid.uuid4(), "snapshot_hour": now - timedelta(days=9)})
        rows.append({**rows[1], "id": uuid.uuid4(), "entity_type": "user"})
        async with engine.begin() as c:
            for k in range(0, len(rows), 5000):
                await c.execute(insert(UebaFeatureSnapshot.__table__), rows[k:k + 5000])

        trainer.AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)
        tracemalloc.start()
        snaps = await trainer.load_snapshots("ip", IP_FEATURE_KEYS, now - timedelta(days=7, hours=1))
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        active = sum(1 for h in range(HOURS) for i in range(N_IPS) if (i + h) % 7)
        assert len(snaps.values) == len(snaps.groups) == snaps.X.shape[0] == active
        assert snaps.X.shape[1] == len(IP_FEATURE_KEYS)
        assert set(snaps.groups) == {"blue", "red"}
        assert snaps.X[:, IP_FEATURE_KEYS.index("failed_count")].min() == 1.0
        # streamed: the peak stays far below the ORM load's (dicts and objects for every row)
        assert peak < 60 * 1024 * 1024, f"peak {peak / 2**20:.1f} MiB"
        return len(rows), peak
    finally:
        trainer.AsyncSessionLocal = sessions
        await engine.dispose()
        async with admin.begin() as c:
            await c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


def test_load_snapshots_streams_only_what_training_needs():
    n, peak = asyncio.new_event_loop().run_until_complete(_scenario())
    print(f"{n} rows, peak {peak / 2**20:.1f} MiB")
