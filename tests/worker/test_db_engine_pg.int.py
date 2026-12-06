"""CI only: a refused first host falls through to the real one."""
import os

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url

from worker.db_engine import build_engine

URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")


@pytest.mark.asyncio
async def test_refused_first_host_falls_through():
    u = make_url(URL)
    hosts = f"127.0.0.1:1,{u.host}:{u.port or 5432}"
    eng = build_engine(URL, hosts)
    try:
        async with eng.connect() as conn:
            assert (await conn.execute(text("SELECT 1"))).scalar() == 1
    finally:
        await eng.dispose()
