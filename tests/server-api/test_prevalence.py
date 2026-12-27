# tests/server-api/test_prevalence.py
"""Fleet prevalence for the agents (app/services/prevalence.py) reads the
worker's own baseline keys."""
from unittest.mock import AsyncMock, MagicMock

from app.services import prevalence

A, B = "a" * 64, "b" * 64


def test_key_is_the_workers():
    from worker.behavior import _k
    assert prevalence.fleet_key("default", A) == _k("shafleet", "default", A)


async def test_counts_per_hash_and_drops_bad_input():
    pipe = MagicMock()
    pipe.execute = AsyncMock(return_value=[3, 0])
    redis = MagicMock()
    redis.pipeline.return_value = pipe
    got = await prevalence.fleet_hosts(redis, "g1", [A.upper(), "nothex", B, A, ""])
    assert got == {A: 3, B: 0}
    keys = [c.args[0] for c in pipe.scard.call_args_list]
    assert keys == [f"siem:bhv:shafleet:g1:{A}", f"siem:bhv:shafleet:g1:{B}"]


async def test_nothing_to_ask():
    redis = MagicMock()
    assert await prevalence.fleet_hosts(redis, "g", ["x"]) == {}
    redis.pipeline.assert_not_called()
