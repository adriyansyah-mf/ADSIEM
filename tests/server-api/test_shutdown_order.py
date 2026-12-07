"""Shutdown: the Redis listener's cleanup (pubsub close) must finish before the client closes."""
import asyncio
import inspect

import app.main as main


def test_listener_is_awaited_before_close_redis():
    src = inspect.getsource(main.lifespan)
    assert "await _stop_task(_listener_task)" in src
    assert src.index("await _stop_task(_listener_task)") < src.index("await close_redis()")


def test_stop_task_waits_for_the_finally_block():
    events = []

    async def run():
        async def worker():
            try:
                await asyncio.sleep(60)
            finally:
                await asyncio.sleep(0)
                events.append("cleanup")

        t = asyncio.create_task(worker())
        await asyncio.sleep(0)
        await main._stop_task(t)
        events.append("after")

    asyncio.run(run())
    assert events == ["cleanup", "after"]
