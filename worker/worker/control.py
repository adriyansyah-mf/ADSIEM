"""The worker's heartbeat, and the UI's restart button.

Every replica writes `siem:worker:hb:<hostname>` every few seconds with a short TTL, so the
platform health page lists the replicas that are alive. The API's restart button sets
`siem:control:worker-restart` to Redis' clock; a replica that started before that moment
exits, and Docker (`restart: unless-stopped`) or systemd (`Restart=always`) starts it again. Using Redis' own clock keeps
the comparison correct when host clocks differ. A replica that started after the request
ignores it, so it does not restart in a loop."""
from __future__ import annotations

import asyncio
import json
import os
import signal

import structlog

from worker.instance import replica_name

log = structlog.get_logger()

HEARTBEAT_PREFIX = "siem:worker:hb:"
RESTART_KEY = "siem:control:worker-restart"
INTERVAL = 10
TTL = 45  # a replica missing for ~4 beats is gone


async def _now(redis) -> float:
    seconds, micros = await redis.time()
    return int(seconds) + int(micros) / 1_000_000


async def tick(redis, hostname: str, started_at: float) -> bool:
    """Write the heartbeat; True when a restart was requested after this replica started."""
    now = await _now(redis)
    await redis.set(HEARTBEAT_PREFIX + hostname,
                    json.dumps({"hostname": hostname, "pid": os.getpid(), "started_at": started_at, "seen_at": now}),
                    ex=TTL)
    requested = await redis.get(RESTART_KEY)
    try:
        return requested is not None and float(requested) > started_at
    except ValueError:
        return False


async def control_loop(redis) -> None:
    hostname = replica_name()
    started_at = await _now(redis)
    while True:
        try:
            if await tick(redis, hostname, started_at):
                log.warning("worker_restart_requested", hostname=hostname)
                os.kill(os.getpid(), signal.SIGTERM)
                await asyncio.sleep(30)  # SIGTERM ends the process; never fall through to a new beat
        except Exception as exc:  # noqa: BLE001 — Redis down: the next beat retries
            log.warning("worker_heartbeat_failed", error=str(exc))
        await asyncio.sleep(INTERVAL)
