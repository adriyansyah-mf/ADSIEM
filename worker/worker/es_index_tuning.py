"""Apply the logs index settings an operator chose in Settings > Data & retention.

es_logs_replicas: copies of each shard. A replica needs a second data node, so
on a single-node cluster any replica stays unassigned and the cluster health is
yellow forever; the value applied is capped at (data nodes - 1).
es_logs_refresh_seconds: how often new lines become searchable. Elasticsearch
refreshes every second by default; a longer interval costs less CPU and disk
I/O per line, which is what lets a single node keep up with a high EPS, at the
price of searches and Sigma correlation seeing new lines that much later.

Both are dynamic index settings: no restart and no reindex. An empty setting
leaves the index as it is. Every worker replica runs this; the writes are
idempotent and only sent when the index differs."""
from __future__ import annotations

import asyncio

import httpx
import structlog

from worker import es_client
from worker.settings_cache import get_setting

log = structlog.get_logger()

RUN_INTERVAL = 300
REPLICAS_MAX = 5
REFRESH_MAX = 300


def _number(raw: str | None, high: int) -> int | None:
    """A whole number from 0 to high, or None (empty or broken: leave the index alone)."""
    raw = (raw or "").strip()
    if not raw.isdigit():
        return None
    return min(int(raw), high)


def wanted_settings(replicas: int | None, refresh_seconds: int | None, data_nodes: int) -> dict:
    """The index settings to apply. replicas is capped at data_nodes - 1;
    refresh 0 means Elasticsearch's own default (1 s)."""
    wanted: dict = {}
    if replicas is not None:
        wanted["number_of_replicas"] = str(max(0, min(replicas, data_nodes - 1)))
    if refresh_seconds is not None:
        wanted["refresh_interval"] = f"{refresh_seconds}s" if refresh_seconds > 0 else "1s"
    return wanted


def changes(current: dict, wanted: dict) -> dict:
    """The part of wanted that differs from the index's current settings."""
    current = {**{"refresh_interval": "1s"}, **current}  # unset means the default
    return {k: v for k, v in wanted.items() if str(current.get(k)) != v}


async def tune(client: httpx.AsyncClient, index: str, replicas: int | None, refresh_seconds: int | None) -> dict:
    """Apply the settings to index; returns what changed (empty when nothing did)."""
    if replicas is None and refresh_seconds is None:
        return {}
    health = await client.get("/_cluster/health")
    health.raise_for_status()
    data_nodes = int(health.json().get("number_of_data_nodes") or 1)
    resp = await client.get(f"/{index}/_settings", params={"flat_settings": "true"})
    if resp.status_code == 404:
        return {}  # not created yet: the next round applies
    resp.raise_for_status()
    flat = next(iter(resp.json().values()), {}).get("settings", {})
    current = {k.removeprefix("index."): v for k, v in flat.items()}
    diff = changes(current, wanted_settings(replicas, refresh_seconds, data_nodes))
    if diff:
        put = await client.put(f"/{index}/_settings", json={"index": diff})
        put.raise_for_status()
    return diff


async def es_index_tuning_loop() -> None:
    await asyncio.sleep(30)  # after ensure_index
    while True:
        try:
            replicas = _number(await get_setting("es_logs_replicas", ""), REPLICAS_MAX)
            refresh = _number(await get_setting("es_logs_refresh_seconds", ""), REFRESH_MAX)
            diff = await tune(es_client._get_client(), es_client.LOGS_INDEX, replicas, refresh)
            if diff:
                log.info("es_logs_index_tuned", **diff)
        except Exception as exc:  # noqa: BLE001 — try again next round
            log.warning("es_logs_index_tuning_failed", error=str(exc))
        await asyncio.sleep(RUN_INTERVAL)
