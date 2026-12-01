"""Elasticsearch side of the log archive: export one day of `logs` into the
chain, count a day, and restore a day back (marked with `restored_at`).

Documents carrying `restored_at` are copies of already archived days: they are
never counted, exported or deleted by normal retention."""
from __future__ import annotations

import asyncio
import json
from contextlib import aclosing
from datetime import date, datetime, timedelta, timezone
from itertools import islice
from pathlib import Path
from typing import AsyncIterator

import httpx

from worker import es_client
from worker.archive import chain
from worker.es_disk_guard import run_task

CHAIN = "logs"
EXPORT_PAGE = 5000
RESTORE_BULK = 2000
PIT_KEEP_ALIVE = "2m"


class ArchiveError(Exception):
    pass


def day_bounds(day: date) -> tuple[datetime, datetime]:
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    return start, start + timedelta(days=1)


def _query(day: date) -> dict:
    lo, hi = day_bounds(day)
    return {"bool": {
        "filter": [{"range": {"created_at": {"gte": lo.isoformat(), "lt": hi.isoformat()}}}],
        "must_not": [{"exists": {"field": "restored_at"}}],
    }}


async def day_count(client: httpx.AsyncClient, day: date) -> int:
    resp = await client.post(f"/{es_client.LOGS_INDEX}/_count", json={"query": _query(day)})
    resp.raise_for_status()
    return int(resp.json()["count"])


async def _pages(client: httpx.AsyncClient, day: date) -> AsyncIterator[list[dict]]:
    """Pages of the day's documents, read through a point in time."""
    resp = await client.post(f"/{es_client.LOGS_INDEX}/_pit", params={"keep_alive": PIT_KEEP_ALIVE})
    resp.raise_for_status()
    pit = resp.json()["id"]
    try:
        search_after = None
        while True:
            body = {"size": EXPORT_PAGE, "query": _query(day), "track_total_hits": False,
                    "pit": {"id": pit, "keep_alive": PIT_KEEP_ALIVE},
                    "sort": [{"created_at": "asc"}, {"_shard_doc": "asc"}]}
            if search_after is not None:
                body["search_after"] = search_after
            r = await client.post("/_search", json=body)
            r.raise_for_status()
            data = r.json()
            pit = data.get("pit_id") or pit
            hits = data["hits"]["hits"]
            if not hits:
                return
            search_after = hits[-1]["sort"]
            yield [{"_id": h["_id"], "_source": h["_source"]} for h in hits]
    finally:
        try:
            await client.request("DELETE", "/_pit", json={"id": pit})
        except Exception:  # noqa: BLE001 - the PIT expires on its own
            pass


def _time_key(r: dict):
    return r["_source"].get("created_at")


def _count_lines(s: chain.Sum) -> int:
    return sum(1 for _ in chain.read(s))


def _discard(s: chain.Sum) -> None:
    s.path.unlink(missing_ok=True)  # .sum first: without it the file does not exist
    s.gz.unlink(missing_ok=True)


async def export_day(root: Path, client: httpx.AsyncClient, day: date) -> chain.Sum:
    """Write the next part of `day`, then check the file holds as many lines as ES counted."""
    expected = await day_count(client, day)
    async with aclosing(_pages(client, day)) as pages:
        s = await chain.write(root, CHAIN, day, pages, _time_key)
    actual = await asyncio.to_thread(_count_lines, s)
    if actual != expected:
        _discard(s)  # the newest file: removing it keeps the chain intact
        raise ArchiveError(f"archive of {day} holds {actual} records but Elasticsearch counted {expected}")
    return s


def _existing_ids(root: Path, day: date) -> set[str]:
    ids: set[str] = set()
    for s in chain.day_sums(root, CHAIN, day):
        ids.update(r["_id"] for r in chain.read(s))
    return ids


async def export_late(root: Path, client: httpx.AsyncClient, day: date) -> chain.Sum | None:
    """Write only the documents of `day` that no existing part holds; None when there are none."""
    known = await asyncio.to_thread(_existing_ids, root, day)

    async def fresh() -> AsyncIterator[list[dict]]:
        async with aclosing(_pages(client, day)) as pages:
            async for page in pages:
                batch = [r for r in page if r["_id"] not in known]
                if batch:
                    yield batch

    async with aclosing(fresh()) as batches:
        s = await chain.write(root, CHAIN, day, batches, _time_key)
    if s.records == 0:
        _discard(s)
        return None
    return s


def _next_chunk(it, n: int) -> list[dict]:
    return list(islice(it, n))


async def restore_day(root: Path, client: httpx.AsyncClient, day: date) -> int:
    """Index every archived document of `day` again under its original _id, marked with restored_at."""
    resp = await client.put(f"/{es_client.LOGS_INDEX}/_mapping", json={"properties": {"restored_at": {"type": "date"}}})
    resp.raise_for_status()
    now = datetime.now(timezone.utc).isoformat()
    total = 0
    for s in chain.day_sums(root, CHAIN, day):
        it = chain.read(s)
        while chunk := await asyncio.to_thread(_next_chunk, it, RESTORE_BULK):
            lines = []
            for r in chunk:
                lines.append(json.dumps({"index": {"_index": es_client.LOGS_INDEX, "_id": r["_id"]}}))
                lines.append(json.dumps({**r["_source"], "restored_at": now}, ensure_ascii=False))
            r = await client.post("/_bulk", content=("\n".join(lines) + "\n").encode("utf-8"),
                                  headers={"content-type": "application/x-ndjson"})
            r.raise_for_status()
            if r.json().get("errors"):
                raise ArchiveError(f"bulk restore of {day} reported errors")
            total += len(chunk)
    return total


async def delete_day(client: httpx.AsyncClient, day: date) -> int:
    """Delete the day's documents (never restored ones) and nothing outside its bounds."""
    out = await run_task(client, f"/{es_client.LOGS_INDEX}/_delete_by_query",
                         params={"conflicts": "proceed", "slices": "auto"},
                         json={"query": _query(day)})
    return int(out.get("deleted", 0))


async def purge_restored(client: httpx.AsyncClient, days: int) -> int:
    """Delete restored documents older than `days` (0 or less keeps them)."""
    if days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    out = await run_task(client, f"/{es_client.LOGS_INDEX}/_delete_by_query",
                         params={"conflicts": "proceed", "slices": "auto"},
                         json={"query": {"range": {"restored_at": {"lt": cutoff.isoformat()}}}})
    return int(out.get("deleted", 0))
