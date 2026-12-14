# worker/worker/es_client.py
"""Thin Elasticsearch REST client — raw_logs + events live here now instead of
Postgres. One document per ingested log line: raw_message + decoded_fields
together, since they're always 1:1 and always queried together."""
import json
import httpx
import structlog
from worker.config import (ELASTICSEARCH_CA_CERTS, ELASTICSEARCH_HOSTS, ELASTICSEARCH_PASSWORD,
                           ELASTICSEARCH_URL, ELASTICSEARCH_USERNAME)
from worker.es_hosts import HostPool, RotatingClient, client_kwargs
from worker.hosts import parse_urls

log = structlog.get_logger()

LOGS_INDEX = "logs"

_MAPPING = {
    "mappings": {
        "properties": {
            "agent_id":       {"type": "keyword"},
            "group_id":       {"type": "keyword"},
            "log_type":       {"type": "keyword"},
            "raw_message":    {"type": "text"},
            "decoded_fields": {"type": "object", "dynamic": True},
            "event_category": {"type": "keyword"},
            "event_action":   {"type": "keyword"},
            "source_ip":      {"type": "keyword"},
            "user_name":      {"type": "keyword"},
            "created_at":     {"type": "date"},
        }
    }
}

_client: "httpx.AsyncClient | RotatingClient | None" = None


def _get_client() -> "httpx.AsyncClient | RotatingClient":
    """One client on ELASTICSEARCH_URL; with ELASTICSEARCH_HOSTS set, a client that
    rotates across those nodes and skips a dead one for a cooldown."""
    global _client
    if _client is None:
        urls = parse_urls(ELASTICSEARCH_HOSTS) if ELASTICSEARCH_HOSTS.strip() else []
        extra = client_kwargs(ELASTICSEARCH_CA_CERTS, ELASTICSEARCH_USERNAME, ELASTICSEARCH_PASSWORD)
        if urls:
            _client = RotatingClient(HostPool(urls, client_kwargs=extra))
        else:
            _client = httpx.AsyncClient(base_url=ELASTICSEARCH_URL, timeout=15, **extra)
    return _client


async def ensure_index() -> None:
    """Idempotent — create the logs index with its mapping if it doesn't exist yet."""
    client = _get_client()
    resp = await client.head(f"/{LOGS_INDEX}")
    if resp.status_code == 200:
        return
    resp = await client.put(f"/{LOGS_INDEX}", json=_MAPPING)
    if resp.status_code not in (200, 201) and "resource_already_exists_exception" not in resp.text:
        log.error("es_index_create_failed", status=resp.status_code, body=resp.text[:500])
    else:
        log.info("es_index_ready", index=LOGS_INDEX)


async def ping() -> bool:
    """True when the cluster answers and isn't red (red: some primary shard is
    unassigned, so writes to it fail)."""
    try:
        resp = await _get_client().get("/_cluster/health", timeout=2)  # inside the 5s healthcheck
        return resp.status_code == 200 and resp.json().get("status") != "red"
    except Exception:  # noqa: BLE001 — unreachable is the answer, not an error
        return False


async def index_log(doc_id: str, doc: dict) -> None:
    client = _get_client()
    resp = await client.put(f"/{LOGS_INDEX}/_doc/{doc_id}", json=doc)
    resp.raise_for_status()


async def bulk_index_items(docs: list[tuple[str, dict]]) -> dict[int, dict]:
    """Bulk-index (doc_id, doc) pairs; returns {position in docs: {"status",
    "error"}} for the items Elasticsearch refused (_bulk answers items in request
    order). Raises when the request itself fails."""
    if not docs:
        return {}
    lines = []
    for doc_id, doc in docs:
        lines.append(json.dumps({"index": {"_index": LOGS_INDEX, "_id": doc_id}}))
        lines.append(json.dumps(doc, default=str))
    resp = await _get_client().post("/_bulk", content="\n".join(lines) + "\n",
                                    headers={"Content-Type": "application/x-ndjson"}, timeout=30)
    resp.raise_for_status()
    result = resp.json()
    if not result.get("errors"):
        return {}
    failed = {}
    for position, item in enumerate(result.get("items", [])):
        entry = item.get("index", {})
        if entry.get("error"):
            failed[position] = {"status": entry.get("status"), "error": entry.get("error")}
    return failed


async def bulk_index(docs: list[tuple[str, dict]]) -> int:
    """Bulk-index (doc_id, doc) pairs in one request. Returns count of items
    that errored (logged, not raised — a handful of bad rows shouldn't sink
    a multi-hour backfill)."""
    if not docs:
        return 0
    client = _get_client()
    lines = []
    for doc_id, doc in docs:
        lines.append(json.dumps({"index": {"_index": LOGS_INDEX, "_id": doc_id}}))
        lines.append(json.dumps(doc, default=str))
    body = "\n".join(lines) + "\n"
    resp = await client.post(
        "/_bulk", content=body, headers={"Content-Type": "application/x-ndjson"}, timeout=60,
    )
    resp.raise_for_status()
    result = resp.json()
    errors = 0
    if result.get("errors"):
        for item in result["items"]:
            err = item.get("index", {}).get("error")
            if err:
                errors += 1
                log.warning("es_bulk_item_failed", error=err)
    return errors


async def search(query: dict, size: int = 100, sort: list | None = None) -> list[dict]:
    """Run a raw ES query body against the logs index. Returns list of {id, **_source}."""
    client = _get_client()
    body: dict = {"query": query, "size": size}
    if sort:
        body["sort"] = sort
    resp = await client.post(f"/{LOGS_INDEX}/_search", json=body)
    resp.raise_for_status()
    hits = resp.json()["hits"]["hits"]
    return [{"id": h["_id"], **h["_source"]} for h in hits]


async def delete_by_query(query: dict) -> int:
    """Delete matching documents. Returns the number deleted."""
    client = _get_client()
    resp = await client.post(f"/{LOGS_INDEX}/_delete_by_query", json={"query": query})
    resp.raise_for_status()
    return resp.json().get("deleted", 0)
