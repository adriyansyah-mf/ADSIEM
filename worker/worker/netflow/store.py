# worker/worker/netflow/store.py
"""Flow summaries live in daily Elasticsearch indices netflow-YYYY.MM.DD, apart
from the `logs` index: retention drops whole days (no delete-by-query), and the
volume never passes through the log pipeline. Shared with
server-api/app/api/routes/netflow.py (INDEX_PATTERN)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import structlog

from worker import es_client

log = structlog.get_logger()

INDEX_PREFIX = "netflow-"
INDEX_PATTERN = "netflow-*"
TEMPLATE = {
    "index_patterns": [INDEX_PATTERN],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0, "refresh_interval": "30s"},
        "mappings": {
            "dynamic": False,
            "properties": {
                "@timestamp": {"type": "date"},
                "group_id": {"type": "keyword"},
                "exporter": {"type": "ip"},
                "exporter_name": {"type": "keyword"},
                "src_ip": {"type": "ip"},
                "dst_ip": {"type": "ip"},
                "proto": {"type": "keyword"},
                "port": {"type": "integer"},
                "bytes": {"type": "long"},
                "packets": {"type": "long"},
                "flows": {"type": "long"},
                "tcp_flags": {"type": "integer"},
                "direction": {"type": "keyword"},
                # aggregate.py: the device's input/output interface (ifIndex, and its name when the
                # exporter sent one, else "if<index>") and the addresses after NAT
                "in_if": {"type": "integer"},
                "out_if": {"type": "integer"},
                "in_iface": {"type": "keyword"},
                "out_iface": {"type": "keyword"},
                "nat_src_ip": {"type": "ip"},
                "nat_dst_ip": {"type": "ip"},
                # enrich.py: the far end's place and network, and threat intel
                "remote_ip": {"type": "ip"},
                "remote_country": {"type": "keyword"},
                "remote_country_name": {"type": "keyword"},
                "remote_asn": {"type": "long"},
                "remote_org": {"type": "keyword"},
                "ioc_ip": {"type": "ip"},
                "ioc_cidr": {"type": "keyword"},
                "ioc_source": {"type": "keyword"},
                "ioc_reason": {"type": "keyword", "ignore_above": 256},
            },
        },
    },
}


def index_for(ts: str) -> str:
    return INDEX_PREFIX + ts[:10].replace("-", ".")


async def ensure_template() -> None:
    client = es_client._get_client()
    resp = await client.put("/_index_template/netflow", json=TEMPLATE)
    if resp.status_code not in (200, 201):
        log.error("netflow_template_failed", status=resp.status_code, body=resp.text[:300])
    # the template only shapes new days: give today's index (and older ones) the
    # fields added since it was created, so they are searchable without waiting a day
    resp = await client.put(f"/{INDEX_PATTERN}/_mapping", params={"allow_no_indices": "true"},
                            json={"properties": TEMPLATE["template"]["mappings"]["properties"]})
    if resp.status_code not in (200, 201):
        log.warning("netflow_mapping_update_failed", status=resp.status_code, body=resp.text[:300])


async def write(docs: list[dict], chunk: int = 5000) -> int:
    """Bulk-write summaries; returns how many Elasticsearch refused. Raises when
    the request itself fails (the caller keeps the window and retries)."""
    refused = 0
    client = es_client._get_client()
    for i in range(0, len(docs), chunk):
        lines = []
        for doc in docs[i:i + chunk]:
            lines.append(json.dumps({"index": {"_index": index_for(doc["@timestamp"])}}))
            lines.append(json.dumps(doc))
        resp = await client.post("/_bulk", content="\n".join(lines) + "\n",
                                 headers={"Content-Type": "application/x-ndjson"}, timeout=60)
        resp.raise_for_status()
        body = resp.json()
        if body.get("errors"):
            refused += sum(1 for it in body.get("items", []) if it.get("index", {}).get("error"))
    return refused


def expired_indices(names: list[str], days: int, now: datetime | None = None) -> list[str]:
    """Daily indices entirely older than `days` (0 keeps everything)."""
    if days <= 0:
        return []
    cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).date()
    out = []
    for name in names:
        try:
            day = datetime.strptime(name[len(INDEX_PREFIX):], "%Y.%m.%d").date()
        except ValueError:
            continue
        if day < cutoff:
            out.append(name)
    return sorted(out)


async def purge(days: int) -> int:
    client = es_client._get_client()
    resp = await client.get(f"/_cat/indices/{INDEX_PATTERN}", params={"format": "json", "h": "index"})
    if resp.status_code == 404:
        return 0
    resp.raise_for_status()
    old = expired_indices([r["index"] for r in resp.json()], days)
    for name in old:
        await client.delete(f"/{name}")
    if old:
        log.info("netflow_indices_deleted", indices=old)
    return len(old)


async def search(body: dict) -> dict:
    resp = await es_client._get_client().post(f"/{INDEX_PATTERN}/_search", json=body,
                                              params={"ignore_unavailable": "true", "allow_no_indices": "true"})
    resp.raise_for_status()
    return resp.json()
