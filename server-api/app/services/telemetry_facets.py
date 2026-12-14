"""Histogram and top values for a log/event search (the Search page's chart and field sidebar).

Both are computed by Elasticsearch in one aggregation request, so the page never pulls hits
into Python to count them.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from app.core.es_client import aggregate
from app.core.query_builder import _field_allowed, _keyword_field

MAX_FIELDS = 10
MAX_PREFIX = 64

# ~48 bars across the window, rounded to an interval Elasticsearch accepts.
_INTERVALS = [
    (timedelta(minutes=1), "1m"), (timedelta(minutes=5), "5m"), (timedelta(minutes=10), "10m"),
    (timedelta(minutes=30), "30m"), (timedelta(hours=1), "1h"), (timedelta(hours=3), "3h"),
    (timedelta(hours=6), "6h"), (timedelta(hours=12), "12h"), (timedelta(days=1), "1d"),
]


def time_filter(since: datetime | None, until: datetime | None) -> dict | None:
    if not since and not until:
        return None
    bounds: dict = {}
    if since:
        bounds["gte"] = since.isoformat()
    if until:
        bounds["lte"] = until.isoformat()
    return {"range": {"created_at": bounds}}


def parse_fields(raw: str | None, default: list[str]) -> list[str]:
    """Comma-separated `fields=` value -> validated list (None -> default)."""
    if raw is None:
        return default
    fields = [f.strip() for f in raw.split(",") if f.strip()]
    if len(fields) > MAX_FIELDS:
        raise HTTPException(status_code=400, detail=f"At most {MAX_FIELDS} fields")
    for f in fields:
        if not _field_allowed(f):
            raise HTTPException(status_code=400, detail=f"Field not allowed: {f}")
    return fields


def _window(filters: list[dict], since: datetime | None, until: datetime | None) -> tuple[list[dict], datetime, datetime]:
    end = until or datetime.now(timezone.utc)
    start = since or (end - timedelta(hours=24))
    window = [*filters]
    if not any("range" in f and "created_at" in f["range"] for f in window):
        window.append({"range": {"created_at": {"gte": start.isoformat(), "lte": end.isoformat()}}})
    return window, start, end


async def value_suggestions(filters: list[dict], field: str, prefix: str | None,
                            since: datetime | None, until: datetime | None) -> list[dict]:
    """Top 10 values of one field, optionally starting with `prefix` (for filter-value autocomplete)."""
    if not _field_allowed(field):
        raise HTTPException(status_code=400, detail=f"Field not allowed: {field}")
    if prefix and len(prefix) > MAX_PREFIX:
        raise HTTPException(status_code=400, detail="Prefix too long")
    terms: dict = {"field": _keyword_field(field), "size": 10}
    if prefix:
        # Lucene regex has more operators than Python's (" < > @ & ~ #); backslash-escape every
        # non-alphanumeric so a stray one in the typed prefix can never be a syntax error.
        terms["include"] = re.sub(r"([^0-9A-Za-z_])", r"\\\1", prefix) + ".*"
    window, _, _ = _window(filters, since, until)
    result = await aggregate({"bool": {"filter": window}}, {"v": {"terms": terms}})
    return [{"value": str(b["key"]), "count": b["doc_count"]}
            for b in result["aggregations"].get("v", {}).get("buckets", [])]


def _interval(since: datetime, until: datetime) -> str:
    span = (until - since) / 48
    for step, name in _INTERVALS:
        if span <= step:
            return name
    return "1d"


async def facets(filters: list[dict], fields: list[str], since: datetime | None, until: datetime | None,
                 top: int = 5, aggregatable: set[str] | None = None) -> dict:
    """`aggregatable`, when given, limits aggregation to those fields; others return no values."""
    window, start, end = _window(filters, since, until)
    aggs: dict = {
        "histogram": {"date_histogram": {
            "field": "created_at", "fixed_interval": _interval(start, end), "min_doc_count": 0,
            "extended_bounds": {"min": start.isoformat(), "max": end.isoformat()},
        }},
    }
    for field in fields:
        if aggregatable is None or field in aggregatable:
            aggs[f"top:{field}"] = {"terms": {"field": _keyword_field(field), "size": top}}
    began = time.perf_counter()
    result = await aggregate({"bool": {"filter": window}}, aggs)
    took_ms = round((time.perf_counter() - began) * 1000)
    data = result["aggregations"]
    return {
        "total": result["total"],
        "took_ms": took_ms,
        "since": start.isoformat(),
        "until": end.isoformat(),
        "histogram": [
            {"t": bucket.get("key_as_string") or bucket["key"], "count": bucket["doc_count"]}
            for bucket in data.get("histogram", {}).get("buckets", [])
        ],
        "facets": [
            {"field": field, "values": [
                {"value": str(bucket["key"]), "count": bucket["doc_count"]}
                for bucket in data.get(f"top:{field}", {}).get("buckets", [])
            ]}
            for field in fields
        ],
    }
