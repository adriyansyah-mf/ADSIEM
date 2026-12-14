# server-api/app/api/routes/logs.py
import json
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends

from app.core.deps import require_permission, get_scoped_group
from app.core.es_client import search as es_search
from app.services.field_catalog import list_fields
from app.core.query_builder import text_search, tree_to_query
from app.schemas.schemas import PaginatedResponse, RawLogOut
from app.services.telemetry_facets import (
    facets as telemetry_facets, parse_fields, time_filter, value_suggestions,
)

router = APIRouter(prefix="/api/logs", tags=["logs"])
Perm = require_permission("logs:read")

FACET_FIELDS = ["log_type", "agent_id", "decoder"]


def _filters(group_filter: str | None, log_type: str | None, search: str | None,
             filter_tree: str | None, since: datetime | None, until: datetime | None) -> list[dict]:
    filters: list[dict] = []
    if group_filter is not None:
        filters.append({"term": {"group_id": group_filter}})
    if log_type:
        filters.append({"term": {"log_type": log_type}})
    if search:
        # query_string gives the box real Lucene syntax (field:value, wildcards,
        # AND/OR/NOT, ranges, ...) — bare terms fall back to raw_message.
        filters.append(text_search(search, "raw_message"))
    if filter_tree:
        q = tree_to_query(json.loads(filter_tree))
        if q:
            filters.append(q)
    window = time_filter(since, until)
    if window:
        filters.append(window)
    return filters


@router.get("", response_model=PaginatedResponse)
async def list_logs(
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
    page_size: int = 25,
    after: str | None = None,
    log_type: str | None = None, search: str | None = None,
    filter_tree: str | None = None,
    since: datetime | None = None, until: datetime | None = None,
):
    filters = _filters(group_filter, log_type, search, filter_tree, since, until)
    query = {"bool": {"filter": filters}} if filters else {"match_all": {}}

    search_after = json.loads(after) if after else None
    hits, total, next_cursor = await es_search(
        query,
        size=page_size,
        sort=[{"created_at": "desc"}],
        search_after=search_after,
    )
    items = [
        RawLogOut(
            id=h["id"],
            agent_id=h.get("agent_id"),
            log_type=h.get("log_type"),
            raw_message=h.get("raw_message", ""),
            received_at=h["created_at"],
            decoded_fields=h.get("decoded_fields"),
            decoder=h.get("decoder"),
            location=h.get("location"),
        )
        for h in hits
    ]
    return PaginatedResponse(
        total=total, page=1, page_size=page_size, items=items,
        next_after=json.dumps(next_cursor) if next_cursor else None,
    )


@router.get("/fields")
async def log_fields(
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
):
    """Every indexed field (name, type, aggregatable) for the Search sidebar."""
    return await list_fields()


@router.get("/facets")
async def log_facets(
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
    log_type: str | None = None, search: str | None = None,
    filter_tree: str | None = None,
    since: datetime | None = None, until: datetime | None = None,
    fields: str | None = None,
):
    """Count histogram and top values for the same query as the list (default window: 24 h)."""
    filters = _filters(group_filter, log_type, search, filter_tree, None, None)
    window = time_filter(since, until)
    chosen = parse_fields(fields, FACET_FIELDS)
    aggregatable = None
    if fields is not None:
        aggregatable = {f["name"] for f in await list_fields() if f["aggregatable"]}
    return await telemetry_facets(filters + ([window] if window else []), chosen, since, until,
                                  aggregatable=aggregatable)


@router.get("/suggest")
async def log_value_suggest(
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    field: str,
    _=Depends(Perm),
    prefix: str | None = None,
    search: str | None = None,
    log_type: str | None = None, 
    filter_tree: str | None = None,
    since: datetime | None = None, until: datetime | None = None,
):
    """Top values of one field (optionally by prefix) within the current query, for filter autocomplete."""
    filters = _filters(group_filter, log_type, search, filter_tree, None, None)
    window = time_filter(since, until)
    return await value_suggestions(filters + ([window] if window else []), field, prefix, since, until)
