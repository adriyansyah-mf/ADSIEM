"""Search page histogram + field facets (app/services/telemetry_facets.py)."""
from datetime import datetime, timedelta, timezone

import pytest

from app.services import telemetry_facets as tf


def test_time_filter_bounds():
    assert tf.time_filter(None, None) is None
    since = datetime(2026, 1, 1, tzinfo=timezone.utc)
    f = tf.time_filter(since, None)
    assert f == {"range": {"created_at": {"gte": since.isoformat()}}}


def test_interval_targets_about_48_bars():
    end = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert tf._interval(end - timedelta(hours=4), end) == "5m"
    assert tf._interval(end - timedelta(hours=24), end) == "30m"
    assert tf._interval(end - timedelta(days=7), end) == "6h"
    assert tf._interval(end - timedelta(days=60), end) == "1d"


@pytest.mark.asyncio
async def test_facets_shapes_aggregation(monkeypatch):
    seen = {}

    async def fake_aggregate(query, aggs, size=0):
        seen["query"], seen["aggs"] = query, aggs
        return {"total": 7, "aggregations": {
            "histogram": {"buckets": [{"key": 1, "key_as_string": "2026-01-01T00:00:00Z", "doc_count": 7}]},
            "top:log_type": {"buckets": [{"key": "sysmon", "doc_count": 5}, {"key": "auth", "doc_count": 2}]},
        }}

    monkeypatch.setattr(tf, "aggregate", fake_aggregate)
    since = datetime.now(timezone.utc) - timedelta(hours=3)  # 3h/48 < 5m; 4h sits on the 5m/10m edge
    out = await tf.facets([{"term": {"group_id": "g1"}}], ["log_type", "agent_id"], since, None)

    assert out["total"] == 7
    assert out["histogram"] == [{"t": "2026-01-01T00:00:00Z", "count": 7}]
    assert out["facets"][0] == {"field": "log_type", "values": [{"value": "sysmon", "count": 5}, {"value": "auth", "count": 2}]}
    assert out["facets"][1] == {"field": "agent_id", "values": []}
    # group scope kept, and a window is added when the caller gave none
    filters = seen["query"]["bool"]["filter"]
    assert {"term": {"group_id": "g1"}} in filters
    assert any("range" in f for f in filters)
    assert seen["aggs"]["histogram"]["date_histogram"]["fixed_interval"] == "5m"


from fastapi import HTTPException


def test_parse_fields_default_and_limits():
    assert tf.parse_fields(None, ["log_type"]) == ["log_type"]
    assert tf.parse_fields("log_type, agent_id", ["x"]) == ["log_type", "agent_id"]
    with pytest.raises(HTTPException) as e:
        tf.parse_fields(",".join(["log_type"] * 11), ["x"])
    assert e.value.status_code == 400


def test_parse_fields_rejects_disallowed():
    with pytest.raises(HTTPException):
        tf.parse_fields("_id", ["x"])


@pytest.mark.asyncio
async def test_value_suggestions_uses_keyword_and_escapes_prefix(monkeypatch):
    seen = {}

    async def fake_aggregate(query, aggs, size=0):
        seen["aggs"] = aggs
        return {"total": 0, "aggregations": {"v": {"buckets": [{"key": "root", "doc_count": 3}]}}}
    monkeypatch.setattr(tf, "aggregate", fake_aggregate)
    out = await tf.value_suggestions([], "decoded_fields.user.name", "ro.", None, None)
    assert out == [{"value": "root", "count": 3}]
    terms = seen["aggs"]["v"]["terms"]
    assert terms["field"] == "decoded_fields.user.name.keyword"
    assert terms["include"] == "ro\..*"
    assert terms["size"] == 10


@pytest.mark.asyncio
async def test_value_suggestions_escapes_lucene_regex_operators(monkeypatch):
    seen = {}

    async def fake_aggregate(query, aggs, size=0):
        seen["aggs"] = aggs
        return {"total": 0, "aggregations": {"v": {"buckets": []}}}
    monkeypatch.setattr(tf, "aggregate", fake_aggregate)
    assert await tf.value_suggestions([], "log_type", '"<>@&~#a', None, None) == []
    assert seen["aggs"]["v"]["terms"]["include"] == '\\"\\<\\>\\@\\&\\~\\#a.*'


@pytest.mark.asyncio
async def test_value_suggestions_rejects_long_prefix_and_bad_field():
    with pytest.raises(HTTPException):
        await tf.value_suggestions([], "log_type", "x" * 65, None, None)
    with pytest.raises(HTTPException):
        await tf.value_suggestions([], "_id", "", None, None)


@pytest.mark.asyncio
async def test_facets_skips_non_aggregatable_and_uses_keyword_field(monkeypatch):
    seen = {}

    async def fake_aggregate(query, aggs, size=0):
        seen["aggs"] = aggs
        return {"total": 1, "aggregations": {"histogram": {"buckets": []}, "top:decoded_fields.user.name": {
            "buckets": [{"key": "root", "doc_count": 1}]}}}
    monkeypatch.setattr(tf, "aggregate", fake_aggregate)
    out = await tf.facets([], ["raw_message", "decoded_fields.user.name"], None, None,
                          aggregatable={"decoded_fields.user.name"})
    assert out["facets"][0] == {"field": "raw_message", "values": []}
    assert out["facets"][1]["values"] == [{"value": "root", "count": 1}]
    assert "top:raw_message" not in seen["aggs"]
    assert seen["aggs"]["top:decoded_fields.user.name"]["terms"]["field"] == "decoded_fields.user.name.keyword"


@pytest.mark.parametrize("prefix,module", [("/api/logs", "logs"), ("/api/events", "events")])
def test_facets_and_suggest_routes(monkeypatch, prefix, module):
    import importlib
    from types import SimpleNamespace
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.core import deps

    routes = importlib.import_module(f"app.api.routes.{module}")
    calls = {}

    async def fake_list():
        return [{"name": "log_type", "type": "keyword", "aggregatable": True},
                {"name": "raw_message", "type": "text", "aggregatable": False}]

    async def fake_facets(filters, fields, since, until, top=5, aggregatable=None):
        calls["facets"] = (fields, aggregatable)
        return {"facets": [{"field": f, "values": []} for f in fields]}

    async def fake_suggest(filters, field, prefix_, since, until):
        calls["suggest"] = (field, prefix_)
        return [{"value": "root", "count": 2}]
    monkeypatch.setattr(routes, "list_fields", fake_list)
    monkeypatch.setattr(routes, "telemetry_facets", fake_facets)
    monkeypatch.setattr(routes, "value_suggestions", fake_suggest)

    app = FastAPI()
    app.include_router(routes.router)
    user = SimpleNamespace(role=SimpleNamespace(name="superadmin", permissions=[]), group_id=None)
    app.dependency_overrides[deps.get_current_user] = lambda: user
    client = TestClient(app)

    assert client.get(f"{prefix}/facets?fields=log_type,raw_message").status_code == 200
    assert calls["facets"] == (["log_type", "raw_message"], {"log_type"})
    assert client.get(f"{prefix}/facets?fields=_id").status_code == 400
    client.get(f"{prefix}/facets")
    assert calls["facets"][1] is None  # default fields: behaviour unchanged

    ok = client.get(f"{prefix}/suggest?field=decoded_fields.user.name&prefix=ro")
    assert ok.status_code == 200 and ok.json() == [{"value": "root", "count": 2}]
    assert calls["suggest"] == ("decoded_fields.user.name", "ro")
