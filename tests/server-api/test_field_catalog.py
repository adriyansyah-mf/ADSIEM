import pytest
from app.services import field_catalog as fc


@pytest.mark.asyncio
async def test_list_fields_filters_metadata_and_keyword_twins(monkeypatch):
    async def fake_caps():
        return {
            "log_type": {"keyword": {"type": "keyword", "aggregatable": True}},
            "raw_message": {"text": {"type": "text", "aggregatable": False}},
            "_id": {"_id": {"type": "_id", "aggregatable": False}},
            "decoded_fields": {"object": {"type": "object"}},
            "decoded_fields.user.name": {"keyword": {"type": "keyword", "aggregatable": True}},
            "decoded_fields.user.name.keyword": {"keyword": {"type": "keyword", "aggregatable": True}},
        }
    monkeypatch.setattr(fc.es_client, "field_caps", fake_caps)
    fc._cache.clear()
    names = [f["name"] for f in await fc.list_fields()]
    assert names == ["decoded_fields.user.name", "log_type", "raw_message"]


@pytest.mark.asyncio
async def test_empty_mapping_returns_empty_list(monkeypatch):
    async def fake_caps():
        return {}
    monkeypatch.setattr(fc.es_client, "field_caps", fake_caps)
    fc._cache.clear()
    assert await fc.list_fields() == []


@pytest.mark.asyncio
async def test_failure_propagates_and_is_not_cached(monkeypatch):
    async def boom():
        raise RuntimeError("es down")
    monkeypatch.setattr(fc.es_client, "field_caps", boom)
    fc._cache.clear()
    with pytest.raises(RuntimeError):
        await fc.list_fields()

    async def ok():
        return {"log_type": {"keyword": {"type": "keyword", "aggregatable": True}}}
    monkeypatch.setattr(fc.es_client, "field_caps", ok)
    assert await fc.list_fields() == [{"name": "log_type", "type": "keyword", "aggregatable": True}]


@pytest.mark.parametrize("prefix,module", [("/api/logs", "logs"), ("/api/events", "events")])
def test_fields_routes_require_auth_and_return_catalog(monkeypatch, prefix, module):
    import importlib
    from types import SimpleNamespace
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.core import deps

    routes = importlib.import_module(f"app.api.routes.{module}")
    expected = [{"name": "log_type", "type": "keyword", "aggregatable": True}]

    async def fake_list():
        return expected
    monkeypatch.setattr(routes, "list_fields", fake_list)

    app = FastAPI()
    app.include_router(routes.router)
    client = TestClient(app)

    # No credentials: rejected exactly like the existing list/facets routes.
    denied = client.get(f"{prefix}/facets")
    assert denied.status_code in (401, 403)
    assert client.get(f"{prefix}/fields").status_code == denied.status_code

    # Authenticated superadmin passes Perm and get_scoped_group.
    user = SimpleNamespace(role=SimpleNamespace(name="superadmin", permissions=[]), group_id=None)
    app.dependency_overrides[deps.get_current_user] = lambda: user
    ok = client.get(f"{prefix}/fields")
    assert ok.status_code == 200
    assert ok.json() == expected
