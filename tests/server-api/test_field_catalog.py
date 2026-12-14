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
