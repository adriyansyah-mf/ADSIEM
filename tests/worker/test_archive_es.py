"""worker/archive/es.py against a fake Elasticsearch: PIT export of one day of
logs, the count check, late parts, restore, and the restored_at exclusions."""
import asyncio
import json
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest

from worker import es_disk_guard as guard_mod
from worker.archive import chain
from worker.archive import es as arch_es

D13, D14 = date(2026, 11, 13), date(2026, 11, 14)
_LOOP = asyncio.new_event_loop()


def run(coro):
    return _LOOP.run_until_complete(coro)


def _ts(day: date, n: int) -> str:
    return (datetime(day.year, day.month, day.day, tzinfo=timezone.utc) + timedelta(seconds=n)).isoformat()


class FakeES:
    def __init__(self, counts: dict, restored: int = 3, count_extra: int = 0):
        self.docs: dict[str, dict] = {}
        self.order: list[str] = []
        for day, n in counts.items():
            for i in range(n):
                self.add(f"{day.isoformat()}-{i:06d}", {"created_at": _ts(day, i), "raw_message": f"m{i}"})
        if counts:
            for i in range(restored):
                self.add(f"restored-{i}", {"created_at": _ts(D13, i), "restored_at": "2026-11-20T00:00:00+00:00"})
        self.count_extra = count_extra
        self.pages = self.pits_opened = self.pits_closed = 0
        self.mapping_puts: list[dict] = []
        self.calls: list[str] = []
        self.bodies: list[tuple[str, dict]] = []

    def add(self, _id: str, source: dict) -> None:
        if _id not in self.docs:
            self.order.append(_id)
        self.docs[_id] = source

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler), base_url="http://es")

    def _match(self, query: dict) -> list[str]:
        b = query["bool"]
        rng = b["filter"][0]["range"]["created_at"]
        lo, hi = datetime.fromisoformat(rng["gte"]), datetime.fromisoformat(rng["lt"])
        no_restored = any(m.get("exists", {}).get("field") == "restored_at" for m in b.get("must_not", []))
        out = []
        for i in self.order:
            s = self.docs.get(i)
            if s is None or (no_restored and "restored_at" in s):
                continue
            if lo <= datetime.fromisoformat(s["created_at"]) < hi:
                out.append(i)
        return sorted(out, key=lambda i: (self.docs[i]["created_at"], self.order.index(i)))

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        ctype = request.headers.get("content-type", "")
        body = json.loads(request.content) if request.content and ctype.startswith("application/json") else {}
        self.calls.append(f"{request.method} {path}")
        self.bodies.append((path, body))
        if path == "/logs/_pit":
            assert request.url.params["keep_alive"] == "2m"
            self.pits_opened += 1
            return httpx.Response(200, json={"id": "pit1"})
        if path == "/_pit" and request.method == "DELETE":
            self.pits_closed += 1
            return httpx.Response(200, json={"succeeded": True})
        if path == "/_search":
            assert body["pit"]["id"] == "pit1" and body["sort"] == [{"created_at": "asc"}, {"_shard_doc": "asc"}]
            self.pages += 1
            ids = self._match(body["query"])
            keyed = [(self.docs[i]["created_at"], self.order.index(i), i) for i in ids]
            after = body.get("search_after")
            if after:
                keyed = [k for k in keyed if (k[0], k[1]) > (after[0], after[1])]
            keyed = keyed[: body["size"]]
            hits = [{"_id": i, "_source": self.docs[i], "sort": [c, n]} for c, n, i in keyed]
            # like ES, a string that is not valid Unicode goes out as a JSON escape
            return httpx.Response(200, content=json.dumps({"pit_id": "pit1", "hits": {"hits": hits}}).encode(),
                                  headers={"content-type": "application/json"})
        if path == "/logs/_count":
            return httpx.Response(200, json={"count": len(self._match(body["query"])) + self.count_extra})
        if path == "/logs/_mapping":
            self.mapping_puts.append(body)
            return httpx.Response(200, json={"acknowledged": True})
        if path == "/_bulk":
            assert ctype.startswith("application/x-ndjson")
            lines = [json.loads(x) for x in request.content.decode().splitlines() if x]
            assert len(lines) % 2 == 0 and len(lines) // 2 <= arch_es.RESTORE_BULK
            for act, src in zip(lines[::2], lines[1::2]):
                assert act["index"]["_index"] == "logs"
                self.add(act["index"]["_id"], src)
            return httpx.Response(200, json={"errors": False, "items": []})
        if path == "/logs/_delete_by_query":
            return httpx.Response(200, json={"deleted": 7})
        raise AssertionError(f"unexpected call {request.method} {path}")


def test_export_day_pages_with_pit_and_matches_count(tmp_path):
    es = FakeES({D13: 12_001, D14: 5})
    s = run(arch_es.export_day(tmp_path, es.client(), D13))
    assert s.records == 12_001 and es.pages >= 3 and es.pits_closed == es.pits_opened == 1
    assert all("_id" in r and "_source" in r for r in chain.read(s))
    assert not any(r["_id"].startswith("restored") for r in chain.read(s))


def test_export_count_mismatch_raises_and_leaves_nothing(tmp_path):
    es = FakeES({D13: 10}, count_extra=1)
    with pytest.raises(arch_es.ArchiveError):
        run(arch_es.export_day(tmp_path, es.client(), D13))
    assert chain.sums(tmp_path, "logs") == []
    assert list(tmp_path.rglob("logs-*")) == []
    assert es.pits_closed == es.pits_opened


def test_export_late_writes_only_new_ids(tmp_path):
    es = FakeES({D13: 20})
    run(arch_es.export_day(tmp_path, es.client(), D13))
    assert run(arch_es.export_late(tmp_path, es.client(), D13)) is None
    assert len(chain.sums(tmp_path, "logs")) == 1
    es.add("late-1", {"created_at": _ts(D13, 100)})
    es.add("late-2", {"created_at": _ts(D13, 101)})
    s = run(arch_es.export_late(tmp_path, es.client(), D13))
    assert s.records == 2 and s.part == 2
    assert sorted(r["_id"] for r in chain.read(s)) == ["late-1", "late-2"]
    assert run(arch_es.export_late(tmp_path, es.client(), D13)) is None
    assert chain.day_records(tmp_path, "logs", D13) == 22


def test_restore_is_idempotent_and_marked(tmp_path):
    es = FakeES({D13: 12_001, D14: 5})
    run(arch_es.export_day(tmp_path, es.client(), D13))
    for i in [i for i, s in es.docs.items() if s["created_at"].startswith("2026-11-13")]:
        del es.docs[i]
    assert run(arch_es.restore_day(tmp_path, es.client(), D13)) == 12_001
    assert run(arch_es.restore_day(tmp_path, es.client(), D13)) == 12_001
    day = [i for i, s in es.docs.items() if s["created_at"].startswith("2026-11-13")]
    assert len(day) == 12_001 and all("restored_at" in es.docs[i] for i in day)
    assert es.docs["2026-11-13-000000"]["raw_message"] == "m0"
    assert run(arch_es.day_count(es.client(), D13)) == 0
    assert es.mapping_puts[0] == {"properties": {"restored_at": {"type": "date"}}}
    assert es.calls.index("PUT /logs/_mapping") < es.calls.index("POST /_bulk")


def test_lone_surrogate_survives_export_and_restore(tmp_path):
    es = FakeES({D13: 2}, restored=0)
    es.add("odd", {"created_at": _ts(D13, 10), "raw_message": "bad \udc80 byte é"})
    s = run(arch_es.export_day(tmp_path, es.client(), D13))
    assert s.records == 3
    del es.docs["odd"]
    assert run(arch_es.restore_day(tmp_path, es.client(), D13)) == 3
    assert es.docs["odd"]["raw_message"] == "bad \udc80 byte é" and "restored_at" in es.docs["odd"]


def test_restore_bulk_error_raises(tmp_path):
    es = FakeES({D13: 3})
    run(arch_es.export_day(tmp_path, es.client(), D13))
    orig = es.handler

    def bad(request):
        if request.url.path == "/_bulk":
            return httpx.Response(200, json={"errors": True, "items": []})
        return orig(request)
    c = httpx.AsyncClient(transport=httpx.MockTransport(bad), base_url="http://es")
    with pytest.raises(arch_es.ArchiveError):
        run(arch_es.restore_day(tmp_path, c, D13))


def test_purge_restored(monkeypatch):
    monkeypatch.setattr(guard_mod, "TASK_POLL_SECONDS", 0.0)
    es = FakeES({})
    assert run(arch_es.purge_restored(es.client(), 0)) == 0 and es.calls == []
    assert run(arch_es.purge_restored(es.client(), 7)) == 7
    q = [b for p, b in es.bodies if p == "/logs/_delete_by_query"][0]["query"]
    assert "lt" in q["range"]["restored_at"]


def test_day_bounds():
    lo, hi = arch_es.day_bounds(D13)
    assert lo == datetime(2026, 11, 13, tzinfo=timezone.utc) and hi - lo == timedelta(days=1)


def test_delete_before_keep_restored_query():
    es = FakeES({})
    run(guard_mod.delete_before(es.client(), datetime(2026, 11, 13, tzinfo=timezone.utc), keep_restored=True))
    q = [b for p, b in es.bodies if p == "/logs/_delete_by_query"][0]["query"]
    assert q["bool"]["must_not"] == [{"exists": {"field": "restored_at"}}]
    assert "created_at" in q["bool"]["filter"][0]["range"]
