"""/api/archive: list, verify, download. Admin only, read-only, every download audited."""
import asyncio
import io
import time
from datetime import date, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app.api.routes import log_archive as route
from worker.archive import chain


class FakeRedis:
    def __init__(self):
        self.kv = {}

    async def get(self, k): return self.kv.get(k)
    async def set(self, k, v, nx=False, ex=None):
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True
    async def delete(self, k): self.kv.pop(k, None)
    async def exists(self, k): return int(k in self.kv)
    async def expire(self, k, s): return True


@pytest.fixture
def client(tmp_path, monkeypatch):
    d = date.today() - timedelta(days=2)
    for i in range(2):
        day = d + timedelta(days=i)

        async def batches(day=day):
            yield [{"t": f"{day}T00:00:00Z"}] * 3
        asyncio.run(chain.write(tmp_path, "logs", day, batches(), lambda r: r["t"]))
    redis, audits = FakeRedis(), []

    async def get_redis(): return redis
    async def audit(db, actor, action, rtype=None, rid=None, detail=None, **kw): audits.append((action, rid, detail))
    monkeypatch.setattr(route, "get_redis", get_redis)
    monkeypatch.setattr(route, "audit_log", audit)
    monkeypatch.setattr(route.settings, "ARCHIVE_DIR", str(tmp_path))
    app = FastAPI()
    app.include_router(route.router)
    app.dependency_overrides[route.Admin] = lambda: SimpleNamespace(id=uuid4(), username="admin")
    with TestClient(app) as c:  # one event loop for the whole test, as under uvicorn
        c.audits, c.root, c.redis = audits, tmp_path, redis
        yield c


def test_listing_and_download_of_an_archived_file(client):
    data = client.get("/api/archive").json()
    f = data["chains"]["logs"]["files"][0]
    assert data["available"] and f["records"] == 3 and data["verify"] is None
    res = client.get(f"/api/archive/files/logs/{f['file']}")
    assert res.status_code == 200 and res.headers["content-type"] == "application/gzip"
    assert res.content == (next(client.root.glob(f"*/*/{f['file']}"))).read_bytes()
    assert client.get(f"/api/archive/files/logs/{f['file'][:-len('.ndjson.gz')]}.sum").text.startswith("file: ")
    assert [a[0] for a in client.audits] == ["archive_downloaded", "archive_downloaded"]
    assert client.audits[0][1] == f["file"]


@pytest.mark.parametrize("name", ["..%2F..%2Fetc%2Fpasswd", "logs-99.ndjson.gz", "logs-01.ndjson.gz.partial", "x.sum"])
def test_download_refuses_anything_the_archive_does_not_hold(client, name):
    assert client.get(f"/api/archive/files/logs/{name}").status_code == 404
    assert client.get(f"/api/archive/files/other/{name}").status_code == 404
    assert client.audits == []


def test_a_non_admin_gets_nothing():
    def deny(): raise HTTPException(403, "Insufficient permissions")
    app = FastAPI()
    app.include_router(route.router)
    app.dependency_overrides[route.Admin] = deny
    c = TestClient(app)
    assert c.get("/api/archive").status_code == 403
    assert c.post("/api/archive/verify", json={}).status_code == 403
    assert c.get("/api/archive/files/logs/logs-01.ndjson.gz").status_code == 403


def test_verify_runs_once_and_reports(client):
    first = client.post("/api/archive/verify", json={"mode": "full"})
    assert first.status_code == 202 and first.json()["state"] == "running"
    for _ in range(100):
        status = client.get("/api/archive").json()["verify"]
        if status["state"] != "running":
            break
        time.sleep(0.05)
    assert status["state"] == "done" and status["result"]["ok"] is True and status["result"]["logs"]["files"] == 2
    assert "archive_verify_started" in [a[0] for a in client.audits]
    assert client.post("/api/archive/verify", json={"mode": "bogus"}).status_code == 422


def test_a_second_verify_while_one_runs_is_refused_and_a_dead_run_is_not_shown_as_running(client):
    redis = client.redis
    redis.kv[route.LOCK_KEY] = "someone"
    assert client.post("/api/archive/verify", json={}).status_code == 409
    del redis.kv[route.LOCK_KEY]
    redis.kv[route.STATUS_KEY] = '{"state": "running", "mode": "full", "started_at": "2026-12-06T00:00:00+00:00"}'
    assert client.get("/api/archive").json()["verify"]["state"] == "error"


class CountingBody(io.RawIOBase):
    def __init__(self, data):
        self.buf, self.reads, self.closed_ = io.BytesIO(data), 0, False

    def readable(self): return True
    def readinto(self, b):
        self.reads += 1
        return self.buf.readinto(b)
    def close(self):
        self.closed_ = True
        super().close()


class FakeBucket:
    name = "s3"

    def __init__(self, key, body, sum_text):
        self.key, self.body, self.sum_text, self.bodies = key, body, sum_text, []

    def usable(self): return True
    def sum_keys(self, chain): return ["2026/Dec/logs-05.sum"] if chain == "logs" else []
    def read_bytes(self, key):
        if key != "2026/Dec/logs-05.sum":
            raise FileNotFoundError(key)
        return self.sum_text
    def open(self, key):
        if key != self.key:
            raise FileNotFoundError(key)
        b = CountingBody(self.body)
        self.bodies.append(b)
        return b
    def size(self, key): return len(self.body) if key == self.key else None
    def exists(self, key): return key == self.key


def test_download_streams_in_chunks_on_a_non_local_store(client, monkeypatch):
    body = bytes(range(256)) * (5 * 4096)  # 5 MiB
    lines = ["file: logs-05.ndjson.gz", f"day: {date.today()}", "seq: 1", "records: 1", "first: ", "last: ",
             f"sha256: {'0' * 64}", "previous: ", "previous_sha256: "]
    sum_text = "\n".join(lines).encode()
    store = FakeBucket("2026/Dec/logs-05.ndjson.gz", body, sum_text)
    monkeypatch.setattr(route, "_store", lambda: store)
    res = client.get("/api/archive/files/logs/logs-05.ndjson.gz")
    assert res.status_code == 200 and res.content == body
    assert res.headers["content-length"] == str(len(body)) and res.headers["content-type"] == "application/gzip"
    assert store.bodies[0].reads > 1 and store.bodies[0].closed_
    assert [a[0] for a in client.audits] == ["archive_downloaded"] and client.audits[0][2]["bytes"] == len(body)
    assert client.get("/api/archive/files/logs/logs-06.ndjson.gz").status_code == 404
    assert [f["bytes"] for f in client.get("/api/archive").json()["chains"]["logs"]["files"]] == [len(body)]
