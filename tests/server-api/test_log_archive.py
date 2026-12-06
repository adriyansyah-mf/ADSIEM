"""The dashboard's read-only view of the log archive (app/services/log_archive.py) must agree
with the worker's own chain.py on the same files."""
import asyncio
import io
from datetime import date, timedelta

import pytest

from app.services import log_archive as la
from worker.archive import chain


def _write(root, name, day, rows):
    async def batches():
        yield rows
    return asyncio.run(chain.write(root, name, day, batches(), lambda r: r["t"]))


@pytest.fixture
def root(tmp_path):
    d = date.today() - timedelta(days=3)
    for i in range(3):
        _write(tmp_path, "logs", d + timedelta(days=i), [{"t": f"{d + timedelta(days=i)}T00:00:0{n}Z", "n": n} for n in range(4)])
    _write(tmp_path, "alerts", d, [{"t": f"{d}T01:00:00Z"}])
    return tmp_path


def test_listing_reads_the_sum_files_the_worker_wrote(root):
    out = la.listing(root)
    logs = out["chains"]["logs"]
    assert out["available"] and [f["records"] for f in logs["files"]] == [4, 4, 4]
    assert logs["files"][0]["day"] > logs["files"][-1]["day"]  # newest first
    assert all(f["bytes"] and len(f["sha256"]) == 64 for f in logs["files"])
    assert len(out["chains"]["alerts"]["files"]) == 1 and logs["missing_days"] == []


def test_verify_agrees_with_the_worker_on_a_good_and_a_tampered_chain(root):
    assert la.verify(root, hashes=True)["ok"] is True
    assert chain.verify(root, "logs", hashes=True).problems == []
    victim = sorted(root.glob("*/*/logs-*.ndjson.gz"))[1]
    victim.write_bytes(victim.read_bytes() + b"x")
    mine = la.verify(root, hashes=True)["logs"]["problems"]
    assert len(mine) == len(chain.verify(root, "logs", hashes=True).problems) == 1
    assert "sha256" in mine[0]
    assert la.verify(root, hashes=False)["ok"] is True  # links-only does not read the data files


def test_verify_reports_a_removed_file_and_a_missing_day(root):
    gz = sorted(root.glob("*/*/logs-*.ndjson.gz"))[1]
    gz.with_name(gz.name[:-len(".ndjson.gz")] + ".sum").unlink()
    gz.unlink()
    out = la.verify(root, hashes=False)["logs"]
    assert out["missing_days"] and out["problems"] and not out["ok"]


def test_resolve_only_names_files_the_archive_holds(root):
    held = sorted(root.glob("*/*/logs-*.ndjson.gz"))[0]
    key = held.relative_to(root).as_posix()
    assert la.resolve(root, "logs", held.name) == key
    assert la.resolve(root, "logs", held.name[:-len(".ndjson.gz")] + ".sum").endswith(".sum")
    for chain_, name in [("logs", "../../etc/passwd"), ("logs", "logs-99.ndjson.gz"), ("alerts", held.name),
                         ("logs", held.name + ".partial"), ("other", held.name), ("logs", ""), ("logs", "/etc/passwd")]:
        assert la.resolve(root, chain_, name) is None


def test_an_unreadable_or_missing_archive_does_not_raise(tmp_path):
    assert la.listing(tmp_path / "nope")["available"] is False
    (tmp_path / "2026" / "Dec").mkdir(parents=True)
    (tmp_path / "2026" / "Dec" / "logs-05.sum").write_text("garbage", encoding="utf-8")
    assert la.listing(tmp_path)["chains"]["logs"]["unreadable"] == ["logs-05.sum"]
    assert la.verify(tmp_path, hashes=True)["ok"] is False


class FakeObjectStore:
    """Not local: serves the archive's files from memory, like a bucket would."""
    name = "s3"

    def __init__(self, objs):
        self.objs = dict(objs)

    def usable(self): return True
    def sum_keys(self, chain):
        return [k for k in self.objs if k.count("/") == 2 and k.rpartition("/")[2].startswith(chain + "-") and k.endswith(".sum")]
    def read_bytes(self, key):
        try:
            return self.objs[key]
        except KeyError:
            raise FileNotFoundError(key) from None
    def open(self, key): return io.BytesIO(self.read_bytes(key))
    def size(self, key): return len(self.objs[key]) if key in self.objs else None
    def exists(self, key): return key in self.objs


def _mirror(root):
    objs = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    objs[".seq/logs-0000000001"] = b"claim"  # claims are not archive files
    return FakeObjectStore(objs)


def test_listing_verify_and_resolve_work_on_a_non_local_store(root):
    store = _mirror(root)
    out = la.listing(store)
    files = out["chains"]["logs"]["files"]
    assert out["available"] and len(files) == 3 and all(f["bytes"] == store.size(la.resolve(store, "logs", f["file"])) for f in files)
    assert la.verify(store, hashes=True)["ok"] is True
    assert la.resolve(store, "logs", "logs-99.ndjson.gz") is None
    victim = la.resolve(store, "logs", files[1]["file"])
    store.objs[victim] += b"x"
    assert not la.verify(store, hashes=True)["ok"] and la.verify(store, hashes=False)["ok"]


def test_verify_reports_duplicate_seq_like_worker(root):
    first = sorted(root.glob("*/*/logs-*.sum"))[0]
    dup = first.with_name("logs-30.sum")
    dup.write_text(first.read_text(encoding="utf-8").replace(first.name[:-4] + ".ndjson.gz", "logs-30.ndjson.gz"), encoding="utf-8")
    mine = la.verify(root, hashes=False)["logs"]["problems"]
    theirs = chain.verify(root, "logs", hashes=False).problems
    dups = [p for p in theirs if "is claimed by" in p]
    assert dups and [p for p in mine if "is claimed by" in p] == dups


def test_from_settings_picks_the_backend(tmp_path):
    from types import SimpleNamespace
    from app.services import archive_store
    s = archive_store.from_settings(SimpleNamespace(ARCHIVE_BACKEND="local", ARCHIVE_DIR=str(tmp_path)))
    assert s.name == "local" and s.usable()
    with pytest.raises(ValueError):
        archive_store.from_settings(SimpleNamespace(ARCHIVE_BACKEND="x", ARCHIVE_DIR=""))
    with pytest.raises(ValueError):
        archive_store.from_settings(SimpleNamespace(ARCHIVE_BACKEND="s3", ARCHIVE_S3_BUCKET=""))


def test_s3_reader_client_is_path_style_with_relaxed_checksums():
    from types import SimpleNamespace
    from app.services import archive_store
    r = archive_store.from_settings(SimpleNamespace(
        ARCHIVE_BACKEND="s3", ARCHIVE_S3_BUCKET="b", ARCHIVE_S3_PREFIX="", ARCHIVE_S3_ENDPOINT="http://store.invalid:9000",
        ARCHIVE_S3_REGION="us-east-1", ARCHIVE_S3_ACCESS_KEY="x", ARCHIVE_S3_SECRET_KEY="x", ARCHIVE_S3_CA_BUNDLE=""))
    cfg = r.client.meta.config
    assert cfg.s3["addressing_style"] == "path"
    assert cfg.request_checksum_calculation == "when_required"
    assert cfg.response_checksum_validation == "when_required"


def test_s3_reader_maps_a_missing_key_to_file_not_found_and_hides_claims():
    from app.services.archive_store import S3Reader

    class Err(Exception):
        response = {"Error": {"Code": "NoSuchKey"}}

    class Client:
        def get_object(self, **kw): raise Err()
        def head_object(self, **kw): raise Err()
        def get_paginator(self, _):
            class P:
                def paginate(self, **kw):
                    return [{"Contents": [{"Key": "p/2026/Dec/logs-01.sum"}, {"Key": "p/.seq/logs-0000000001"},
                                          {"Key": "p/2026/Dec/alerts-01.sum"}]}]
            return P()
    r = S3Reader(Client(), "b", "/p/")
    assert r.sum_keys("logs") == ["2026/Dec/logs-01.sum"]
    with pytest.raises(FileNotFoundError):
        r.read_bytes("2026/Dec/logs-01.sum")
    assert r.size("x") is None and r.exists("x") is False
