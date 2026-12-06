"""The dashboard's read-only view of the log archive (app/services/log_archive.py) must agree
with the worker's own chain.py on the same files."""
import asyncio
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
    assert la.resolve(root, "logs", held.name) == held
    assert la.resolve(root, "logs", held.with_suffix("").with_suffix(".sum").name).suffix == ".sum"
    for chain_, name in [("logs", "../../etc/passwd"), ("logs", "logs-99.ndjson.gz"), ("alerts", held.name),
                         ("logs", held.name + ".partial"), ("other", held.name), ("logs", ""), ("logs", "/etc/passwd")]:
        assert la.resolve(root, chain_, name) is None


def test_an_unreadable_or_missing_archive_does_not_raise(tmp_path):
    assert la.listing(tmp_path / "nope")["available"] is False
    (tmp_path / "2026" / "Dec").mkdir(parents=True)
    (tmp_path / "2026" / "Dec" / "logs-05.sum").write_text("garbage", encoding="utf-8")
    assert la.listing(tmp_path)["chains"]["logs"]["unreadable"] == ["logs-05.sum"]
    assert la.verify(tmp_path, hashes=True)["ok"] is False
