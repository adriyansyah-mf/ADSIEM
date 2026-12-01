"""python -m worker.archive: verify and restore against a tmp_path archive."""
import asyncio
from datetime import date, datetime, timedelta, timezone

import pytest

from worker.archive import __main__ as cli
from worker.archive import chain

_Y = datetime.now(timezone.utc).date() - timedelta(days=1)  # verify expects every day up to yesterday
D13, D14 = _Y - timedelta(days=1), _Y


def _write(root, chain_name, day, n=2):
    async def batches():
        yield [{"_id": f"{day}-{i}", "_source": {"created_at": f"{day}T00:00:0{i}+00:00"}} for i in range(n)]
    return asyncio.run(chain.write(root, chain_name, day, batches(), lambda r: r["_source"]["created_at"]))


@pytest.fixture
def root(tmp_path):
    _write(tmp_path, "logs", D13)
    _write(tmp_path, "logs", D14)
    _write(tmp_path, "alerts", D13)
    return tmp_path


def test_verify_clean(root, capsys):
    assert cli.main(["verify", "--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert "logs" in out and f"anchor logs-{D13.day:02d}.sum seq 1" in out
    assert "alerts" in out


def test_verify_tampered(root, capsys):
    gz = next(root.glob(f"*/*/logs-{D14.day:02d}.ndjson.gz"))
    gz.write_bytes(gz.read_bytes() + b"x")
    assert cli.main(["verify", "--root", str(root)]) == 1
    assert "sha256" in capsys.readouterr().out
    # links only does not read the .gz
    assert cli.main(["verify", "--links-only", "--root", str(root)]) == 0


def test_verify_missing_day_is_a_warning(tmp_path, capsys):
    _write(tmp_path, "logs", D13)  # yesterday has no file (no logs, or not archived yet)
    assert cli.main(["verify", "--links-only", "--root", str(tmp_path)]) == 0
    assert f"warning: missing day {D14.isoformat()}" in capsys.readouterr().out


def test_verify_zero_log_day_in_the_middle(tmp_path, capsys):
    _write(tmp_path, "logs", D13 - timedelta(days=1))
    _write(tmp_path, "logs", D14)
    assert cli.main(["verify", "--root", str(tmp_path)]) == 0
    assert f"warning: missing day {D13.isoformat()}" in capsys.readouterr().out


def test_restore_http_error(root, monkeypatch, capsys):
    closed = []

    class C:
        async def aclose(self):
            closed.append(1)

    async def boom(r, client, day):
        raise cli.httpx.ConnectError("connection refused")

    monkeypatch.setattr(cli.es_client, "_get_client", lambda: C())
    monkeypatch.setattr(cli.arch_es, "restore_day", boom)
    assert cli.main(["restore", D13.isoformat(), "--root", str(root)]) == 1
    assert "connection refused" in capsys.readouterr().err
    assert closed == [1]


def test_restore_error_without_message_names_the_error(root, monkeypatch, capsys):
    class C:
        async def aclose(self):
            pass

    async def boom(r, client, day):
        raise cli.arch_es.ArchiveError()

    monkeypatch.setattr(cli.es_client, "_get_client", lambda: C())
    monkeypatch.setattr(cli.arch_es, "restore_day", boom)
    assert cli.main(["restore", D13.isoformat(), "--root", str(root)]) == 1
    assert "restore failed: ArchiveError" in capsys.readouterr().err


def test_restore_no_file_is_usage_error(tmp_path, capsys):
    assert cli.main(["restore", D13.isoformat(), "--root", str(tmp_path)]) == 2
    assert "no archive file" in capsys.readouterr().err


def test_restore_bad_date(tmp_path, capsys):
    assert cli.main(["restore", "13-11-2026", "--root", str(tmp_path)]) == 2
    assert "usage" in capsys.readouterr().err.lower()


def test_restore_runs_and_closes_client(root, monkeypatch, capsys):
    closed = []

    class C:
        async def aclose(self):
            closed.append(1)

    async def fake(r, client, day):
        return 2

    monkeypatch.setattr(cli.es_client, "_get_client", lambda: C())
    monkeypatch.setattr(cli.arch_es, "restore_day", fake)
    assert cli.main(["restore", D13.isoformat(), "--root", str(root)]) == 0
    assert "restored 2 documents from 1 files" in capsys.readouterr().out
    assert closed == [1]
