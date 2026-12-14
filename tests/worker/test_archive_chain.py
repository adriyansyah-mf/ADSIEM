import asyncio
import hashlib
from datetime import date

import pytest
import structlog.testing

from worker.archive import chain
from worker.archive.store import LocalStore


def run(coro):
    return asyncio.run(coro)


async def batches(*lists):
    for b in lists:
        yield b


def w(root, day, recs, name="logs", part_batches=None):
    return run(chain.write(root, name, day, batches(*(part_batches or [recs])), lambda r: r.get("t")))


def test_write_links_seq_and_hashes(tmp_path):
    a = run(chain.write(tmp_path, "logs", date(2026, 11, 12), batches([{"t": "2026-11-12T01:00:00Z"}]), lambda r: r["t"]))
    b = run(chain.write(tmp_path, "logs", date(2026, 11, 13), batches([{"t": "x2"}, {"t": "x1"}]), lambda r: r["t"]))
    assert (a.seq, b.seq) == (1, 2) and b.previous == a.path.name
    assert a.previous is None and a.previous_sha256 is None
    assert b.previous_sha256 == hashlib.sha256(a.path.read_bytes()).hexdigest()
    assert b.gz == tmp_path / "2026" / "Nov" / "logs-13.ndjson.gz" and (b.records, b.first, b.last) == (2, "x1", "x2")
    assert list(chain.read(b)) == [{"t": "x2"}, {"t": "x1"}]
    assert [s.seq for s in chain.sums(tmp_path, "logs")] == [1, 2]
    assert chain.sums(tmp_path, "alerts") == []


def test_second_write_same_day_is_part_2(tmp_path):
    a = w(tmp_path, date(2026, 11, 13), [{"t": "a"}])
    b = w(tmp_path, date(2026, 11, 13), [{"t": "b"}, {"t": "c"}])
    assert b.gz.name == "logs-13.2.ndjson.gz" and b.part == 2 and a.part == 1
    assert chain.day_records(tmp_path, "logs", date(2026, 11, 13)) == 3
    assert len(chain.day_sums(tmp_path, "logs", date(2026, 11, 13))) == 2
    assert chain.day_records(tmp_path, "logs", date(2026, 11, 14)) == 0


def test_partial_is_ignored_and_rewritten(tmp_path):
    d = tmp_path / "2026" / "Nov"
    d.mkdir(parents=True)
    (d / "logs-13.ndjson.gz.partial").write_bytes(b"junk")
    (d / "logs-13.ndjson.gz").write_bytes(b"orphan")
    assert chain.sums(tmp_path, "logs") == []
    s = w(tmp_path, date(2026, 11, 13), [{"t": "a"}])
    assert (s.part, s.seq) == (1, 1)
    assert not list(tmp_path.rglob("*.partial"))
    assert list(chain.read(s)) == [{"t": "a"}]


def test_verify_detects_edit_gap_and_missing_day(tmp_path):
    s11 = w(tmp_path, date(2026, 11, 11), [{"t": "a"}])
    s12 = w(tmp_path, date(2026, 11, 12), [{"t": "b"}])
    w(tmp_path, date(2026, 11, 14), [{"t": "c"}])
    v = chain.verify(tmp_path, "logs", hashes=True, until=date(2026, 11, 14))
    assert v.problems == [] and v.anchor.seq == 1 and v.missing_days == [date(2026, 11, 13)]
    assert chain.verify(tmp_path, "alerts", hashes=True).anchor is None
    s12.gz.write_bytes(s12.gz.read_bytes() + b"x")
    assert chain.verify(tmp_path, "logs", hashes=True).problems
    assert chain.verify(tmp_path, "logs", hashes=False).problems == []
    s12.path.unlink()
    p = chain.verify(tmp_path, "logs", hashes=False).problems
    assert any("seq 3" in x and "previous" in x for x in p)
    assert s11.path.exists()


def test_verify_detects_edited_sum(tmp_path):
    w(tmp_path, date(2026, 11, 11), [{"t": "a"}])
    s2 = w(tmp_path, date(2026, 11, 12), [{"t": "b"}])
    first = chain.sums(tmp_path, "logs")[0]
    first.path.write_text(first.path.read_text().replace("records: 1", "records: 9"))
    assert any("seq 2" in x for x in chain.verify(tmp_path, "logs", hashes=False).problems)
    assert s2.seq == 2


def test_alerts_never_report_missing_days(tmp_path):
    w(tmp_path, date(2026, 11, 11), [{"t": "a"}], "alerts")
    w(tmp_path, date(2026, 11, 14), [{"t": "a"}], "alerts")
    assert chain.verify(tmp_path, "alerts", hashes=True, until=date(2026, 11, 14)).missing_days == []


def test_prune_stops_at_first_young_file(tmp_path):
    w(tmp_path, date(2026, 11, 1), [{"t": "a"}])
    w(tmp_path, date(2026, 11, 5), [{"t": "b"}])
    w(tmp_path, date(2026, 11, 1), [{"t": "c"}])
    assert chain.prune(tmp_path, "logs", date(2026, 11, 3)) == 2  # .gz + .sum of seq 1
    left = chain.sums(tmp_path, "logs")
    assert [s.seq for s in left] == [2, 3]
    v = chain.verify(tmp_path, "logs", hashes=True)
    assert v.anchor.seq == 2 and v.problems == []


def test_write_failure_leaves_no_sum(tmp_path):
    async def bad():
        yield [{"t": "a"}]
        raise RuntimeError("boom")

    try:
        run(chain.write(tmp_path, "logs", date(2026, 11, 13), bad(), lambda r: r["t"]))
        raise AssertionError("should raise")
    except RuntimeError:
        pass
    assert chain.sums(tmp_path, "logs") == []
    assert not list(tmp_path.rglob("*.partial")) and not list(tmp_path.rglob("*.sum"))


def test_none_time_key(tmp_path):
    s = w(tmp_path, date(2026, 11, 13), [{"a": 1}])
    assert (s.first, s.last) == (None, None)
    assert chain.sums(tmp_path, "logs")[0].first is None


def test_write_keeps_other_chains_partial(tmp_path):
    d = tmp_path / "2026" / "Nov"
    d.mkdir(parents=True)
    other = d / "alerts-13.ndjson.gz.partial"
    other.write_bytes(b"in flight")
    (d / "logs-13.ndjson.gz.partial").write_bytes(b"junk")
    w(tmp_path, date(2026, 11, 13), [{"t": "a"}])
    assert other.exists() and not (d / "logs-13.ndjson.gz.partial").exists()


def test_unparseable_sum_blocks_write_and_verify_reports(tmp_path):
    a = w(tmp_path, date(2026, 11, 13), [{"t": "a"}])
    w(tmp_path, date(2026, 11, 14), [{"t": "b"}])
    a.path.write_text("garbage")
    try:
        w(tmp_path, date(2026, 11, 15), [{"t": "c"}])
        raise AssertionError("should raise")
    except ValueError as e:
        assert "logs-13.sum" in str(e)
    assert not list(tmp_path.rglob("logs-15*"))
    v = chain.verify(tmp_path, "logs", hashes=False, until=date(2026, 11, 14))
    assert any("logs-13.sum" in p and "unparseable" in p for p in v.problems)


def test_lone_surrogate_is_written_and_read_back(tmp_path):
    recs = [{"t": "a", "msg": "bad \udc80 byte", "name": "h\u00e9llo"}, {"t": "b", "msg": "caf\u00e9"}]
    s = w(tmp_path, date(2026, 11, 13), recs)
    assert s.records == 2 and list(chain.read(s)) == recs
    assert chain.verify(tmp_path, "logs", hashes=True, until=date(2026, 11, 13)).problems == []
    w(tmp_path, date(2026, 11, 14), [{"t": "c", "msg": "\u00e9t\u00e9"}])  # ordinary text stays plain UTF-8
    assert "\u00e9t\u00e9".encode() in __import__("gzip").decompress(chain.day_sums(
        tmp_path, "logs", date(2026, 11, 14))[0].gz.read_bytes())


def test_encode_lines_falls_back_to_ascii_escapes():
    assert chain.encode_lines([{"a": "\u00e9"}]) == '{"a":"\u00e9"}\n'.encode()
    assert chain.encode_lines([{"a": "\udc80"}, {"b": "\u00e9"}]) == b'{"a":"\udc80"}\n{"b":"\u00e9"}\n'
    assert chain.encode_lines([]) == b""


def test_sum_naming_another_file_is_unparseable(tmp_path):
    a = w(tmp_path, date(2026, 11, 13), [{"t": "a"}])
    w(tmp_path, date(2026, 11, 14), [{"t": "b"}])
    for bad in ("../../../../etc/passwd", "logs-14.ndjson.gz", ""):
        a.path.write_text(a.path.read_text().replace(
            next(x for x in a.path.read_text().splitlines() if x.startswith("file:")), f"file: {bad}"), newline="\n")
        assert [s.day for s in chain.sums(tmp_path, "logs")] == [date(2026, 11, 14)]
        v = chain.verify(tmp_path, "logs", hashes=False, until=date(2026, 11, 14))
        assert any("logs-13.sum" in p and "unparseable" in p for p in v.problems)


def test_sum_text_exact(tmp_path):
    a = w(tmp_path, date(2026, 11, 13), [{"t": "b"}, {"t": "a"}])
    sha = hashlib.sha256(a.gz.read_bytes()).hexdigest()
    assert a.path.read_bytes() == (
        f"file: logs-13.ndjson.gz\nday: 2026-11-13\nseq: 1\nrecords: 2\nfirst: a\nlast: b\n"
        f"sha256: {sha}\nprevious: \nprevious_sha256: \n"
    ).encode()


# --- Store and seq claims ---

D1, D2, D3 = date(2026, 11, 11), date(2026, 11, 12), date(2026, 11, 13)


def _tk(r):
    return r.get("t")


async def _rows(n, tag="r"):
    yield [{"t": f"{tag}{i}"} for i in range(n)]


def _claim(seq, chain_name="logs"):
    return f".seq/{chain_name}-{seq:010d}"


def _claim_body(st, seq):
    nonce, key = st.read_bytes(_claim(seq)).decode("utf-8").rstrip("\n").split(" ")[:2]
    return nonce, key


async def test_write_refuses_when_seq_already_completed(tmp_path, monkeypatch):
    st = LocalStore(tmp_path)
    await chain.write(st, "logs", D1, _rows(2), _tk)
    stale = chain._scan(st, "logs")          # what a second writer read before the first finished
    await chain.write(st, "logs", D3, _rows(1), _tk)   # completes seq 2 (claim + .sum)
    monkeypatch.setattr(chain, "_scan", lambda *_: stale)
    with pytest.raises(chain.ChainConflict):
        await chain.write(st, "logs", D2, _rows(1), _tk)   # also computes seq 2
    monkeypatch.undo()
    assert [s.seq for s in chain.sums(st, "logs")] == [1, 2]   # nothing new landed
    assert chain.day_sums(st, "logs", D2) == []
    assert not st.exists("2026/Nov/logs-12.ndjson.gz")
    assert _claim_body(st, 2)[1] == "2026/Nov/logs-13.sum"   # the winner's claim is untouched
    assert not list(tmp_path.rglob("*.partial"))


NOW = 1_800_000_000


class SharedStore:
    """A store that is not a LocalStore (as a bucket shared by hosts is), kept on disk here."""
    name = "shared"

    def __init__(self, root):
        self._local = LocalStore(root)

    def __getattr__(self, attr):
        return getattr(self._local, attr)


async def test_fresh_claim_without_sum_is_taken_over_on_local_store(tmp_path, monkeypatch):
    # LocalStore runs under the archive flock: a claim without its .sum is a dead writer's, whatever its age
    monkeypatch.setattr(chain, "_now", lambda: NOW)
    st = LocalStore(tmp_path)
    st.put_bytes(_claim(1), f"killed 2026/Nov/logs-11.sum {NOW}\n".encode(), if_absent=True)
    s = await chain.write(st, "logs", D1, _rows(1), _tk)
    assert (s.seq, s.key) == (1, "2026/Nov/logs-11.sum")
    nonce, key = _claim_body(st, 1)
    assert nonce != "killed" and key == "2026/Nov/logs-11.sum"
    assert chain.verify(st, "logs", hashes=True, until=D1).problems == []


@pytest.mark.parametrize("age", [chain.CLAIM_STALE_SECONDS + 1, None])
async def test_stale_claim_without_sum_is_taken_over(tmp_path, monkeypatch, age):
    monkeypatch.setattr(chain, "_now", lambda: NOW)
    st = SharedStore(tmp_path)
    tail = "" if age is None else f" {NOW - age}"   # no time at all counts as stale
    st.put_bytes(_claim(1), f"deadbeef 2026/Nov/logs-11.sum{tail}\n".encode(), if_absent=True)  # writer died
    s = await chain.write(st, "logs", D1, _rows(1), _tk)
    assert (s.seq, s.key) == (1, "2026/Nov/logs-11.sum")
    nonce, key = _claim_body(st, 1)
    assert nonce != "deadbeef" and len(nonce) == 32 and key == "2026/Nov/logs-11.sum"
    assert st.read_bytes(_claim(1)).decode().endswith(f" {NOW}\n")
    assert chain.verify(st, "logs", hashes=True, until=D1).problems == []


async def test_fresh_claim_without_sum_conflicts(tmp_path, monkeypatch):
    monkeypatch.setattr(chain, "_now", lambda: NOW)
    st = SharedStore(tmp_path)
    body = f"live 2026/Nov/logs-11.sum {NOW - chain.CLAIM_STALE_SECONDS}\n".encode()  # not older than the limit
    st.put_bytes(_claim(1), body, if_absent=True)
    with pytest.raises(chain.ChainConflict):
        await chain.write(st, "logs", D1, _rows(1), _tk)
    assert chain.sums(st, "logs") == []
    assert not st.exists("2026/Nov/logs-11.ndjson.gz")
    assert st.read_bytes(_claim(1)) == body
    assert not list(tmp_path.rglob("*.partial"))


async def test_claim_lost_midwrite_aborts(tmp_path):
    class StealBeforeGz(LocalStore):
        def put_file(self, key, src, *, if_absent):
            if key.endswith(".ndjson.gz"):   # after our claim, before our check of it
                self.put_bytes(_claim(1), b"other 2026/Nov/logs-12.sum 1\n", if_absent=False)
            super().put_file(key, src, if_absent=if_absent)

    st = StealBeforeGz(tmp_path)
    with pytest.raises(chain.ChainConflict):
        await chain.write(st, "logs", D1, _rows(2), _tk)
    assert chain.day_sums(st, "logs", D1) == []
    assert st.read_bytes(_claim(1)) == b"other 2026/Nov/logs-12.sum 1\n"   # not ours: left alone
    assert not list(tmp_path.rglob("*.partial"))


async def test_conflict_at_sum_put_keeps_existing_gz(tmp_path):
    winner_sum = b"winner's .sum\n"

    class WinnerFirst(LocalStore):
        def put_file(self, key, src, *, if_absent):
            if key.endswith(".sum"):   # another writer lands the same day/part first
                other = LocalStore(self.root)
                other.put_bytes("2026/Nov/logs-11.ndjson.gz", b"winner", if_absent=False)
                other.put_bytes(key, winner_sum, if_absent=True)
            super().put_file(key, src, if_absent=if_absent)

    st = WinnerFirst(tmp_path)
    with pytest.raises(chain.ChainConflict):
        await chain.write(st, "logs", D1, _rows(1), _tk)
    assert st.read_bytes("2026/Nov/logs-11.ndjson.gz") == b"winner"
    assert st.read_bytes("2026/Nov/logs-11.sum") == winner_sum
    assert not st.exists(_claim(1))   # ours, so released
    assert not list(tmp_path.rglob("*.partial"))


async def test_orphan_gz_is_overwritten_by_next_write(tmp_path):
    st = LocalStore(tmp_path)
    st.put_bytes("2026/Nov/logs-11.ndjson.gz", b"orphan", if_absent=True)
    s = await chain.write(st, "logs", D1, _rows(2), _tk)
    assert s.gz_key == "2026/Nov/logs-11.ndjson.gz"
    assert list(chain.read(st, s)) == [{"t": "r0"}, {"t": "r1"}]
    assert hashlib.sha256(st.read_bytes(s.gz_key)).hexdigest() == s.sha256


async def test_spool_failure_uploads_nothing(tmp_path):
    class BrokenSpool(LocalStore):
        def spool(self, key):
            if key == "2026/Nov/logs-12.ndjson.gz":
                return self.root / "missing-dir" / "x.partial"   # its directory does not exist
            return super().spool(key)

    st = BrokenSpool(tmp_path)
    await chain.write(st, "logs", D1, _rows(1), _tk)
    before = sorted(st.sum_keys("logs"))
    with pytest.raises(OSError):
        await chain.write(st, "logs", D2, _rows(1), _tk)
    assert sorted(st.sum_keys("logs")) == before
    assert not st.exists(_claim(2)) and st.exists(_claim(1))
    assert not st.exists("2026/Nov/logs-12.ndjson.gz")
    assert not list(tmp_path.rglob("*.partial"))


async def test_verify_reports_duplicate_seq(tmp_path):
    st = LocalStore(tmp_path)
    await chain.write(st, "logs", D1, _rows(1), _tk)
    s2 = await chain.write(st, "logs", D2, _rows(1), _tk)
    text = st.read_bytes(s2.key).decode("utf-8")
    dup = text.replace("logs-12.ndjson.gz", "logs-13.ndjson.gz").replace("day: 2026-11-12", "day: 2026-11-13")
    st.put_bytes("2026/Nov/logs-13.sum", dup.encode("utf-8"), if_absent=True)
    assert [s.seq for s in chain.sums(st, "logs")] == [1, 2, 2]
    problems = chain.verify(st, "logs", hashes=False, until=D3).problems
    assert "seq 2 is claimed by 2 files" in problems


async def test_prune_removes_claims_below_anchor(tmp_path):
    st = LocalStore(tmp_path)
    for d in (D1, D2, D3):
        await chain.write(st, "logs", d, _rows(1), _tk)
    assert all(st.exists(_claim(n)) for n in (1, 2, 3))
    assert chain.prune(st, "logs", D3) == 4
    assert not st.exists(_claim(1)) and not st.exists(_claim(2)) and st.exists(_claim(3))
    v = chain.verify(st, "logs", hashes=True, until=D3)
    assert v.anchor.seq == 3 and v.problems == []


async def test_discard_removes_head_and_its_claim(tmp_path):
    st = LocalStore(tmp_path)
    await chain.write(st, "logs", D1, _rows(1), _tk)
    s2 = await chain.write(st, "logs", D2, _rows(1), _tk)
    chain.discard(st, s2)
    assert not st.exists(s2.key) and not st.exists(s2.gz_key) and not st.exists(_claim(2))
    assert st.exists(_claim(1))
    again = await chain.write(st, "logs", D3, _rows(1), _tk)
    assert again.seq == 2 and _claim_body(st, 2)[1] == "2026/Nov/logs-13.sum"


class _LockedStore(LocalStore):
    """A LocalStore whose deletes of the listed keys fail like an object-locked bucket."""
    def __init__(self, root, locked):
        super().__init__(root)
        self.locked = set(locked)

    def delete(self, key):
        if key in self.locked:
            raise PermissionError(key)
        super().delete(key)


def test_prune_stops_at_a_locked_file_and_logs(tmp_path):
    w(tmp_path, date(2026, 11, 1), [{"t": "a"}])
    w(tmp_path, date(2026, 11, 2), [{"t": "b"}])
    w(tmp_path, date(2026, 11, 3), [{"t": "c"}])
    st = _LockedStore(tmp_path, {"2026/Nov/logs-02.sum"})
    with structlog.testing.capture_logs() as logs:
        assert chain.prune(st, "logs", date(2026, 12, 1)) == 2  # seq 1 only
    assert [s.seq for s in chain.sums(st, "logs")] == [2, 3]
    assert [e["event"] for e in logs] == ["archive_prune_locked"]
    assert chain.verify(st, "logs", hashes=True, until=date(2026, 11, 3)).problems == []
