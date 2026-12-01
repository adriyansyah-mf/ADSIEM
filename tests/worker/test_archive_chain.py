import asyncio
import hashlib
from datetime import date

from worker.archive import chain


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
