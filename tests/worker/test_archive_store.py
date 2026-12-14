from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest

from worker.archive.store import Exists, LocalStore, as_store

KEY = "2026/Dec/logs-01.sum"


def _put(s, key, data, **kw):
    src = s.spool(key)
    src.write_bytes(data)
    s.put_file(key, src, **kw)
    return src


def test_put_file_if_absent_refuses_existing(tmp_path):
    s = LocalStore(tmp_path)
    _put(s, KEY, b"a", if_absent=True)
    src2 = s.spool(KEY)
    src2.write_bytes(b"b")
    with pytest.raises(Exists):
        s.put_file(KEY, src2, if_absent=True)
    assert s.read_bytes(KEY) == b"a"
    assert not src2.exists()  # a refused put still consumes its spool file


def test_put_file_replaces_when_not_if_absent(tmp_path):
    s = LocalStore(tmp_path)
    src = _put(s, KEY, b"a", if_absent=False)
    assert not src.exists()
    _put(s, KEY, b"b", if_absent=False)
    assert s.read_bytes(KEY) == b"b"
    with s.open(KEY) as f:
        assert f.read() == b"b"


def test_put_bytes_if_absent(tmp_path):
    s = LocalStore(tmp_path)
    s.put_bytes("a/b/k", b"one", if_absent=True)
    with pytest.raises(Exists):
        s.put_bytes("a/b/k", b"two", if_absent=True)
    assert s.read_bytes("a/b/k") == b"one"
    s.put_bytes("a/b/k", b"three", if_absent=False)
    assert s.read_bytes("a/b/k") == b"three"
    assert s.exists("a/b/k")


def test_sum_keys_matches_layout_only(tmp_path):
    s = LocalStore(tmp_path)
    for k in ("2026/Dec/logs-01.sum", "2026/Dec/logs-01.2.sum", "2026/Dec/alerts-01.sum",
              ".seq/logs-0000000001", "2026/logs-01.sum"):
        s.put_bytes(k, b"x", if_absent=False)
    assert sorted(s.sum_keys("logs")) == ["2026/Dec/logs-01.2.sum", "2026/Dec/logs-01.sum"]


def test_spool_is_partial_beside_target(tmp_path):
    p = LocalStore(tmp_path).spool("2026/Dec/logs-01.ndjson.gz")
    assert p == tmp_path / "2026/Dec/logs-01.ndjson.gz.partial"
    assert p.parent.is_dir()


def test_size_none_and_delete_missing_ok(tmp_path):
    s = LocalStore(tmp_path)
    assert s.size(KEY) is None
    assert not s.exists(KEY)
    s.delete(KEY)  # missing is fine
    s.put_bytes(KEY, b"abc", if_absent=False)
    assert s.size(KEY) == 3
    s.delete(KEY)
    assert s.size(KEY) is None


def test_usable_false_for_missing_root(tmp_path):
    assert not LocalStore(tmp_path / "nope").usable()
    assert LocalStore(tmp_path).usable()
    assert LocalStore(tmp_path).free_bytes() > 0


def test_as_store_wraps_path(tmp_path):
    assert isinstance(as_store(tmp_path), LocalStore)
    assert isinstance(as_store(str(tmp_path)), LocalStore)
    store = LocalStore(tmp_path)
    assert as_store(store) is store and store.name == "local"


def test_put_bytes_if_absent_failed_write_leaves_key_absent(tmp_path, monkeypatch):
    s = LocalStore(tmp_path)
    real = Path.write_bytes

    def boom(self, data):
        real(self, data[:1])  # a truncated write, then the failure
        raise OSError("disk full")

    monkeypatch.setattr(Path, "write_bytes", boom)
    with pytest.raises(OSError):
        s.put_bytes(KEY, b"abc", if_absent=True)
    monkeypatch.undo()
    assert not s.exists(KEY)
    assert not list(tmp_path.rglob("*.partial"))
    s.put_bytes(KEY, b"abc", if_absent=True)
    assert s.read_bytes(KEY) == b"abc"


def test_put_file_link_failure_keeps_spool(tmp_path, monkeypatch):
    s = LocalStore(tmp_path)
    src = s.spool(KEY)
    src.write_bytes(b"big")

    def fail(*a, **k):
        raise OSError(errno.EIO, "disk error")

    monkeypatch.setattr(os, "link", fail)
    with pytest.raises(OSError):
        s.put_file(KEY, src, if_absent=True)
    assert src.read_bytes() == b"big"
    assert not s.exists(KEY)


def _no_links(monkeypatch, code=errno.EPERM):
    def deny(*a, **k):
        raise OSError(code, "links not supported")
    monkeypatch.setattr(os, "link", deny)


@pytest.mark.parametrize("code", [errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.EACCES, errno.ENOSYS])
def test_put_file_without_hard_links_falls_back_to_replace(tmp_path, monkeypatch, code):
    s = LocalStore(tmp_path)
    _no_links(monkeypatch, code)
    src = _put(s, KEY, b"abc", if_absent=True)
    assert s.read_bytes(KEY) == b"abc" and not src.exists()


def test_put_bytes_without_hard_links_succeeds(tmp_path, monkeypatch):
    s = LocalStore(tmp_path)
    _no_links(monkeypatch)
    s.put_bytes(KEY, b"abc", if_absent=True)
    assert s.read_bytes(KEY) == b"abc"
    assert not list(tmp_path.rglob("*.partial"))


def test_put_file_without_hard_links_still_refuses_existing(tmp_path, monkeypatch):
    s = LocalStore(tmp_path)
    _put(s, KEY, b"first", if_absent=True)
    _no_links(monkeypatch)
    src = s.spool(KEY)
    src.write_bytes(b"second")
    with pytest.raises(Exists):
        s.put_file(KEY, src, if_absent=True)
    assert s.read_bytes(KEY) == b"first" and not src.exists()
