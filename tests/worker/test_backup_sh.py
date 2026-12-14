"""scripts/backup.sh --once with a stub pg_dump: the S3 upload runs only when enabled."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "backup.sh"
SH = shutil.which("sh") or shutil.which("bash")

pytestmark = pytest.mark.skipif(SH is None, reason="needs a POSIX shell")


def _run(tmp_path, *, enabled=None, upload_ok=True, default_cmd=False):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "pg_dump").write_text(
        '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = --file ] && out=$2; shift; done\necho data > "$out"\n')
    calls = tmp_path / "calls"
    (bin_ / "upload").write_text(f'#!/bin/sh\necho "$@" >> {calls.as_posix()}\n{"exit 0" if upload_ok else "exit 1"}\n')
    for p in bin_.iterdir():
        p.chmod(0o755)
    root = tmp_path / "b"
    # backup.sh hardcodes /backups; run a copy with the paths rewritten and chown stripped
    text = SCRIPT.read_text().replace("/backups", root.as_posix())
    text, n = re.subn(r'chown "\$\{ES_SNAPSHOT_OWNER:-1000:0\}"', "true", text)
    assert n == 1, "backup.sh chown line changed; update this test"
    script = tmp_path / "backup.sh"
    script.write_text(text)
    env = {**os.environ, "PATH": f"{bin_.as_posix()}:{os.environ['PATH']}",
           "BACKUP_UPLOAD_CMD": (bin_ / "upload").as_posix()}
    env.pop("BACKUP_S3_ENABLED", None)
    if default_cmd:
        env.pop("BACKUP_UPLOAD_CMD")
    if enabled is not None:
        env["BACKUP_S3_ENABLED"] = enabled
    r = subprocess.run([SH, str(script), "--once"], env=env, capture_output=True, text=True)
    return r, root / "postgres", calls


def test_upload_skipped_by_default(tmp_path):
    r, dumps, calls = _run(tmp_path)
    assert r.returncode == 0, r.stderr
    assert len(list(dumps.glob("adsiem-*.dump"))) == 1
    assert not calls.exists()


def test_upload_skipped_when_false(tmp_path):
    r, _, calls = _run(tmp_path, enabled="false")
    assert r.returncode == 0 and not calls.exists()


def test_upload_invoked_when_enabled(tmp_path):
    r, dumps, calls = _run(tmp_path, enabled="true")
    assert r.returncode == 0, r.stderr
    dump = next(dumps.glob("adsiem-*.dump"))
    assert calls.read_text().strip().endswith(dump.name)


def test_failed_upload_keeps_dump_and_does_not_fail_backup(tmp_path):
    r, dumps, calls = _run(tmp_path, enabled="true", upload_ok=False)
    assert r.returncode == 0, r.stderr
    assert len(list(dumps.glob("adsiem-*.dump"))) == 1
    assert (dumps / ".last-success").exists()
    assert "upload FAILED" in r.stderr


def test_default_handoff_writes_request_file(tmp_path):
    r, dumps, _ = _run(tmp_path, enabled="true", default_cmd=True)
    assert r.returncode == 0, r.stderr
    dump = next(dumps.glob("adsiem-*.dump"))
    assert (dumps / ".upload-pending" / (dump.name + ".req")).read_text().strip().endswith(dump.name)
