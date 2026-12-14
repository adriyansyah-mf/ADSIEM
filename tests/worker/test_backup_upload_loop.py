"""The backup-upload service loop in docker-compose.yml, run once against a temp dir with a stub uploader."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

COMPOSE = Path(os.environ.get("COMPOSE_FILE_UNDER_TEST",
                              Path(__file__).resolve().parents[2] / "docker-compose.yml"))
SH = shutil.which("sh") or shutil.which("bash")

pytestmark = pytest.mark.skipif(SH is None, reason="needs a POSIX shell")


def _service():
    return yaml.safe_load(COMPOSE.read_text())["services"]["backup-upload"]


def _run_once(tmp_path, dump_exists):
    pending = tmp_path / "pending"
    pending.mkdir()
    dump = tmp_path / "adsiem-1.dump"
    if dump_exists:
        dump.write_text("x")
    (pending / "a.req").write_text(dump.as_posix())
    calls = tmp_path / "calls"
    script = _service()["entrypoint"][2].replace("$$", "$")
    script = script.replace("/backups/postgres/.upload-pending", pending.as_posix())
    script = script.replace("python -m worker.backup_upload", f"echo >> {calls.as_posix()}")
    script = script.replace("sleep 60", "exit 0")
    r = subprocess.run([SH, "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return pending, calls


def test_request_for_missing_dump_is_skipped_not_retried(tmp_path):
    pending, calls = _run_once(tmp_path, dump_exists=False)
    assert (pending / "a.req.skipped").exists()
    assert not (pending / "a.req").exists()
    assert not calls.exists()


def test_request_for_existing_dump_is_uploaded_and_done(tmp_path):
    pending, calls = _run_once(tmp_path, dump_exists=True)
    assert (pending / "a.req.done").exists()
    assert calls.exists()


def test_object_lock_days_passed_with_empty_safe_default():
    assert _service()["environment"]["ARCHIVE_S3_OBJECT_LOCK_DAYS"] == "${ARCHIVE_S3_OBJECT_LOCK_DAYS:-0}"
