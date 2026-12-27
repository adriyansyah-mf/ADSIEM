# tests/worker/test_boot_record.py
"""Boot record guard (agent/internal/bootguard) and remote SMB encryption
(agent/internal/ransomguard smb.go): lines decode and raise the right alerts."""
import asyncio
import glob
import os

import pytest
import yaml

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")

RESTORED = (r'event=boot_record action=restored disk=\\.\PhysicalDrive0 regions=boot_code suspicious=true '
            'why="boot code of no known boot loader" sha256=aa previous=bb')
CHANGED_OK = ('event=boot_record action=changed disk=/dev/sda regions=boot_code suspicious=false why="" '
              'sha256=cc previous=bb')
FAILED = ('event=boot_record action=failed disk=/dev/sda regions=partition_table,signature suspicious=true '
          'why="boot signature removed" sha256=aa previous=bb error="permission denied"')
REMOTE = ('detection=extension_change confirmed=true response=remote_stopped Files=40 Extension=".locked" '
          'TargetFilename="D:\\Shares\\Finance\\q3.xlsx.locked" Entropy=7.99 Image="System" Comm="System" '
          'PID=4 PPID=0 User=0 Isolated=false Remote="users=mallory clients=10.0.0.66 blocked=10.0.0.66"')


def _load(pattern):
    return [open(p).read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


@pytest.fixture(scope="module")
def engines():
    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return dec, sig


def titles(engines, log_type, line):
    dec, sig = engines
    event, name = dec.decode_named(log_type, line)
    return event, name, {m["title"] for m in asyncio.run(sig.evaluate(dict(event, raw_message=line, log_type=log_type)))}


def test_boot_record_lines(engines):
    event, name, fired = titles(engines, "boot_record", RESTORED)
    assert name == "boot_record" and event["boot_record.action"] == "restored"
    assert "Disk Boot Record Overwritten" in fired
    _, _, fired = titles(engines, "boot_record", CHANGED_OK)
    assert fired == {"Disk Boot Record Changed"}
    _, _, fired = titles(engines, "boot_record", FAILED)
    assert {"Disk Boot Record Overwritten", "Agent Could Not Put A Boot Record Back"} <= fired


def test_remote_smb_encryption(engines):
    event, _, fired = titles(engines, "ransomware_activity", REMOTE)
    assert event["ransomware.remote"].startswith("users=mallory")
    assert "Ransomware Encrypting Shares From Another Computer" in fired
