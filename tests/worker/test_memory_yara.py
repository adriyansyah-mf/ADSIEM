# tests/worker/test_memory_yara.py
"""Memory YARA matches in new risky processes (agent/internal/memscan
watch.go) decode with decoders/memory_yara_match.yaml and alert by
severity."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")


def line(severity):
    # As ProcWatcher.scanOne formats it (TestScanOneReportsMatches).
    return ('event=memory_yara_match pid=9 image="C:\\\\Users\\\\a\\\\Downloads\\\\x.exe" rule="Stealer_Unpacked" '
            f'namespace="community/stealers" severity={severity} address=0x1234 region=0x1000 perms=rw- kind=private '
            'strings="$a@0x1234: x" trigger=process_start pass=1')


def _load(pattern):
    return [open(p).read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


@pytest.fixture(scope="module")
def decoders():
    import yaml
    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    return dec


@pytest.fixture(scope="module")
def rules():
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return sig


def test_decodes(decoders):
    ev, name = decoders.decode_named("memory_yara", line("critical"))
    assert name == "memory_yara_match"
    assert ev["yara.rule"] == "Stealer_Unpacked" and ev["yara.severity"] == "critical"
    assert ev["process.executable"] == "C:\\Users\\a\\Downloads\\x.exe" and ev["memory.permissions"] == "rw-"
    assert ev["memory.pass"] == "1"


@pytest.mark.parametrize("severity,title,level", [
    ("critical", "YARA Rule Matched In A New Process's Memory", "critical"),
    ("high", "YARA Rule Matched In A New Process's Memory", "critical"),
    ("medium", "YARA Rule (Low Or Medium) Matched In A New Process's Memory", "medium"),
])
def test_alerts(decoders, rules, severity, title, level):
    raw = line(severity)
    ev, _ = decoders.decode_named("memory_yara", raw)
    flat = {**ev, "log_type": "memory_yara", "raw_message": raw, "hostname": "h", "group_id": "default"}
    assert {(m["title"], m["level"]) for m in asyncio.run(rules.evaluate(flat))} == {(title, level)}
