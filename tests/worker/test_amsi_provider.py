# tests/worker/test_amsi_provider.py
"""The agent's AMSI provider (agent/internal/amsi): its lines and the
script_scan verdict it adds decode and raise the right alerts."""
import asyncio
import glob
import os

import pytest
import yaml

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")

# As scriptscan.Judge and amsi.Guard format them (judge_test.go, guard_test.go).
BLOCKED = ('event=script_scan action=blocked severity=high app="PowerShell_C:\\Windows\\System32\\'
           'WindowsPowerShell\\v1.0\\powershell.exe_10.0.26100.1" image="C:\\Windows\\System32\\'
           'WindowsPowerShell\\v1.0\\powershell.exe" pid=200 sha256=ab12 '
           'rules="builtin/scripts_loaders/ADSIEM_Script_AMSI_Bypass" excerpt="[Ref].Assembly.GetType"')
REREGISTERED = ('event=amsi_provider action=reregistered '
                'why="the provider registration was removed or changed; put back"')
SQUATTED = 'event=amsi_provider action=failed mode=on error="amsi: the pipe name is held by another process"'
REGISTERED = "event=amsi_provider action=registered"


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


def test_blocked_script(engines):
    event, name, fired = titles(engines, "script_scan", BLOCKED)
    assert event["script.action"] == "blocked"
    assert "Malicious Script Blocked Before It Ran" in fired
    assert "Malicious Script Stopped" not in fired


def test_provider_lines(engines):
    event, name, fired = titles(engines, "amsi_provider", REREGISTERED)
    assert name == "amsi_provider" and event["amsi_provider.action"] == "reregistered"
    assert "Agent AMSI Provider Registration Was Removed" in fired
    event, _, fired = titles(engines, "amsi_provider", SQUATTED)
    assert "pipe name is held" in event["error.message"]
    assert "Agent Could Not Run Its AMSI Provider" in fired
    assert not titles(engines, "amsi_provider", REGISTERED)[2]
