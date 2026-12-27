# tests/worker/test_credential_protection.py
"""Credential protection (agent/internal/credguard): the agent's lines and the
CodeIntegrity events of LSA protection decode and raise the right alerts."""
import asyncio
import glob
import os

import pytest
import yaml

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")

# As credguard formats them (credguard_test.go).
REAPPLIED = "event=credential_protection action=reapplied mode=enforce setting=wdigest value=0 previous=1"
WEAK_WDIGEST = ('event=credential_protection action=weak mode=audit setting=wdigest value=1 want=0 '
                'why="WDigest keeps no cleartext password in LSASS"')
WEAK_PPL = ('event=credential_protection action=weak mode=audit setting=lsa_protection value=absent want=2 '
            'why="LSASS runs as a protected process"')
HARDENED = ('event=credential_protection action=hardened mode=enforce setting=lsa_protection value=2 '
            'previous=absent restart=needed why="LSASS runs as a protected process"')
FAILED = ('event=credential_protection action=failed mode=enforce setting=credential_guard '
          'error="Access is denied."')
STATE = ('event=credential_protection action=state mode=audit lsa_protection_running=false '
         'credential_guard_running=true vbs_running=true build=26100')
CI = ('EventID={id} Channel="Microsoft-Windows-CodeIntegrity/Operational" '
      'Provider="Microsoft-Windows-CodeIntegrity" Computer="WIN01" RecordID="9" '
      'FileName="\\Device\\HarddiskVolume3\\Windows\\System32\\evilssp.dll" '
      'ProcessName="{proc}"')
LSASS = "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe"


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


def test_reapplied_is_high(engines):
    event, name, fired = titles(engines, "credential_protection", REAPPLIED)
    assert name == "credential_protection"
    assert event["credential_protection.setting"] == "wdigest" and event["credential_protection.previous"] == "1"
    assert "Credential Protection Setting Was Weakened" in fired


def test_wdigest_on_in_audit(engines):
    assert "WDigest Cleartext Password Caching Is On" in titles(engines, "credential_protection", WEAK_WDIGEST)[2]
    # a weak LSA protection setting is posture, not an alert
    assert not titles(engines, "credential_protection", WEAK_PPL)[2]


def test_failed_and_quiet_lines(engines):
    assert "Agent Could Not Apply Credential Protection" in titles(engines, "credential_protection", FAILED)[2]
    for line in (HARDENED, STATE):
        assert not titles(engines, "credential_protection", line)[2], line
    event = titles(engines, "credential_protection", STATE)[0]
    assert event["credential_protection.credential_guard_running"] == "true"


@pytest.mark.parametrize("event_id,proc,title", [
    ("3065", LSASS, "LSA Protection Would Refuse A Plug-in (Audit)"),
    ("3066", LSASS, "LSA Protection Would Refuse A Plug-in (Audit)"),
    ("3033", LSASS, "LSA Protection Refused A Plug-in"),
    ("3063", LSASS, "LSA Protection Refused A Plug-in"),
])
def test_lsa_codeintegrity_events(engines, event_id, proc, title):
    fired = titles(engines, "windows_codeintegrity", CI.format(id=event_id, proc=proc))[2]
    assert {t for t in fired if t.startswith("LSA Protection")} == {title}


def test_signing_block_of_another_process_is_not_lsa(engines):
    fired = titles(engines, "windows_codeintegrity",
                   CI.format(id="3033", proc="\\Device\\HarddiskVolume3\\Program Files\\Office\\WINWORD.EXE"))[2]
    assert not {t for t in fired if t.startswith("LSA Protection")}
