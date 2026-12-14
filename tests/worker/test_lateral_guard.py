# tests/worker/test_lateral_guard.py
"""The agent's lateral movement guard lines (agent/internal/lateral) decode
with decoders/lateral_guard.yaml and raise the inbound and failed alerts."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402
import yaml  # noqa: E402

from worker.decoder_engine import DecoderEngine  # noqa: E402
from worker.sigma_engine import SigmaEngine  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "../..")

# As lateral.Guard formats them (see TestGuardApply, TestGuardObserveReportsOutsiders).
INBOUND = ('event=lateral_guard action=inbound mode=audit src=10.0.3.3 port=445 service=smb pid=4 '
           'image="System"')
ENFORCED = ('event=lateral_guard action=enforced mode=block ports=22,445 allow="10.0.0.0/8,127.0.0.0/8" '
            'backend=netsh/wfp')
FAILED = ('event=lateral_guard action=failed mode=block ports=22,445 '
          'error="lateral_allow is empty: name the jump hosts and admin networks that manage this host first"')


def _load(pattern):
    return [open(p).read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


@pytest.fixture(scope="module")
def decoders():
    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    return dec


@pytest.fixture(scope="module")
def rules():
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return sig


def _decode(decoders, rules, raw):
    event, name = decoders.decode_named("lateral_guard", raw)
    assert name == "lateral_guard"
    flat = {**event, "log_type": "lateral_guard", "raw_message": raw, "hostname": "h", "group_id": "default"}
    return event, {(m["title"], m["level"]) for m in asyncio.run(rules.evaluate(flat))}


def test_inbound(decoders, rules):
    event, alerts = _decode(decoders, rules, INBOUND)
    assert event["source.ip"] == "10.0.3.3" and event["destination.port"] == "445"
    assert event["network.protocol"] == "smb" and event["process.executable"] == "System"
    assert event["event.action"] == "lateral_guard"
    assert alerts == {("Admin Connection From Outside The Allowed Networks", "medium")}


def test_enforced_is_quiet(decoders, rules):
    event, alerts = _decode(decoders, rules, ENFORCED)
    assert event["lateral.allow"] == "10.0.0.0/8,127.0.0.0/8" and event["lateral.backend"] == "netsh/wfp"
    assert alerts == set()


def test_failed(decoders, rules):
    event, alerts = _decode(decoders, rules, FAILED)
    assert event["error.message"].startswith("lateral_allow is empty")
    assert alerts == {("Agent Could Not Block Lateral Movement", "medium")}
