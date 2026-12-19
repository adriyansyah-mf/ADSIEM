# tests/worker/test_agent_status_decoders.py
"""Lines the agent sent with no decoder (local_detection, firewall_gate,
windows_etw_status) decode, and the agent's own detections and a host that
released its own isolation raise alerts (rules/agent_local_detection*.yaml,
rules/agent_isolation_released_offline.yaml)."""
import asyncio
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest
import yaml
from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")
LOCAL = "Agent Local Detection: Brute Force Or Port Scan Seen On The Host"
WEBSHELL = "Agent Local Detection: Possible Web Shell Upload"
RELEASED = "Host Isolation Released Itself: Server Unreachable"


def _read(path):
    with open(path) as fh:
        return fh.read()


@pytest.fixture(scope="module")
def engines():
    def load(pattern):
        return [_read(f) for f in sorted(glob.glob(os.path.join(ROOT, pattern)))]

    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    sig = SigmaEngine()
    sig.load_from_yaml_list(load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    return dec, sig


def run(engines, log_type, raw, host="h1"):
    dec, sig = engines
    decoded, name = dec.decode_named(log_type, raw)
    assert name == log_type, (name, raw)
    event = dict(decoded, raw_message=raw, log_type=log_type, hostname=host)
    return decoded, {m["title"] for m in asyncio.run(sig.evaluate(event))}


def detection(rule, ip, blocked=True, err=None):
    # as detect.Engine.Emit marshals detect.Detection
    d = {"rule": rule, "title": "Local: x", "severity": "high", "group": ip, "count": 5, "window_seconds": 60,
         "blocked": blocked, "blocked_for_seconds": 600 if blocked else 0, "detected_at": "2026-12-20T01:00:00Z"}
    if err:
        d["block_error"] = err
    return json.dumps(d)


def test_local_bruteforce_decodes_and_alerts(engines):
    decoded, got = run(engines, "local_detection", detection("ssh_bruteforce", "203.0.113.9"), host="ld1")
    assert decoded["source.ip"] == "203.0.113.9"
    assert decoded["local_detection.rule"] == "ssh_bruteforce"
    assert decoded["event.action"] == "local_detection"
    assert LOCAL in got and WEBSHELL not in got


def test_local_block_failure_is_kept(engines):
    decoded, got = run(engines, "local_detection",
                       detection("windows_logon_bruteforce", "198.51.100.4", blocked=False, err="entry cap"), host="ld2")
    assert decoded["error.message"] == "entry cap"
    assert LOCAL in got


def test_local_webshell_is_critical_rule(engines):
    _, got = run(engines, "local_detection", detection("webshell_upload", "192.0.2.77", blocked=False), host="ld3")
    assert WEBSHELL in got and LOCAL not in got


def firewall(event, error="", **kw):
    # as firewall.Engine.emit marshals it
    d = {"event": event, "rule_id": "", "action": "", "cidr": "", "proto": "", "port": 0, "direction": "",
         "ttl": 0, "reason": "", "backend": "nft", "dry_run": False, "error": error, "ts": "2026-12-20T01:00:00Z"}
    d.update(kw)
    return json.dumps(d)


def test_isolation_released_offline_alerts(engines):
    decoded, got = run(engines, "firewall_gate",
                       firewall("firewall_unisolated", "server unreachable for 1h0m0s", action="isolate"), host="fw1")
    assert decoded["event.action"] == "firewall_unisolated"
    assert RELEASED in got


def test_operator_release_does_not_alert(engines):
    _, got = run(engines, "firewall_gate", firewall("firewall_unisolated", action="isolate"), host="fw2")
    assert RELEASED not in got


def test_firewall_rule_events_decode(engines):
    decoded, _ = run(engines, "firewall_gate",
                     firewall("firewall_rule_applied", rule_id="r1", action="block", cidr="203.0.113.0/24",
                              direction="both", ttl=600, reason="case 42"), host="fw3")
    assert decoded["firewall.cidr"] == "203.0.113.0/24"
    assert decoded["firewall.action"] == "block"
    assert decoded["event.category"] == "configuration"


def test_etw_status_decodes():
    dec = DecoderEngine()
    dec.load_from_yaml_list([_read(os.path.join(ROOT, "decoders/windows_etw_status.yaml"))])
    # as winsensor.statusLine formats it
    raw = ('EventID=255 Channel="ETW" Provider="SIEMAgent" Dropped="12" DroppedTotal="40" WritesDropped="0" '
           'WritesDroppedTotal="3" OpensDropped="0" WritesUnresolved="1" FastMismatches="0" FastDecodeOff="false"')
    decoded, name = dec.decode_named("windows_etw_status", raw)
    assert name == "windows_etw_status"
    assert decoded["sensor.dropped"] == "12" and decoded["sensor.dropped_total"] == "40"
    assert decoded["event.action"] == "sensor_status"
