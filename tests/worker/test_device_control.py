# tests/worker/test_device_control.py
"""Device control (agent/internal/devcontrol): lines decode and alert."""
import asyncio
import glob
import os

import pytest
import yaml

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")

PHONE = 'event=device_control action=blocked class=portable name="Galaxy S23" id="USB\\VID_04E8&PID_6860\\R58N"'
BT = 'event=device_control action=connected class=bluetooth name="JBL Flip" id="a4c3f0112233"'
REAPPLIED = ('event=device_control action=reapplied setting=usb_read_only '
             'why="the policy value had been removed or changed"')
APPLIED = "event=device_control action=applied setting=portable_block"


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


def titles(engines, line):
    dec, sig = engines
    event, name = dec.decode_named("device_control", line)
    return event, {m["title"] for m in asyncio.run(sig.evaluate(dict(event, raw_message=line, log_type="device_control")))}


def test_devices(engines):
    event, fired = titles(engines, PHONE)
    assert event["device.name"] == "Galaxy S23" and event["device_control.action"] == "blocked"
    assert fired == {"Phone Or Camera Connected"}
    assert titles(engines, BT)[1] == {"Bluetooth Device Paired"}


def test_policy_lines(engines):
    assert titles(engines, REAPPLIED)[1] == {"Device Control Policy Was Removed"}
    assert not titles(engines, APPLIED)[1]
