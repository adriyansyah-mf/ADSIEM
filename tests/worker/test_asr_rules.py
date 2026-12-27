# tests/worker/test_asr_rules.py
"""Server rules that cover Defender ASR rules the agent's IOA chains do not:
WMI permanent subscriptions (WMI-Activity 5861) and booting into Safe Mode."""
import asyncio
import glob
import os

import pytest
import yaml

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")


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


def wmi(consumer):
    return ('EventID=5861 Channel="Microsoft-Windows-WMI-Activity/Operational" '
            'Provider="Microsoft-Windows-WMI-Activity" Computer="WIN01" RecordID="44" Namespace="//./root/subscription" '
            'ESS="Updater" CONSUMER="' + consumer + '" '
            'PossibleCause="Binding EventFilter: instance of __EventFilter { Query = \\"SELECT * FROM __InstanceModificationEvent\\"; };"')


def proc(image, cmd):
    return (f'EventID=1 Channel="ETW" Provider="Microsoft-Windows-Kernel-Process" ProcessId="4321" '
            f'Image="{image}" CommandLine="{cmd}" User="WIN01\\alice" ParentProcessId="1000" '
            r'ParentImage="C:\Windows\System32\cmd.exe"')


def test_wmi_permanent_subscription(engines):
    event, name, fired = titles(engines, "windows_wmi_activity",
                                wmi('CommandLineEventConsumer=\\"Updater\\"'))
    assert name == "win_wmi_activity" and event["wmi.filter"] == "Updater"
    assert "WMI Permanent Event Subscription Registered" in fired
    assert "WMI Permanent Event Subscription Registered" not in titles(
        engines, "windows_wmi_activity", wmi('NTEventLogEventConsumer=\\"SCM Event Log Consumer\\"'))[2]


def test_safe_mode_boot(engines):
    bcd = r"C:\Windows\System32\bcdedit.exe"
    assert "Boot Into Safe Mode Was Set" in titles(
        engines, "windows_etw_process", proc(bcd, "bcdedit /set {current} safeboot minimal"))[2]
    assert "Boot Into Safe Mode Was Set" not in titles(
        engines, "windows_etw_process", proc(bcd, "bcdedit /deletevalue {current} safeboot"))[2]
