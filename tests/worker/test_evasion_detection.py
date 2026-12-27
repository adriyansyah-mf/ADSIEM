# tests/worker/test_evasion_detection.py
"""The agent's evasion_detection lines (agent/internal/memscan tamper.go:
AMSI/ETW patches and hardware breakpoints inside a process) decode with
decoders/evasion_detection.yaml and raise the matching rule."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")
PS = 'C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe'


def patch(kind="amsi_patch", fn="amsi.dll!AmsiScanBuffer", shape="early_return"):
    # As memscan.TamperEvent.Line formats it (see TestTamperLineAndDedup).
    return (f'event={kind} pid=4242 image="{PS}" function="{fn}" shape={shape} '
            'bytes=b857000780c3896c2410488974241857 expected=48895c2408488 trigger=sweep')


BREAKPOINT = (f'event=hw_breakpoint pid=4242 image="{PS}" function="amsi.dll!AmsiScanBuffer" tid=77 '
              'detail="Dr0=amsi.dll!AmsiScanBuffer" trigger=set_thread_context')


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


def _titles(decoders, rules, raw):
    event, _ = decoders.decode_named("evasion_detection", raw)
    flat = {**event, "log_type": "evasion_detection", "raw_message": raw, "hostname": "h", "group_id": "default"}
    return {(m["title"], m["level"]) for m in asyncio.run(rules.evaluate(flat))}


def test_patch_line_decodes(decoders):
    event, name = decoders.decode_named("evasion_detection", patch())
    assert name == "evasion_detection"
    assert event["event.action"] == "amsi_patch" and event["event.category"] == "malware"
    assert event["process.executable"] == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert str(event["process.pid"]) == "4242"
    assert event["evasion.function"] == "amsi.dll!AmsiScanBuffer" and event["evasion.shape"] == "early_return"
    assert event["evasion.bytes"].startswith("b857000780c3") and event["evasion.trigger"] == "sweep"


def test_breakpoint_line_decodes(decoders):
    event, _ = decoders.decode_named("evasion_detection", BREAKPOINT)
    assert event["event.action"] == "hw_breakpoint"
    assert str(event["process.thread.id"]) == "77"
    assert event["evasion.detail"] == "Dr0=amsi.dll!AmsiScanBuffer"
    assert event["evasion.trigger"] == "set_thread_context"


@pytest.mark.parametrize("raw,title,level", [
    (patch(), "AMSI Function Patched In Process", "high"),
    (patch(shape="modified"), "AMSI Function Modified In Process", "medium"),
    (patch("etw_patch", "ntdll.dll!EtwEventWrite"), "User-Mode ETW Function Patched In Process", "high"),
    (patch("etw_patch", "ntdll.dll!NtTraceEvent", "modified"), "User-Mode ETW Function Modified In Process", "medium"),
    (BREAKPOINT, "Hardware Breakpoint On AMSI Or ETW Function", "high"),
    # memscan inject.go (TestSweepReportsInjectionOnce)
    ('event=injected_pe pid=9 image="C:\\\\Users\\\\a\\\\x.exe" function="0x10000" '
     'detail="address=0x10000 size=20480 perms=r--" trigger=sweep', "Program Image In Private Memory", "high"),
    ('event=injected_elf pid=9 image="/usr/bin/python3" function="0x7f0000000000" '
     'detail="address=0x7f0000000000 size=8192 perms=r-x" trigger=sweep', "Program Image In Private Memory", "high"),
    ('event=unbacked_thread pid=9 image="C:\\\\Windows\\\\System32\\\\svchost.exe" function="0x10000" tid=12 '
     'detail="start=0x10040 region=0x10000 size=65536 perms=r-x" trigger=sweep',
     "Thread Started In Private Executable Memory", "high"),
    # rootkit.Hidden.Line (TestFindHiddenProcess)
    ('event=hidden_process pid=666 image="/dev/shm/.k" function="kworker_x" '
     'detail="found by signal+stat, missing from the /proc listing" trigger=sweep',
     "Process Hidden From The Process List", "critical"),
])
def test_alerts(decoders, rules, raw, title, level):
    assert _titles(decoders, rules, raw) == {(title, level)}
