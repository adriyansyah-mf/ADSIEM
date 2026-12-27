# tests/worker/test_dotnet_memory_assembly.py
"""The agent's .NET in-memory assembly lines (agent/internal/winsensor
dotnet.go) decode with decoders/win_etw_dotnet_assembly.yaml and raise the
rule for the host process or the tool's name."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")


def line(image, assembly):
    # As dotnetTracker.moduleLoad formats it (see TestDotNetModuleLoad).
    image = image.replace("\\", "\\\\")
    return f'event=dotnet_memory_assembly pid=4242 image="{image}" user="CORP\\\\alice" assembly="{assembly}"'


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
    event, _ = decoders.decode_named("windows_etw_dotnet", raw)
    flat = {**event, "log_type": "windows_etw_dotnet", "raw_message": raw, "hostname": "h", "group_id": "default"}
    return {(m["title"], m["level"]) for m in asyncio.run(rules.evaluate(flat))}


def test_decodes(decoders):
    event, name = decoders.decode_named("windows_etw_dotnet",
                                        line(r"C:\Windows\System32\rundll32.exe", "Loader"))
    assert name == "win_etw_dotnet_assembly"
    assert event["event.action"] == "dotnet_memory_assembly"
    assert event["process.executable"] == r"C:\Windows\System32\rundll32.exe"
    assert event["dotnet.assembly"] == "Loader" and event["user.name"] == "CORP\\alice"


@pytest.mark.parametrize("image,assembly,want", [
    (r"C:\Windows\System32\rundll32.exe", "Loader",
     {(".NET Assembly Loaded From Memory By A Script Host, LOLBin Or Office", "high")}),
    (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "Helper",
     {(".NET Assembly Loaded From Memory By PowerShell", "medium")}),
    (r"C:\Users\a\AppData\Local\Temp\beacon.exe", "Rubeus",
     {("Known Offensive .NET Tool Loaded From Memory", "critical")}),
    (r"C:\Program Files\Vendor\App.exe", "Costura.Embedded", set()),
])
def test_alerts(decoders, rules, image, assembly, want):
    assert _titles(decoders, rules, line(image, assembly)) == want
