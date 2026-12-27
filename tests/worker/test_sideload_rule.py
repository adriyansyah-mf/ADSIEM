# tests/worker/test_sideload_rule.py
"""Image loads with the agent's signature fields (winsensor sideloadFields)
decode and raise the sideloading rule only for a signed program beside an
unsigned DLL in a download or temp folder."""
import asyncio
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

ROOT = os.path.join(os.path.dirname(__file__), "../..")
TITLE = "Signed Program In A Download Or Temp Folder Loads An Unsigned DLL Beside It"


def load(image, dll, signed="false", status="Unavailable", host="Valid", same=True):
    # As TestImageLoadSideloadFields formats it.
    line = (f'EventID=7 Channel="ETW" Provider="Microsoft-Windows-Kernel-Process" ProcessId="300" '
            f'Image="{image}" User="CORP\\\\a" ImageLoaded="{dll}" Signed="{signed}" SignatureStatus="{status}" '
            f'ImageSignatureStatus="{host}"')
    return line + (' SameDirectory="true"' if same else "")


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
    event, _ = decoders.decode_named("windows_etw_image", raw)
    flat = {**event, "log_type": "windows_etw_image", "raw_message": raw, "hostname": "h", "group_id": "default"}
    return {m["title"] for m in asyncio.run(rules.evaluate(flat))}


DL = "C:\\\\Users\\\\a\\\\Downloads\\\\Update"


def test_decodes(decoders):
    event, name = decoders.decode_named("windows_etw_image", load(DL + "\\\\Teams.exe", DL + "\\\\version.dll"))
    assert name == "win_etw_image_load"
    assert event["Signed"] == "false" and event["ImageSignatureStatus"] == "Valid" and event["SameDirectory"] == "true"
    assert event["dll.code_signature.status"] == "Unavailable"


@pytest.mark.parametrize("raw,fires", [
    (load(DL + "\\\\Teams.exe", DL + "\\\\version.dll"), True),
    (load(DL + "\\\\Teams.exe", DL + "\\\\version.dll", signed="true", status="Valid"), False),  # DLL signed
    (load(DL + "\\\\Teams.exe", DL + "\\\\version.dll", host="Unavailable"), False),  # host unsigned
    (load(DL + "\\\\Teams.exe", "C:\\\\Users\\\\a\\\\AppData\\\\x.dll", same=False), False),  # other folder
    (load("C:\\\\Users\\\\a\\\\AppData\\\\Local\\\\Discord\\\\Discord.exe",
          "C:\\\\Users\\\\a\\\\AppData\\\\Local\\\\Discord\\\\ffmpeg.dll"), False),  # installed per user
])
def test_rule(decoders, rules, raw, fires):
    assert (TITLE in _titles(decoders, rules, raw)) == fires
