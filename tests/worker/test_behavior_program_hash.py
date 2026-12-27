# tests/worker/test_behavior_program_hash.py
"""Fleet prevalence by hash (worker/worker/behavior.py Behavior.program): the
agent's program_seen lines (filetrust sighting.go) decode, feed the
baseline and raise behavior_rare_program_hash only for an unsigned program
no other host runs, outside the user-writable folders, after learning."""
import asyncio
import glob
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))
sys.path.insert(0, os.path.dirname(__file__))

import pytest  # noqa: E402

from test_behavior import FakeRedis, Clock, HOUR  # noqa: E402
from worker import behavior  # noqa: E402
from worker.decoder_engine import DecoderEngine  # noqa: E402
from worker.sigma_engine import SigmaEngine  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "../..")


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    async def get_setting(key, default=""):
        return default
    monkeypatch.setattr(behavior, "get_setting", get_setting)


def run(coro):
    return asyncio.run(coro)


def seen(path, sha, signature="unsigned", signer=""):
    return {"file.path": path, "file.hash.sha256": sha, "file.code_signature.status": signature,
            "file.code_signature.subject_name": signer}


def _load(pattern):
    return [open(p).read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


def test_rare_unsigned_hash_outside_user_folders():
    r, clock = FakeRedis(), Clock()
    b = behavior.Behavior(r, now=clock)
    a, c, d = "a" * 64, "c" * 64, "d" * 64
    assert run(b.program("h1", "blue", seen("E:\\invoice.exe", a))) == []  # learning
    clock.t += 73 * HOUR
    found = run(b.program("h1", "blue", seen("E:\\setup.exe", c)))
    assert found == [("behavior_rare_program_hash", {"image": "E:\\setup.exe", "sha256": c, "signature": "unsigned",
                                                     "signer": "", "fleet_hosts": 1})]
    assert run(b.program("h1", "blue", seen("E:\\setup.exe", c))) == []  # seen now
    # signed by a trusted publisher: never
    assert run(b.program("h1", "blue", seen("C:\\Tools\\x.exe", d, "verified", "Acme"))) == []
    # a user-writable folder is the path rule's
    assert run(b.program("h1", "blue", seen("C:\\Users\\a\\Downloads\\y.exe", "e" * 64))) == []
    # another host already runs the hash
    run(b.program("h2", "blue", seen("/opt/tool/bin/t", "f" * 64)))
    assert run(b.program("h1", "blue", seen("/opt/tool/bin/t", "f" * 64))) == []
    # malformed hash
    assert run(b.program("h1", "blue", seen("/opt/x", "zz"))) == []


def test_observe_routes_program_seen_and_rule_fires():
    r, clock = FakeRedis(), Clock()
    dec = DecoderEngine()
    import yaml
    dec.load_from_yaml_list(sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    raw = 'event=program_seen sha256=' + "b" * 64 + ' path="/opt/tools/scan" size=1024 signature=unsigned'
    decoded, name = dec.decode_named("program_seen", raw)
    assert name == "program_seen" and decoded["file.hash.sha256"] == "b" * 64
    assert decoded["file.path"] == "/opt/tools/scan" and decoded["file.code_signature.status"] == "unsigned"

    async def go():
        b = behavior.Behavior(r, now=clock)
        await b.mark_seen("h1")
    run(go())
    # observe() uses the real clock: the host has been learning for 100 hours
    r.kv[behavior._k("host", "h1", "first")] = str(time.time() - 100 * HOUR)
    out = run(behavior.observe(r, log_type="program_seen", decoded=decoded, agent_id="h1", group_id="blue",
                               hostname="web1", received=clock.t))
    assert out == ["behavior_rare_program_hash"]
    finding = r.stream[-1]["raw_message"]
    ev, _ = dec.decode_named("siem_behavior", finding)
    assert ev["event.action"] == "behavior_rare_program_hash" and ev["file.hash.sha256"] == "b" * 64
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    flat = {**ev, "log_type": "siem_behavior", "raw_message": finding, "hostname": "web1", "group_id": "blue"}
    titles = {m["title"] for m in asyncio.run(sig.evaluate(flat))}
    assert "Unsigned Program Seen On No Other Host" in titles
