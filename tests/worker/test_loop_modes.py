"""Every loop worker.main supervises is classified (worker.loop_modes), and the
once-only loops run under the cluster lease (worker.singleton)."""
import ast
import asyncio
from pathlib import Path

import pytest

from worker.loop_modes import MODES

MAIN = Path(__file__).resolve().parents[2] / "worker" / "worker" / "main.py"

ONCE = {
    "dlq_retry", "webhook_retry", "report", "ai_backfill", "hunt", "retro_hunt", "hunt_scheduler",
    "rag_index", "sop_index", "ueba_snapshot", "ueba_train", "maintenance", "es_disk_guard",
    "knowledge", "malware_feed", "loldrivers_feed", "tor_feed", "vuln_intel", "vuln_scan", "webblock_feeds", "cip_sync",
    "evidence_retention",
}
REPLICA = {"control", "consume", "adaptive", "reload", "health_probe"}


def _supervised_names() -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(MAIN.read_text(encoding="utf-8"))):
        if (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_supervise"
                and node.args and isinstance(node.args[0], ast.Constant)):
            names.add(node.args[0].value)
    return names


def test_every_supervised_loop_has_a_mode():
    names = _supervised_names()
    assert len(names) == 37
    assert names == set(MODES)


def test_modes_match_audit():
    assert {n for n, m in MODES.items() if m == "once"} == ONCE
    assert {n for n, m in MODES.items() if m == "replica"} == REPLICA
    assert set(MODES.values()) == {"replica", "shared", "once"}


async def test_supervise_wraps_once_loops(monkeypatch):
    from worker import main
    leased = []

    async def fake_run_singleton(name, factory):
        leased.append(name)
        await factory()

    monkeypatch.setattr(main, "run_singleton", fake_run_singleton)
    calls = []

    async def factory():
        calls.append(1)
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(main._supervise("report", factory), 1)
    assert leased == ["report"] and calls == [1]

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(main._supervise("consume", factory), 1)
    assert leased == ["report"] and calls == [1, 1]
