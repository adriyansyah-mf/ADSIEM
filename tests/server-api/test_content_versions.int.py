"""Version history for rules and playbooks (services/content_versions.py):
every content change is kept, a pre-history edit records its baseline,
restore saves the old content as a new version, other groups get 404."""
import uuid

import httpx
import pytest
from fastapi import FastAPI

from app.services.content_versions import graph_text

RULE = """title: Whoami run
id: 5b3f0a52-5f0e-4a4e-9a51-1e0c2a8d9f01
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: whoami.exe
  condition: selection
level: {level}
"""

GRAPH = {  # the shape test_soar_api.int.py saves
    "nodes": [
        {"id": "t", "type": "trigger", "params": {"event": "alert.triaged", "match": "all",
                                                   "conditions": [{"field": "severity", "operator": "eq", "value": "critical"}]}},
        {"id": "ask", "type": "approval", "params": {"message": "Block?"}},
        {"id": "block", "type": "response", "params": {"operation": "block_ip"}},
    ],
    "edges": [{"from": "t", "output": "main", "to": "ask"}, {"from": "ask", "output": "approved", "to": "block"}],
}


def test_graph_text_is_stable_whatever_the_key_order():
    shuffled = {"edges": GRAPH["edges"], "nodes": GRAPH["nodes"]}
    assert graph_text(GRAPH) == graph_text(shuffled)
    assert graph_text(None) == "{}"


@pytest.fixture
async def env(evidence_api, monkeypatch):
    from app.api.routes import rules, soar
    from app.core.database import get_db
    from app.core.deps import get_current_user

    async def audit(*args, **kwargs):
        evidence_api.audits.append((args[2], args[4]))  # (action, resource id)

    monkeypatch.setattr(rules, "audit_log", audit)
    monkeypatch.setattr(soar, "audit_log", audit)
    evidence_api.user = evidence_api.make_user(perms=("logs:read", "rules:create", "rules:update", "agents:manage"))

    async def database():
        async with evidence_api.sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(rules.router)
    app.include_router(soar.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


async def test_rule_edits_are_versioned_and_restorable(env):
    created = await env.api.post("/api/rules", json={"title": "x", "content": RULE.format(level="low"), "group_id": "blue"})
    assert created.status_code == 201, created.text
    rule_id = created.json()["id"]

    edited = await env.api.put(f"/api/rules/{rule_id}", json={"content": RULE.format(level="high")})
    assert edited.status_code == 200 and edited.json()["version"] == 2
    same = await env.api.put(f"/api/rules/{rule_id}", json={"content": RULE.format(level="high")})
    assert same.json()["version"] == 2  # nothing changed: no new version
    toggled = await env.api.put(f"/api/rules/{rule_id}", json={"is_enabled": False})
    assert toggled.json()["version"] == 2

    history = (await env.api.get(f"/api/rules/{rule_id}/versions")).json()
    assert history["current_version"] == 2
    assert [(v["version"], v["current"]) for v in history["versions"]] == [(2, True), (1, False)]
    assert "level: low" in history["versions"][1]["content"] and history["versions"][1]["author"] == "analyst"

    restored = await env.api.post(f"/api/rules/{rule_id}/versions/1/restore")
    assert restored.status_code == 200, restored.text
    assert restored.json()["version"] == 3 and restored.json()["level"] == "low"
    versions = (await env.api.get(f"/api/rules/{rule_id}/versions")).json()["versions"]
    assert versions[0]["version"] == 3 and versions[0]["summary"] == "Restored version 1"
    assert (await env.api.post(f"/api/rules/{rule_id}/versions/3/restore")).status_code == 409
    assert (await env.api.post(f"/api/rules/{rule_id}/versions/9/restore")).status_code == 404


async def test_rule_from_before_history_records_its_baseline(env):
    from app.models.models import Rule
    async with env.sessions() as db:
        rule = Rule(title="Whoami run", content=RULE.format(level="low"), level="low", group_id="blue", version=4)
        db.add(rule)
        await db.commit()
    history = (await env.api.get(f"/api/rules/{rule.id}/versions")).json()
    assert [(v["version"], v["summary"]) for v in history["versions"]] == [(4, "Current")]

    await env.api.put(f"/api/rules/{rule.id}", json={"content": RULE.format(level="medium")})
    versions = (await env.api.get(f"/api/rules/{rule.id}/versions")).json()["versions"]
    assert [(v["version"], v["summary"]) for v in versions] == [(5, None), (4, "Before version history was kept")]


async def test_other_groups_rules_are_not_visible(env):
    from app.models.models import Rule
    async with env.sessions() as db:
        rule = Rule(title="Red", content=RULE.format(level="low"), level="low", group_id="red")
        db.add(rule)
        await db.commit()
    assert (await env.api.get(f"/api/rules/{rule.id}/versions")).status_code == 404
    assert (await env.api.post(f"/api/rules/{rule.id}/versions/1/restore")).status_code == 404


async def test_playbook_graph_versions(env):
    created = await env.api.post("/api/soar/playbooks", json={"name": "ask first", "graph": GRAPH})
    assert created.status_code == 201, created.text
    pb = created.json()["id"]
    changed = {**GRAPH, "nodes": [GRAPH["nodes"][0], {**GRAPH["nodes"][1], "params": {"message": "Isolate?"}}, GRAPH["nodes"][2]]}
    assert (await env.api.put(f"/api/soar/playbooks/{pb}/graph", json={"graph": changed})).status_code == 200
    assert (await env.api.put(f"/api/soar/playbooks/{pb}/graph", json={"graph": changed})).status_code == 200

    versions = (await env.api.get(f"/api/soar/playbooks/{pb}/versions")).json()["versions"]
    assert [(v["version"], v["current"]) for v in versions] == [(2, True), (1, False)]
    assert "Block?" in versions[1]["content"]

    restored = await env.api.post(f"/api/soar/playbooks/{pb}/versions/1/restore")
    assert restored.status_code == 200, restored.text
    assert restored.json()["graph"]["nodes"][1]["params"]["message"] == "Block?"
    versions = (await env.api.get(f"/api/soar/playbooks/{pb}/versions")).json()["versions"]
    assert versions[0]["version"] == 3 and versions[0]["current"] is True
    assert ("playbook_restored", str(pb)) in env.audits
    assert (await env.api.post(f"/api/soar/playbooks/{uuid.uuid4()}/versions/1/restore")).status_code == 404
