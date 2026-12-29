# tests/server-api/test_investigation_chat.int.py
"""Follow-up chat on a finished AI investigation: one bounded tool-calling turn
per analyst message, read tools run at once, changes become proposals.

A disposable schema of TEST_DATABASE_URL; a scripted model stands in for the LLM
(pattern: test_investigator.int.py)."""
import json
import os
from datetime import datetime
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest


class Scripted:
    """bind_tools/ainvoke like NineRouterChatModel. script(turn, results, messages) returns
    text, one (name, args) call, or a list of calls."""

    def __init__(self, script):
        self.script = script
        self.seen = []
        self.bound = []  # per call: whether it went through bind_tools (tools offered)
        self.tool_names: set[str] = set()

    def bind_tools(self, tools):
        self.tool_names = {t.name for t in tools}
        model = self

        class Bound:
            async def ainvoke(self, messages):
                return await model._invoke(messages, True)
        return Bound()

    async def ainvoke(self, messages):
        return await self._invoke(messages, False)

    async def _invoke(self, messages, bound):
        from langchain_core.messages import AIMessage, ToolMessage
        self.seen.append(list(messages))
        self.bound.append(bound)
        results = [json.loads(m.content) for m in messages if isinstance(m, ToolMessage)]
        step = self.script(len(self.seen), results, messages)
        if isinstance(step, str):
            return AIMessage(content=step)
        calls = step if isinstance(step, list) else [step]
        return AIMessage(content="", tool_calls=[
            {"name": n, "args": a, "id": f"c{len(self.seen)}_{i}"} for i, (n, a) in enumerate(calls)])


def _user(uid, perms=("cases:manage", "alerts:read"), group="blue", role="analyst"):
    return SimpleNamespace(id=uid, username="ana", group_id=group,
                           role=SimpleNamespace(name=role, permissions=[SimpleNamespace(name=p) for p in perms]))


@pytest.fixture
async def chat(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs TEST_DATABASE_URL (disposable PostgreSQL)")
    import httpx
    from fastapi import FastAPI
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.api.routes import investigation_chat
    from app.core.database import Base, get_db
    from app.core.deps import get_current_user
    from app.models import models
    from app.services import investigator

    namespace = "inv_chat_" + uuid4().hex
    admin = create_async_engine(url)
    async with admin.begin() as db:
        await db.execute(text("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public"))
        await db.execute(text(f'CREATE SCHEMA "{namespace}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{namespace},public"}},
                                 execution_options={"schema_translate_map": {None: namespace}})
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as db:
            await db.run_sync(Base.metadata.create_all)
        async with sessions() as db:
            role = models.Role(name="analyst")
            db.add(role)
            await db.flush()
            users, agents, cases, invs = {}, {}, {}, {}
            for group in ("blue", "red"):
                u = models.User(username=f"ana-{group}", email=f"{group}@x", password_hash="x", role_id=role.id,
                                group_id=group)
                a = models.Agent(name=f"{group}-host", hostname=f"{group}-host", group_id=group,
                                 token_hash=uuid4().hex, status="online")
                db.add_all([u, a])
                await db.flush()
                alert = models.Alert(title="Reverse shell", severity="high", group_id=group, hostname=a.hostname,
                                     agent_id=a.id, source_ip="203.0.113.9")
                db.add(alert)
                await db.flush()
                c = models.Case(title=f"{group} compromise", severity="high", group_id=group, alert_id=alert.id,
                                ioc_data={"ioc_keys": ["ip:203.0.113.9"]})
                db.add(c)
                await db.flush()
                users[group], agents[group], cases[group] = u.id, a.id, c.id
                for status in ("finished", "running", "queued"):
                    inv = models.CaseInvestigation(case_id=c.id, group_id=group, status=status,
                                                   verdict="true_positive" if status == "finished" else None,
                                                   report="Reverse shell confirmed." if status == "finished" else None)
                    db.add(inv)
                    await db.flush()
                    invs[(group, status)] = inv.id
            ev = models.InvestigationEvidence(investigation_id=invs[("blue", "finished")], group_id="blue",
                                              evidence_type="event", source_type="event", title="nc -e /bin/sh",
                                              summary="netcat reverse shell to 203.0.113.9", content_hash="h1",
                                              pinned=True)
            db.add(ev)
            db.add(models.PlatformSetting(key="ninerouter_api_key", value="test-key", is_secret=True))
            await db.commit()
            ev_id = ev.id

        env = SimpleNamespace(sessions=sessions, users=users, agents=agents, cases=cases, invs=invs, evidence=ev_id,
                              user=_user(users["blue"]), model=None)

        async def database():
            async with sessions() as db:
                yield db

        def model(api_key, model, effort):
            env.model_args = (api_key, model, effort)
            return env.model

        monkeypatch.setattr(investigator, "make_chat_model", model)
        app = FastAPI()
        app.include_router(investigation_chat.router)
        app.dependency_overrides[get_db] = database
        app.dependency_overrides[get_current_user] = lambda: env.user
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            env.client = client
            yield env
    finally:
        await engine.dispose()
        async with admin.begin() as db:
            await db.execute(text(f'DROP SCHEMA "{namespace}" CASCADE'))
        await admin.dispose()


def _url(env, group="blue", status="finished"):
    return f"/api/investigations/{env.invs[(group, status)]}/chat"


async def test_turn_reads_evidence_proposes_isolation_and_keeps_history(chat):
    agent = str(chat.agents["blue"])

    def script(turn, results, messages):
        if turn == 1:
            return "list_evidence", {}
        if turn == 2:
            assert results[-1]["evidence"][0]["title"] == "nc -e /bin/sh"
            return "isolate_host", {"agent_id": agent, "reason": "reverse shell to 203.0.113.9"}
        if turn == 3:
            assert results[-1]["status"] == "proposed, awaiting analyst approval"
            return "I proposed isolating blue-host; approve it to cut the reverse shell."
        return "Isolation is still waiting for your approval."

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "isolate the host"})
    assert r.status_code == 200, r.text
    body = r.json()
    user_msg, reply = body["messages"]
    assert (user_msg["role"], user_msg["content"]) == ("user", "isolate the host")
    assert user_msg["author_id"] == str(chat.users["blue"])
    assert reply["role"] == "assistant"
    assert reply["content"].startswith("I proposed isolating blue-host")
    assert [c["name"] for c in reply["tool_calls"]] == ["list_evidence", "isolate_host"]
    datetime.fromisoformat(reply["created_at"])

    [action] = body["actions"]
    assert action["tool"] == "isolate_host"
    assert action["status"] == "proposed"
    assert action["target"] == agent
    assert action["reason"] == "reverse shell to 203.0.113.9"
    assert action["message_id"] == reply["id"]
    assert action["hostnames"] == {agent: "blue-host"}  # an analyst can't recognise a bare agent id
    assert action["requested_by"] == str(chat.users["blue"])
    datetime.fromisoformat(action["created_at"])

    # the model got the case, report and pinned evidence as context, and only the allowed tools
    context = chat.model.seen[0][1].content
    assert "blue compromise" in context and "Reverse shell confirmed." in context and "nc -e /bin/sh" in context
    assert "ip:203.0.113.9" in context and agent in context
    assert {"list_evidence", "get_evidence", "list_hypotheses", "case_iocs", "search_events",
            "isolate_host", "block_domain", "add_threat_ioc", "run_live_response"} <= chat.model.tool_names
    assert "run_command" not in chat.model.tool_names and "ti_lookup" in chat.model.tool_names

    # the next turn sees the conversation so far; GET returns everything
    r = await chat.client.post(_url(chat), json={"message": "status?"})
    assert r.status_code == 200, r.text
    assert r.json()["actions"] == []
    assert any("isolate the host" in str(m.content) for m in chat.model.seen[-1])
    assert any("I proposed isolating" in str(m.content) for m in chat.model.seen[-1])

    r = await chat.client.get(_url(chat))
    assert r.status_code == 200
    got = r.json()
    assert [m["role"] for m in got["messages"]] == ["user", "assistant", "user", "assistant"]
    assert [a["id"] for a in got["actions"]] == [action["id"]]
    assert got["actions"][0]["hostnames"] == {agent: "blue-host"}


async def test_hostnames_cover_only_agents_of_the_investigations_group(chat):
    from app.models.models import InvestigationChatAction
    blue, red, gone = str(chat.agents["blue"]), str(chat.agents["red"]), str(uuid4())
    async with chat.sessions() as db:
        db.add(InvestigationChatAction(
            investigation_id=chat.invs[("blue", "finished")], group_id="blue", tool="block_ip", target="203.0.113.9",
            params={"ip": "203.0.113.9", "agent_ids": [blue, red, gone], "duration_seconds": 3600}, status="proposed"))
        db.add(InvestigationChatAction(
            investigation_id=chat.invs[("blue", "finished")], group_id="blue", tool="block_domain", target="c2.example",
            params={"domain": "c2.example", "days": None}, status="proposed"))
        await db.commit()
    r = await chat.client.get(_url(chat))
    assert r.status_code == 200, r.text
    assert {a["tool"]: a["hostnames"] for a in r.json()["actions"]} == {
        "block_ip": {blue: "blue-host"}, "block_domain": {}}


async def test_turn_limits_tool_calls_and_proposals(chat):
    agent = str(chat.agents["blue"])
    iso = ("isolate_host", {"agent_id": agent, "reason": "r"})

    def script(turn, results, messages):
        if turn == 1:
            return [iso] * 6 + [("list_evidence", {})] * 3
        return "done"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "go"})
    assert r.status_code == 200, r.text
    assert len(r.json()["actions"]) == 5
    from langchain_core.messages import ToolMessage
    results = [json.loads(m.content) for m in chat.model.seen[1] if isinstance(m, ToolMessage)]
    assert len(results) == 9
    assert all(x["status"] == "proposed, awaiting analyst approval" for x in results[:5])
    assert "proposal limit" in results[5]["error"]
    assert "evidence" in results[6] and "evidence" in results[7]
    assert "tool-call limit" in results[8]["error"]


async def test_turn_stops_calling_tools_once_the_budget_is_spent(chat):
    def script(turn, results, messages):
        # a model that never stops calling tools while it is offered any
        return ("list_evidence", {}) if chat.model.bound[-1] else "summary"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "loop"})
    assert r.status_code == 200, r.text
    reply = r.json()["messages"][1]
    assert reply["content"] == "summary"
    assert len(reply["tool_calls"]) == 8
    assert chat.model.bound == [True] * 8 + [False]


async def test_bad_proposal_args_are_refused_without_a_row(chat):
    def script(turn, results, messages):
        if turn == 1:
            return [("isolate_host", {"agent_id": 7}),
                    ("block_ip", {"agent_ids": [], "ip": "1.2.3.4", "duration_seconds": 3600, "reason": "c2"}),
                    ("add_case_ioc", {"type": "nope", "value": "x", "reason": "r"}),
                    ("kill_process", {"agent_id": "a", "pid": "12", "reason": "r"})]
        return "could not propose"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "do things"})
    assert r.status_code == 200, r.text
    assert r.json()["actions"] == []
    from langchain_core.messages import ToolMessage
    results = [json.loads(m.content) for m in chat.model.seen[1] if isinstance(m, ToolMessage)]
    assert all("error" in x for x in results), results


async def test_text_tool_calls_are_recovered(chat):
    agent = str(chat.agents["blue"])

    def script(turn, results, messages):
        if turn == 1:
            return ('<tool_call>{"name": "unisolate_host", "arguments": {"agent_id": "%s", "reason": "clean"}}'
                    '</tool_call>' % agent)
        return "proposed"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "lift isolation"})
    assert r.status_code == 200, r.text
    assert [a["tool"] for a in r.json()["actions"]] == ["unisolate_host"]


@pytest.mark.parametrize("status", ["running", "queued"])
async def test_active_investigation_refuses_chat(chat, status):
    chat.model = Scripted(lambda *a: "never")
    r = await chat.client.post(_url(chat, status=status), json={"message": "hi"})
    assert r.status_code == 409
    assert chat.model.seen == []


async def test_other_groups_investigation_is_not_found(chat):
    chat.model = Scripted(lambda *a: "never")
    assert (await chat.client.post(_url(chat, group="red"), json={"message": "hi"})).status_code == 404
    assert (await chat.client.get(_url(chat, group="red"))).status_code == 404
    assert (await chat.client.get(f"/api/investigations/{uuid4()}/chat")).status_code == 404


async def test_no_ai_provider_is_422_and_saves_nothing(chat):
    from sqlalchemy import delete, func, select
    from app.models.models import InvestigationMessage, PlatformSetting
    async with chat.sessions() as db:
        await db.execute(delete(PlatformSetting).where(PlatformSetting.key == "ninerouter_api_key"))
        await db.commit()
    chat.model = Scripted(lambda *a: "never")
    r = await chat.client.post(_url(chat), json={"message": "hi"})
    assert r.status_code == 422
    async with chat.sessions() as db:
        assert await db.scalar(select(func.count()).select_from(InvestigationMessage)) == 0


async def test_permissions(chat):
    chat.model = Scripted(lambda *a: "never")
    chat.user = _user(chat.users["blue"], perms=("alerts:read",))
    assert (await chat.client.post(_url(chat), json={"message": "hi"})).status_code == 403
    assert (await chat.client.get(_url(chat))).status_code == 200
    chat.user = _user(chat.users["blue"], perms=())
    assert (await chat.client.get(_url(chat))).status_code == 403


async def test_investigation_model_setting_is_used(chat):
    from app.models.models import PlatformSetting
    async with chat.sessions() as db:
        db.add(PlatformSetting(key="investigation_model", value="big-model"))
        await db.commit()
    chat.model = Scripted(lambda *a: "ok")
    r = await chat.client.post(_url(chat), json={"message": "hi"})
    assert r.status_code == 200, r.text
    assert chat.model_args[:2] == ("test-key", "big-model")
    assert UUID(r.json()["messages"][1]["id"])


async def test_time_limit_keeps_proposals_and_says_so(chat, monkeypatch):
    import asyncio
    from app.services import investigation_chat
    monkeypatch.setattr(investigation_chat, "TURN_SECONDS", 1)
    agent = str(chat.agents["blue"])

    class Slow(Scripted):
        async def _invoke(self, messages, bound):
            if self.seen:  # the second model call hangs past the turn's deadline
                await asyncio.sleep(5)
            return await super()._invoke(messages, bound)

    chat.model = Slow(lambda turn, results, messages: ("isolate_host", {"agent_id": agent, "reason": "c2"}))
    r = await chat.client.post(_url(chat), json={"message": "isolate"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "ran out of time" in body["messages"][1]["content"]
    [action] = body["actions"]
    assert action["message_id"] == body["messages"][1]["id"]


async def test_one_turn_at_a_time_per_investigation(chat):
    import asyncio
    from sqlalchemy import func, select
    from app.models.models import InvestigationMessage
    entered, release = asyncio.Event(), asyncio.Event()

    class Waiting(Scripted):
        async def _invoke(self, messages, bound):
            entered.set()
            await release.wait()
            return await super()._invoke(messages, bound)

    chat.model = Waiting(lambda *a: "first reply")
    first = asyncio.create_task(chat.client.post(_url(chat), json={"message": "first"}))
    await asyncio.wait_for(entered.wait(), 10)

    second = await chat.client.post(_url(chat), json={"message": "second"})
    assert second.status_code == 409
    assert second.json() == {"detail": "a reply is already being written"}
    async with chat.sessions() as db:
        assert await db.scalar(select(func.count()).select_from(InvestigationMessage)
                               .where(InvestigationMessage.role == "user")) == 1

    release.set()
    r = await asyncio.wait_for(first, 10)
    assert r.status_code == 200, r.text
    # the lock is released: the next message goes through
    assert (await chat.client.post(_url(chat), json={"message": "third"})).status_code == 200
    # and released on a failure path too
    chat.model = Scripted(lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    assert (await chat.client.post(_url(chat), json={"message": "fourth"})).status_code == 200
    chat.model = Scripted(lambda *a: "ok")
    assert (await chat.client.post(_url(chat), json={"message": "fifth"})).status_code == 200


async def test_context_failure_is_recorded_and_a_clean_error(chat, monkeypatch):
    from app.services import investigation_chat

    async def broken(*a, **kw):
        raise RuntimeError("evidence table unreadable")

    monkeypatch.setattr(investigation_chat, "_context", broken)
    chat.model = Scripted(lambda *a: "never")
    r = await chat.client.post(_url(chat), json={"message": "hi"})
    assert r.status_code == 502
    assert "Could not prepare the reply" in r.json()["detail"]
    assert chat.model.seen == []
    got = (await chat.client.get(_url(chat))).json()["messages"]
    assert [(m["role"], m["content"][:28]) for m in got] == [("user", "hi"),
                                                            ("system", "Could not prepare the reply:")]
    assert "evidence table unreadable" in got[1]["content"]
    # the lock was released
    monkeypatch.undo()
    from app.services import investigator
    monkeypatch.setattr(investigator, "make_chat_model", lambda *a: Scripted(lambda *a: "ok"))
    assert (await chat.client.post(_url(chat), json={"message": "again"})).status_code == 200


async def test_model_failure_is_a_system_message(chat):
    def script(turn, results, messages):
        raise RuntimeError("provider down")

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "hi"})
    assert r.status_code == 200, r.text
    user_msg, note = r.json()["messages"]
    assert user_msg["content"] == "hi"
    assert note["role"] == "system" and "provider down" in note["content"]


# ─── ti_lookup (bridge to the worker over Redis) ─────────────────

class FakeRedis:
    """What the worker does is simulated: with `answer`, a pushed job gets its result key at once."""

    def __init__(self, answer=None):
        self.answer, self.store, self.pushed, self.ttl = answer, {}, [], {}

    async def rpush(self, key, raw):
        self.pushed.append((key, json.loads(raw)))
        if self.answer is not None:
            self.store["siem:ti:result:" + json.loads(raw)["id"]] = json.dumps(self.answer)

    async def ltrim(self, key, start, stop):
        self.trimmed = (key, start, stop)

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ex=None):
        self.store[key] = value
        self.ttl[key] = ex


MALICIOUS = {"iocs": [], "reputation": [{"ioc_value": "198.41.0.4", "ioc_type": "ip", "score": 0.9,
                                         "malicious": True, "sources": ["virustotal"]}],
             "provider_bullets": ["virustotal: 12 engines flag it"], "overall_risk": 0.9, "triage_hints": []}


@pytest.fixture
def ti(monkeypatch):
    from app.services import investigation_ti

    def install(answer=None):
        redis = FakeRedis(answer)

        async def get_redis():
            return redis
        monkeypatch.setattr(investigation_ti, "get_redis", get_redis)
        monkeypatch.setattr(investigation_ti, "WAIT_SECONDS", 0.3)
        monkeypatch.setattr(investigation_ti, "POLL_SECONDS", 0.02)
        return redis
    return install


async def _evidence(chat, evidence_type="ti_result"):
    from sqlalchemy import select

    from app.models.models import InvestigationEvidence
    async with chat.sessions() as db:
        return (await db.execute(select(InvestigationEvidence).where(
            InvestigationEvidence.evidence_type == evidence_type))).scalars().all()


async def test_ti_lookup_returns_result_and_records_evidence_once(chat, ti):
    redis = ti(MALICIOUS)
    seen = []

    def script(turn, results, messages):
        if turn in (1, 3):
            return "ti_lookup", {"value": "198.41.0.4"}
        if turn == 2:
            seen.append(results[-1])
            return "ti_lookup", {"value": "198.41.0.4"}
        seen.append(results[-1])
        return "malicious per virustotal"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "is 198.41.0.4 bad?"})
    assert r.status_code == 200, r.text
    assert "ti_lookup" in chat.model.tool_names
    assert seen[0]["overall_risk"] == 0.9 and seen[0]["reputation"][0]["malicious"] is True
    assert seen[0]["evidence_id"]
    assert len(redis.pushed) == 1, "the second identical lookup is served from the cache"
    key, job = redis.pushed[0]
    assert key == "siem:ti:lookup" and job["value"] == "198.41.0.4" and job["group"] == "blue" and job["id"]
    assert seen[1]["overall_risk"] == 0.9 and seen[1]["evidence_id"] == seen[0]["evidence_id"]
    [ev] = await _evidence(chat)
    assert str(ev.id) == seen[0]["evidence_id"] and "198.41.0.4" in ev.title
    assert ev.group_id == "blue" and ev.investigation_id == chat.invs[("blue", "finished")]
    assert redis.ttl["siem:ti:cache:" + __import__("hashlib").sha1(b"198.41.0.4").hexdigest()] == 600


async def test_ti_lookup_pending_when_the_worker_is_slow(chat, ti):
    ti(None)
    out = []

    def script(turn, results, messages):
        if turn == 1:
            return "ti_lookup", {"value": "evil.example.com"}
        out.append(results[-1])
        return "still waiting"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "check evil.example.com"})
    assert r.status_code == 200, r.text
    assert out[0] == {"status": "pending", "note": "ask again in a moment"}
    assert await _evidence(chat) == []


@pytest.mark.parametrize("turn_seconds,longest", [(12, 3.0), (8, 0.5)])
async def test_ti_lookup_wait_is_bounded_by_the_turn_budget(chat, ti, monkeypatch, turn_seconds, longest):
    import time

    from app.services import investigation_chat, investigation_ti
    ti(None)
    monkeypatch.setattr(investigation_ti, "WAIT_SECONDS", 25.0)
    monkeypatch.setattr(investigation_chat, "TURN_SECONDS", turn_seconds)
    out, took = [], []

    def script(turn, results, messages):
        if turn == 1:
            took.append(time.monotonic())
            return "ti_lookup", {"value": "evil.example.com"}
        took.append(time.monotonic() - took[0])
        out.append(results[-1])
        return "ok"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "check"})
    assert r.status_code == 200, r.text
    assert out[0]["status"] == "pending"
    assert took[1] <= longest, took
    assert r.json()["messages"][1]["role"] == "assistant"  # the reply was not lost to the turn timeout


async def test_ti_lookup_pending_key_is_short_lived_and_the_queue_capped(chat, ti):
    import hashlib
    redis = ti(None)

    def script(turn, results, messages):
        if turn == 1:
            return "ti_lookup", {"value": "evil.example.com"}
        return "ok"

    chat.model = Scripted(script)
    await chat.client.post(_url(chat), json={"message": "check"})
    pending = "siem:ti:pending:" + hashlib.sha1(b"evil.example.com").hexdigest()
    assert redis.ttl[pending] == 60
    assert redis.trimmed == ("siem:ti:lookup", -1000, -1)
    assert "requested_at" in redis.pushed[0][1]

    del redis.store[pending]  # the pending key expired: the worker was down, the asker retries
    chat.model = Scripted(script)
    await chat.client.post(_url(chat), json={"message": "check again"})
    assert len(redis.pushed) == 2 and redis.pushed[0][1]["id"] != redis.pushed[1][1]["id"]


@pytest.mark.parametrize("value", ["http://[::1]/x", "http://10.1.2.3/a", "https://192.168.1.1/", "http://169.254.169.254/",
                                   "http://localhost/", "localhost", "fileserver", "dc01.corp", "nas.local",
                                   "x.internal", "box.lan", "tv.home.arpa", "srv.localdomain", "http://intranet/x"])
async def test_ti_lookup_never_sends_internal_indicators(chat, ti, value):
    redis = ti(MALICIOUS)
    out = []

    def script(turn, results, messages):
        if turn == 1:
            return "ti_lookup", {"value": value}
        out.append(results[-1])
        return "ok"

    chat.model = Scripted(script)
    await chat.client.post(_url(chat), json={"message": "check"})
    assert "error" in out[0] and redis.pushed == []


async def test_ti_lookup_evidence_has_observed_at(chat, ti):
    ti(MALICIOUS)

    def script(turn, results, messages):
        return ("ti_lookup", {"value": "198.41.0.4"}) if turn == 1 else "ok"

    chat.model = Scripted(script)
    await chat.client.post(_url(chat), json={"message": "check"})
    [ev] = await _evidence(chat)
    assert ev.observed_at is not None


async def test_ti_lookup_late_result_is_found_on_the_next_ask(chat, ti):
    redis = ti(None)
    out = []

    def script(turn, results, messages):
        if turn == 1:
            return "ti_lookup", {"value": "evil.example.com"}
        out.append(results[-1])
        return "ok"

    chat.model = Scripted(script)
    await chat.client.post(_url(chat), json={"message": "check"})
    job_id = redis.pushed[0][1]["id"]
    redis.store["siem:ti:result:" + job_id] = json.dumps(MALICIOUS)  # the worker finished late

    def script2(turn, results, messages):
        if turn == 1:
            return "ti_lookup", {"value": "evil.example.com"}
        out.append(results[-1])
        return "ok"

    chat.model = Scripted(script2)
    await chat.client.post(_url(chat), json={"message": "again"})
    assert len(redis.pushed) == 1, "the pending job is reused, not queued twice"
    assert out[-1]["overall_risk"] == 0.9


async def test_ti_lookup_worker_error_and_bad_value(chat, ti):
    redis = ti({"error": "lookup failed: provider down"})
    out = []

    def script(turn, results, messages):
        if turn == 1:
            return [("ti_lookup", {"value": "8.8.8.8"}), ("ti_lookup", {"value": "free text about 8.8.8.8"}),
                    ("ti_lookup", {"value": "10.0.0.5"})]
        out.extend(results[-3:])
        return "done"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "check"})
    assert r.status_code == 200, r.text
    assert out[0] == {"error": "lookup failed: provider down"}
    assert "error" in out[1] and "error" in out[2]
    assert len(redis.pushed) == 1, "bad values are never queued"
    assert await _evidence(chat) == []


async def test_ti_lookup_limited_to_three_per_turn(chat, ti):
    redis = ti(MALICIOUS)
    out = []

    def script(turn, results, messages):
        if turn == 1:
            return [("ti_lookup", {"value": v}) for v in ("1.1.1.1", "8.8.8.8", "9.9.9.9", "4.4.4.4")]
        out.extend(results[-4:])
        return "done"

    chat.model = Scripted(script)
    r = await chat.client.post(_url(chat), json={"message": "check them all"})
    assert r.status_code == 200, r.text
    assert all("overall_risk" in o for o in out[:3])
    assert "limit" in out[3]["error"]
    assert len(redis.pushed) == 3
