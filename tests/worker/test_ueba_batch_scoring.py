# tests/worker/test_ueba_batch_scoring.py
"""UEBA scoring is batched off the ingest path: an event only updates the
entity counters and marks the entity dirty; ueba_score_loop scores every
dirty entity with one model call per entity type."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../worker'))

import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

from worker.ueba import scorer
from worker.ueba.features import IP_FEATURE_KEYS, USER_FEATURE_KEYS
from worker.ueba.model_codec import ModelBundle


class FakeRedis:
    """The few Redis calls the scorer's dirty-set handling makes."""

    def __init__(self):
        self.hashes: dict[str, dict[str, str]] = {}
        self.strings: dict[str, str] = {}

    async def hset(self, key, field, value):
        self.hashes.setdefault(key, {})[field] = value

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.strings:
            return None
        self.strings[key] = value
        return True

    async def get(self, key):
        return self.strings.get(key)

    def pipeline(self, transaction=True):
        return _Pipeline(self)


class _Pipeline:
    def __init__(self, r):
        self.r, self.ops = r, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def hgetall(self, key):
        self.ops.append(("hgetall", key))
        return self

    def delete(self, key):
        self.ops.append(("delete", key))
        return self

    async def execute(self):
        out = []
        for op, key in self.ops:
            if op == "hgetall":
                out.append(dict(self.r.hashes.get(key, {})))
            else:
                out.append(1 if self.r.hashes.pop(key, None) is not None else 0)
        return out


class CountingModel:
    """IsolationForest wrapper that counts decision_function calls."""

    def __init__(self, model):
        self.model, self.calls, self.rows = model, 0, 0

    def decision_function(self, X):
        self.calls += 1
        self.rows += len(X)
        return self.model.decision_function(X)


def _bundle(keys) -> tuple[ModelBundle, CountingModel]:
    X = np.random.default_rng(0).normal(size=(300, len(keys)))
    model = CountingModel(IsolationForest(n_estimators=20, random_state=1).fit(X))
    return ModelBundle(model=model, feature_keys=keys, baseline={}), model


@pytest.fixture
def ready_models(monkeypatch):
    ip_bundle, ip_model = _bundle(IP_FEATURE_KEYS)
    user_bundle, user_model = _bundle(USER_FEATURE_KEYS)
    monkeypatch.setattr(scorer, "_bundles", {"user": user_bundle, "ip": ip_bundle, "host": None, "process": None})

    async def loaded(_redis):
        return True

    monkeypatch.setattr(scorer, "_load_models", loaded)
    return {"ip": ip_model, "user": user_model}


@pytest.fixture
def no_counters(monkeypatch):
    async def noop(*a, **k):
        return None

    for name in ("update_user_counters", "update_ip_counters", "remember_group"):
        monkeypatch.setattr(scorer, name, noop)


async def test_an_event_marks_its_entities_dirty_and_scores_nothing(ready_models, no_counters, monkeypatch):
    async def must_not_score(*a, **k):
        raise AssertionError("scored on the ingest path")

    monkeypatch.setattr(scorer, "_record_score", must_not_score)
    r = FakeRedis()
    await scorer.score_event(r, {"user.name": "alice", "source.ip": "8.8.8.8", "hostname": "web1"}, "g1", "linux_auth")
    await scorer.score_event(r, {"user.name": "alice", "source.ip": "8.8.8.8", "hostname": "web2"}, "g1", "linux_auth")

    dirty = r.hashes[scorer.DIRTY_KEY]
    assert set(dirty) == {scorer._dirty_field("user", "alice"), scorer._dirty_field("ip", "8.8.8.8")}
    ctx = json.loads(dirty[scorer._dirty_field("ip", "8.8.8.8")])
    assert ctx == {"group_id": "g1", "source.ip": "8.8.8.8", "hostname": "web2"}  # latest event wins
    assert ready_models["ip"].calls == 0 and ready_models["user"].calls == 0


async def test_cold_model_marks_nothing(no_counters, monkeypatch):
    async def cold(_redis):
        return False

    monkeypatch.setattr(scorer, "_load_models", cold)
    r = FakeRedis()
    await scorer.score_event(r, {"user.name": "alice", "source.ip": "8.8.8.8"}, "g1", "linux_auth")
    assert scorer.DIRTY_KEY not in r.hashes


async def test_flush_scores_each_type_with_one_model_call(ready_models, monkeypatch):
    r = FakeRedis()
    ips = [f"8.8.8.{i}" for i in range(40)]
    for ip in ips:
        await r.hset(scorer.DIRTY_KEY, scorer._dirty_field("ip", ip),
                     json.dumps({"group_id": "g1", "source.ip": ip, "hostname": "h"}))
    await r.hset(scorer.DIRTY_KEY, scorer._dirty_field("user", "alice"),
                 json.dumps({"group_id": "g2", "source.ip": None, "hostname": "h"}))

    feats = {ip: {k: float(i) for k in IP_FEATURE_KEYS} for i, ip in enumerate(ips)}

    async def ip_feat(_redis, ip):
        return feats[ip]

    async def user_feat(_redis, user):
        return {k: 1.0 for k in USER_FEATURE_KEYS}

    monkeypatch.setattr(scorer, "_entity_features", {"ip": ip_feat, "user": user_feat,
                                                     "host": None, "process": None})
    recorded = []

    async def record(redis, entity_type, value, bundle, feat, score, group_id, decoded):
        recorded.append((entity_type, value, score, group_id, decoded))

    monkeypatch.setattr(scorer, "_record_score", record)

    assert await scorer.flush_dirty(r) == 41
    assert ready_models["ip"].calls == 1 and ready_models["ip"].rows == 40
    assert ready_models["user"].calls == 1
    assert scorer.DIRTY_KEY not in r.hashes  # taken, so another replica does not score them again

    # batch scores equal the one-row scores the ingest path used to compute
    by_ip = {v: s for t, v, s, _, _ in recorded if t == "ip"}
    one = ready_models["ip"].model
    for ip in ips:
        vec = np.array([[feats[ip][k] for k in IP_FEATURE_KEYS]])
        assert by_ip[ip] == pytest.approx(float(one.decision_function(vec)[0]))
    user = next(x for x in recorded if x[0] == "user")
    assert user[3] == "g2" and user[4]["hostname"] == "h"


async def test_flush_with_nothing_dirty_is_a_no_op(ready_models):
    assert await scorer.flush_dirty(FakeRedis()) == 0
    assert ready_models["ip"].calls == 0


async def test_one_entity_failing_does_not_drop_the_rest(ready_models, monkeypatch):
    r = FakeRedis()
    for ip in ("8.8.8.1", "8.8.8.2"):
        await r.hset(scorer.DIRTY_KEY, scorer._dirty_field("ip", ip),
                     json.dumps({"group_id": "g1", "source.ip": ip, "hostname": "h"}))

    async def ip_feat(_redis, ip):
        return {k: 1.0 for k in IP_FEATURE_KEYS}

    monkeypatch.setattr(scorer, "_entity_features", {"ip": ip_feat, "user": None, "host": None, "process": None})
    recorded = []

    async def record(redis, entity_type, value, *a):
        if value == "8.8.8.1":
            raise RuntimeError("db down")
        recorded.append(value)

    monkeypatch.setattr(scorer, "_record_score", record)
    assert await scorer.flush_dirty(r) == 2
    assert recorded == ["8.8.8.2"]
