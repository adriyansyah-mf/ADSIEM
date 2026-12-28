# tests/worker/test_ueba_train_memory.py
"""UEBA training in bounded memory (worker/worker/ueba/trainer.py).

train_models loaded every hourly snapshot of the last 7 days as ORM objects
at once: 750,000 rows with their JSON features took the worker past its 2 GB
limit 10 minutes after every start (ueba_train_loop's delay), the kernel
killed it, the singleton loops moved to the next worker, and it died 10
minutes later in turn (2026-12-28). Training never completed."""
import asyncio
import os
import random
import sys
import tracemalloc

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import numpy as np  # noqa: E402

from worker.ueba import explain as ex  # noqa: E402
from worker.ueba import trainer  # noqa: E402
from worker.ueba.features import HOST_FEATURE_KEYS, IP_FEATURE_KEYS  # noqa: E402


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def ip_features(rng: random.Random) -> dict:
    return {"unique_users": float(rng.randint(0, 3)), "total_events": float(rng.randint(1, 40)),
            "failed_ratio": rng.random(), "unique_target_hosts": float(rng.randint(0, 2)),
            "hour_of_day": float(rng.randint(0, 23)), "is_weekend": float(rng.randint(0, 1)),
            "failed_count": float(rng.randint(0, 9))}


def test_matrix_baseline_equals_the_dict_baseline():
    rng = random.Random(1)
    rows = [ip_features(rng) for _ in range(500)]
    rows.append({"total_events": 3.0})  # missing keys count as 0, as before
    X = np.array([[float(r.get(k, 0.0)) for k in IP_FEATURE_KEYS] for r in rows])
    assert ex.baseline_from_matrix(X, IP_FEATURE_KEYS) == ex.build_baseline(rows, IP_FEATURE_KEYS)
    assert ex.baseline_from_matrix(np.empty((0, len(IP_FEATURE_KEYS))), IP_FEATURE_KEYS) == {}


def test_compact_snapshots_drop_idle_hours_and_keep_order():
    rows = [("1.1.1.1", "blue", {"total_events": 4.0, "hour_of_day": 3.0}),
            ("2.2.2.2", None, {"total_events": 0.0}),  # idle: dropped
            ("3.3.3.3", "red", {"total_events": 1.0, "failed_count": 1.0})]
    s = trainer.compact("ip", rows, IP_FEATURE_KEYS)
    assert s.values == ["1.1.1.1", "3.3.3.3"] and s.groups == ["blue", "red"]
    assert s.X.shape == (2, len(IP_FEATURE_KEYS)) and s.X.dtype == np.float64
    assert s.X[0, IP_FEATURE_KEYS.index("hour_of_day")] == 3.0
    assert s.X[1, IP_FEATURE_KEYS.index("failed_count")] == 1.0
    assert trainer.compact("ip", [], IP_FEATURE_KEYS).X.shape == (0, len(IP_FEATURE_KEYS))


def test_compact_snapshots_stay_small():
    """100,000 snapshots kept as a float matrix plus names, not as dicts."""
    rng = random.Random(2)
    feats = [ip_features(rng) for _ in range(1000)]
    rows = ((f"10.0.{i % 250}.{i % 200}", "default", feats[i % 1000]) for i in range(100_000))
    tracemalloc.start()
    s = trainer.compact("ip", rows, IP_FEATURE_KEYS)
    current, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(s.values) > 90_000
    assert current < 20 * 1024 * 1024, f"{current / 2**20:.1f} MiB retained"


class FakeRedis:
    def __init__(self):
        self.kv = {}

    async def set(self, key, value, ex=None):
        self.kv[key] = value


def test_train_models_loads_one_entity_type_at_a_time(monkeypatch):
    rng = random.Random(3)
    loaded, profiles = [], {}

    async def load(entity_type, keys, cutoff):
        loaded.append(entity_type)
        if entity_type == "ip":
            rows = [(f"10.0.0.{i % 20}", "blue" if i % 2 else "red", ip_features(rng)) for i in range(400)]
        elif entity_type == "host":
            rows = [("web1", "blue", {"process_count": 5.0, "hour_of_day": float(h % 24)}) for h in range(30)]
        else:
            rows = []
        return trainer.compact(entity_type, rows, keys)

    async def store_profiles(entity_type, values):
        profiles[entity_type] = values

    monkeypatch.setattr(trainer, "load_snapshots", load)
    monkeypatch.setattr(trainer, "_write_entity_profiles", store_profiles)
    r = FakeRedis()
    run(trainer.train_models(r))

    assert loaded == list(trainer.FEATURE_KEYS)
    assert "ueba:model:ip" in r.kv and "ueba:model:host" not in r.kv  # host: 30 rows, cold start
    assert r.kv["ueba:model:status"] == "ready"
    assert {"ueba:baseline:ip:blue", "ueba:baseline:ip:red"} <= set(r.kv)
    # 20 addresses x 20 hours each: every one has its own baseline
    assert len(profiles["ip"]) == 20
    one = profiles["ip"]["10.0.0.0"]
    assert one["_n"] == 20 and set(IP_FEATURE_KEYS) <= set(one)
    assert set(HOST_FEATURE_KEYS)  # imported for the host rows' keys
