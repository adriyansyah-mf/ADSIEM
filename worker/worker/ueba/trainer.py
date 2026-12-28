# worker/worker/ueba/trainer.py
import asyncio
import json
from array import array
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta

import numpy as np
import structlog
from sqlalchemy import select, delete, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from worker.database import AsyncSessionLocal
from worker.models import UebaEntityScore, UebaFeatureSnapshot
from worker.ueba.explain import MIN_ENTITY_SNAPSHOTS, baseline_from_matrix
from worker.ueba.features import (
    USER_FEATURE_KEYS, IP_FEATURE_KEYS, HOST_FEATURE_KEYS, PROCESS_FEATURE_KEYS,
    build_user_vector_dict, build_ip_vector_dict, build_host_vector_dict, build_process_vector_dict,
)
from worker.ueba.model_codec import dumps_model

log = structlog.get_logger()

MIN_SNAPSHOTS = 50
MODEL_TTL = 7200  # 2 hours — trainer rewrites every hour


async def _vector(redis, entity_type: str, value: str) -> dict:
    if entity_type == "user":
        login = int(await redis.get(f"ueba:u:{value}:login") or 0)
        failed = int(await redis.get(f"ueba:u:{value}:failed") or 0)
        return await build_user_vector_dict(redis, value, login, failed)
    if entity_type == "ip":
        total = int(await redis.get(f"ueba:ip:{value}:total") or 0)
        failed = int(await redis.get(f"ueba:ip:{value}:failed") or 0)
        return await build_ip_vector_dict(redis, value, total, failed)
    if entity_type == "host":
        return await build_host_vector_dict(redis, value)
    return await build_process_vector_dict(redis, value)


async def take_snapshots(redis) -> None:
    """Read active entities from Redis, build feature dicts, upsert hourly snapshot to DB,
    each under the group the entity was last seen in (ueba:group:<type>)."""
    now = datetime.now(timezone.utc)
    snapshot_hour = now.replace(minute=0, second=0, microsecond=0)
    counts = {}

    async with AsyncSessionLocal() as db:
        for entity_type, active in ACTIVE_SETS.items():
            values = await redis.smembers(active)
            groups = await redis.hgetall(f"ueba:group:{entity_type}") or {}
            counts[entity_type] = len(values)
            for value in values:
                feat = await _vector(redis, entity_type, value)
                stmt = pg_insert(UebaFeatureSnapshot).values(
                    entity_type=entity_type, entity_value=value, group_id=groups.get(value) or "default",
                    features=feat, snapshot_hour=snapshot_hour,
                ).on_conflict_do_update(
                    index_elements=["entity_type", "entity_value", "group_id", "snapshot_hour"],
                    set_={"features": feat},
                )
                await db.execute(stmt)

        # Prune snapshots older than 8 days
        cutoff = now - timedelta(days=8)
        await db.execute(
            delete(UebaFeatureSnapshot).where(UebaFeatureSnapshot.snapshot_hour < cutoff)
        )
        await db.commit()

    log.info("ueba_snapshots_saved", **counts)


ACTIVE_SETS = {"user": "ueba:active:users", "ip": "ueba:active:ips",
               "host": "ueba:active:hosts", "process": "ueba:active:processes"}
FEATURE_KEYS = {"user": USER_FEATURE_KEYS, "ip": IP_FEATURE_KEYS,
                "host": HOST_FEATURE_KEYS, "process": PROCESS_FEATURE_KEYS}
_ACTIVITY_KEYS = {"user": ("login_count",), "ip": ("total_events",),
                  "host": ("process_count", "outbound_conns"), "process": ("exec_count", "outbound_conns")}
GROUP_BASELINE_KEY = "ueba:baseline:{}:{}"


def is_active(entity_type: str, features: dict | None) -> bool:
    """An hourly snapshot of an entity that did something that hour. Idle
    snapshots' counters had already expired, and keeping them drags every
    baseline to zero, after which any active IP looks wildly abnormal."""
    return any(float((features or {}).get(k, 0) or 0) > 0 for k in _ACTIVITY_KEYS[entity_type])


def active_snapshots(entity_type: str, rows):
    """The rows (with .features) of active snapshots (is_active)."""
    return [r for r in rows if is_active(entity_type, r.features)]


# Rows read from the database per round trip while loading snapshots.
LOAD_BATCH = 5000


@dataclass
class Snapshots:
    """The active snapshots of one entity type, kept small: entity names,
    their groups, and the features as a float matrix in FEATURE_KEYS order.
    750,000 snapshots loaded as ORM objects with their JSON features took the
    worker past its 2 GB limit (2026-12-28); as a matrix they take tens of MB."""
    values: list[str]
    groups: list[str]
    X: np.ndarray


def compact(entity_type: str, rows: Iterable[tuple[str, str | None, dict]], keys: list[str]) -> Snapshots:
    """Snapshots from (entity_value, group_id, features) rows, idle ones dropped."""
    values: list[str] = []
    groups: list[str] = []
    flat = array("d")
    for value, group, features in rows:
        if not is_active(entity_type, features):
            continue
        values.append(value)
        groups.append(group or "default")
        flat.extend(float((features or {}).get(k, 0.0)) for k in keys)
    X = np.frombuffer(flat, dtype=np.float64).reshape(-1, len(keys)).copy() if values else np.empty((0, len(keys)))
    return Snapshots(values, groups, X)


async def load_snapshots(entity_type: str, keys: list[str], cutoff: datetime) -> Snapshots:
    """The active snapshots of entity_type since cutoff, streamed from the
    database in batches (only the three columns training needs)."""
    stmt = (select(UebaFeatureSnapshot.entity_value, UebaFeatureSnapshot.group_id, UebaFeatureSnapshot.features)
            .where(UebaFeatureSnapshot.entity_type == entity_type)
            .where(UebaFeatureSnapshot.snapshot_hour >= cutoff)
            .execution_options(yield_per=LOAD_BATCH))
    parts: list[Snapshots] = []
    async with AsyncSessionLocal() as db:
        result = await db.stream(stmt)
        async for batch in result.partitions(LOAD_BATCH):
            parts.append(compact(entity_type, (tuple(r) for r in batch), keys))
    if not parts:
        return compact(entity_type, [], keys)
    return Snapshots([v for p in parts for v in p.values], [g for p in parts for g in p.groups],
                     np.concatenate([p.X for p in parts]))


def _indices(labels: list[str]) -> dict[str, list[int]]:
    out: dict[str, list[int]] = defaultdict(list)
    for i, label in enumerate(labels):
        out[label].append(i)
    return out


async def _store_group_baselines(redis, entity_type: str, snaps: Snapshots, keys: list[str]) -> int:
    """Population baselines per group (a finance laptop is not compared with a
    build server); groups with fewer than MIN_SNAPSHOTS hours use the global one."""
    stored = 0
    for group, idx in _indices(snaps.groups).items():
        if len(idx) < MIN_SNAPSHOTS:
            continue
        await redis.set(GROUP_BASELINE_KEY.format(entity_type, group),
                        json.dumps(baseline_from_matrix(snaps.X[idx], keys)), ex=MODEL_TTL)
        stored += 1
    return stored


async def _store_entity_profiles(entity_type: str, snaps: Snapshots, keys: list[str]) -> None:
    """Per-entity baselines (from that entity's own hourly snapshots) so an
    anomaly can be explained against the entity's normal, not just everyone's."""
    profiles = {
        value: baseline_from_matrix(snaps.X[idx], keys)
        for value, idx in _indices(snaps.values).items()
        if len(idx) >= MIN_ENTITY_SNAPSHOTS
    }
    if profiles:
        await _write_entity_profiles(entity_type, profiles)


async def _write_entity_profiles(entity_type: str, profiles: dict[str, dict]) -> None:
    async with AsyncSessionLocal() as db:
        for value, profile in profiles.items():
            await db.execute(
                update(UebaEntityScore)
                .where(UebaEntityScore.entity_type == entity_type, UebaEntityScore.entity_value == value)
                .values(feature_profile=profile)
            )
        await db.commit()
    log.info("ueba_entity_profiles_saved", entity_type=entity_type, n=len(profiles))


async def train_models(redis) -> None:
    """Load DB snapshots, train IsolationForest, persist model state to Redis.
    One entity type at a time, each as a compact matrix (load_snapshots)."""
    from sklearn.ensemble import IsolationForest

    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    trained_any = False
    trained_at = datetime.now(timezone.utc).isoformat()

    for entity_type, keys in FEATURE_KEYS.items():
        model_key = f"ueba:model:{entity_type}"
        snaps = await load_snapshots(entity_type, keys, cutoff)
        n = len(snaps.values)
        if n < MIN_SNAPSHOTS:
            log.info("ueba_cold_start", entity_type=entity_type, n=n, needed=MIN_SNAPSHOTS)
            continue

        model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42, n_jobs=-1)
        # Run blocking sklearn fit in executor to not block event loop
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, model.fit, snaps.X)

        population = baseline_from_matrix(snaps.X, keys)
        model_b64 = dumps_model(model, keys, population, n, trained_at)
        await redis.set(model_key, model_b64, ex=MODEL_TTL)
        groups = await _store_group_baselines(redis, entity_type, snaps, keys)
        await _store_entity_profiles(entity_type, snaps, keys)
        trained_any = True
        log.info("ueba_model_trained", entity_type=entity_type, n_samples=n, group_baselines=groups)
        del snaps, model

    status = "ready" if trained_any else "cold"
    await redis.set("ueba:model:status", status)
    if trained_any:
        await redis.set("ueba:model:trained_at", datetime.now(timezone.utc).isoformat())
    log.info("ueba_train_complete", status=status)
