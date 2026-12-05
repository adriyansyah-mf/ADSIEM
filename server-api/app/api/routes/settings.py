# server-api/app/api/routes/settings.py
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import require_permission
from app.models.models import PlatformSetting, User
from app.schemas.schemas import SettingOut, SettingUpdate
from app.services.audit import audit_log

router = APIRouter(tags=["settings"])
Perm = require_permission("settings:manage")

SECRET_MASK = "••••••••"
# internal markers (Web Protection allowlist change counters): not for the settings UI
INTERNAL_PREFIXES = ("web_block_rules_seq",)

def _mask(s: PlatformSetting) -> SettingOut:
    out = SettingOut.model_validate(s)
    if s.is_secret and s.value:
        out.value = SECRET_MASK
    return out

@router.get("/api/settings", response_model=list[SettingOut])
async def list_settings(
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(Perm)],
):
    result = await db.execute(select(PlatformSetting).where(
        *[~PlatformSetting.key.startswith(p) for p in INTERNAL_PREFIXES]).order_by(PlatformSetting.key))
    return [_mask(s) for s in result.scalars().all()]

# alerts under ai_min_severity are created as below_threshold (worker alert_manager)
_SEVERITIES = ("info", "low", "medium", "high", "critical")
# whole-number settings and their range (services/investigation_debate.py: MAX_AGENTS, MAX_ROUNDS)
_NUMBER_RANGES = {"investigation_debate_agents": (0, 6), "investigation_debate_rounds": (1, 3)}
# retention and disk-guard days: a worker reads a broken value as "keep forever", so typos are refused
_DAYS_MAX = 3650
_NUMBER_RANGES.update({
    "retention_logs_days": (0, _DAYS_MAX), "retention_alerts_days": (0, _DAYS_MAX),
    "retention_telemetry_days": (0, _DAYS_MAX), "retention_jobs_days": (0, _DAYS_MAX),
    "retention_archive_days": (0, _DAYS_MAX), "retention_restored_days": (0, _DAYS_MAX),
    "malware_feed_retention_days": (0, _DAYS_MAX),
    "backup_keep": (1, _DAYS_MAX), "es_snapshot_retain_days": (1, _DAYS_MAX),
    "redis_stream_maxlen": (10_000, 100_000_000), "dlq_maxlen": (1_000, 100_000_000),
    "es_disk_guard_percent": (0, 99), "es_disk_guard_keep_days": (1, _DAYS_MAX),
    "retention_netflow_days": (0, _DAYS_MAX), "netflow_exfil_mb": (0, 10_000_000),
    "netflow_scan_ports": (0, 65535), "netflow_sweep_hosts": (0, 1_000_000),
    "netflow_silent_minutes": (0, 7 * 24 * 60), "netflow_beacon_events": (0, 360),
    # ingest throughput (worker consumer.py, adaptive.py, es_index_tuning.py)
    "ingest_batch_size": (10, 5000), "ingest_concurrency_min": (1, 256), "ingest_concurrency_max": (1, 256),
    "es_logs_replicas": (0, 5), "es_logs_refresh_seconds": (0, 300),
})
# these may also be empty: the worker then keeps its env default or leaves the index as it is
_OPTIONAL_NUMBER_KEYS = ("ingest_batch_size", "ingest_concurrency_min", "ingest_concurrency_max",
                         "es_logs_replicas", "es_logs_refresh_seconds")
_BOOLEAN_KEYS = ("case_auto_assign", "netflow_detection_enabled", "netflow_ioc_alerts")
_NETWORK_LIST_KEYS = ("netflow_internal_networks", "netflow_beacon_ignore")
_ASN_LIST_KEYS = ("netflow_beacon_ignore",)   # also take AS numbers ("AS40934")
_NETWORK_LIST_MAX = 200


def _network_list(key: str, value: str) -> str:
    """Canonical comma-separated networks, or 422 naming the bad entry."""
    import ipaddress
    out = []
    for part in (value or "").replace(",", " ").split():
        if key in _ASN_LIST_KEYS and part.upper().startswith("AS") and part[2:].isdigit():
            entry = f"AS{int(part[2:])}"
        else:
            try:
                entry = str(ipaddress.ip_network(part, strict=False))
            except ValueError:
                what = "an IP address, network or AS number (AS40934)" if key in _ASN_LIST_KEYS else "an IP address or network"
                raise HTTPException(status_code=422, detail=f"{key}: {part[:64]!r} is not {what}") from None
        if entry not in out:
            out.append(entry)
    if len(out) > _NETWORK_LIST_MAX:
        raise HTTPException(status_code=422, detail=f"{key} takes at most {_NETWORK_LIST_MAX} networks")
    return ", ".join(out)


@router.put("/api/settings/{key}", response_model=SettingOut)
async def update_setting(
    key: str, body: SettingUpdate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
):
    result = await db.execute(select(PlatformSetting).where(PlatformSetting.key == key))
    setting = result.scalar_one_or_none()
    if not setting or key.startswith(INTERNAL_PREFIXES):
        raise HTTPException(status_code=404, detail="Setting not found")
    if key == "ai_min_severity":
        body.value = (body.value or "").strip().lower()
        if body.value not in _SEVERITIES:
            raise HTTPException(status_code=422, detail=f"ai_min_severity must be one of {', '.join(_SEVERITIES)}")
    if key in _BOOLEAN_KEYS:
        body.value = (body.value or "").strip().lower()
        if body.value not in ("true", "false"):
            raise HTTPException(status_code=422, detail=f"{key} must be true or false")
    if key in _NETWORK_LIST_KEYS:
        body.value = _network_list(key, body.value)
    if key in _NUMBER_RANGES:
        low, high = _NUMBER_RANGES[key]
        body.value = (body.value or "").strip()
        if body.value == "" and key in _OPTIONAL_NUMBER_KEYS:
            pass
        elif not body.value.isdigit() or not low <= int(body.value) <= high:
            raise HTTPException(status_code=422, detail=f"{key} must be a whole number from {low} to {high}")
    setting.value = body.value
    setting.updated_by = current_user.id
    await db.commit()
    await db.refresh(setting)
    background.add_task(
        audit_log, db, current_user.id, "setting_updated", "platform_setting", key,
        {"is_secret": bool(setting.is_secret)},
    )
    return _mask(setting)


@router.get("/api/settings/ai-models")
async def list_ai_models(
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(Perm)],
):
    """Models and combos the configured 9router offers (its /v1/models), for the
    model pickers — every AI call still goes through 9router."""
    import httpx

    from app.core.config import settings

    key = (await db.execute(
        select(PlatformSetting.value).where(PlatformSetting.key == "ninerouter_api_key")
    )).scalar_one_or_none()
    if not key:
        raise HTTPException(status_code=422, detail="Set the 9router API key first")
    url = f"{settings.NINEROUTER_BASE_URL.rstrip('/')}/models"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {key}"})
            resp.raise_for_status()
            body = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"9router /models failed: {exc}")
    items = body.get("data", body) if isinstance(body, dict) else body
    if not isinstance(items, list):
        return {"models": []}
    return {"models": sorted({str(m["id"]) for m in items if isinstance(m, dict) and m.get("id")})}
