from collections import defaultdict
from typing import Annotated
import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, desc, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_agent, get_current_user, require_permission, get_scoped_group
from app.core.limiter import _real_ip
from app.core.redis_client import get_redis
from app.models.models import Agent, AgentTask, HostVulnerability, HygieneSnapshot, User
from app.services import posture_cis
from app.schemas.schemas import HygieneSnapshotIn, HygieneSnapshotOut

router = APIRouter(tags=["hygiene"])

SCAN_STATE_KEY = "siem:vuln_scan:state"  # worker/worker/vuln_scan.py
CVES_PER_PACKAGE = 5


def _vuln_item(row) -> dict:
    return {"id": row.cve_id, "summary": (row.title or "")[:200], "severity": (row.severity or "unknown").upper()}


def vuln_report(packages: list[dict], rows: list) -> list[dict]:
    """Stored findings (host_vulnerabilities) per snapshot package. The scanner
    keys Linux findings by source package (openssl for libssl3), so a package
    matches on source_name, then name. Findings no listed package owns (the
    Windows build, package "Windows") come first, as their own entry."""
    by_package: dict[str, list] = defaultdict(list)
    for r in rows:
        by_package[r.package].append(r)

    def entry(package: dict, found: list) -> dict:
        worst = sorted(found, key=lambda r: (r.cvss is None, -(r.cvss or 0), r.cve_id))
        return {"package": package, "vulns": [_vuln_item(r) for r in worst[:CVES_PER_PACKAGE]],
                "vuln_count": len({r.cve_id for r in found})}

    listed, matched = [], set()
    for p in packages:
        if not isinstance(p, dict):
            continue
        key = str(p.get("source_name") or p.get("name") or "")
        if key in by_package:
            matched.add(key)
            listed.append(entry({"name": p.get("name", ""), "version": p.get("version", ""),
                                 "source": p.get("source", "")}, by_package[key]))
    unlisted = [entry({"name": key, "version": found[0].installed_version or "", "source": found[0].source}, found)
                for key, found in sorted(by_package.items()) if key not in matched]
    return unlisted + listed


async def _last_scan() -> str | None:
    try:
        return (await (await get_redis()).hgetall(SCAN_STATE_KEY)).get("last_attempt") or None
    except Exception:  # noqa: BLE001 — the findings still show without the scan time
        return None


MAX_NETWORK_BYTES = 64 * 1024


def _network(body: HygieneSnapshotIn, request: Request) -> dict | None:
    """The agent's network identity plus where the report came from: for a
    host on the internet, its public address (nginx sets X-Real-IP)."""
    network = dict(body.network or {})
    if len(json.dumps(network, default=str)) > MAX_NETWORK_BYTES:
        network = {k: network[k] for k in ("fqdn", "domain", "default_gateway", "timezone", "utc_offset") if k in network}
    seen_from = _real_ip(request)
    if seen_from:
        network["seen_from"] = seen_from
    return network or None


@router.post("/api/hygiene", status_code=204)
async def ingest_hygiene(
    body: HygieneSnapshotIn,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    agent: Annotated[Agent, Depends(get_agent)],
):
    if not agent.approved:
        return
    snap = HygieneSnapshot(
        network=_network(body, request),
        agent_id=agent.id,
        hostname=body.hostname or agent.hostname,
        group_id=agent.group_id,
        os_name=body.os_name,
        os_version=body.os_version,
        kernel=body.kernel,
        arch=body.arch,
        uptime_seconds=body.uptime_seconds,
        cpu_count=body.cpu_count,
        mem_total_mb=body.mem_total_mb,
        mem_used_mb=body.mem_used_mb,
        disk_partitions=body.disk_partitions or [],
        open_ports=body.open_ports or [],
        users=body.users or [],
        hygiene_score=body.hygiene_score,
        issues=body.issues or [],
        packages=body.packages or [],
    )
    db.add(snap)
    await db.commit()


@router.get("/api/hygiene/latest", response_model=list[HygieneSnapshotOut])
async def get_latest_snapshots(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    """Latest snapshot per agent."""
    # Subquery: max collected_at per agent
    sub = (
        select(
            HygieneSnapshot.agent_id,
            func.max(HygieneSnapshot.collected_at).label("max_at"),
        )
        .group_by(HygieneSnapshot.agent_id)
        .subquery()
    )
    q = (
        select(HygieneSnapshot)
        .join(sub, (HygieneSnapshot.agent_id == sub.c.agent_id) &
              (HygieneSnapshot.collected_at == sub.c.max_at))
        .order_by(desc(HygieneSnapshot.hygiene_score))
    )
    if group_filter is not None:
        q = q.where(HygieneSnapshot.group_id == group_filter)
    result = await db.execute(q)
    snaps = result.scalars().all()
    return [_snap_out(s) for s in snaps]


async def _latest(db: AsyncSession, group_filter: str | None) -> list[HygieneSnapshot]:
    sub = (select(HygieneSnapshot.agent_id, func.max(HygieneSnapshot.collected_at).label("max_at"))
           .group_by(HygieneSnapshot.agent_id).subquery())
    q = select(HygieneSnapshot).join(sub, (HygieneSnapshot.agent_id == sub.c.agent_id) &
                                     (HygieneSnapshot.collected_at == sub.c.max_at))
    if group_filter is not None:
        q = q.where(HygieneSnapshot.group_id == group_filter)
    return list((await db.execute(q)).scalars().all())


@router.get("/api/hygiene/cis")
async def cis_controls(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    """CIS-aligned hardening controls (services/posture_cis.py) for each
    host's latest hygiene report, and the fleet totals."""
    hosts = [{"agent_id": str(s.agent_id), "hostname": s.hostname, "os_name": s.os_name,
              "collected_at": s.collected_at.isoformat() if s.collected_at else None,
              "controls": posture_cis.evaluate(s.os_name, s.issues)} for s in await _latest(db, group_filter)]
    hosts.sort(key=lambda h: (-sum(c["status"] == "fail" for c in h["controls"]), h["hostname"] or ""))
    return {"catalog": posture_cis.catalog(), "hosts": hosts, **posture_cis.summarise(hosts)}


class ScanRequest(BaseModel):
    agent_ids: list[UUID] | None = Field(None, max_length=500)  # none: every approved agent in scope


@router.post("/api/hygiene/scan", status_code=202)
async def scan_now(
    body: ScanRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    current_user: Annotated[User, Depends(require_permission("agents:manage"))],
):
    """Ask agents for a hygiene report now instead of at their next 5-minute
    report (task hygiene_scan). The reports arrive through /api/hygiene."""
    q = select(Agent.id).where(Agent.approved.is_(True))
    if group_filter is not None:
        q = q.where(Agent.group_id == group_filter)
    if body.agent_ids:
        q = q.where(Agent.id.in_(body.agent_ids))
    ids = list((await db.execute(q.limit(500))).scalars().all())
    if body.agent_ids and len(ids) != len(set(body.agent_ids)):
        raise HTTPException(404, "Agent not found")
    db.add_all([AgentTask(agent_id=agent_id, task_type="hygiene_scan", params={}, created_by=current_user.id)
                for agent_id in ids])
    await db.commit()
    return {"queued": len(ids), "agent_ids": [str(i) for i in ids]}


@router.get("/api/hygiene/{agent_id}/vulns")
async def get_agent_vulns(
    agent_id: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    """The host's open vulnerabilities as the last scheduled scan stored them
    (worker/vuln_scan.py, every vuln_scan_hours), per installed package."""
    try:
        agent_uuid = UUID(agent_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="No hygiene snapshot found")
    q = select(HygieneSnapshot).where(HygieneSnapshot.agent_id == agent_uuid)
    if group_filter is not None:
        q = q.where(HygieneSnapshot.group_id == group_filter)
    snap = (await db.execute(q.order_by(desc(HygieneSnapshot.collected_at)).limit(1))).scalar_one_or_none()
    if not snap:
        raise HTTPException(status_code=404, detail="No hygiene snapshot found")
    rows = (await db.execute(select(HostVulnerability).where(
        HostVulnerability.agent_id == agent_uuid, HostVulnerability.group_id == snap.group_id,
        HostVulnerability.resolved_at.is_(None)))).scalars().all()
    packages = snap.packages or []
    vulnerable = vuln_report(packages, rows)
    return {
        "agent_id": agent_id,
        "package_count": len(packages),
        "vulnerable_count": len(vulnerable),
        "vulnerable": vulnerable,
        "checked_at": await _last_scan(),
    }


@router.get("/api/hygiene/{agent_id}", response_model=list[HygieneSnapshotOut])
async def get_agent_hygiene_history(
    agent_id: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    q = select(HygieneSnapshot).where(HygieneSnapshot.agent_id == agent_id)
    if group_filter is not None:
        q = q.where(HygieneSnapshot.group_id == group_filter)
    snaps = (await db.execute(q.order_by(desc(HygieneSnapshot.collected_at)).limit(24))).scalars().all()
    return [_snap_out(s) for s in snaps]


def _snap_out(s: HygieneSnapshot) -> HygieneSnapshotOut:
    return HygieneSnapshotOut(
        id=str(s.id),
        agent_id=str(s.agent_id),
        hostname=s.hostname,
        group_id=s.group_id,
        os_name=s.os_name,
        os_version=s.os_version,
        kernel=s.kernel,
        arch=s.arch,
        uptime_seconds=s.uptime_seconds,
        cpu_count=s.cpu_count,
        mem_total_mb=s.mem_total_mb,
        mem_used_mb=s.mem_used_mb,
        disk_partitions=s.disk_partitions or [],
        open_ports=s.open_ports or [],
        users=s.users or [],
        hygiene_score=s.hygiene_score,
        issues=s.issues or [],
        packages=s.packages or [],
        network=s.network,
        collected_at=s.collected_at,
    )
