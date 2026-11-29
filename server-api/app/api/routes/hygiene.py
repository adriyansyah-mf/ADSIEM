from typing import Annotated
import httpx
import asyncio
import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, desc, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_agent, get_current_user, require_permission, get_scoped_group
from app.core.http_client import get_http_client
from app.core.limiter import _real_ip
from app.models.models import Agent, AgentTask, HygieneSnapshot, User
from app.services import posture_cis
from app.schemas.schemas import HygieneSnapshotIn, HygieneSnapshotOut

router = APIRouter(tags=["hygiene"])

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_ECOSYSTEM_MAP = {"dpkg": "Debian", "apk": "Alpine", "rpm": "Red Hat"}


def _cvss_severity(cvss_vector: str) -> str:
    parts = {k: v for part in cvss_vector.split("/") if ":" in part for k, v in [part.split(":", 1)]}
    c, i, a = parts.get("C", "N"), parts.get("I", "N"), parts.get("A", "N")
    high_count = sum(1 for x in (c, i, a) if x == "H")
    if high_count >= 2 or (high_count == 1 and parts.get("S") == "C"):
        return "HIGH"
    if high_count == 1 or any(x == "L" for x in (c, i, a)):
        return "MEDIUM"
    return "LOW"


def _parse_vuln(v: dict) -> dict:
    db_sev = (v.get("database_specific") or {}).get("severity", "")
    cvss_entries = v.get("severity") or []
    cvss_vec = next((s["score"] for s in cvss_entries if s.get("type", "").startswith("CVSS")), "")
    if db_sev:
        sev = db_sev.upper()
    elif cvss_vec:
        sev = _cvss_severity(cvss_vec)
    else:
        sev = "UNKNOWN"
    description = v.get("summary") or v.get("details") or ""
    return {"id": v.get("id", ""), "summary": description[:200], "severity": sev}


async def _query_osv(packages: list[dict]) -> list[dict]:
    if not packages:
        return []
    vulnerable = []
    try:
        client = get_http_client()
        # Phase 1: batch query to find which packages have vulns
        queries = [
            {
                "package": {
                    "name": p["name"],
                    "ecosystem": _ECOSYSTEM_MAP.get(p.get("source", ""), "Debian"),
                },
                "version": p.get("version", ""),
            }
            for p in packages
        ]
        chunk = 100
        pkg_vuln_ids: list[tuple[dict, list[str]]] = []
        for i in range(0, len(queries), chunk):
            resp = await client.post(OSV_BATCH_URL, json={"queries": queries[i: i + chunk]})
            resp.raise_for_status()
            for j, result in enumerate(resp.json().get("results", [])):
                ids = [v["id"] for v in result.get("vulns", []) if "id" in v]
                if ids:
                    pkg_vuln_ids.append((packages[i + j], ids))

        # Phase 2: fetch full detail for each unique vuln ID (capped to avoid too many calls)
        all_ids = list({vid for _, ids in pkg_vuln_ids for vid in ids[:5]})
        id_detail: dict[str, dict] = {}
        sem = asyncio.Semaphore(10)

        async def fetch_one(vid: str) -> None:
            async with sem:
                try:
                    r = await client.get(f"https://api.osv.dev/v1/vulns/{vid}")
                    if r.status_code == 200:
                        id_detail[vid] = r.json()
                except Exception:
                    pass

        await asyncio.gather(*[fetch_one(vid) for vid in all_ids])

        for pkg, ids in pkg_vuln_ids:
            vuln_items = [_parse_vuln(id_detail[vid]) for vid in ids[:5] if vid in id_detail]
            vulnerable.append({
                "package": pkg,
                "vulns": vuln_items,
                "vuln_count": len(ids),
            })
    except Exception as exc:
        import structlog
        structlog.get_logger().warning("osv_query_failed", error=str(exc))
    return vulnerable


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
    """Query osv.dev for known CVEs in the agent's installed packages."""
    q = select(HygieneSnapshot).where(HygieneSnapshot.agent_id == agent_id)
    if group_filter is not None:
        q = q.where(HygieneSnapshot.group_id == group_filter)
    snap = (await db.execute(q.order_by(desc(HygieneSnapshot.collected_at)).limit(1))).scalar_one_or_none()
    if not snap:
        raise HTTPException(status_code=404, detail="No hygiene snapshot found")
    # OSV covers Linux distro packages; Windows programs (source "windows") have no
    # ecosystem there and would only produce false matches against Debian names.
    packages = [p for p in (snap.packages or []) if p.get("source") in _ECOSYSTEM_MAP]
    if not packages:
        return {"agent_id": agent_id, "package_count": 0, "vulnerable": [], "checked_at": None}

    vulnerable = await _query_osv(packages)
    return {
        "agent_id": agent_id,
        "package_count": len(packages),
        "vulnerable_count": len(vulnerable),
        "vulnerable": vulnerable,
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
