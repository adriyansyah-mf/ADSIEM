"""Which agent is behind an IP address.

Agents >= 1.38 report their own unicast addresses on every heartbeat; for older
agents the address their heartbeats come from stands in (right on a flat
network, the NAT address when the agent sits behind one). Stored in
agents.ip_addresses; used to name hosts in network flows (routes/netflow.py),
retro-hunt results and the AI tools.
"""
from __future__ import annotations

import ipaddress

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import Agent

MAX_ADDRESSES = 32
MAX_LOOKUP = 500


def canonical(value: str) -> str | None:
    """The address in its canonical form, or None when it is not one an agent
    could be known by (loopback, link-local, multicast, unspecified)."""
    try:
        ip = ipaddress.ip_address(str(value).strip().split("%", 1)[0])
    except ValueError:
        return None
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return str(ip)


def heartbeat_addresses(reported: list[str] | None, peer: str | None) -> list[str]:
    """What to store for a heartbeat: the agent's own addresses when it reports
    them, else the address the heartbeat came from."""
    out: list[str] = []
    for value in reported or []:
        ip = canonical(value)
        if ip and ip not in out:
            out.append(ip)
    if not out and peer:
        ip = canonical(peer)
        if ip:
            out.append(ip)
    return out[:MAX_ADDRESSES]


async def agents_by_ip(db: AsyncSession, ips, group: str | None = None) -> dict[str, list[dict]]:
    """ip -> the agents known by it ({id, hostname, status}), in the caller's
    group (None: every group). IPs no agent has are left out."""
    wanted = list(dict.fromkeys(ip for ip in (canonical(v) for v in ips) if ip))[:MAX_LOOKUP]
    if not wanted:
        return {}
    q = select(Agent.id, Agent.hostname, Agent.status, Agent.ip_addresses).where(
        Agent.ip_addresses.has_any(array(wanted)))
    if group is not None:
        q = q.where(Agent.group_id == group)
    out: dict[str, list[dict]] = {}
    want = set(wanted)
    for agent_id, hostname, status, addresses in (await db.execute(q)).all():
        for ip in addresses or []:
            if ip in want:
                out.setdefault(ip, []).append({"id": str(agent_id), "hostname": hostname, "status": status})
    return out
