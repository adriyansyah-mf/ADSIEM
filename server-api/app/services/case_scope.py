# server-api/app/services/case_scope.py
"""Which alerts and hosts a case is about. One answer for the investigator's context, the hosts an
autonomous run may propose actions on, and the follow-up chat."""
from __future__ import annotations

import uuid

from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import Agent, Alert, Case, CaseAlert

MAX_ALERTS = 10  # alerts an autonomous run's context lists
MAX_HOSTS = 50


async def case_alert_ids(db: AsyncSession, case: Case, trigger_alert_id: uuid.UUID | None = None) -> list[uuid.UUID]:
    """The alert that started the run (unless an analyst detached it from the case), the one that opened
    the case, then the linked ones, newest first."""
    links = (await db.execute(select(CaseAlert.alert_id, CaseAlert.status).where(CaseAlert.case_id == case.id)
                              .order_by(desc(CaseAlert.created_at), CaseAlert.alert_id))).all()
    if (trigger_alert_id, "detached") in {tuple(link) for link in links}:
        trigger_alert_id = None
    ids = [trigger_alert_id, case.alert_id, *(alert_id for alert_id, status in links if status == "linked")]
    return list(dict.fromkeys(i for i in ids if i))


async def case_agents(db: AsyncSession, case: Case, group_id: str, alert_ids: list[uuid.UUID]) -> list[Agent]:
    """The group's agents behind these alerts (in their order) and behind the host names in the case's
    IoC data, at most MAX_HOSTS."""
    rank: dict[uuid.UUID | str, int] = {}
    if alert_ids:
        order = {alert_id: n for n, alert_id in enumerate(alert_ids)}
        for alert_id, agent_id, hostname in sorted((await db.execute(select(
                Alert.id, Alert.agent_id, Alert.hostname).where(Alert.id.in_(alert_ids)))).all(),
                key=lambda row: order[row[0]]):
            for key in (agent_id, hostname):
                if key:
                    rank.setdefault(key, order[alert_id])
    ioc = case.ioc_data or {}
    for field in ("affected_hosts", "hostnames"):
        for name in ioc.get(field) or []:
            if name:
                rank.setdefault(str(name), len(alert_ids))
    ids = [k for k in rank if isinstance(k, uuid.UUID)]
    names = [k for k in rank if isinstance(k, str)]
    if not rank:
        return []
    agents = (await db.execute(select(Agent).where(
        Agent.group_id == group_id, or_(Agent.id.in_(ids), Agent.hostname.in_(names))))).scalars().all()
    last = len(alert_ids)
    return sorted(agents, key=lambda a: (min(rank.get(a.id, last), rank.get(a.hostname, last)), a.hostname))[:MAX_HOSTS]
