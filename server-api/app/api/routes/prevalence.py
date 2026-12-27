# server-api/app/api/routes/prevalence.py
"""Agents ask how many hosts of their group ran a program hash
(app/services/prevalence.py; agent/internal/reputation)."""
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.deps import get_agent
from app.core.redis_client import get_redis
from app.models.models import Agent
from app.services import prevalence

agent_router = APIRouter(prefix="/api/ingest", tags=["ingest"])


class PrevalenceRequest(BaseModel):
    sha256: list[str] = Field(default_factory=list, max_length=prevalence.MAX_HASHES)


@agent_router.post("/prevalence")
async def agent_prevalence(body: PrevalenceRequest, agent: Annotated[Agent, Depends(get_agent)],
                           redis=Depends(get_redis)):
    if not agent.approved:
        raise HTTPException(status_code=403, detail="agent not approved")
    group = agent.group_id or "default"
    return {"group": group, "hosts": await prevalence.fleet_hosts(redis, group, body.sha256)}
