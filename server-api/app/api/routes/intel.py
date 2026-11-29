"""Indicator import preview: parse a pasted list, a CSV or a STIX 2.x bundle.

Writing goes through each blocklist's own endpoint (see services/intel_import.py).
"""
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.deps import require_permission
from app.models.models import User
from app.services import intel_import

router = APIRouter(tags=["intel"])

MAX_CONTENT = 2_000_000  # characters; a few tens of thousands of indicators


class ParseIn(BaseModel):
    content: str = Field(min_length=1, max_length=MAX_CONTENT)
    format: Literal["auto", "csv", "stix", "text"] = "auto"


@router.post("/api/intel/parse")
async def parse_indicators(body: ParseIn, _: Annotated[User, Depends(require_permission("alerts:read"))]):
    try:
        return intel_import.parse(body.content, body.format)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
