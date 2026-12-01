# server-api/app/api/routes/decoders.py
import re
import yaml
from typing import Annotated
from uuid import UUID
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import require_permission, get_current_user
from app.models.models import Decoder, User
from app.schemas.schemas import (
    DecoderCreate, DecoderOut, DecoderTestRequest, DecoderTestResponse,
    DecoderUpdate, PaginatedResponse
)
from app.services.audit import audit_log

router = APIRouter(prefix="/api/decoders", tags=["decoders"])

@router.get("", response_model=PaginatedResponse)
async def list_decoders(
    db: Annotated[AsyncSession, Depends(get_db)],
    _=Depends(require_permission("logs:read")),
    page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=500),
    q: str | None = Query(None, max_length=200),
    enabled: bool | None = None,
):
    """Decoders in the order the worker tries them (priority, lowest first).
    q matches name or log type; enabled filters on the switch."""
    query = select(Decoder)
    if q and q.strip():
        needle = f"%{q.strip()}%"
        query = query.where(or_(Decoder.name.ilike(needle), Decoder.log_type.ilike(needle)))
    if enabled is not None:
        query = query.where(Decoder.is_enabled == enabled)
    query = query.order_by(Decoder.priority, Decoder.name)
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar()
    result = await db.execute(query.offset((page - 1) * page_size).limit(page_size))
    return PaginatedResponse(total=total, page=page, page_size=page_size,
                             items=[DecoderOut.model_validate(d) for d in result.scalars().all()])

@router.post("", response_model=DecoderOut, status_code=201)
async def create_decoder(
    body: DecoderCreate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("decoders:create"))],
):
    fields = {**body.model_dump(), **yaml_columns(_validate_decoder_yaml(body.content))}
    decoder = Decoder(**fields)
    db.add(decoder)
    await _commit(db, fields["name"])
    await db.refresh(decoder)
    background.add_task(audit_log, db, current_user.id, "decoder_created", "decoder", str(decoder.id))
    return DecoderOut.model_validate(decoder)

@router.put("/{decoder_id}", response_model=DecoderOut)
async def update_decoder(
    decoder_id: UUID, body: DecoderUpdate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("decoders:update"))],
):
    result = await db.execute(select(Decoder).where(Decoder.id == decoder_id))
    decoder = result.scalar_one_or_none()
    if not decoder:
        raise HTTPException(status_code=404, detail="Decoder not found")
    updates = body.model_dump(exclude_none=True)
    if "content" in updates:
        updates.update(yaml_columns(_validate_decoder_yaml(updates["content"])))
    elif "is_enabled" in updates:  # the list's switch: keep the YAML saying the same
        updates["content"] = set_enabled(decoder.content, updates["is_enabled"])
    for field, value in updates.items():
        setattr(decoder, field, value)
    await _commit(db, decoder.name)
    await db.refresh(decoder)
    background.add_task(audit_log, db, current_user.id, "decoder_updated", "decoder", str(decoder_id))
    return DecoderOut.model_validate(decoder)

@router.delete("/{decoder_id}", status_code=204)
async def delete_decoder(
    decoder_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("decoders:delete"))],
):
    result = await db.execute(select(Decoder).where(Decoder.id == decoder_id))
    decoder = result.scalar_one_or_none()
    if not decoder:
        raise HTTPException(status_code=404, detail="Decoder not found")
    await db.delete(decoder)
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "decoder_deleted", "decoder", str(decoder_id))

@router.post("/test", response_model=DecoderTestResponse)
async def test_decoder(body: DecoderTestRequest, _=Depends(require_permission("decoders:create"))):
    try:
        from worker.decoder_engine import DecoderEngine
        engine = DecoderEngine()
        engine.load_from_yaml_list([body.content])
        decoder_def = yaml.safe_load(body.content)
        log_type = decoder_def.get("log_type", "")
        decoded = engine.decode(log_type, body.raw_message)
        if not decoded:
            return DecoderTestResponse(matched=False)
        return DecoderTestResponse(matched=True, decoded_fields=decoded)
    except Exception as e:
        return DecoderTestResponse(matched=False, error=str(e))

async def _commit(db: AsyncSession, name: str) -> None:
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail=f"A decoder named '{name}' already exists")


_ENABLED_LINE = re.compile(r"^enabled:[^\n]*$", re.MULTILINE)


def set_enabled(content: str, enabled: bool) -> str:
    """The YAML with its top-level enabled: line set; unchanged when it has none."""
    return _ENABLED_LINE.sub(f"enabled: {'true' if enabled else 'false'}", content, count=1)


def yaml_columns(parsed: dict) -> dict:
    """The list columns a decoder's YAML sets (name, log_type, priority,
    enabled); keys it leaves out or gets wrong keep the caller's value."""
    out: dict = {}
    name, log_type = parsed.get("name"), parsed.get("log_type")
    if isinstance(name, str) and name.strip():
        out["name"] = name.strip()[:255]
    if log_type is not None and not isinstance(log_type, bool) and str(log_type).strip():
        out["log_type"] = str(log_type).strip()[:100]
    if isinstance(parsed.get("priority"), int) and not isinstance(parsed.get("priority"), bool):
        out["priority"] = parsed["priority"]
    if isinstance(parsed.get("enabled"), bool):
        out["is_enabled"] = parsed["enabled"]
    return out


def _validate_decoder_yaml(content: str) -> dict:
    try:
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict):
            raise ValueError("Decoder must be a YAML mapping")
        decoder_type = parsed.get("type", "regex")
        if decoder_type == "regex" and "pattern" not in parsed:
            raise ValueError("Decoder must have a 'pattern' field")
        if decoder_type not in ("regex", "kv", "cef", "json"):
            raise ValueError(f"Unsupported decoder type '{decoder_type}'; use 'regex', 'kv', 'cef' or 'json'")
        return parsed
    except yaml.YAMLError as e:
        raise HTTPException(status_code=422, detail=f"Invalid YAML: {e}")
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
