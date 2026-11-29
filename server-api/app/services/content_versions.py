"""Version history for detection rules and SOAR playbooks.

Every save that changes a rule's YAML or a playbook's graph records the new
content. Rules and playbooks created before history existed have no first
version, so the first edit records the content it replaces as a baseline.
Restoring a version saves it again as a new version: history only grows.
"""
from __future__ import annotations

import json

from sqlalchemy import delete, func, select

from app.models.models import ContentVersion

RESOURCE_TYPES = ("rule", "playbook")
KEEP = 100  # versions kept per rule or playbook; older ones are pruned


def graph_text(graph: dict | None) -> str:
    """A graph as stable text, so two saves of the same graph compare equal
    and versions can be diffed line by line."""
    return json.dumps(graph or {}, indent=2, sort_keys=True, ensure_ascii=False)


async def latest(db, resource_type: str, resource_id) -> ContentVersion | None:
    return await db.scalar(
        select(ContentVersion)
        .where(ContentVersion.resource_type == resource_type, ContentVersion.resource_id == resource_id)
        .order_by(ContentVersion.version.desc()).limit(1))


async def record(db, resource_type: str, resource_id, content: str, user=None, *,
                 version: int | None = None, summary: str | None = None,
                 previous: str | None = None, previous_version: int | None = None) -> ContentVersion | None:
    """Add `content` as the newest version unless it equals the newest one.
    previous: the content being replaced, recorded first when the resource has
    no history yet. version: the number to use (a rule's own version counter);
    it is bumped past the newest recorded one if needed. Flushes, does not commit."""
    if resource_type not in RESOURCE_TYPES:
        raise ValueError(f"unknown resource_type {resource_type!r}")
    newest = await latest(db, resource_type, resource_id)
    if newest is None and previous is not None and previous != content:
        newest = ContentVersion(resource_type=resource_type, resource_id=resource_id,
                                version=max(1, (previous_version or 1)), content=previous,
                                summary="Before version history was kept")
        db.add(newest)
        await db.flush()
    if newest is not None and newest.content == content:
        return None
    floor = (newest.version + 1) if newest is not None else 1
    entry = ContentVersion(
        resource_type=resource_type, resource_id=resource_id,
        version=max(version or floor, floor), content=content, summary=(summary or "")[:255] or None,
        author_id=getattr(user, "id", None), author_name=getattr(user, "username", None))
    db.add(entry)
    await db.flush()
    await _prune(db, resource_type, resource_id, entry.version)
    return entry


async def _prune(db, resource_type: str, resource_id, newest: int) -> None:
    count = await db.scalar(select(func.count()).select_from(ContentVersion).where(
        ContentVersion.resource_type == resource_type, ContentVersion.resource_id == resource_id))
    if (count or 0) <= KEEP:
        return
    cutoff = await db.scalar(
        select(ContentVersion.version)
        .where(ContentVersion.resource_type == resource_type, ContentVersion.resource_id == resource_id)
        .order_by(ContentVersion.version.desc()).offset(KEEP - 1).limit(1))
    if cutoff is not None:
        await db.execute(delete(ContentVersion).where(
            ContentVersion.resource_type == resource_type, ContentVersion.resource_id == resource_id,
            ContentVersion.version < cutoff))


async def history(db, resource_type: str, resource_id, limit: int = KEEP) -> list[ContentVersion]:
    rows = await db.execute(
        select(ContentVersion)
        .where(ContentVersion.resource_type == resource_type, ContentVersion.resource_id == resource_id)
        .order_by(ContentVersion.version.desc()).limit(limit))
    return list(rows.scalars().all())


async def get(db, resource_type: str, resource_id, version: int) -> ContentVersion | None:
    return await db.scalar(select(ContentVersion).where(
        ContentVersion.resource_type == resource_type, ContentVersion.resource_id == resource_id,
        ContentVersion.version == version))


def out(entry: ContentVersion, *, current: int | None = None) -> dict:
    return {
        "version": entry.version,
        "content": entry.content,
        "summary": entry.summary,
        "author": entry.author_name,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
        "current": current is not None and entry.version == current,
    }
