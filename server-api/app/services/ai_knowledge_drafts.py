# server-api/app/services/ai_knowledge_drafts.py
"""Knowledge and playbook drafts the AI SOC writes after an investigation.

A draft is always status=draft, trust=draft, source=ai: it never reaches the AI
(worker/knowledge_query.py only serves published entries) until a person
reviews and publishes it. Title and body are model-written from log data, so the
frontmatter is built here and any frontmatter the model supplies is discarded.
"""
from __future__ import annotations

import re
import uuid
from typing import Literal

import yaml
from sqlalchemy import func, select

from app.models.models import KnowledgeEntry, KnowledgeRevision
from app.services import knowledge_vault as kv

MAX_DRAFTS = 3
DRAFT_NOTE = "ai-draft investigation {inv_id}"

_LEADING_FRONTMATTER = re.compile(r"\A\s*---[ \t]*\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
_CONTENT_TYPE = {"knowledge": "dfir_article", "playbook": "playbook"}


def _one_line(text: str) -> str:
    return " ".join((text or "").split())[:200]


def _strip_frontmatter(body: str) -> str:
    body = (body or "").replace("\r\n", "\n")
    while True:
        stripped = _LEADING_FRONTMATTER.sub("", body, count=1)
        if stripped == body:
            return body
        body = stripped


def _list(items: list[str]) -> str:
    return "\n".join(f"{i}. {_one_line(s)}" for i, s in enumerate(items, 1)) or "None."


def playbook_markdown(title: str, trigger: str, analyst_steps: list[str], approval_steps: list[str]) -> str:
    """A playbook is a document for people to read; nothing in it is ever executed."""
    return (f"---\ntitle: {yaml.safe_dump(_one_line(title)).splitlines()[0]}\ntype: playbook\n---\n\n"
            f"## Trigger\n\n{(trigger or '').strip()}\n\n"
            f"## Analyst steps\n\n{_list(analyst_steps)}\n\n"
            f"## Actions that need operator approval\n\n{_list(approval_steps)}\n")


async def create_draft(db, *, inv_id: uuid.UUID, group_id: str, kind: Literal["knowledge", "playbook"],
                       title: str, body: str) -> dict:
    note = DRAFT_NOTE.format(inv_id=inv_id)
    used = (await db.execute(select(func.count()).select_from(KnowledgeRevision)
                             .where(KnowledgeRevision.note == note))).scalar_one()
    if used >= MAX_DRAFTS:
        return {"error": f"at most {MAX_DRAFTS} drafts per investigation; this one already has {used}"}
    title = _one_line(title)
    if not title:
        return {"error": "give the draft a title"}
    meta = {"title": title, "type": _CONTENT_TYPE.get(kind, "dfir_article"), "trust": "draft", "tags": ["ai-draft"]}
    markdown = f"---\n{yaml.safe_dump(meta, sort_keys=False, allow_unicode=True)}---\n\n{_strip_frontmatter(body).strip()}\n"
    try:
        saved = await kv.save_article(db, markdown=markdown, user_id=None, group_filter=group_id,
                                      default_group=group_id, status="draft", note=note)
    except kv.VaultError as exc:
        return {"error": str(exc)}
    entry: KnowledgeEntry = saved.entry
    entry.source, entry.status, entry.trust = "ai", "draft", "draft"
    await db.commit()
    return {"entry_id": str(entry.id), "title": entry.title, "status": "draft"}
