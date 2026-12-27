"""Enrollment of this installation with Central Intel (CIP).

CIP is always called from here (pull). The HTTP client is injectable (a
transport) so tests can fake CIP; every call has a 10 second timeout. CIP is
called first and the local row is written only after CIP accepted: a rejected
enrollment leaves nothing behind."""
from __future__ import annotations

import base64
import os
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import CipCommunityIoc, CipConnection, CipPendingFeedback, CipUploadCursor, User

CIP_TIMEOUT = 10.0
CLIENT_PRODUCT = "adsiem"
CLIENT_VERSION = "1.0.0"
SYNC_NOW_KEY = "siem:cip_sync:now"
CONTENT_APPLY_KEY = "siem:cip_content:apply"  # same literal as worker.cip_sync.CONTENT_APPLY_KEY


def validate_url(url: str) -> str:
    """Return scheme://host[:port]. https only (http when CIP_ALLOW_INSECURE=1,
    read at call time); no userinfo; any path, query or fragment is dropped."""
    parts = urlsplit((url or "").strip())
    allow_http = os.environ.get("CIP_ALLOW_INSECURE") == "1"
    if parts.scheme != "https" and not (parts.scheme == "http" and allow_http):
        raise ValueError("cip_url must start with https://")
    if not parts.hostname or "@" in parts.netloc:
        raise ValueError("cip_url must be a host name without credentials")
    try:
        parts.port  # noqa: B018 — raises on a bad port
    except ValueError as exc:
        raise ValueError("cip_url has an invalid port") from exc
    return f"{parts.scheme}://{parts.netloc}"


def _checked_url(url: str) -> str:
    try:
        return validate_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def tls_verify() -> bool | str:
    """TLS trust for CIP. CIP_CA_FILE (read at call time) points at a PEM file
    that is trusted in addition to the default store; use it for CIP servers
    with a self-signed or private-CA certificate. Unset: standard verification."""
    ca_file = os.environ.get("CIP_CA_FILE", "").strip()
    return ca_file if ca_file else True


async def _post(base: str, path: str, payload: dict, transport: httpx.AsyncBaseTransport | None) -> dict:
    try:
        async with httpx.AsyncClient(transport=transport, timeout=CIP_TIMEOUT, follow_redirects=False,
                                     verify=tls_verify()) as client:
            resp = await client.post(base + path, json=payload)
    except httpx.HTTPError as exc:
        reason = str(exc) or type(exc).__name__
        raise HTTPException(status_code=502, detail=f"Central Intel tidak bisa dihubungi: {reason}") from exc
    if resp.status_code == 200:
        try:
            return resp.json()
        except ValueError as exc:
            raise HTTPException(status_code=502, detail="Central Intel tidak bisa dihubungi: respons tidak valid") from exc
    message = None
    try:
        message = resp.json()["error"]["message"]
    except Exception:  # noqa: BLE001
        pass
    if resp.status_code >= 500:
        raise HTTPException(status_code=502, detail=f"Central Intel tidak bisa dihubungi: {message or resp.status_code}")
    # 401 would log the operator out of ADSIEM, so CIP's 401 becomes 400
    code = resp.status_code if resp.status_code in (409, 422) else 400
    raise HTTPException(status_code=code, detail=message or f"Central Intel menolak permintaan ({resp.status_code})")


async def fetch_consent(cip_url: str, token: str, transport: httpx.AsyncBaseTransport | None = None) -> dict:
    base = _checked_url(cip_url)
    data = await _post(base, "/api/v1/enroll/consent", {"token": token}, transport)
    return {"version": data.get("version"), "text": data.get("text"), "org_name": data.get("org_name")}


async def enroll(db: AsyncSession, user, cip_url: str, token: str, consent_version: int,
                 transport: httpx.AsyncBaseTransport | None = None) -> CipConnection:
    base = _checked_url(cip_url)
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    data = await _post(base, "/api/v1/enroll", {
        "token": token,
        "public_key": base64.b64encode(public).decode(),
        "consent_version": consent_version,
        "client": {"product": CLIENT_PRODUCT, "version": CLIENT_VERSION},
    }, transport)
    try:
        installation_id = uuid.UUID(str(data["installation_id"]))
        org_id = uuid.UUID(str(data["org_id"]))
        content_key = data["content_public_key"]
        version = int(data["consent_version"])
        if not isinstance(data["installation_id"], str) or not isinstance(data["org_id"], str):
            raise TypeError("ids must be strings")
        if not isinstance(content_key, str) or len(base64.b64decode(content_key, validate=True)) != 32:
            raise ValueError("content_public_key must be 32 bytes")
    except (KeyError, ValueError, TypeError) as exc:  # binascii.Error is a ValueError
        raise HTTPException(status_code=502, detail="Central Intel tidak bisa dihubungi: respons tidak valid") from exc

    row = await db.get(CipConnection, 1)
    if row is None:
        row = CipConnection(id=1)
        db.add(row)
    # re-enrolling replaces the old identity entirely
    row.cip_url = base
    row.installation_id = installation_id
    row.org_id = org_id
    row.private_key = base64.b64encode(seed).decode()
    row.public_key = base64.b64encode(public).decode()
    row.content_public_key = content_key
    row.counter = 0
    row.status = "connected"
    row.consent_version = version
    row.enrolled_at = datetime.now(timezone.utc)
    row.enrolled_by = getattr(user, "id", None)
    row.last_sync_at = None
    row.last_ok_at = None
    row.last_error = None
    # a new identity starts the IOC streams over (upload cursors and community cursor)
    row.community_cursor = 0
    row.sharing_stale = False
    await db.execute(delete(CipUploadCursor))
    await db.commit()
    return row


async def disconnect(db: AsyncSession) -> None:
    """Forget the local identity. CIP is not told: the installation just stops calling."""
    row = await db.get(CipConnection, 1)
    if row is None:
        row = CipConnection(id=1)
        db.add(row)
    for col in ("cip_url", "installation_id", "org_id", "private_key", "public_key", "content_public_key",
                "consent_version", "enrolled_at", "enrolled_by", "last_sync_at", "last_ok_at", "last_error"):
        setattr(row, col, None)
    row.counter = 0
    row.status = "disconnected"
    await db.commit()


DISMISS_REASONS = ("false_positive", "not_relevant")
DISMISS_REQUIRED = "Pilih alasan: false_positive atau not_relevant"
NOT_SUPERADMIN = "Hanya superadmin yang dapat menolak entri komunitas"
BULK_COMMUNITY_REFUSED = "entri komunitas: hapus satu per satu dengan alasan"


def require_dismiss_reason(reason: str | None) -> str:
    """The verdict a removed community entry needs. 422 when missing or unknown."""
    if reason not in DISMISS_REASONS:
        raise HTTPException(status_code=422, detail=DISMISS_REQUIRED)
    return reason


async def community_info(db: AsyncSession, ioc_type: str, values: list[str]) -> dict[str, dict]:
    """Active community knowledge of these values, one query for the whole list page.
    others = how many other organisations reported it (own is this installation)."""
    wanted = list({v for v in values if v})
    if not wanted:
        return {}
    rows = (await db.execute(select(CipCommunityIoc).where(
        CipCommunityIoc.ioc_type == ioc_type, CipCommunityIoc.value.in_(wanted),
        CipCommunityIoc.state == "active"))).scalars().all()

    def iso(v):
        return v.isoformat() if v else None
    out = {}
    for r in rows:
        count = r.org_count or 0
        out[r.value] = {"org_count": count, "others": max(count - (1 if r.own else 0), 0),
                        "category": r.category, "family": r.family, "score": r.score,
                        "last_seen": iso(r.last_seen), "expires_at": iso(r.expires_at)}
    return out


async def dismiss(db: AsyncSession, user, ioc_type: str, value: str, reason: str) -> bool:
    """Record an analyst's permanent verdict on a community IOC (B18) and, for a
    false positive, queue the feedback. Does not commit: the caller's removal does,
    so the verdict and the removal land together. Creates a withdrawn row when the
    feed never recorded the value, so the receiver still sees the dismissal.

    The first verdict stands: a value already dismissed is left alone (no change,
    no second feedback) and False is returned. The caller takes the seq advisory
    lock first, the order the receiver uses."""
    # a caller may have no users row (the audit log still names them); the FK would fail
    actor = user.id if await db.get(User, user.id) is not None else None
    stmt = pg_insert(CipCommunityIoc).values(
        ioc_type=ioc_type, value=value, state="withdrawn", own=False,
        dismissed_reason=reason, dismissed_by=actor, dismissed_at=func.now())
    stmt = stmt.on_conflict_do_update(
        index_elements=["ioc_type", "value"],
        set_={"dismissed_reason": reason, "dismissed_by": actor, "dismissed_at": func.now(),
              "updated_at": func.now()},
        where=CipCommunityIoc.dismissed_reason.is_(None)).returning(CipCommunityIoc.value)
    recorded = (await db.execute(stmt)).first() is not None
    if recorded and reason == "false_positive":
        db.add(CipPendingFeedback(ioc_type=ioc_type, value=value, reason="false_positive"))
    return recorded
