# tests/server-api/test_central_intel_ioc.int.py
"""Central Intel IOC connector tables and the re-enroll reset, against a real Postgres.

Needs TEST_DATABASE_URL (Postgres with pgvector); skipped otherwise. CIP is a fake
behind httpx.MockTransport.
"""
import base64
import json

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

_INSTALLATION = "11111111-1111-1111-1111-111111111111"
_ORG = "22222222-2222-2222-2222-222222222222"


async def test_community_table_pk_type_value(evidence_api):
    from app.models.models import CipCommunityIoc

    async with evidence_api.sessions() as db:
        db.add(CipCommunityIoc(ioc_type="ip", value="185.220.101.1", state="active"))
        await db.commit()
    async with evidence_api.sessions() as db:
        db.add(CipCommunityIoc(ioc_type="ip", value="185.220.101.1", state="active"))
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()
        # same value under another type is a different row
        db.add(CipCommunityIoc(ioc_type="domain", value="185.220.101.1", state="withdrawn"))
        await db.commit()


async def test_community_table_checks(evidence_api):
    from app.models.models import CipCommunityIoc

    for kw in ({"state": "bogus"}, {"state": "active", "dismissed_reason": "bogus"}):
        async with evidence_api.sessions() as db:
            db.add(CipCommunityIoc(ioc_type="ip", value="185.220.101.2", **kw))
            with pytest.raises(IntegrityError):
                await db.commit()
            await db.rollback()
    async with evidence_api.sessions() as db:
        db.add(CipCommunityIoc(ioc_type="ip", value="185.220.101.2", state="active", dismissed_reason="not_relevant"))
        await db.commit()


async def test_pending_feedback_reason_check(evidence_api):
    from app.models.models import CipPendingFeedback

    async with evidence_api.sessions() as db:
        db.add(CipPendingFeedback(ioc_type="ip", value="185.220.101.1"))
        await db.commit()
        db.add(CipPendingFeedback(ioc_type="ip", value="185.220.101.1", reason="other"))
        with pytest.raises(IntegrityError):
            await db.commit()


async def test_connection_has_ioc_columns_with_defaults(evidence_api):
    from app.models.models import CipConnection

    async with evidence_api.sessions() as db:
        db.add(CipConnection(id=1))
        await db.commit()
        row = (await db.execute(text(
            "SELECT community_cursor, sharing_stale, last_upload_ok_at FROM cip_connection"))).one()
    assert tuple(row) == (0, False, None)


async def test_reenroll_resets_cursors(evidence_api):
    from app.models.models import CipConnection, CipUploadCursor, Role, User
    from app.services import central_intel

    env = evidence_api
    user = env.make_user(role="superadmin", perms=())
    async with env.sessions() as db:
        role = Role(name="superadmin_ioc")
        db.add(role)
        await db.flush()
        db.add(User(id=user.id, username="root-ioc", email="root-ioc@example.com", password_hash="x",
                    role_id=role.id))
        db.add(CipConnection(id=1, community_cursor=99, sharing_stale=True))
        db.add(CipUploadCursor(source="ip_block_entries", position="7"))
        db.add(CipUploadCursor(source="malware_hashes", position="12"))
        await db.commit()

    def handler(request):
        assert json.loads(request.content)["token"] == "enroll-token-secret-value"
        return httpx.Response(200, json={
            "installation_id": _INSTALLATION, "org_id": _ORG,
            "content_public_key": base64.b64encode(b"c" * 32).decode(), "consent_version": 3})

    async with env.sessions() as db:
        await central_intel.enroll(db, user, "https://cip.example.com", "enroll-token-secret-value", 3,
                                   transport=httpx.MockTransport(handler))
    async with env.sessions() as db:
        row = await db.get(CipConnection, 1)
        left = (await db.execute(text("SELECT count(*) FROM cip_upload_cursors"))).scalar()
    assert row.community_cursor == 0 and row.sharing_stale is False and row.status == "connected"
    assert left == 0
