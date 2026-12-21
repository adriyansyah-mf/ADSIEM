# worker/worker/cip_community.py
"""Receive the Central Intel (CIP) community list and apply it to the local blocklists.

pull_community reads GET /api/v1/sync/community?cursor=N page by page (at most
MAX_PAGES_PER_CYCLE per cycle; the rest continues next cycle from the stored cursor).
Each page is one transaction: its items, the new community_cursor and
sharing_stale=false commit together, so a failure part-way rolls the page back and
the cursor stays at the last committed page.

Where an item lands (plan B15/B16):
  ip      ip_block_entries, group "*" (every group), source "community"
  domain  web_block_entries, group "*", source "community"; the per-group policy and
          allowlist decide in the agent delta (app/services/web_blocks.py _scope)
  sha256  malware_hashes, source "community" (a local row is never overwritten, an
          allowed one stays allowed: malware_hashes.upsert)
  url     only cip_community_iocs (ADSIEM has no URL blocklist)
An item this installation reported itself (own) that no other organisation backs
(org_count <= 1) is recorded in cip_community_iocs only, never blocked locally, and a
community row an earlier pull made for it is withdrawn (spec §7.2).
Every item is also recorded in cip_community_iocs, the "Diterima" view. Local rows
(any other source) are never changed: a community row sits beside a manual one with
a lower rank. An analyst's dismissal (dismissed_reason) is permanent per (type,
value): later deltas never bring the block back (B18). Whitelisted values (worker/
ioc_whitelist.py, any group) and ML false-positive hashes are never blocked.

Reset. CIP answers reset=true (first sync, or a cursor it cannot have, e.g. its DB was
restored) on the first page only, then sends the full active set. The start of that
page's transaction is kept in platform_settings (RESET_KEY) so a reset that takes more
than one cycle still finishes: on the next page with more=false, every community row
not received since then is withdrawn locally.

Every write to ip_block_entries, web_block_entries and malware_hashes holds that
table's seq advisory lock (taken in a fixed order) before nextval, as every writer
does, so seqs commit in order for the agent delta sync and the upload cursors.

Values arrive normalised by CIP but are checked again; a bad item is logged (type and
reason only, never the value) and skipped, and the cursor still moves past it.
"""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy import text

from worker import ioc_whitelist, malware_hashes
from worker.cip_client import CipError, signed_request
from worker.ip_iocs import ALL_GROUPS, IP_BLOCK_SEQ_LOCK, UPSERT_SQL, IPError, trusted, unblock
from worker.ip_iocs import normalize as normalize_ip
from worker.web_domains import WEB_BLOCK_SEQ_LOCK, DomainError
from worker.web_domains import normalize as normalize_domain

log = structlog.get_logger()

COMMUNITY_PATH = "/api/v1/sync/community"
MAX_PAGES_PER_CYCLE = 10
SOURCE = "community"
TYPES = ("ip", "domain", "url", "sha256")
RESET_KEY = "cip_community_reset_started"
URL_MAX = 2048
# fixed lock order, so two writers that each need several never deadlock
_LOCKS = (("ip", IP_BLOCK_SEQ_LOCK), ("domain", WEB_BLOCK_SEQ_LOCK), ("sha256", malware_hashes.LOCK_KEY))

_UPSERT_COMMUNITY = text("""
INSERT INTO cip_community_iocs (ioc_type, value, state, score, org_count, own, category, family, severity,
                                first_seen, last_seen, expires_at, tlp, received_at, updated_at)
VALUES (:type, :value, 'active', :score, :org_count, :own, :category, :family, :severity,
        :first_seen, :last_seen, :expires_at, :tlp, now(), now())
ON CONFLICT (ioc_type, value) DO UPDATE SET
    state = 'active', score = EXCLUDED.score, org_count = EXCLUDED.org_count, own = EXCLUDED.own,
    category = EXCLUDED.category, family = EXCLUDED.family, severity = EXCLUDED.severity,
    first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen, expires_at = EXCLUDED.expires_at,
    tlp = EXCLUDED.tlp, received_at = now(), updated_at = now()
RETURNING dismissed_reason
""")
_UPSERT_DOMAIN = text("""
INSERT INTO web_block_entries (id, domain, group_id, source, status, reason, created_at, updated_at, expires_at, seq)
VALUES (gen_random_uuid(), :domain, :group, :source, 'active', :reason, now(), now(), :expires,
        nextval('web_block_seq'))
ON CONFLICT (group_id, domain, source) DO UPDATE
SET status = 'active', reason = EXCLUDED.reason, expires_at = EXCLUDED.expires_at,
    updated_at = now(), seq = nextval('web_block_seq')
""")
_REMOVE_DOMAIN = text("""
UPDATE web_block_entries SET status = 'removed', updated_at = now(), seq = nextval('web_block_seq')
WHERE group_id = :group AND domain = :domain AND source = :source AND status = 'active'
""")
# only an active community hash: a local row is not ours, an allowed one keeps the analyst's verdict
_EXPIRE_HASH = text("""
UPDATE malware_hashes SET status = 'expired', updated_at = now(), seq = nextval('malware_hashes_seq')
WHERE sha256 = :sha AND source = :source AND status = 'active'
""")


class _Skip(ValueError):
    """An item that cannot be applied; the message names why (never the value)."""


class _Trust:
    """What a community block must never touch, loaded once per page."""

    def __init__(self, whitelist: list, fp_hashes: set[str]):
        self.whitelist = whitelist
        self.ips = [e for e in whitelist if e.ioc_type in ("ip", "cidr")]
        self.fp_hashes = fp_hashes

    def hash_trusted(self, sha: str) -> bool:
        return sha in self.fp_hashes or ioc_whitelist.match(sha, self.whitelist) is not None


async def _load_trust(db) -> _Trust:
    fps = (await db.execute(text("SELECT lower(sha256) FROM ml_false_positives"))).scalars().all()
    return _Trust(await ioc_whitelist.load_all(db), set(fps))


async def _lock(db, kinds) -> None:
    for kind, key in _LOCKS:
        if kind in kinds:
            await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})


def _time(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise _Skip("bad timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise _Skip("bad timestamp") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _int(value, maximum: int):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum else None


def _str(value, limit: int):
    return value[:limit] if isinstance(value, str) and value else None


def _target(kind: str, value: str, upsert: bool) -> str:
    """The value as the local table keys it (CIDR, domain, hash), or _Skip."""
    if kind == "ip":
        try:  # automation never blocks private or special space; a withdrawal removes whatever is there
            return normalize_ip(value, allow_private=not upsert)
        except IPError:
            raise _Skip("invalid ip") from None
    if kind == "domain":
        try:
            return normalize_domain(value)
        except DomainError:
            raise _Skip("invalid domain") from None
    if kind == "sha256":
        sha = malware_hashes.clean_sha256(value)
        if not sha:
            raise _Skip("invalid sha256")
        return sha
    if len(value) > URL_MAX:
        raise _Skip("url too long")
    try:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError
    except ValueError:
        raise _Skip("invalid url") from None
    return value


async def _withdraw_local(db, kind: str, target: str) -> None:
    """Pull this installation's community block of one value; other sources stay."""
    if kind == "ip":
        await unblock(db, target, ALL_GROUPS, SOURCE)
    elif kind == "domain":
        await _lock(db, {"domain"})
        await db.execute(_REMOVE_DOMAIN, {"group": ALL_GROUPS, "domain": target, "source": SOURCE})
    elif kind == "sha256":
        await _lock(db, {"sha256"})
        await db.execute(_EXPIRE_HASH, {"sha": target, "source": SOURCE})


async def _apply(db, item: dict, trust: _Trust) -> None:
    """Apply one item (see apply_item); raises _Skip before any write for a bad one."""
    if not isinstance(item, dict):
        raise _Skip("not an object")
    kind, value, action = item.get("type"), item.get("value"), item.get("action")
    if kind not in TYPES:
        raise _Skip("unsupported type")
    if action not in ("upsert", "withdraw"):
        raise _Skip("unknown action")
    if not isinstance(value, str) or not value:
        raise _Skip("missing value")
    target = _target(kind, value, action == "upsert")

    if action == "withdraw":
        await db.execute(text(
            "UPDATE cip_community_iocs SET state = 'withdrawn', updated_at = now() "
            "WHERE ioc_type = :type AND value = :value"), {"type": kind, "value": value})
        await _withdraw_local(db, kind, target)
        return

    expires = _time(item.get("expires_at"))
    category = _str(item.get("category"), 20) or "other"
    org_count = _int(item.get("org_count"), 2**31 - 1)
    family = _str(item.get("family"), 64)
    dismissed = (await db.execute(_UPSERT_COMMUNITY, {
        "type": kind, "value": value, "score": _int(item.get("score"), 32767), "org_count": org_count,
        "own": item.get("own") is True, "category": category, "family": family,
        "severity": _str(item.get("severity"), 10), "first_seen": _time(item.get("first_seen")),
        "last_seen": _time(item.get("last_seen")), "expires_at": expires, "tlp": _str(item.get("tlp"), 16),
    })).scalar_one()
    if dismissed is not None:  # B18: an analyst's dismissal is permanent
        return
    if item.get("own") is True and (org_count or 0) <= 1:
        # only this installation reported it: the echo is shown in "Diterima" but is not a finding
        # here and must not widen a local (possibly group-scoped) decision to every group. A
        # community row an earlier pull made is pulled the way a withdrawal does.
        await _withdraw_local(db, kind, target)
        return
    reason = f"Central Intel: {category} · {org_count or 0} org"
    if kind == "ip":
        if trusted(target, trust.ips):
            return
        await _lock(db, {"ip"})
        await db.execute(text(UPSERT_SQL), {"cidr": target, "group": ALL_GROUPS, "source": SOURCE,
                                            "reason": reason, "alert": None, "expires": expires})
    elif kind == "domain":
        if ioc_whitelist.match(target, trust.whitelist) is not None:
            return
        await _lock(db, {"domain"})
        await db.execute(_UPSERT_DOMAIN, {"domain": target, "group": ALL_GROUPS, "source": SOURCE,
                                          "reason": reason, "expires": expires})
    elif kind == "sha256":
        if trust.hash_trusted(target):
            return
        await malware_hashes.upsert(db, [{"sha256": target, "label": family or ""}], SOURCE, commit=False)


async def apply_item(db, item: dict) -> None:
    """Apply one community item in the caller's transaction (the caller commits).
    upsert records it in cip_community_iocs and, unless dismissed or trusted, blocks it
    as a community row; withdraw marks it withdrawn and pulls only community rows.
    A malformed item is logged and ignored."""
    try:
        await _apply(db, item, await _load_trust(db))
    except _Skip as exc:
        log.warning("cip_community_item_skipped", type=str(item.get("type") if isinstance(item, dict) else "")[:16],
                    reason=str(exc))


async def _finish_reset(db) -> int:
    """After the last page of a reset: withdraw every active community IOC not received
    since the reset began, and its community rows. Returns how many."""
    gone = (await db.execute(text(
        "UPDATE cip_community_iocs SET state = 'withdrawn', updated_at = now() "
        "WHERE state = 'active' AND received_at < "
        "(SELECT CAST(value AS timestamptz) FROM platform_settings WHERE key = :k) RETURNING ioc_type, value"),
        {"k": RESET_KEY})).all()
    for kind, value in gone:
        try:
            await _withdraw_local(db, kind, _target(kind, value, upsert=False))
        except _Skip:
            pass
    await db.execute(text("DELETE FROM platform_settings WHERE key = :k"), {"k": RESET_KEY})
    return len(gone)


def _page(resp: httpx.Response) -> tuple[int, bool, bool, list]:
    try:
        body = resp.json()
        cursor, reset, more, items = body["cursor"], body["reset"], body["more"], body["items"]
        if (not isinstance(cursor, int) or isinstance(cursor, bool) or cursor < 0
                or not isinstance(reset, bool) or not isinstance(more, bool) or not isinstance(items, list)):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        raise CipError(resp.status_code, "bad_response", "community page cannot be read") from None
    return cursor, reset, more, items


async def pull_community(db, *, client: httpx.AsyncClient | None = None) -> int:
    """Pull and apply up to MAX_PAGES_PER_CYCLE pages of the community delta. Returns how
    many items were applied (bad ones skipped are not counted). A CIP error, such as
    CipError(403, "sharing_stale"), goes up with the cursor at the last committed page."""
    applied = 0
    for _ in range(MAX_PAGES_PER_CYCLE):
        cursor = (await db.execute(text("SELECT community_cursor FROM cip_connection WHERE id = 1"))).scalar_one_or_none()
        if cursor is None:
            raise CipError(0, "not_connected", "no CIP identity stored")
        # signed_request commits its counter bump, so the page transaction starts after it
        resp = await signed_request(db, "GET", f"{COMMUNITY_PATH}?cursor={int(cursor)}", client=client)
        next_cursor, reset, more, items = _page(resp)
        done = 0
        try:
            if reset:  # the first statement: now() is this transaction's start, as received_at below
                await db.execute(text(
                    "INSERT INTO platform_settings (key, value, is_secret, description) "
                    "VALUES (:k, now()::text, false, 'Start of an unfinished Central Intel community resync') "
                    "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"), {"k": RESET_KEY})
            finishing = not more and (reset or (await db.execute(text(
                "SELECT 1 FROM platform_settings WHERE key = :k"), {"k": RESET_KEY})).first() is not None)
            # a finishing reset may withdraw rows of any table
            await _lock(db, set(TYPES) if finishing else
                        {i.get("type") for i in items if isinstance(i, dict) and i.get("type") in TYPES})
            trust = await _load_trust(db)
            for item in items:
                try:
                    await _apply(db, item, trust)
                    done += 1
                except _Skip as exc:
                    log.warning("cip_community_item_skipped",
                                type=str(item.get("type") if isinstance(item, dict) else "")[:16], reason=str(exc))
            if finishing:
                withdrawn = await _finish_reset(db)
                if withdrawn:
                    log.info("cip_community_reset_withdrew", count=withdrawn)
            await db.execute(text(
                "UPDATE cip_connection SET community_cursor = :c, sharing_stale = false WHERE id = 1"),
                {"c": next_cursor})
            await db.commit()
        except BaseException:
            await db.rollback()
            raise
        applied += done
        if not more:
            break
    return applied
