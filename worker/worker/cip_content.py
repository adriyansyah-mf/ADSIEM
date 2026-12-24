# worker/worker/cip_content.py
"""Central Intel (CIP) content connector: signed Sigma, decoder and YARA packages.

One package per channel, a tar.gz holding manifest.json (the exact bytes that were signed),
manifest.sig (raw Ed25519) and objects/<sha256>. The order is fixed:

1. verify the manifest signature against the pinned keys (cip_content_state.content_keys, a
   list so a rotation can add a key; an empty list rejects everything). A bad signature rejects
   the whole package: no row is written.
2. per object: the body must hash to the manifest's sha256, then validate locally (Sigma
   compile, decoder parse, YARA compile). A failure fails only that object.
3. write. A row from CIP whose content still equals upstream_hash is updated; one that was
   edited locally keeps its content and gets cip_newer_available. level_override and
   is_enabled are never touched (only a deprecation disables). A decoder or YARA name that
   belongs to a non-CIP row is a conflict and is not written. A deprecated object is disabled,
   never deleted.

Mode "auto" applies a package; "staged" keeps it in cip_content_state.staged_package until an
admin applies it (apply_staged, triggered through Redis from the API). Runs inside cip_sync's
advisory lock.
"""
import asyncio
import base64
import binascii
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx
import structlog
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from worker.cip_client import signed_request
from worker.models import CipConnection, CipContentState, Decoder, Rule

log = structlog.get_logger()

PACKAGE_PATH = "/api/v1/sync/content/{channel}/package"
MAX_PACKAGE_BYTES = 64 * 1024 * 1024
MAX_OBJECT_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_MEMBERS = 50_000
MAX_TOTAL_BYTES = 256 * 1024 * 1024
KINDS = ("sigma", "decoder", "yara")
REPORT_LIST_CAP = 50
_OBJECT_NAME = re.compile(r"^objects/([0-9a-f]{64})$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LEVELS = {"informational", "low", "medium", "high", "critical"}
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class PackageRejected(Exception):
    """The whole package is refused (signature, structure, size): nothing is written."""


class PackageUnchanged(Exception):
    """Same generated_at and same items as the applied package: nothing to do, not an error."""


class ObjectFailed(Exception):
    """One object is refused; the rest of the package still applies."""


@dataclass
class ContentSyncReport:
    channel: str = "stable"
    package_version: str | None = None
    applied: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
    flagged: list = field(default_factory=list)  # edited locally; a newer central version exists
    failed: list = field(default_factory=list)   # {"kind", "name", "reason"}
    staged: bool = False
    error: str | None = None

    def summary(self) -> dict:
        def cap(entries):
            return entries[:REPORT_LIST_CAP]
        return {"channel": self.channel, "package_version": self.package_version, "staged": self.staged,
                "applied": len(self.applied), "skipped": len(self.skipped), "conflicts": len(self.conflicts),
                "flagged": len(self.flagged), "failed": len(self.failed),
                "conflict_items": cap(self.conflicts), "flagged_items": cap(self.flagged),
                "failed_items": cap(self.failed), "error": self.error}


@dataclass
class Package:
    manifest_json: bytes
    signature: bytes
    objects: dict  # sha256 hex -> bytes


def _now() -> datetime:
    return datetime.now(timezone.utc)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- package ---------------------------------------------------------------------------

def parse_package(data: bytes) -> Package:
    """Read the three kinds of members we know; anything else in the archive is ignored."""
    if len(data) > MAX_PACKAGE_BYTES:
        raise PackageRejected("package is too large")
    manifest = signature = None
    objects: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for count, member in enumerate(tar, 1):
                if count > MAX_MEMBERS:
                    raise PackageRejected("package has too many members")
                if not member.isfile():
                    continue
                limit = MAX_OBJECT_BYTES
                match = _OBJECT_NAME.match(member.name)
                if member.name == "manifest.json":
                    limit = MAX_MANIFEST_BYTES
                elif member.name == "manifest.sig":
                    limit = 64
                elif not match:
                    continue
                if member.size > limit:
                    raise PackageRejected(f"{member.name} is too large")
                total += member.size
                if total > MAX_TOTAL_BYTES:
                    raise PackageRejected("package is too large once unpacked")
                body = tar.extractfile(member).read()
                if member.name == "manifest.json":
                    manifest = body
                elif member.name == "manifest.sig":
                    signature = body
                else:
                    objects[match.group(1)] = body
    except PackageRejected:
        raise
    except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
        raise PackageRejected(f"package is not a valid archive: {exc.__class__.__name__}") from exc
    if manifest is None or signature is None:
        raise PackageRejected("package has no manifest or signature")
    return Package(manifest, signature, objects)


def verify(package: Package, pinned_keys: list) -> None:
    """Passes when any pinned key verifies the signature over the exact manifest bytes."""
    if not pinned_keys:
        raise PackageRejected("no pinned content keys: every package is refused")
    if len(package.signature) != 64:
        raise PackageRejected("manifest signature has the wrong length")
    for encoded in pinned_keys:
        try:
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(str(encoded), validate=True))
            key.verify(package.signature, package.manifest_json)
            return
        except (ValueError, binascii.Error, InvalidSignature, TypeError):
            continue  # malformed or another key: try the rest
    raise PackageRejected("manifest signature does not verify against any pinned key")


def manifest_of(package: Package, channel: str) -> dict:
    """The manifest, parsed only after its signature has been verified."""
    try:
        manifest = json.loads(package.manifest_json)
        items = manifest["items"]
        generated_at = manifest["generated_at"]
    except (ValueError, KeyError, TypeError) as exc:
        raise PackageRejected("manifest is malformed") from exc
    if not isinstance(items, list) or not isinstance(generated_at, int) or isinstance(generated_at, bool):
        raise PackageRejected("manifest is malformed")
    if manifest.get("channel") != channel:
        raise PackageRejected("package is for another channel")
    return manifest


def check_fresh(state, channel: str, manifest: dict) -> None:
    """Replay guard: a package must be newer than the last one applied on this channel. The very
    same package again (same time, same items) is a quiet no-op."""
    last = (state.applied_generated_at or {}).get(channel)
    if isinstance(last, int) and manifest["generated_at"] == last and items_hash(manifest) == state.applied_hash:
        raise PackageUnchanged()
    if isinstance(last, int) and manifest["generated_at"] <= last:
        raise PackageRejected(f"stale package: generated_at {manifest['generated_at']} is not newer than {last}")


def _applied_marks(state, channel: str, manifest: dict) -> dict:
    return {**(state.applied_generated_at or {}), channel: manifest["generated_at"]}


def items_hash(manifest: dict) -> str:
    rows = sorted(json.dumps([i.get("kind"), i.get("name"), i.get("version"), i.get("sha256_hex"),
                              i.get("external_id"), bool(i.get("deprecated"))]) for i in manifest["items"]
                  if isinstance(i, dict))
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


# --- local validation ------------------------------------------------------------------

def sigma_errors(content: str) -> list[str]:
    """Why the Sigma engine would reject this content; empty when every document compiles."""
    from worker.sigma_engine import _compile_content
    compiled = _compile_content(content)
    if not compiled:
        return ["rule content is empty"]
    return [f"{value[0]}: {value[1]}" for kind, value in compiled if kind == "error"]


def decoder_parse(content: str) -> dict | None:
    """{"log_type", "priority"} when worker.decoder_engine could load it, else None."""
    try:
        d = yaml.safe_load(content)
        if not isinstance(d, dict) or not d.get("name") or not d.get("log_type"):
            return None
        kind = d.get("type", "regex")
        if kind == "regex":
            re.compile(d["pattern"])
        elif kind not in ("json", "kv", "cef"):
            return None
        return {"log_type": str(d["log_type"])[:100], "priority": int(d.get("priority", 100))}
    except (yaml.YAMLError, KeyError, TypeError, ValueError, re.error):
        return None


def yara_error(content: str) -> str | None:
    """None when the agents' own engine (the yaracheck binary) compiles the rule, else why not.
    Without the binary nothing can be validated, so the object fails (never applied blind)."""
    path = os.environ.get("YARACHECK_PATH") or shutil.which("yaracheck")
    if not path:
        return "yaracheck is not available here, so the YARA rule cannot be compiled"
    try:
        proc = subprocess.run([path, "validate"], input=content.encode(), capture_output=True, timeout=30)
        out = json.loads(proc.stdout.decode() or "{}")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return f"yaracheck could not run: {exc.__class__.__name__}"
    if proc.returncode == 0 and out.get("ok"):
        return None
    return str(out.get("error") or proc.stderr.decode()[:300] or "YARA rule does not compile")[:300]


def _rule_meta(content: str) -> dict:
    doc: dict = {}
    try:
        for d in yaml.load_all(content, Loader=_Loader):
            if isinstance(d, dict):
                doc = d
                break
    except yaml.YAMLError:
        pass
    tags = [str(t) for t in (doc.get("tags") or []) if t is not None]
    level = str(doc.get("level") or "medium").lower()
    meta = {"tags": tags, "mitre_tags": [t for t in tags if t.startswith("attack.")],
            "level": level if level in _LEVELS else "medium",
            "title": str(doc["title"])[:255] if doc.get("title") else None,
            "description": str(doc["description"]) if doc.get("description") else None}
    return meta


# --- state -----------------------------------------------------------------------------

async def ensure_state(db) -> CipContentState:
    await db.execute(pg_insert(CipContentState).values(id=1).on_conflict_do_nothing(index_elements=["id"]))
    await db.commit()
    return (await db.execute(select(CipContentState).where(CipContentState.id == 1))).scalar_one()


async def _save(db, report: ContentSyncReport, **extra) -> None:
    error = report.error or (f"{len(report.failed)} content object(s) failed; see the last report" if report.failed else None)
    values = {"last_run_at": _now(), "last_error": error, "last_summary": report.summary(), **extra}
    if report.error is None and not report.staged:
        values["last_package_version"] = report.package_version
    await db.execute(update(CipContentState).where(CipContentState.id == 1).values(**values))
    await db.commit()


# --- applying --------------------------------------------------------------------------

async def _find(db, table: str, external_id: str):
    return (await db.execute(
        text(f"SELECT id, content, upstream_hash, is_enabled FROM {table} "
             "WHERE source = 'cip' AND external_id = :e FOR UPDATE"), {"e": external_id})).mappings().first()


def _edited(row) -> bool:
    return not row["upstream_hash"] or sha256_hex(row["content"].encode()) != row["upstream_hash"]


async def _write_rule(db, name, ext, body, digest, row):
    meta = _rule_meta(body)
    if row is None:
        db.add(Rule(title=meta["title"] or name[:255], description=meta["description"], content=body,
                    level=meta["level"], tags=meta["tags"], mitre_tags=meta["mitre_tags"], is_enabled=True,
                    source="cip", external_id=ext, upstream_hash=digest, version=1))
        return "applied", None
    if row["upstream_hash"] == digest:
        return "skipped", "already up to date"
    if _edited(row):
        await db.execute(text("UPDATE rules SET cip_newer_available = true WHERE id = :i"), {"i": row["id"]})
        return "flagged", "edited locally; a newer central version exists"
    await db.execute(text("""UPDATE rules SET content = :c, upstream_hash = :h, external_id = :e,
                             title = :t, description = :d, level = :l, tags = :tg, mitre_tags = :mt,
                             version = COALESCE(version, 1) + 1, cip_newer_available = false
                             WHERE id = :i"""),
                     {"c": body, "h": digest, "e": ext, "t": meta["title"] or name[:255], "d": meta["description"],
                      "l": meta["level"], "tg": meta["tags"], "mt": meta["mitre_tags"], "i": row["id"]})
    return "applied", None


async def _name_taken(db, table: str, name: str) -> bool:
    return (await db.execute(text(f"SELECT 1 FROM {table} WHERE name = :n"), {"n": name})).first() is not None


async def _write_decoder(db, name, ext, body, digest, row, parsed):
    if row is None:
        if await _name_taken(db, "decoders", name):
            return "conflict", "name is used by a decoder that did not come from Central Intel"
        db.add(Decoder(name=name, log_type=parsed["log_type"], content=body, priority=parsed["priority"],
                       is_enabled=True, source="cip", external_id=ext, upstream_hash=digest))
        return "applied", None
    if row["upstream_hash"] == digest:
        return "skipped", "already up to date"
    if _edited(row):
        await db.execute(text("UPDATE decoders SET cip_newer_available = true WHERE id = :i"), {"i": row["id"]})
        return "flagged", "edited locally; a newer central version exists"
    await db.execute(text("""UPDATE decoders SET content = :c, upstream_hash = :h, log_type = :l, priority = :p,
                             cip_newer_available = false WHERE id = :i"""),
                     {"c": body, "h": digest, "l": parsed["log_type"], "p": parsed["priority"], "i": row["id"]})
    return "applied", None


async def _write_yara(db, name, ext, body, digest, row):
    if row is None:
        if await _name_taken(db, "yara_rules", name):
            return "conflict", "name is used by a YARA rule that did not come from Central Intel"
        await db.execute(text("""INSERT INTO yara_rules (id, name, content, is_enabled, origin, source, external_id,
                                 upstream_hash, created_at) VALUES (:i, :n, :c, true, 'cip', 'cip', :e, :h, now())"""),
                         {"i": uuid.uuid4(), "n": name, "c": body, "e": ext, "h": digest})
        return "applied", None
    if row["upstream_hash"] == digest:
        return "skipped", "already up to date"
    if _edited(row):
        await db.execute(text("UPDATE yara_rules SET cip_newer_available = true WHERE id = :i"), {"i": row["id"]})
        return "flagged", "edited locally; a newer central version exists"
    await db.execute(text("""UPDATE yara_rules SET content = :c, upstream_hash = :h, cip_newer_available = false
                             WHERE id = :i"""), {"c": body, "h": digest, "i": row["id"]})
    return "applied", None


_TABLES = {"sigma": "rules", "decoder": "decoders", "yara": "yara_rules"}


async def _apply_item(db, item: dict, package: Package):
    kind, name, ext = item.get("kind"), item.get("name"), item.get("external_id")
    digest = item.get("sha256_hex")
    if kind not in KINDS:
        raise ObjectFailed("unknown object kind")
    if not (isinstance(name, str) and name and isinstance(ext, str) and ext and len(ext) <= 255
            and isinstance(digest, str) and _HEX64.match(digest)):
        raise ObjectFailed("manifest entry is malformed")
    raw = package.objects.get(digest)
    if raw is not None and sha256_hex(raw) != digest:
        raise ObjectFailed("sha256 of the object does not match the manifest")
    table = _TABLES[kind]
    row = await _find(db, table, ext)
    if item.get("deprecated") is True:
        if row is None:
            return "skipped", "deprecated and never installed"
        if not row["is_enabled"]:
            return "skipped", "deprecated and already disabled"
        await db.execute(text(f"UPDATE {table} SET is_enabled = false WHERE id = :i"), {"i": row["id"]})
        return "applied", "deprecated: disabled"
    if raw is None:
        raise ObjectFailed("object is missing from the package")
    try:
        body = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ObjectFailed("object is not valid UTF-8") from exc
    if kind == "sigma":
        errors = await asyncio.to_thread(sigma_errors, body)
        if errors:
            raise ObjectFailed(f"does not compile: {errors[0][:300]}")
        return await _write_rule(db, name, ext, body, digest, row)
    if kind == "decoder":
        parsed = decoder_parse(body)
        if parsed is None:
            raise ObjectFailed("decoder does not parse")
        return await _write_decoder(db, name, ext, body, digest, row, parsed)
    error = await asyncio.to_thread(yara_error, body)
    if error:
        raise ObjectFailed(f"does not compile: {error}")
    return await _write_yara(db, name, ext, body, digest, row)


async def _apply(db, package: Package, manifest: dict, report: ContentSyncReport) -> None:
    buckets = {"applied": report.applied, "skipped": report.skipped, "conflict": report.conflicts,
               "flagged": report.flagged}
    for item in manifest["items"]:
        if not isinstance(item, dict):
            report.failed.append({"kind": None, "name": None, "reason": "manifest entry is malformed"})
            continue
        entry = {"kind": item.get("kind"), "name": item.get("name")}
        try:
            async with db.begin_nested():
                outcome, reason = await _apply_item(db, item, package)
        except ObjectFailed as exc:
            report.failed.append({**entry, "reason": str(exc)})
            continue
        except Exception as exc:  # noqa: BLE001  one bad object (e.g. a NUL byte, an over-long name) fails alone
            log.warning("cip_content_object_error", kind=entry["kind"], error=exc.__class__.__name__)
            report.failed.append({**entry, "reason": f"could not be written: {exc.__class__.__name__}"})
            continue
        buckets[outcome].append({**entry, **({"reason": reason} if reason else {})})


async def pinned_keys(db, state) -> list[str]:
    """The content key CIP handed over at enrollment (cip_connection.content_public_key, pinned
    then) plus any extra keys an admin added to cip_content_state.content_keys for rotation."""
    keys = list(state.content_keys or [])
    conn = (await db.execute(select(CipConnection.content_public_key).where(CipConnection.id == 1))).scalar()
    if conn and conn not in keys:
        keys.insert(0, conn)
    return keys


async def _verified(db, package: Package, state, channel: str):
    verify(package, await pinned_keys(db, state))
    manifest = manifest_of(package, channel)
    check_fresh(state, channel, manifest)
    return manifest


_NO_STAGED = {"staged_package": None, "staged_version": None, "staged_hash": None, "staged_at": None}


async def _fail(db, report: ContentSyncReport, message: str, **extra) -> ContentSyncReport:
    report.error = message
    log.warning("cip_content_rejected", reason=message)
    await _save(db, report, **extra)
    return report


async def _unchanged(db, report: ContentSyncReport, **extra) -> ContentSyncReport:
    """Nothing new: only the run time moves, last_error and the last report stay as they were."""
    await db.execute(update(CipContentState).where(CipContentState.id == 1).values(last_run_at=_now(), **extra))
    await db.commit()
    return report


async def _finish_apply(db, package, manifest, report, state_values) -> ContentSyncReport:
    await _apply(db, package, manifest, report)
    if report.failed:  # the marks stay put, so the next cycle retries the failed objects
        state_values = {k: v for k, v in state_values.items() if k not in ("applied_hash", "applied_generated_at")}
    await _save(db, report, **state_values)
    return report


async def sync_content(db, channel: str = "stable", *, client: httpx.AsyncClient | None = None) -> ContentSyncReport:
    """Fetch the channel's package and apply it, or hold it when the mode is staged. CIP and
    network errors propagate (cip_sync records them); a package that fails verification is
    recorded in cip_content_state and returned in report.error."""
    state = await ensure_state(db)
    report = ContentSyncReport(channel=channel)
    if not await pinned_keys(db, state):
        return await _fail(db, report, "no pinned content keys: every package is refused")
    resp = await signed_request(db, "GET", PACKAGE_PATH.format(channel=channel), client=client)
    try:
        package = parse_package(resp.content)
        manifest = await _verified(db, package, state, channel)
    except PackageUnchanged:
        return await _unchanged(db, report)
    except PackageRejected as exc:
        return await _fail(db, report, str(exc))
    report.package_version = f"{channel}@{manifest['generated_at']}"
    digest = items_hash(manifest)
    if state.mode == "staged":
        if digest == state.applied_hash:  # already applied: nothing to hold
            await _save(db, report)
            return report
        report.staged = True
        if digest == state.staged_hash and state.staged_package is not None:
            await _save(db, report)  # the same package is already waiting
        else:
            await _save(db, report, staged_package=resp.content, staged_version=report.package_version,
                        staged_hash=digest, staged_at=_now())
        return report
    return await _finish_apply(db, package, manifest, report,
                               {"applied_hash": digest, "applied_generated_at": _applied_marks(state, channel, manifest),
                                "staged_package": None, "staged_version": None,
                                "staged_hash": None, "staged_at": None})


async def apply_staged(db) -> ContentSyncReport:
    """Apply the held package after an admin said so. The signature is checked again against
    the keys pinned now, so a key rotated out in the meantime refuses it."""
    state = await ensure_state(db)
    report = ContentSyncReport(channel=state.channel)
    if not state.staged_package:
        return await _fail(db, report, "nothing is staged")
    try:
        package = parse_package(bytes(state.staged_package))
        manifest = await _verified(db, package, state, state.channel)
    except PackageUnchanged:
        return await _unchanged(db, report, **_NO_STAGED)
    except PackageRejected as exc:
        return await _fail(db, report, str(exc), **_NO_STAGED)
    report.package_version = f"{state.channel}@{manifest['generated_at']}"
    return await _finish_apply(db, package, manifest, report,
                               {"applied_hash": items_hash(manifest),
                                "applied_generated_at": _applied_marks(state, state.channel, manifest),
                                "staged_package": None,
                                "staged_version": None, "staged_hash": None, "staged_at": None})


async def sync_content_step(db, *, client: httpx.AsyncClient | None = None) -> None:
    """The cip_sync step: the channel comes from the state row."""
    state = await ensure_state(db)
    await sync_content(db, state.channel, client=client)
