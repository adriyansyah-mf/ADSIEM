# worker/worker/cip_collect.py
"""Shareable IOCs for Central Intel (CIP), read from the local block and malware tables.

collect() turns new rows into protocol Reports (docs: CIP ioc-sync, `Report`) and
returns the cursor positions they reach; the uploader writes those cursors only
after CIP accepted the batch, so a failed upload sends the same rows again.

Privacy is the point of this module. Only rows of an allowlisted local source
leave (ALLOWED_SOURCES: a source added later is never sent by accident); feed and
community rows never do. A value is dropped when it is not public (private,
CGNAT, loopback... addresses, networks wider than /24 or /48, internal domain
names, URLs with credentials or an address in their path) or when any trust list
of any group covers it (ioc_whitelist, the web allowlist, ML false positives, a
hash an analyst allowed). A URL is sent as scheme://host[:port]/path only: its
query and fragment never leave. An IP blocked from an alert leaves only when
that alert is high/critical and its techniques make it a brute force, C2 or
exploit (spec §7.1); one without an alert or techniques stays local.

The queries read the value, source, status, times, the alert's severity and
techniques, labels and sample_url, never reason, reference, group_id, added_by,
hostname or path, so those cannot end up in a Report.

Cursors: ip_block_entries, web_block_entries and malware_hashes advance by seq.
Their writers take an exclusive advisory lock around nextval, so a seq that is
not visible yet is always above every visible one and reading past the last
visible row skips nothing. Sightings advance by (last_seen, id), serialised
"<iso>|<uuid>"; last_seen comes from the writer's clock before its commit, so
only sightings older than SIGHTING_SETTLE are read.

limit counts reports and is shared by the sources, read in a fixed order. A row's
reports are taken whole (a web row with a sample_url gives two): when they do not
fit, the cursor stops before that row and the next call starts with it, so a row
is never split, skipped or sent twice. Rows dropped by the rules above give no
report and the cursor moves past them. At most SCAN_CAP rows are read per source
per call, so a long run of feed rows is crossed over several calls."""
from __future__ import annotations

import base64
import ipaddress
import re
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from sqlalchemy import text

from worker import ioc_whitelist, web_domains
from worker.malware_hashes import clean_sha256

ALLOWED_SOURCES: dict[str, dict[str, str]] = {
    "ip_block_entries": {"manual": "analyst", "alert": "alert", "soar": "automatic"},
    "web_block_entries": {"manual": "analyst", "alert": "alert"},
    "malware_hashes": {"analyst": "analyst", "yara": "alert"},
    "malware_sample_sightings": {"known_malware": "alert", "yara_match": "alert", "ml_detection": "automatic"},
}
# spec §7.1: an ip_block_entries row of source alert is shared only for a high or
# critical brute force, C2 or exploit alert (web, hash and sighting rows are not narrowed)
ALERT_IP_CATEGORIES = frozenset({"bruteforce", "c2", "exploit"})
ALERT_IP_SEVERITIES = frozenset({"high", "critical"})
SEQ_SOURCES = ("ip_block_entries", "web_block_entries", "malware_hashes")
SIGHTINGS = "malware_sample_sightings"
SEVERITIES = ("low", "medium", "high", "critical")
KIND_RANK = {"analyst": 3, "alert": 2, "automatic": 1}
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
# fixed priority when an alert names techniques of several categories
MITRE_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("bruteforce", ("T1110",)),
    ("c2", ("T1071", "T1090", "T1095", "T1572", "T1573", "T1219")),
    ("exploit", ("T1190", "T1203", "T1210", "T1211", "T1212", "T1068")),
    ("phishing", ("T1566",)),
    ("scanning", ("T1595", "T1046")),
)
FAMILY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_YARA_RULE = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)")
MAX_PREFIX_V4 = 24
MAX_PREFIX_V6 = 48
MAX_URL = 2048          # the URL sent (scheme, host and path)
MAX_URL_INPUT = 65536   # a sample_url longer than this is not parsed at all
MAX_DECODE_PASSES = 8
MIN_B64_SEGMENT = 16
_B64_CHARS = re.compile(r"^[A-Za-z0-9+/_-]+$")
# an address written to dodge an '@' check: "alice(at)corp.com", "alice [at] corp.com"
_OBFUSCATED_EMAIL = re.compile(r"[\w.+-]\s*[(\[{]\s*at\s*[)\]}]\s*[\w-]+\.[a-z]{2,}", re.IGNORECASE)
# the leading technique id of a stored entry ("T1110: Brute Force", "T1110.001", "t1071")
_TECHNIQUE_ID = re.compile(r"^\s*(T\d{4})(?:\.\d{3})?(?![\d.])", re.IGNORECASE)
# names that resolve only inside a network, or are reserved for tests and docs
NON_PUBLIC_TLDS = frozenset({"arpa"}) | web_domains.DOCUMENTATION_TLDS
SIGHTING_SETTLE_SECONDS = 300
PAGE = 1000
SCAN_CAP = 50_000
_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)
_NIL_UUID = "00000000-0000-0000-0000-000000000000"


@dataclass
class Report:
    type: str
    value: str
    kind: str
    category: str
    family: str | None
    severity: str
    first_seen: datetime
    last_seen: datetime
    count: int = 1
    md5: str | None = None
    sha1: str | None = None

    def to_json(self) -> dict:
        return {"type": self.type, "value": self.value, "kind": self.kind, "category": self.category,
                "family": self.family, "severity": self.severity, "first_seen": _rfc3339(self.first_seen),
                "last_seen": _rfc3339(self.last_seen), "count": self.count, "md5": self.md5, "sha1": self.sha1}


def _utc(ts: datetime | None) -> datetime:
    if ts is None:
        return datetime.now(timezone.utc)
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _rfc3339(ts: datetime) -> str:
    return _utc(ts).isoformat().replace("+00:00", "Z")


# ─── mapping rules ───────────────────────────────────────────────

def kind_for(table: str, source: str) -> str | None:
    """The protocol kind of a local source, or None: not on the allowlist, never sent."""
    return ALLOWED_SOURCES.get(table, {}).get(source)


def category_from_mitre(techniques) -> str:
    """Category of an alert from the leading technique id of each entry (ADSIEM
    stores "T1110: Brute Force"); sub-techniques count as their parent."""
    ids = set()
    for t in techniques or ():
        if isinstance(t, dict):
            t = t.get("id") or t.get("technique_id")
        m = _TECHNIQUE_ID.match(t) if isinstance(t, str) else None
        if m:
            ids.add(m.group(1).upper())
    for category, prefixes in MITRE_CATEGORIES:
        if ids.intersection(prefixes):
            return category
    return "other"


def local_rule_names(rules) -> frozenset[str]:
    """Lower-cased names of local YARA rules from (name, content) rows: the row name
    and every rule identifier in the content, since a match names the identifier."""
    names = set()
    for name, content in rules:
        if name:
            names.add(name.lower())
        names.update(n.lower() for n in _YARA_RULE.findall(content or ""))
    return frozenset(names)


def safe_family(label, public_families: set[str] | frozenset[str]) -> str | None:
    """`label` as the family only when it is a public name (spec §7.1, "daftar
    tetap"): a label of a malwarebazaar or loldrivers row, or a builtin YARA rule
    name, compared case-insensitively against `public_families` (built once per
    collect by _load_trust). An analyst's free text ("invoice_alice.exe",
    "AcmeCorp-incident42") and a local rule name never match, so they give None;
    the hash itself is still sent."""
    if not isinstance(label, str) or not FAMILY.match(label):
        return None
    return label if label.lower() in public_families else None


def _global(addr) -> bool:
    return addr.is_global and not (addr.is_multicast or addr.is_loopback or addr.is_link_local
                                   or addr.is_reserved or addr.is_unspecified)


def is_shareable_ip(cidr: str) -> bool:
    """A host or small network made only of public addresses: IPv4 at most /24 wide,
    IPv6 at most /48. Every IPv4 address is checked (256 at most) because small
    special ranges sit inside a /24; every non-global IPv6 range is /48 or wider,
    so its two ends decide."""
    try:
        net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
    except ValueError:
        return False
    if net.prefixlen < (MAX_PREFIX_V4 if net.version == 4 else MAX_PREFIX_V6):
        return False
    if net.version == 4:
        return all(_global(a) for a in net)
    return _global(net.network_address) and _global(net.broadcast_address)


def shareable_domain(value) -> str | None:
    """The canonical domain when it is a public internet name, else None."""
    try:
        domain = web_domains.normalize(value)
    except web_domains.DomainError:
        return None
    if not web_domains.plausible_domain(domain) or domain.rsplit(".", 1)[-1] in NON_PUBLIC_TLDS:
        return None
    return domain


def _fully_decoded(path: str) -> str | None:
    """`path` percent-decoded until it stops changing; None when it never settles."""
    for _ in range(MAX_DECODE_PASSES):
        decoded = unquote(path)
        if decoded == path:
            return path
        path = decoded
    return None


def _encoded_address(path: str) -> bool:
    """True when a path segment of MIN_B64_SEGMENT characters or more is base64 or
    urlsafe base64 of printable text holding an '@' (phishing kits put the victim's
    address there: /x/YWxpY2VAY29ycC5jb20=). Other opaque tokens are not touched."""
    for segment in path.split("/"):
        if len(segment) < MIN_B64_SEGMENT:
            continue
        core = segment.rstrip("=")
        if not _B64_CHARS.match(core):
            continue
        padded = core + "=" * (-len(core) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                text_ = decode(padded).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if "@" in text_ and text_.isprintable():
                return True
    return False


def shareable_url(value) -> str | None:
    """scheme://host[:port]/path of a URL that can leave, else None. The query and
    fragment are always cut: phishing links carry the recipient (alice%40corp.com,
    double-encoded, base64 tokens) there, and the path is enough for the IOC. The
    URL is dropped when the host is not public, it has credentials, or its fully
    decoded path holds an '@' or an obfuscated address ("alice(at)corp.com")."""
    url = str(value or "").strip()
    if not url or len(url) > MAX_URL_INPUT or any(c.isspace() for c in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        parts.port  # noqa: B018 - raises on a malformed port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host or "@" in parts.netloc:
        return None
    decoded = _fully_decoded(parts.path)
    if decoded is None or "@" in decoded or _OBFUSCATED_EMAIL.search(decoded) or _encoded_address(decoded):
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not shareable_domain(host):
            return None
    else:
        if not is_shareable_ip(host):
            return None
    out = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}"
    return out if len(out) <= MAX_URL else None


def alert_severity(value) -> str:
    v = str(value or "").strip().lower()
    if v in SEVERITIES:
        return v
    return "low" if v in ("info", "informational") else "high"


def weight(kind: str, ioc_type: str, severity: str, category: str) -> int:
    """B3: analyst 40; alert 30 for a hash or a high/critical brute force, C2 or
    exploit, else 15; automatic 15."""
    if kind == "analyst":
        return 40
    if kind == "alert" and (ioc_type == "hash" or (severity in ("high", "critical")
                                                   and category in ("bruteforce", "c2", "exploit"))):
        return 30
    return 15


def _rank(r: Report) -> tuple:
    return (weight(r.kind, r.type, r.severity, r.category), KIND_RANK[r.kind],
            SEVERITY_RANK[r.severity], r.family is not None, r.category != "other", r.category, r.family or "")


def dedupe(reports: list[Report]) -> list[Report]:
    """One report per (type, value), in first-seen order: the highest-ranked one
    (weight, then kind, severity, having a family/category; deterministic on ties),
    with the earliest first_seen, latest last_seen, summed count and any md5/sha1."""
    groups: dict[tuple[str, str], list[Report]] = {}
    for r in reports:
        groups.setdefault((r.type, r.value), []).append(r)
    out = []
    for group in groups.values():
        best = max(group, key=_rank)
        out.append(replace(best, first_seen=min(_utc(r.first_seen) for r in group),
                           last_seen=max(_utc(r.last_seen) for r in group), count=sum(r.count for r in group),
                           md5=best.md5 or next((r.md5 for r in group if r.md5), None),
                           sha1=best.sha1 or next((r.sha1 for r in group if r.sha1), None)))
    return out


# ─── trust lists ─────────────────────────────────────────────────

class _Trust:
    """Every trust list of every group, loaded once per collect()."""

    def __init__(self, whitelist, allow_rules, fp_hashes, public_families):
        self.whitelist = list(whitelist)
        self.allow_rules = list(allow_rules) + list(web_domains.BUILTIN_ALLOWLIST)
        self.fp_hashes = set(fp_hashes)
        self.public_families = frozenset(public_families)

    def ip(self, cidr: str) -> bool:
        return ioc_whitelist.match(cidr, self.whitelist) is not None

    def domain(self, domain: str) -> bool:
        return (web_domains.allow_match(domain, self.allow_rules) is not None
                or ioc_whitelist.match(domain, self.whitelist) is not None)

    def url(self, url: str) -> bool:
        host = (urlsplit(url).hostname or "").rstrip(".").lower()
        return ioc_whitelist.match(url, self.whitelist) is not None or (
            bool(host) and web_domains.allow_match(host, self.allow_rules) is not None)

    def sha256(self, sha: str) -> bool:
        return sha in self.fp_hashes or ioc_whitelist.match(sha, self.whitelist) is not None


async def _load_trust(db) -> _Trust:
    allow = (await db.execute(text("SELECT domain, include_subdomains FROM web_allowlist WHERE enabled"))).all()
    fps = (await db.execute(text(
        "SELECT sha256 FROM ml_false_positives UNION SELECT sha256 FROM malware_hashes WHERE status = 'allowed'"
    ))).scalars().all()
    builtin = (await db.execute(text("SELECT name, content FROM yara_rules WHERE origin = 'builtin'"))).all()
    feed = (await db.execute(text(
        "SELECT DISTINCT lower(label) FROM malware_hashes "
        "WHERE source IN ('malwarebazaar', 'loldrivers') AND label <> ''"))).scalars().all()
    return _Trust(await ioc_whitelist.load_all(db), [(d.lower(), bool(s)) for d, s in allow],
                  [str(s).lower() for s in fps], local_rule_names(builtin) | frozenset(feed))


# ─── row → reports ───────────────────────────────────────────────

def _ip_reports(row, trust: _Trust) -> list[Report]:
    kind = kind_for("ip_block_entries", row.source)
    if kind is None or row.status != "active" or not is_shareable_ip(row.cidr):
        return []
    cidr = str(ipaddress.ip_network(row.cidr.strip(), strict=False))
    if trust.ip(cidr):
        return []
    category, severity = _alert_fields(kind, row)
    if kind == "alert" and (category not in ALERT_IP_CATEGORIES or severity not in ALERT_IP_SEVERITIES):
        return []  # spec §7.1: other alert IPs stay local (no alert or no techniques included)
    return [Report("ip", cidr, kind, category, None, severity, _utc(row.created_at), _utc(row.updated_at))]


def _web_reports(row, trust: _Trust) -> list[Report]:
    kind = kind_for("web_block_entries", row.source)
    if kind is None or row.status != "active":
        return []
    domain = shareable_domain(row.domain)
    if domain is None or trust.domain(domain):
        return []
    category, severity = _alert_fields(kind, row)
    first, last = _utc(row.created_at), _utc(row.updated_at)
    out = [Report("domain", domain, kind, category, None, severity, first, last)]
    url = shareable_url(row.sample_url)
    if url and not trust.url(url):
        out.append(Report("url", url, kind, category, None, severity, first, last))
    return out


def _alert_fields(kind: str, row) -> tuple[str, str]:
    category = category_from_mitre(row.mitre_techniques) if row.mitre_techniques else "other"
    if kind == "analyst":
        return category, "high"
    if kind == "alert":
        return category, alert_severity(row.alert_severity)
    return category, "medium"


def _hash_reports(row, trust: _Trust) -> list[Report]:
    kind = kind_for("malware_hashes", row.source)
    sha = clean_sha256(row.sha256)
    if kind is None or row.status != "active" or sha is None or trust.sha256(sha):
        return []
    severity = "critical" if row.source == "yara" else ("high" if kind in ("analyst", "alert") else "medium")
    return [Report("hash", sha, kind, "malware", safe_family(row.label, trust.public_families), severity,
                   _utc(row.first_seen), _utc(row.last_seen), 1, row.md5 or None, row.sha1 or None)]


# ─── sources ─────────────────────────────────────────────────────

_SEQ_QUERIES = {
    "ip_block_entries": """
        SELECT e.seq, e.cidr, e.source, e.status, e.created_at, e.updated_at,
               a.severity AS alert_severity, a.mitre_techniques
        FROM ip_block_entries e LEFT JOIN alerts a ON a.id = e.alert_id
        WHERE e.seq > :after ORDER BY e.seq LIMIT :n""",
    "web_block_entries": """
        SELECT e.seq, e.domain, e.sample_url, e.source, e.status, e.created_at, e.updated_at,
               a.severity AS alert_severity, a.mitre_techniques
        FROM web_block_entries e LEFT JOIN alerts a ON a.id = e.alert_id
        WHERE e.seq > :after ORDER BY e.seq LIMIT :n""",
    "malware_hashes": """
        SELECT h.seq, h.sha256, h.source, h.status, h.label, h.first_seen, h.last_seen, s.md5, s.sha1
        FROM malware_hashes h LEFT JOIN malware_samples s ON s.sha256 = h.sha256
        WHERE h.seq > :after ORDER BY h.seq LIMIT :n""",
}
_MAPPERS = {"ip_block_entries": _ip_reports, "web_block_entries": _web_reports, "malware_hashes": _hash_reports}


def _seq_position(value) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


async def _collect_seq(db, source: str, after: int, budget: int, trust: _Trust) -> tuple[list[Report], int]:
    out: list[Report] = []
    scanned = 0
    while scanned < SCAN_CAP:
        rows = (await db.execute(text(_SEQ_QUERIES[source]),
                                 {"after": after, "n": min(PAGE, SCAN_CAP - scanned)})).all()
        for row in rows:
            reports = _MAPPERS[source](row, trust)
            if len(out) + len(reports) > budget:
                return out, after
            out.extend(reports)
            after = row.seq
        scanned += len(rows)
        if len(rows) < PAGE:
            break
    return out, after


def _sighting_position(value) -> tuple[datetime, str]:
    try:
        stamp, row_id = str(value).split("|", 1)
        return _utc(datetime.fromisoformat(stamp)), str(uuid.UUID(row_id))
    except (TypeError, ValueError):
        return _EPOCH, _NIL_UUID


_SIGHTINGS_QUERY = """
    SELECT g.id, g.sha256, g.source, g.rule, g.count, g.first_seen, g.last_seen, s.md5, s.sha1
    FROM malware_sample_sightings g JOIN malware_samples s ON s.sha256 = g.sha256
    WHERE (g.last_seen, g.id) > (CAST(:ls AS timestamptz), CAST(:id AS uuid))
      AND g.last_seen < now() - make_interval(secs => :settle)
    ORDER BY g.last_seen, g.id LIMIT :n"""


async def _collect_sightings(db, position, budget: int, trust: _Trust) -> tuple[list[Report], tuple[datetime, str]]:
    """One report per (sha256, source) among the rows read: count summed, first and
    last seen widened. family is the detection's rule or label (never for ML)."""
    groups: dict[tuple[str, str], Report] = {}
    scanned = 0
    while scanned < SCAN_CAP:
        rows = (await db.execute(text(_SIGHTINGS_QUERY), {
            "ls": position[0], "id": position[1], "settle": SIGHTING_SETTLE_SECONDS,
            "n": min(PAGE, SCAN_CAP - scanned)})).all()
        for row in rows:
            kind = kind_for(SIGHTINGS, row.source)
            sha = clean_sha256(row.sha256)
            if kind is not None and sha is not None and not trust.sha256(sha):
                key = (sha, row.source)
                current = groups.get(key)
                if current is None:
                    if len(groups) + 1 > budget:
                        return list(groups.values()), position
                    family = None if kind == "automatic" else safe_family(row.rule, trust.public_families)
                    groups[key] = Report("hash", sha, kind, "malware", family,
                                         "high" if kind == "alert" else "medium", _utc(row.first_seen),
                                         _utc(row.last_seen), max(1, int(row.count or 1)),
                                         row.md5 or None, row.sha1 or None)
                else:
                    current.count += max(1, int(row.count or 1))
                    current.first_seen = min(current.first_seen, _utc(row.first_seen))
                    current.last_seen = max(current.last_seen, _utc(row.last_seen))
                    if current.family is None and kind != "automatic":
                        current.family = safe_family(row.rule, trust.public_families)
            position = (_utc(row.last_seen), str(row.id))
        scanned += len(rows)
        if len(rows) < PAGE:
            break
    return list(groups.values()), position


async def collect(db, limit: int = 5000) -> tuple[list[Report], dict[str, str]]:
    """Reports for the rows past each source's upload cursor, at most `limit`, and the
    position each cursor reaches ({source: position} for all four sources; a seq
    as a string, sightings as "<iso>|<uuid>", "" before the first). Writes nothing."""
    if limit < 2:
        raise ValueError("limit must be at least 2: one web row can give two reports")

    saved = dict((await db.execute(text("SELECT source, position FROM cip_upload_cursors"))).all())
    trust = await _load_trust(db)
    reports: list[Report] = []
    positions: dict[str, str] = {}
    for source in SEQ_SOURCES:
        found, after = await _collect_seq(db, source, _seq_position(saved.get(source)),
                                          limit - len(reports), trust)
        reports.extend(found)
        positions[source] = str(after)
    start = _sighting_position(saved.get(SIGHTINGS))
    found, end = await _collect_sightings(db, start, limit - len(reports), trust)
    reports.extend(found)
    positions[SIGHTINGS] = "" if end == (_EPOCH, _NIL_UUID) else f"{end[0].isoformat()}|{end[1]}"
    return dedupe(reports), positions
