"""Turn a pasted list, a CSV export or a STIX 2.x bundle into indicators,
each with the blocklist it would go to.

Parsing only: nothing is written. The dashboard shows the preview and then
sends each group to its own endpoint (IP blocklist, web protection, malware
hashes), so every write keeps that endpoint's permission check, validation
and audit trail. Classification uses the same normalisers those endpoints
use, so what the preview accepts is what the blocklist accepts.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import asdict, dataclass

from worker.ip_iocs import IPError, normalize as normalize_ip
from worker.malware_hashes import clean_sha256
from worker.web_domains import DomainError, normalize as normalize_domain

MAX_INDICATORS = 5000
MAX_SKIPPED_SAMPLES = 10
DESTINATIONS = ("ip_blocks", "web_blocks", "malware_hashes")

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_TOKEN_SPLIT = re.compile(r"[\s,;|]+")
_STIX_COMPARISON = re.compile(r"([a-z0-9-]+):([A-Za-z0-9_.'\- ]+?)\s*=\s*'((?:[^'\\]|\\.)*)'")
_VALUE_COLUMNS = ("indicator", "ioc", "ioc_value", "value", "observable", "ip", "ip_address", "domain", "url",
                  "sha256", "hash", "md5", "sha1")
_REASON_COLUMNS = ("description", "comment", "reason", "note", "notes", "title", "name", "threat", "malware")
# In free text, "invoice.pdf" or "svchost.exe" is a file name, not a domain to block.
_FILE_SUFFIXES = frozenset((
    "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "hta", "lnk", "msi", "jar",
    "py", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "log", "csv", "json",
    "xml", "rar", "7z", "gz", "tar", "iso", "img", "tmp", "dat", "bin", "ini", "cfg", "png", "jpg", "gif",
))


@dataclass
class Indicator:
    value: str                    # as written in the source, defanged
    kind: str                     # ip | cidr | domain | url | sha256 | sha1 | md5
    normalized: str | None        # what the blocklist stores (CIDR, domain, hash)
    destination: str | None       # ip_blocks | web_blocks | malware_hashes, or None when it cannot be blocked
    reason: str | None = None     # from the source (CSV description, STIX indicator name)
    note: str | None = None       # why it cannot be blocked, or what blocking it means


def defang(value: str) -> str:
    """Undo the usual defanging: hxxp://, example[.]com, 1.2.3[.]4, user[@]host."""
    v = value.strip().strip("\"'<>()")
    v = re.sub(r"^h[x]{2}p(s?)", r"http\1", v, flags=re.IGNORECASE)
    v = re.sub(r"\[\s*(\.|dot)\s*\]|\(\s*(\.|dot)\s*\)|\{\s*\.\s*\}", ".", v, flags=re.IGNORECASE)
    v = v.replace("[:]", ":").replace("[://]", "://").replace("[@]", "@").replace("[at]", "@")
    return v.rstrip(".,;")


def classify(raw: str, reason: str | None = None, *, freeform: bool = False) -> Indicator | None:
    """One value, or None when it is not an indicator at all (a word, a date).
    freeform: the value is a token from free text, where a file name is
    far likelier than a domain with a file-extension TLD."""
    value = defang(raw)
    if not value:
        return None
    if _HEX.match(value) and len(value) in (32, 40, 64):
        if len(value) == 64:
            sha = clean_sha256(value)
            if sha:
                return Indicator(value, "sha256", sha, "malware_hashes", reason)
            return Indicator(value, "sha256", None, None, reason, "The hash of an empty file cannot be blocked")
        kind = "md5" if len(value) == 32 else "sha1"
        return Indicator(value, kind, value.lower(), None, reason, "Only SHA-256 hashes can be blocked on execution")
    if "://" in value:
        if not value.lower().startswith(("http://", "https://")):
            return None
        try:
            domain = normalize_domain(value)
        except DomainError as exc:
            host = value.split("://", 1)[1].split("/", 1)[0]
            if _looks_like_ip(host):
                return _ip(host, reason, kind="url", shown=value)
            return Indicator(value, "url", None, None, reason, str(exc))
        return Indicator(value, "url", domain, "web_blocks", reason, f"Blocks the whole domain {domain}")
    if _looks_like_ip(value):
        return _ip(value, reason)
    lowered = value.lower()
    if _DOMAIN.match(lowered):
        if freeform and lowered.rsplit(".", 1)[-1] in _FILE_SUFFIXES:
            return None
        try:
            domain = normalize_domain(lowered)
        except DomainError as exc:
            return Indicator(value, "domain", None, None, reason, str(exc))
        return Indicator(value, "domain", domain, "web_blocks", reason)
    return None


def _looks_like_ip(value: str) -> bool:
    candidate = value[1:value.index("]")] if value.startswith("[") and "]" in value else value
    try:
        ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return False
    return True


def _ip(value: str, reason: str | None, *, kind: str | None = None, shown: str | None = None) -> Indicator:
    shown = shown or value
    try:
        cidr = normalize_ip(value, allow_private=True)
    except IPError as exc:
        return Indicator(shown, kind or ("cidr" if "/" in value else "ip"), None, None, reason, str(exc))
    single = cidr.endswith("/32") or cidr.endswith("/128")
    note = "Blocks the IP address, not only this URL" if kind == "url" else None
    if ipaddress.ip_network(cidr).is_private:
        note = "Private address: blocking it can cut off an internal host"
    return Indicator(shown, kind or ("ip" if single else "cidr"), cidr, "ip_blocks", reason, note)


def _from_text(content: str) -> tuple[list[Indicator], list[str]]:
    found, skipped = [], []
    for token in _TOKEN_SPLIT.split(content):
        if not token:
            continue
        item = classify(token, freeform=True)
        (found.append(item) if item else skipped.append(token))
    return found, skipped


def _find_column(header: list[str], names: tuple[str, ...]) -> int | None:
    lowered = [h.strip().lower().replace(" ", "_") for h in header]
    for name in names:
        if name in lowered:
            return lowered.index(name)
    return None


def _from_csv(content: str) -> tuple[list[Indicator], list[str]]:
    sample = content[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = [row for row in csv.reader(io.StringIO(content), dialect) if any(cell.strip() for cell in row)]
    if not rows:
        return [], []
    value_col = _find_column(rows[0], _VALUE_COLUMNS)
    if value_col is None:  # no header: every cell is a candidate
        return _from_text("\n".join(" ".join(row) for row in rows))
    reason_col = _find_column(rows[0], _REASON_COLUMNS)
    found, skipped = [], []
    for row in rows[1:]:
        if value_col >= len(row) or not row[value_col].strip():
            continue
        reason = row[reason_col].strip()[:500] if reason_col is not None and reason_col < len(row) else None
        item = classify(row[value_col], reason or None)
        (found.append(item) if item else skipped.append(row[value_col].strip()))
    return found, skipped


def _stix_objects(data) -> list[dict]:
    if isinstance(data, list):
        return [o for o in data if isinstance(o, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("objects"), list):
            return [o for o in data["objects"] if isinstance(o, dict)]
        return [data]
    return []


def _from_stix(content: str) -> tuple[list[Indicator], list[str]]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    found, skipped = [], []

    def add(value: str, reason: str | None):
        item = classify(value, reason)
        (found.append(item) if item else skipped.append(value))

    for obj in _stix_objects(data):
        kind = obj.get("type")
        reason = obj.get("name") or obj.get("description")
        reason = str(reason)[:500] if reason else None
        if kind == "indicator" and isinstance(obj.get("pattern"), str):
            for object_type, path, value in _STIX_COMPARISON.findall(obj["pattern"]):
                value = value.replace("\\'", "'").replace("\\\\", "\\")
                if object_type in ("ipv4-addr", "ipv6-addr", "domain-name", "url") and path.strip() == "value":
                    add(value, reason)
                elif object_type == "file" and path.strip().startswith("hashes"):
                    add(value, reason)
                else:
                    skipped.append(f"{object_type}:{path.strip()}")
        elif kind in ("ipv4-addr", "ipv6-addr", "domain-name", "url") and isinstance(obj.get("value"), str):
            add(obj["value"], reason)
        elif kind == "file" and isinstance(obj.get("hashes"), dict):
            hashes = {str(k).upper().replace("-", ""): v for k, v in obj["hashes"].items() if isinstance(v, str)}
            best = hashes.get("SHA256") or hashes.get("SHA1") or hashes.get("MD5")
            if best:
                add(best, reason)
    return found, skipped


def detect_format(content: str) -> str:
    head = content.lstrip()[:1]
    if head in ("{", "["):
        return "stix"
    first = content.lstrip().split("\n", 1)[0]
    if _find_column(re.split(r"[,;\t|]", first), _VALUE_COLUMNS) is not None:
        return "csv"
    return "text"


def parse(content: str, fmt: str = "auto") -> dict:
    """Preview of what `content` holds. Raises ValueError for a malformed file."""
    fmt = detect_format(content) if fmt == "auto" else fmt
    parser = {"stix": _from_stix, "csv": _from_csv, "text": _from_text}.get(fmt)
    if parser is None:
        raise ValueError("format must be auto, csv, stix or text")
    found, skipped = parser(content)
    seen: set[tuple[str | None, str]] = set()
    unique: list[Indicator] = []
    for item in found:
        key = (item.destination, item.normalized or item.value.lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    truncated = len(unique) > MAX_INDICATORS
    unique = unique[:MAX_INDICATORS]
    counts = {name: 0 for name in DESTINATIONS}
    unsupported = 0
    for item in unique:
        if item.destination:
            counts[item.destination] += 1
        else:
            unsupported += 1
    return {
        "format": fmt,
        "indicators": [asdict(item) for item in unique],
        "counts": {**counts, "unsupported": unsupported},
        "skipped": len(skipped),
        "skipped_samples": [s[:80] for s in skipped[:MAX_SKIPPED_SAMPLES]],
        "truncated": truncated,
    }
