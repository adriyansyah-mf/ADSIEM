# worker/worker/ioc_whitelist.py
"""Trusted IoCs: matching rules shared by the worker (alerts, SOAR blocks) and
server-api (the CRUD route, manual blocks). Standard library plus
worker.web_domains only: the server-api image copies these files one by one
(server-api/Dockerfile).

An entry is an IP, a CIDR, a domain (and its subdomains) or a SHA-256, for one
group or for every group ("*"). Mode "protect": alerts stay visible and the IoC
is never blocked automatically. Mode "silence": also no alert is created."""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable, NamedTuple
from urllib.parse import urlsplit

from worker.web_domains import DomainError, normalize as normalize_domain

ALL_GROUPS = "*"
TYPES = ("ip", "cidr", "domain", "sha256")
MODES = ("protect", "silence")
# An entry is a host or a network an analyst trusts, not a continent.
MIN_PREFIX_V4 = 8
MIN_PREFIX_V6 = 32
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class WhitelistError(ValueError):
    """Why a value cannot be whitelisted; the message is shown to the analyst."""


class Entry(NamedTuple):
    id: str
    ioc_type: str
    value: str
    mode: str
    reason: str


def _network(raw: str):
    raw = raw.strip()
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.index("]")]
    net = ipaddress.ip_network(raw, strict=False)
    if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    return net


def normalize_entry(ioc_type: str, value: str) -> tuple[str, str]:
    """Canonical (type, value): a single host is "ip", a network "cidr"."""
    kind = str(ioc_type or "").strip().lower()
    raw = str(value or "").strip()
    if kind not in TYPES:
        raise WhitelistError(f"type must be one of: {', '.join(TYPES)}")
    if not raw:
        raise WhitelistError("empty value")
    if kind in ("ip", "cidr"):
        try:
            net = _network(raw)
        except ValueError:
            raise WhitelistError(f"not an IP address or CIDR: {raw[:64]!r}") from None
        minimum = MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6
        if net.prefixlen < minimum:
            raise WhitelistError(f"{net} is too broad (at most /{minimum} for IPv{net.version})")
        if net.num_addresses == 1:
            return "ip", str(net.network_address)
        return "cidr", str(net)
    if kind == "domain":
        try:
            return "domain", normalize_domain(raw)
        except DomainError as exc:
            raise WhitelistError(str(exc)) from None
    digest = raw.lower()
    if not _SHA256.match(digest):
        raise WhitelistError("a SHA-256 is 64 hexadecimal characters")
    return "sha256", digest


def match(value: str, entries: Iterable[Entry]) -> Entry | None:
    """The first entry that covers `value`, or None. An IP matches an entry that
    equals or contains it; a CIDR matches any entry it overlaps (blocking a /24
    that holds a trusted host is as bad as blocking the host); a domain matches
    the entry or a parent of it; a hash matches exactly."""
    raw = str(value or "").strip()
    if not raw:
        return None
    entries = list(entries)
    if "://" in raw:  # a URL whose host is an address is that address
        try:
            host = urlsplit(raw.replace("\\", "/")).hostname or ""
            ipaddress.ip_address(host)
            raw = host
        except ValueError:
            pass
    try:
        net = _network(raw)
    except ValueError:
        net = None
    if net is not None:
        for entry in entries:
            if entry.ioc_type not in ("ip", "cidr"):
                continue
            try:
                other = _network(entry.value)
            except ValueError:
                continue
            if other.version == net.version and net.overlaps(other):
                return entry
        return None
    digest = raw.lower()
    if _SHA256.match(digest):
        return next((x for x in entries if x.ioc_type == "sha256" and x.value.lower() == digest), None)
    try:
        domain = normalize_domain(raw)
    except DomainError:
        return None
    return next((x for x in entries if x.ioc_type == "domain"
                 and (domain == x.value.lower() or domain.endswith("." + x.value.lower()))), None)


async def load(db, group: str) -> list[Entry]:
    """Active entries of `group` and of every group, oldest first."""
    from sqlalchemy import text  # imported here: the module stays importable without it

    rows = await db.execute(text(
        "SELECT id, ioc_type, value, mode, COALESCE(reason, '') AS reason FROM ioc_whitelist "
        "WHERE is_active AND (expires_at IS NULL OR expires_at > now()) AND group_id IN (:g, '*') "
        "ORDER BY created_at, id"), {"g": group})
    return [Entry(str(r.id), r.ioc_type, r.value, r.mode, r.reason) for r in rows]


async def load_all(db) -> list[Entry]:
    """Active entries of every group: for a block that reaches every group."""
    from sqlalchemy import text

    rows = await db.execute(text(
        "SELECT id, ioc_type, value, mode, COALESCE(reason, '') AS reason FROM ioc_whitelist "
        "WHERE is_active AND (expires_at IS NULL OR expires_at > now()) ORDER BY created_at, id"))
    return [Entry(str(r.id), r.ioc_type, r.value, r.mode, r.reason) for r in rows]
