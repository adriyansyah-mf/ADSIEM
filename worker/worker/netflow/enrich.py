# worker/worker/netflow/enrich.py
"""Context added to each per-minute summary as it is written:

- where the far end is: country and AS (network owner) of the remote address,
  from the local GeoLite2 City/ASN databases geoip-init downloads into /app/mmdb
  (no lookup leaves the host);
- whether either end is threat intel: an active entry of the IP IoC blocklist
  (ip_block_entries: manual blocks, SOAR and alert blocks, feeds such as Tor
  exits; worker/ip_iocs.py) of the flow's group or of every group ("*").
  An address an analyst whitelisted in mode "silence" (worker/ioc_whitelist.py,
  e.g. with the Whitelist button of the Network flows threat-intel card) is not
  threat intel here: its flows are not marked and raise no alert.

A match raises a "[NetFlow] Threat-intel match" alert as soon as its minute is
written (collector.py), so it does not wait for the five-minute detection round.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import structlog

log = structlog.get_logger()

ALL_GROUPS = "*"
GEO_CACHE_MAX = 100_000
LOAD_SQL = """
SELECT group_id, cidr, source, reason FROM ip_block_entries
WHERE status = 'active' AND (expires_at IS NULL OR expires_at > now())
"""
TRUSTED_SQL = """
SELECT group_id, id, ioc_type, value, mode, COALESCE(reason, '') FROM ioc_whitelist
WHERE is_active AND mode = 'silence' AND ioc_type IN ('ip', 'cidr')
  AND (expires_at IS NULL OR expires_at > now())
"""


def remote_end(src: str, dst: str, direction: str) -> str | None:
    """The address outside the network: the destination of outbound and transit
    traffic, the source of inbound traffic, none for internal traffic."""
    if direction == "inbound":
        return src
    if direction in ("outbound", "external"):
        return dst
    return None


class Geo:
    """Country and AS of an address, cached; empty when the databases are missing."""

    def __init__(self, city=None, asn=None, load: bool = True):
        if load and city is None and asn is None:
            try:
                from worker.ti.providers.geoip import _get_readers
                city, asn = _get_readers()
            except Exception as exc:  # noqa: BLE001 — no geoip2 or unreadable file: flows still flow
                log.warning("netflow_geoip_unavailable", error=str(exc))
        self.city, self.asn = city, asn
        self.cache: dict[str, dict] = {}

    @property
    def available(self) -> bool:
        return self.city is not None or self.asn is not None

    def lookup(self, ip: str) -> dict:
        hit = self.cache.get(ip)
        if hit is not None:
            return hit
        out: dict = {}
        if self.city is not None:
            try:
                rec = self.city.city(ip)
                if rec.country.iso_code:
                    out["remote_country"] = rec.country.iso_code
                    out["remote_country_name"] = rec.country.name or rec.country.iso_code
            except Exception:  # noqa: BLE001 — private, reserved or unknown address
                pass
        if self.asn is not None:
            try:
                rec = self.asn.asn(ip)
                if rec.autonomous_system_number:
                    out["remote_asn"] = int(rec.autonomous_system_number)
                    out["remote_org"] = rec.autonomous_system_organization or f"AS{rec.autonomous_system_number}"
            except Exception:  # noqa: BLE001
                pass
        if len(self.cache) >= GEO_CACHE_MAX:
            self.cache.clear()
        self.cache[ip] = out
        return out


@dataclass(frozen=True)
class IocHit:
    ip: str          # the flow address that matched
    cidr: str        # the blocklist entry it falls in
    source: str      # manual | soar | alert | feed
    reason: str


class IocIndex:
    """Longest-prefix lookup over the active blocklist, per group plus "*"."""

    def __init__(self, entries: list[tuple[str, str, str, str]] = (), trusted: list[tuple[str, object]] = ()):
        """trusted: (group, ioc_whitelist.Entry) in mode silence; a listed
        address they cover does not match."""
        self.trusted: dict[str, list] = {}
        for group, entry in trusted:
            self.trusted.setdefault(str(group), []).append(entry)
        # (group, version, prefixlen) -> {network as int: (cidr, source, reason)}
        self.tables: dict[tuple[str, int, int], dict[int, tuple[str, str, str]]] = {}
        self.prefixes: dict[int, list[int]] = {4: [], 6: []}
        self.size = 0
        for group, cidr, source, reason in entries:
            try:
                net = ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                continue
            key = (str(group), net.version, net.prefixlen)
            self.tables.setdefault(key, {})[int(net.network_address)] = (str(net), str(source), str(reason or ""))
            if net.prefixlen not in self.prefixes[net.version]:
                self.prefixes[net.version].append(net.prefixlen)
            self.size += 1
        for v in self.prefixes:
            self.prefixes[v].sort(reverse=True)
        self.cache: dict[tuple[str, str], IocHit | None] = {}

    def match(self, group: str, ip: str) -> IocHit | None:
        if not self.size:
            return None
        key = (group, ip)
        if key in self.cache:
            return self.cache[key]
        hit = None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        if addr is not None:
            bits = addr.max_prefixlen
            value = int(addr)
            for plen in self.prefixes[addr.version]:
                net = (value >> (bits - plen)) << (bits - plen) if plen else 0
                for g in (group, ALL_GROUPS):
                    found = self.tables.get((g, addr.version, plen), {}).get(net)
                    if found:
                        hit = IocHit(ip, *found)
                        break
                if hit:
                    break
        if hit and self.is_trusted(group, ip):
            hit = None
        if len(self.cache) >= GEO_CACHE_MAX:
            self.cache.clear()
        self.cache[key] = hit
        return hit

    def is_trusted(self, group: str, ip: str) -> bool:
        entries = self.trusted.get(group, []) + self.trusted.get(ALL_GROUPS, []) if self.trusted else []
        if not entries:
            return False
        from worker import ioc_whitelist
        return ioc_whitelist.match(ip, entries) is not None


async def load_iocs(session_factory) -> IocIndex:
    from sqlalchemy import text
    async with session_factory() as db:
        rows = (await db.execute(text(LOAD_SQL))).all()
        trusted = (await db.execute(text(TRUSTED_SQL))).all()
    from worker.ioc_whitelist import Entry
    return IocIndex([(r[0], r[1], r[2], r[3]) for r in rows],
                    [(t[0], Entry(str(t[1]), t[2], t[3], t[4], t[5])) for t in trusted])


class Enricher:
    def __init__(self, geo: Geo | None = None, iocs: IocIndex | None = None):
        self.geo = geo if geo is not None else Geo()
        self.iocs = iocs or IocIndex()

    def apply(self, docs: list[dict]) -> list[tuple[dict, IocHit]]:
        """Add remote_* and ioc_* fields in place; returns the documents that
        touched threat intel, each with its hit."""
        hits = []
        for doc in docs:
            remote = remote_end(doc["src_ip"], doc["dst_ip"], doc.get("direction", ""))
            if remote:
                doc["remote_ip"] = remote
                if self.geo.available:
                    doc.update(self.geo.lookup(remote))
            hit = None
            # the remote end first; then either end (an internal host on the list, transit traffic)
            for ip in dict.fromkeys(x for x in (remote, doc["dst_ip"], doc["src_ip"]) if x):
                hit = self.iocs.match(doc["group_id"], ip)
                if hit:
                    break
            if hit:
                doc.update(ioc_ip=hit.ip, ioc_cidr=hit.cidr, ioc_source=hit.source, ioc_reason=hit.reason[:256])
                hits.append((doc, hit))
        return hits
