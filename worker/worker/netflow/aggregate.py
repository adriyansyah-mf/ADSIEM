# worker/worker/netflow/aggregate.py
"""Flows are summed per minute before they are stored: a busy router exports
thousands of flow records a second, almost all of them repeats of the same
conversation. One document per (group, exporter, src, dst, protocol, service
port) per window keeps every byte count and loses only the ephemeral ports.

NetFlow is one-way, so a TCP session is two flows. The service port of a flow
is the lower of its two ports (443 for both the request and the response of an
HTTPS session); `direction` says which way the bytes went.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6", 132: "sctp"}
MAX_KEYS = 200_000   # summaries held per window; past this, flows are counted as dropped


# Networks counted as internal besides private space: the organisation's own
# public ranges (setting netflow_internal_networks, loaded by the collector).
_extra_networks: tuple = ()


def parse_networks(value: str) -> list:
    """Networks from a comma, space or newline separated list; raises ValueError
    naming the first entry that is not an address or network."""
    out = []
    for part in (value or "").replace(",", " ").split():
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise ValueError(f"not an IP network: {part[:64]!r}") from None
    return out


def set_internal_networks(networks) -> bool:
    """Replace the extra internal networks; True when they changed."""
    global _extra_networks
    new = tuple(networks)
    if new == _extra_networks:
        return False
    _extra_networks = new
    is_internal.cache_clear()
    return True


@lru_cache(maxsize=65536)
def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return True
    return any(addr in net for net in _extra_networks if net.version == addr.version)


def direction(src: str, dst: str) -> str:
    s, d = is_internal(src), is_internal(dst)
    if s and d:
        return "internal"
    if s:
        return "outbound"
    if d:
        return "inbound"
    return "external"


def service_port(proto: int, sport: int, dport: int) -> int:
    if proto not in (6, 17, 132):
        return 0
    if sport and dport:
        return min(sport, dport)
    return dport or sport


@dataclass
class Window:
    start: datetime
    rows: dict[tuple, list] = field(default_factory=dict)  # key -> [bytes, packets, flows, tcp_flags]
    dropped: int = 0


class Aggregator:
    def __init__(self, window_seconds: int = 60, max_keys: int = MAX_KEYS):
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self.current: Window | None = None

    def _window_start(self, now: datetime) -> datetime:
        ts = int(now.timestamp())
        return datetime.fromtimestamp(ts - ts % self.window_seconds, tz=timezone.utc)

    def add(self, group_id: str, exporter: str, flows: list[dict], now: datetime | None = None) -> list[Window]:
        """Add flows; returns the windows that closed (to be written)."""
        now = now or datetime.now(timezone.utc)
        start = self._window_start(now)
        closed = []
        if self.current is None:
            self.current = Window(start)
        elif start > self.current.start:
            closed.append(self.current)
            self.current = Window(start)
        rows = self.current.rows
        for f in flows:
            key = (group_id, exporter, f["src"], f["dst"], f["proto"],
                   service_port(f["proto"], f["sport"], f["dport"]))
            row = rows.get(key)
            if row is None:
                if len(rows) >= self.max_keys:
                    self.current.dropped += 1
                    continue
                row = rows[key] = [0, 0, 0, 0]
            row[0] += f["bytes"]
            row[1] += f["packets"]
            row[2] += 1
            row[3] |= f.get("tcp_flags") or 0
        return closed

    def take_if_due(self, now: datetime | None = None) -> Window | None:
        """The current window once its minute has passed (so a quiet exporter
        still gets its last minute written)."""
        now = now or datetime.now(timezone.utc)
        if self.current is not None and self._window_start(now) > self.current.start:
            done, self.current = self.current, None
            return done
        return None


def documents(window: Window, exporter_names: dict[str, str] | None = None) -> list[dict]:
    """Elasticsearch documents for a closed window."""
    names = exporter_names or {}
    ts = window.start.isoformat()
    out = []
    for (group_id, exporter, src, dst, proto, port), (nbytes, packets, flows, flags) in window.rows.items():
        out.append({
            "@timestamp": ts,
            "group_id": group_id,
            "exporter": exporter,
            "exporter_name": names.get(exporter, exporter),
            "src_ip": src,
            "dst_ip": dst,
            "proto": PROTO_NAMES.get(proto, str(proto)),
            "port": port,
            "bytes": nbytes,
            "packets": packets,
            "flows": flows,
            "tcp_flags": flags,
            "direction": direction(src, dst),
        })
    return out
