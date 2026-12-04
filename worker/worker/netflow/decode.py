# worker/worker/netflow/decode.py
"""NetFlow v5, NetFlow v9 and IPFIX (v10) packet decoding.

v5 records have a fixed layout. v9 and IPFIX send templates first and data
records that refer to them, so the decoder keeps the templates it has seen per
exporter; data that arrives before its template is counted and dropped (the
exporter resends templates every few minutes).

decode() returns plain flow dicts:
  src, dst (str), sport, dport, proto (int), bytes, packets (int),
  tcp_flags (int), in_if, out_if (int or None)
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

# Information elements used (IANA IPFIX numbering; NetFlow v9 shares 1-127).
IN_BYTES, IN_PKTS, PROTOCOL, TCP_FLAGS = 1, 2, 4, 6
L4_SRC_PORT, IPV4_SRC, INPUT_IF, L4_DST_PORT, IPV4_DST, OUTPUT_IF = 7, 8, 10, 11, 12, 14
OUT_BYTES, OUT_PKTS, IPV6_SRC, IPV6_DST, SAMPLING_INTERVAL = 23, 24, 27, 28, 34
OCTET_TOTAL, PACKET_TOTAL = 85, 86
SAMPLING_PACKET_INTERVAL = 305
INITIATOR_OCTETS, RESPONDER_OCTETS, INITIATOR_PACKETS, RESPONDER_PACKETS = 231, 232, 298, 299

MAX_TEMPLATES = 10_000        # across all exporters; a broken exporter must not grow memory forever
VARLEN = 65535
OPTION_FIELD = 0xFFFF  # stands in for every field of an options template


class DecodeError(ValueError):
    pass


@dataclass
class DecodeStats:
    flows: int = 0
    no_template: int = 0
    templates: int = 0


@dataclass
class TemplateCache:
    """(exporter, version, domain, template id) -> [(field id, length)]."""
    templates: dict[tuple, list[tuple[int, int]]] = field(default_factory=dict)

    def put(self, key: tuple, fields: list[tuple[int, int]]) -> None:
        if key not in self.templates and len(self.templates) >= MAX_TEMPLATES:
            self.templates.pop(next(iter(self.templates)))
        self.templates[key] = fields

    def get(self, key: tuple) -> list[tuple[int, int]] | None:
        return self.templates.get(key)

    def __len__(self) -> int:
        return len(self.templates)


def _ip(raw: bytes) -> str | None:
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw))
    if len(raw) == 16:
        return str(ipaddress.IPv6Address(raw))
    return None


def _flow(src, dst, sport, dport, proto, nbytes, packets, tcp_flags=0, in_if=None, out_if=None) -> dict:
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": proto, "bytes": nbytes,
            "packets": packets, "tcp_flags": tcp_flags, "in_if": in_if, "out_if": out_if}


# ---------------------------------------------------------------- v5

_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")


def decode_v5(data: bytes) -> list[dict]:
    if len(data) < _V5_HEADER.size:
        raise DecodeError("short v5 header")
    _, count, *_rest, sampling = _V5_HEADER.unpack_from(data)
    rate = sampling & 0x3FFF or 1
    if len(data) < _V5_HEADER.size + count * _V5_RECORD.size:
        raise DecodeError("truncated v5 packet")
    flows = []
    for i in range(count):
        (src, dst, _nexthop, in_if, out_if, pkts, octets, _first, _last, sport, dport,
         _pad, flags, proto, _tos, _sas, _das, _sm, _dm, _pad2) = _V5_RECORD.unpack_from(
            data, _V5_HEADER.size + i * _V5_RECORD.size)
        flows.append(_flow(_ip(src), _ip(dst), sport, dport, proto, octets * rate, pkts * rate,
                           flags, in_if, out_if))
    return flows


# ---------------------------------------------------------------- v9 / IPFIX

def _record_to_flow(values: dict[int, bytes], rate: int) -> dict | None:
    def num(*ids: int) -> int | None:
        for i in ids:
            raw = values.get(i)
            if raw:
                return int.from_bytes(raw, "big")
        return None

    src = _ip(values.get(IPV4_SRC) or values.get(IPV6_SRC) or b"")
    dst = _ip(values.get(IPV4_DST) or values.get(IPV6_DST) or b"")
    if not src or not dst:
        return None  # not an IP flow (L2, options data, ...)
    rate = num(SAMPLING_INTERVAL, SAMPLING_PACKET_INTERVAL) or rate or 1
    nbytes = num(IN_BYTES, OCTET_TOTAL, INITIATOR_OCTETS, OUT_BYTES) or 0
    packets = num(IN_PKTS, PACKET_TOTAL, INITIATOR_PACKETS, OUT_PKTS) or 0
    return _flow(src, dst, num(L4_SRC_PORT) or 0, num(L4_DST_PORT) or 0, num(PROTOCOL) or 0,
                 nbytes * rate, packets * rate, num(TCP_FLAGS) or 0, num(INPUT_IF), num(OUTPUT_IF))


def _data_records(body: bytes, fields: list[tuple[int, int]], ipfix: bool, rate: int) -> list[dict]:
    fixed = all(length != VARLEN for _, length in fields)
    size = sum(length for _, length in fields) if fixed else 0
    if fixed and size == 0:
        return []
    flows, pos = [], 0
    while pos < len(body):
        if fixed and len(body) - pos < size:
            break  # padding
        values: dict[int, bytes] = {}
        for fid, length in fields:
            if length == VARLEN:
                if not ipfix or pos >= len(body):
                    raise DecodeError("variable-length field")
                length = body[pos]
                pos += 1
                if length == 255:
                    if pos + 2 > len(body):
                        raise DecodeError("truncated variable-length field")
                    length = int.from_bytes(body[pos:pos + 2], "big")
                    pos += 2
            if pos + length > len(body):
                return flows  # trailing padding shorter than a record
            if fid not in values:
                values[fid] = body[pos:pos + length]
            pos += length
        flow = _record_to_flow(values, rate)
        if flow:
            flows.append(flow)
    return flows


def _parse_templates(body: bytes, ipfix: bool, options: bool) -> list[tuple[int, list[tuple[int, int]]]]:
    """(template id, fields) for each template in a template set. Options
    templates keep their record layout but every field id is replaced by
    OPTION_FIELD, so their data records are skipped rather than read as flows."""
    out, pos = [], 0
    while pos + 4 <= len(body):
        tid, count = struct.unpack_from("!HH", body, pos)
        pos += 4
        if tid < 256:
            break  # padding
        if options:
            if pos + 2 > len(body):
                break
            second = struct.unpack_from("!H", body, pos)[0]
            pos += 2
            if not ipfix:  # v9: scope length and option length, in bytes
                count = (count + second) // 4
            # IPFIX: count is all fields, second is how many of them are scope fields
        fields = []
        for _ in range(count):
            if pos + 4 > len(body):
                raise DecodeError("truncated template")
            fid, length = struct.unpack_from("!HH", body, pos)
            pos += 4
            if ipfix and fid & 0x8000:
                pos += 4  # enterprise number; the id keeps its high bit so it never matches a flow field
            fields.append((OPTION_FIELD if options else fid, length))
        out.append((tid, fields))
    return out


def decode_templated(data: bytes, exporter: str, cache: TemplateCache, stats: DecodeStats) -> list[dict]:
    version = struct.unpack_from("!H", data)[0]
    ipfix = version == 10
    if ipfix:
        if len(data) < 16:
            raise DecodeError("short IPFIX header")
        length, domain = struct.unpack_from("!H", data, 2)[0], struct.unpack_from("!I", data, 12)[0]
        end, pos = min(length, len(data)), 16
        tmpl_ids, opt_ids = (2,), (3,)
    else:
        if len(data) < 20:
            raise DecodeError("short v9 header")
        domain = struct.unpack_from("!I", data, 16)[0]
        end, pos = len(data), 20
        tmpl_ids, opt_ids = (0,), (1,)
    flows: list[dict] = []
    while pos + 4 <= end:
        set_id, set_len = struct.unpack_from("!HH", data, pos)
        if set_len < 4 or pos + set_len > end:
            raise DecodeError("bad flowset length")
        body = data[pos + 4:pos + set_len]
        pos += set_len
        if set_id in tmpl_ids or set_id in opt_ids:
            for tid, fields in _parse_templates(body, ipfix, set_id in opt_ids):
                cache.put((exporter, version, domain, tid), fields)
                stats.templates += 1
        elif set_id >= 256:
            fields = cache.get((exporter, version, domain, set_id))
            if fields is None:
                stats.no_template += 1
                continue
            flows.extend(_data_records(body, fields, ipfix, 1))
    return flows


def decode(data: bytes, exporter: str, cache: TemplateCache, stats: DecodeStats | None = None) -> list[dict]:
    """Flows in one export packet. Raises DecodeError for a packet that is not
    NetFlow v5/v9 or IPFIX, or is cut short."""
    stats = stats if stats is not None else DecodeStats()
    if len(data) < 4:
        raise DecodeError("short packet")
    version = struct.unpack_from("!H", data)[0]
    if version == 5:
        flows = decode_v5(data)
    elif version in (9, 10):
        flows = decode_templated(data, exporter, cache, stats)
    else:
        raise DecodeError(f"unsupported version {version}")
    stats.flows += len(flows)
    return flows
