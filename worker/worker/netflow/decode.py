# worker/worker/netflow/decode.py
"""NetFlow v5, NetFlow v9 and IPFIX (v10) packet decoding.

v5 records have a fixed layout. v9 and IPFIX send templates first and data
records that refer to them, so the decoder keeps the templates it has seen per
exporter; data that arrives before its template is counted and dropped (the
exporter resends templates every few minutes).

decode() returns plain flow dicts:
  src, dst (str), sport, dport, proto (int), bytes, packets (int),
  tcp_flags (int), in_if, out_if (int or None),
  nat_src, nat_dst (str or None: the post-NAT address, when the exporter sends
  one that differs from the original, as FortiGate and ASA do)

Options records are not flows, but an exporter that describes its interfaces
in them (ifIndex with interfaceName/interfaceDescription, sent by FortiGate,
Cisco and Juniper among others) has those names kept in TemplateCache.interfaces.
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
IF_NAME, IF_DESC = 82, 83
POST_NAT_SRC4, POST_NAT_DST4, POST_NAT_SRC6, POST_NAT_DST6 = 225, 226, 281, 282
V9_SCOPE_INTERFACE = 2        # v9 options scope type "Interface": its value is an ifIndex
INITIATOR_OCTETS, RESPONDER_OCTETS, INITIATOR_PACKETS, RESPONDER_PACKETS = 231, 232, 298, 299

MAX_TEMPLATES = 10_000        # across all exporters; a broken exporter must not grow memory forever
MAX_INTERFACES = 4096         # names kept per exporter
VARLEN = 65535
OPTION_FIELD = 0xFFFF  # stands in for every options field the decoder does not read
OPTION_FIELDS = (INPUT_IF, OUTPUT_IF, IF_NAME, IF_DESC)


class DecodeError(ValueError):
    pass


@dataclass
class DecodeStats:
    flows: int = 0
    no_template: int = 0
    templates: int = 0
    # templates first seen or changed since the caller last cleared this:
    # (exporter, version, template id, options, [field ids]) so the collector can log what a device sends
    new_templates: list = field(default_factory=list)


@dataclass
class TemplateCache:
    """(exporter, version, domain, template id) -> [(field id, length)], whether
    it is an options template, and what each exporter said about its interfaces."""
    templates: dict[tuple, list[tuple[int, int]]] = field(default_factory=dict)
    options: set[tuple] = field(default_factory=set)
    interfaces: dict[str, dict[int, str]] = field(default_factory=dict)  # exporter -> ifIndex -> name

    def put(self, key: tuple, fields: list[tuple[int, int]], options: bool = False) -> bool:
        """Store a template; True when it is new or changed (worth logging)."""
        if key not in self.templates and len(self.templates) >= MAX_TEMPLATES:
            old = next(iter(self.templates))
            self.templates.pop(old)
            self.options.discard(old)
        changed = self.templates.get(key) != fields
        self.templates[key] = fields
        if options:
            self.options.add(key)
        else:
            self.options.discard(key)
        return changed

    def get(self, key: tuple) -> list[tuple[int, int]] | None:
        return self.templates.get(key)

    def name_interface(self, exporter: str, index: int, name: str) -> None:
        names = self.interfaces.setdefault(exporter, {})
        if index in names or len(names) < MAX_INTERFACES:
            names[index] = name

    def __len__(self) -> int:
        return len(self.templates)


def _ip(raw: bytes) -> str | None:
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw))
    if len(raw) == 16:
        return str(ipaddress.IPv6Address(raw))
    return None


def _flow(src, dst, sport, dport, proto, nbytes, packets, tcp_flags=0, in_if=None, out_if=None,
          nat_src=None, nat_dst=None) -> dict:
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": proto, "bytes": nbytes,
            "packets": packets, "tcp_flags": tcp_flags, "in_if": in_if, "out_if": out_if,
            "nat_src": nat_src if nat_src != src else None, "nat_dst": nat_dst if nat_dst != dst else None}


def _nat_ip(raw: bytes | None) -> str | None:
    """A post-NAT address; all zeros (no translation on that side) is none."""
    if not raw or not any(raw):
        return None
    return _ip(raw)


def _text(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace").strip()[:64]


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
                 nbytes * rate, packets * rate, num(TCP_FLAGS) or 0, num(INPUT_IF), num(OUTPUT_IF),
                 _nat_ip(values.get(POST_NAT_SRC4) or values.get(POST_NAT_SRC6)),
                 _nat_ip(values.get(POST_NAT_DST4) or values.get(POST_NAT_DST6)))


def _record_to_interface(values: dict[int, bytes]) -> tuple[int, str] | None:
    """(ifIndex, name) from an options record that describes an interface."""
    raw_index = values.get(INPUT_IF) or values.get(OUTPUT_IF)
    name = _text(values.get(IF_NAME) or b"") or _text(values.get(IF_DESC) or b"")
    if not raw_index or not name:
        return None
    return int.from_bytes(raw_index, "big"), name


def _records(body: bytes, fields: list[tuple[int, int]], ipfix: bool) -> list[dict[int, bytes]]:
    """The field values of each record in a data set."""
    fixed = all(length != VARLEN for _, length in fields)
    size = sum(length for _, length in fields) if fixed else 0
    if fixed and size == 0:
        return []
    records, pos = [], 0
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
                return records  # trailing padding shorter than a record
            if fid not in values:
                values[fid] = body[pos:pos + length]
            pos += length
        records.append(values)
    return records


def _data_records(body: bytes, fields: list[tuple[int, int]], ipfix: bool, rate: int) -> list[dict]:
    return [f for f in (_record_to_flow(v, rate) for v in _records(body, fields, ipfix)) if f]


def _parse_templates(body: bytes, ipfix: bool, options: bool) -> list[tuple[int, list[tuple[int, int]]]]:
    """(template id, fields) for each template in a template set. Options
    templates keep their record layout; a field other than the interface ones
    (OPTION_FIELDS) is replaced by OPTION_FIELD. Their records are read only for
    interface names, never as flows."""
    out, pos = [], 0
    while pos + 4 <= len(body):
        tid, count = struct.unpack_from("!HH", body, pos)
        pos += 4
        if tid < 256:
            break  # padding
        scopes = 0  # v9 options: how many leading fields are scope fields
        if options:
            if pos + 2 > len(body):
                break
            second = struct.unpack_from("!H", body, pos)[0]
            pos += 2
            if not ipfix:  # v9: scope length and option length, in bytes
                scopes = count // 4
                count = (count + second) // 4
            # IPFIX: count is all fields, second is how many of them are scope fields (normal IEs)
        fields = []
        for n in range(count):
            if pos + 4 > len(body):
                raise DecodeError("truncated template")
            fid, length = struct.unpack_from("!HH", body, pos)
            pos += 4
            if ipfix and fid & 0x8000:
                pos += 4  # enterprise number; the id keeps its high bit so it never matches a flow field
            if options:
                if n < scopes:  # v9 scope types have their own numbering
                    fid = INPUT_IF if fid == V9_SCOPE_INTERFACE else OPTION_FIELD
                elif fid not in OPTION_FIELDS:
                    fid = OPTION_FIELD
            fields.append((fid, length))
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
            options = set_id in opt_ids
            for tid, fields in _parse_templates(body, ipfix, options):
                if cache.put((exporter, version, domain, tid), fields, options):
                    stats.new_templates.append((exporter, version, tid, options, [f for f, _ in fields]))
                stats.templates += 1
        elif set_id >= 256:
            key = (exporter, version, domain, set_id)
            fields = cache.get(key)
            if fields is None:
                stats.no_template += 1
                continue
            if key in cache.options:
                for values in _records(body, fields, ipfix):
                    named = _record_to_interface(values)
                    if named:
                        cache.name_interface(exporter, *named)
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
