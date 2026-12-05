# tests/worker/test_netflow.py
"""NetFlow v5/v9/IPFIX decoding, per-minute aggregation, the collector's
exporter check and the flow detections (worker/worker/netflow)."""
import asyncio
import ipaddress
import json
import os
import struct
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402

from worker.netflow import aggregate, collector, detect, store  # noqa: E402
from worker.netflow.decode import DecodeError, DecodeStats, TemplateCache, decode  # noqa: E402
from worker.syslog_parse import SourceEntry, SourceTable  # noqa: E402

T0 = datetime(2026, 12, 4, 10, 0, 5, tzinfo=timezone.utc)


def ip4(s):
    return ipaddress.IPv4Address(s).packed


def v5_packet(records, sampling=0):
    head = struct.pack("!HHIIIIBBH", 5, len(records), 1000, 1_700_000_000, 0, 1, 0, 0, sampling)
    body = b"".join(struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", ip4(src), ip4(dst), ip4("0.0.0.0"), 1, 2,
                                pkts, octets, 0, 0, sport, dport, 0, 0x18, proto, 0, 0, 0, 0, 0, 0)
                    for src, dst, sport, dport, proto, pkts, octets in records)
    return head + body


# template: src(8,4) dst(12,4) sport(7,2) dport(11,2) proto(4,1) bytes(1,4) pkts(2,4)
FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)]


def record(src, dst, sport, dport, proto, nbytes, pkts):
    return ip4(src) + ip4(dst) + struct.pack("!HHBII", sport, dport, proto, nbytes, pkts)


def flowset(set_id, body):
    pad = (-len(body)) % 4
    return struct.pack("!HH", set_id, 4 + len(body) + pad) + body + b"\0" * pad


def template_set(set_id, tid=256, fields=FIELDS):
    return flowset(set_id, struct.pack("!HH", tid, len(fields)) + b"".join(struct.pack("!HH", *f) for f in fields))


def v9_packet(*sets, source_id=7):
    return struct.pack("!HHIIII", 9, len(sets), 1000, 1_700_000_000, 1, source_id) + b"".join(sets)


def ipfix_packet(*sets, domain=7):
    body = b"".join(sets)
    return struct.pack("!HHIII", 10, 16 + len(body), 1_700_000_000, 1, domain) + body


def test_v5_records_and_sampling():
    pkt = v5_packet([("10.0.0.5", "8.8.8.8", 51000, 53, 17, 2, 150),
                     ("10.0.0.5", "1.1.1.1", 51001, 443, 6, 10, 9000)], sampling=0x4000 | 10)
    flows = decode(pkt, "10.0.0.1", TemplateCache())
    assert [(f["src"], f["dst"], f["dport"], f["proto"]) for f in flows] == [
        ("10.0.0.5", "8.8.8.8", 53, 17), ("10.0.0.5", "1.1.1.1", 443, 6)]
    assert flows[1]["bytes"] == 90000 and flows[1]["packets"] == 100  # 1-in-10 sampling scaled back up
    with pytest.raises(DecodeError):
        decode(pkt[:-10], "10.0.0.1", TemplateCache())


def test_v9_needs_its_template_first():
    cache, stats = TemplateCache(), DecodeStats()
    data = flowset(256, record("10.0.0.5", "203.0.113.9", 50000, 22, 6, 4000, 30))
    assert decode(v9_packet(data), "10.0.0.1", cache, stats) == [] and stats.no_template == 1
    flows = decode(v9_packet(template_set(0), data), "10.0.0.1", cache, stats)
    assert flows[0]["dst"] == "203.0.113.9" and flows[0]["bytes"] == 4000 and flows[0]["dport"] == 22
    assert decode(v9_packet(data), "10.0.0.1", cache, stats)[0]["packets"] == 30   # template remembered
    assert decode(v9_packet(data), "10.0.0.2", cache, stats) == []                  # per exporter
    assert decode(v9_packet(data, source_id=8), "10.0.0.1", cache, stats) == []     # per source id


def test_ipfix_with_variable_length_and_enterprise_fields():
    fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (85, 8), (86, 8)]
    tmpl = struct.pack("!HH", 300, len(fields) + 2) + b"".join(struct.pack("!HH", *f) for f in fields)
    tmpl += struct.pack("!HH", 82, 65535)                          # interfaceName, variable length
    tmpl += struct.pack("!HHI", 0x8000 | 12, 4, 12356)              # vendor field (Fortinet PEN)
    rec = (ip4("192.168.1.20") + ip4("198.51.100.7") + struct.pack("!HHBQQ", 40000, 443, 6, 123456, 99)
           + bytes([4]) + b"port" + b"\0\0\0\1")
    flows = decode(ipfix_packet(flowset(2, tmpl), flowset(300, rec)), "10.0.0.1", TemplateCache())
    assert len(flows) == 1
    assert flows[0]["src"] == "192.168.1.20" and flows[0]["bytes"] == 123456 and flows[0]["packets"] == 99


def test_ipfix_options_records_are_not_flows():
    opt = struct.pack("!HHH", 400, 2, 1) + struct.pack("!HHHH", 149, 4, 8, 4)  # scope obs domain + an IPv4 field
    data = flowset(400, struct.pack("!I", 7) + ip4("10.0.0.1"))
    assert decode(ipfix_packet(flowset(3, opt), data), "10.0.0.1", TemplateCache()) == []


def test_garbage_is_refused():
    for junk in (b"", b"\x00\x05", b"\x00\x07" + b"\0" * 30, b"\x00\x09\x00\x01" + b"\0" * 16 + b"\x01\x00\x00\x02"):
        with pytest.raises(DecodeError):
            decode(junk, "10.0.0.1", TemplateCache())


def flow(src, dst, sport, dport, proto=6, nbytes=100, packets=1):
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": proto, "bytes": nbytes,
            "packets": packets, "tcp_flags": 2}


def test_aggregation_sums_a_conversation_per_minute():
    agg = aggregate.Aggregator()
    flows = [flow("10.0.0.5", "1.1.1.1", 50000 + i, 443, nbytes=1000) for i in range(20)]
    flows.append(flow("1.1.1.1", "10.0.0.5", 443, 50001, nbytes=5000))   # the response
    assert agg.add("blue", "10.0.0.1", flows, T0) == []
    closed = agg.add("blue", "10.0.0.1", [flow("10.0.0.5", "1.1.1.1", 1, 443)], T0.replace(minute=1))
    docs = {(d["src_ip"], d["dst_ip"]): d for d in aggregate.documents(closed[0], {"10.0.0.1": "fw-01"})}
    out = docs[("10.0.0.5", "1.1.1.1")]
    assert out["bytes"] == 20000 and out["flows"] == 20 and out["port"] == 443 and out["direction"] == "outbound"
    assert out["exporter_name"] == "fw-01" and out["@timestamp"] == "2026-12-04T10:00:00+00:00"
    back = docs[("1.1.1.1", "10.0.0.5")]
    assert back["port"] == 443 and back["direction"] == "inbound" and back["proto"] == "tcp"


def test_window_is_bounded_and_closes_when_quiet():
    agg = aggregate.Aggregator(max_keys=3)
    agg.add("g", "e", [flow("10.0.0.5", f"1.1.1.{i}", 5000, 443) for i in range(5)], T0)
    assert len(agg.current.rows) == 3 and agg.current.dropped == 2
    assert agg.take_if_due(T0) is None
    assert agg.take_if_due(T0.replace(minute=1)) is not None and agg.current is None


@pytest.mark.parametrize("src,dst,want", [("10.0.0.1", "10.0.0.2", "internal"), ("10.0.0.1", "8.8.8.8", "outbound"),
                                          ("8.8.8.8", "192.168.1.1", "inbound"), ("8.8.8.8", "1.1.1.1", "external")])
def test_direction(src, dst, want):
    assert aggregate.direction(src, dst) == want


def test_service_port():
    assert aggregate.service_port(6, 51234, 22) == 22
    assert aggregate.service_port(17, 53, 40000) == 53
    assert aggregate.service_port(1, 0, 771) == 0


def test_expired_indices():
    names = ["netflow-2026.11.01", "netflow-2026.11.04", "netflow-2026.12.03", "netflow-x", "logs"]
    assert store.expired_indices(names, 30, T0) == ["netflow-2026.11.01"]
    assert store.expired_indices(names, 0, T0) == []
    assert store.index_for("2026-12-04T10:00:00+00:00") == "netflow-2026.12.04"


def _bucket(key, **aggs):
    return {"key": key, **aggs}


def test_exfil_findings():
    resp = {"aggregations": {"groups": {"buckets": [_bucket("blue", src={"buckets": [
        _bucket("10.0.0.5", bytes={"value": 3 * 1024 ** 3},
                dst={"buckets": [_bucket("203.0.113.9", bytes={"value": 3 * 1024 ** 3})]},
                ports={"buckets": [_bucket(443, bytes={"value": 3 * 1024 ** 3})]}),
        _bucket("10.0.0.6", bytes={"value": 5 * 1024 ** 2}, dst={"buckets": []}, ports={"buckets": []}),
    ]})]}}}
    found = detect.exfil_findings(resp, 1024 ** 3)
    assert [(f.group_id, f.src) for f in found] == [("blue", "10.0.0.5")]
    match = detect.rule_match(found[0])
    assert "3.0 GB" in match["title"] and match["mitre_tags"] == ["attack.t1048"]
    assert match["matched_fields"]["destination.ip"] == "203.0.113.9"


def test_scan_and_sweep_findings():
    resp = {"aggregations": {"groups": {"buckets": [_bucket("blue", src={"buckets": [
        _bucket("10.0.0.7", by_dst={"buckets": [_bucket("10.0.0.20", n={"value": 900})]},
                by_port={"buckets": [_bucket(445, n={"value": 3})]}),
        _bucket("10.0.0.8", by_dst={"buckets": [_bucket("10.0.0.21", n={"value": 2})]},
                by_port={"buckets": [_bucket(445, n={"value": 120})]}),
        _bucket("10.0.0.9", by_dst={"buckets": []}, by_port={"buckets": []}),
    ]})]}}}
    found = detect.scan_findings(resp, 100, 50)
    assert [(f.kind, f.src, f.target, f.value) for f in found] == [
        ("port_scan", "10.0.0.7", "10.0.0.20", 900), ("sweep", "10.0.0.8", "445", 120)]
    assert "445" in detect.rule_match(found[1])["title"]
    assert detect.scan_query()["query"]["bool"]["filter"][2] == {"terms": {"direction": ["internal", "outbound"]}}


def test_detection_raises_alerts(monkeypatch):
    settings = {"netflow_exfil_mb": "1", "netflow_scan_ports": "0", "netflow_sweep_hosts": "0"}

    async def get_setting(key, default=""):
        return settings.get(key, default)

    async def search(body):
        return {"aggregations": {"groups": {"buckets": [_bucket("blue", src={"buckets": [
            _bucket("10.0.0.5", bytes={"value": 2 * 1024 ** 2}, dst={"buckets": []}, ports={"buckets": []})]})]}}}

    raised = []

    async def create_alert(**kw):
        raised.append(kw)

    import worker.alert_manager as am
    monkeypatch.setattr(detect, "get_setting", get_setting)
    monkeypatch.setattr(store, "search", search)
    monkeypatch.setattr(am, "create_alert", create_alert)
    found = asyncio.run(detect.run_once())
    assert len(found) == 1 and raised[0]["group_id"] == "blue" and raised[0]["source_ip"] == "10.0.0.5"
    settings["netflow_detection_enabled"] = "false"
    assert asyncio.run(detect.run_once()) == []


def _table():
    return SourceTable([SourceEntry("id-1", "fw-01", "blue", "fortigate_traffic", ipaddress.ip_network("10.0.0.0/30"))])


def test_collector_accepts_only_registered_exporters():
    c = collector.Collector(_table())
    pkt = v5_packet([("10.0.0.5", "8.8.8.8", 51000, 53, 17, 2, 150)])
    assert c.submit("10.0.0.1", pkt, T0) == 1
    assert c.submit("::ffff:10.0.0.2", pkt, T0) == 1          # IPv4-mapped peer
    assert c.submit("172.16.0.9", pkt, T0) == 0
    assert c.unknown["172.16.0.9"]["count"] == 1
    assert c.submit("10.0.0.1", b"\x00\x05junk", T0) == 0     # malformed: dropped, not raised
    assert c.exporters["10.0.0.1"]["group_id"] == "blue" and c.exporters["10.0.0.1"]["flows"] == 1


class FakeRedis:
    def __init__(self):
        self.hashes = {}

    async def hmget(self, key, fields):
        return [self.hashes.get(key, {}).get(f) for f in fields]

    async def hset(self, key, mapping):
        self.hashes.setdefault(key, {}).update(mapping)

    async def expire(self, key, ttl):
        return True


def test_collector_flush_and_stats(monkeypatch):
    written = []

    async def write(docs):
        written.extend(docs)
        return 0

    monkeypatch.setattr(store, "write", write)
    c = collector.Collector(_table())
    c.submit("10.0.0.1", v5_packet([("10.0.0.5", "8.8.8.8", 51000, 53, 17, 2, 150)]), T0)
    assert asyncio.run(c.flush(T0)) == 0                       # the minute is still open
    assert asyncio.run(c.flush(T0.replace(minute=1))) == 1
    assert written[0]["exporter_name"] == "fw-01" and written[0]["group_id"] == "blue"
    r = FakeRedis()
    asyncio.run(c.publish_stats(r))
    c.submit("10.0.0.1", v5_packet([("10.0.0.5", "8.8.8.8", 51000, 53, 17, 2, 150)]), T0)
    asyncio.run(c.publish_stats(r))
    assert json.loads(r.hashes[collector.EXPORTERS_KEY]["10.0.0.1"])["packets"] == 2


def test_failed_write_keeps_the_window(monkeypatch):
    async def down(docs):
        raise ConnectionError("es down")

    monkeypatch.setattr(store, "write", down)
    c = collector.Collector(_table())
    c.submit("10.0.0.1", v5_packet([("10.0.0.5", "8.8.8.8", 51000, 53, 17, 2, 150)]), T0)
    with pytest.raises(ConnectionError):
        asyncio.run(c.flush(T0.replace(minute=1)))
    assert len(c.pending) == 1


# ── enrichment: country/AS, threat intel, internal networks ─────────────────

from worker.netflow import enrich, testgen  # noqa: E402


class FakeGeo(enrich.Geo):
    def __init__(self):
        super().__init__(load=False)
        self.city = object()   # marks it available; lookup is overridden

    def lookup(self, ip):
        return {"8.8.8.8": {"remote_country": "US", "remote_country_name": "United States",
                            "remote_asn": 15169, "remote_org": "GOOGLE"}}.get(ip, {})


def _doc(src, dst, group="blue", **kw):
    return {"group_id": group, "src_ip": src, "dst_ip": dst, "direction": aggregate.direction(src, dst),
            "proto": "tcp", "port": 443, "bytes": 1000, "flows": 2, **kw}


def test_ioc_index_longest_prefix_per_group():
    idx = enrich.IocIndex([("*", "185.220.101.7/32", "feed", "Tor exit node"),
                           ("blue", "45.155.205.0/24", "manual", "C2 range"),
                           ("red", "192.0.2.9/32", "manual", "red only"),
                           ("*", "2001:db8::/48", "manual", "v6 range")])
    assert idx.match("blue", "185.220.101.7").reason == "Tor exit node"
    assert idx.match("blue", "45.155.205.200").cidr == "45.155.205.0/24"
    assert idx.match("green", "45.155.205.200") is None            # another group's entry
    assert idx.match("blue", "192.0.2.9") is None
    assert idx.match("red", "2001:db8::5").source == "manual"
    assert idx.match("blue", "not-an-ip") is None
    assert enrich.IocIndex().match("blue", "185.220.101.7") is None


def test_enricher_adds_country_and_threat_intel():
    e = enrich.Enricher(FakeGeo(), enrich.IocIndex([("*", "185.220.101.7/32", "feed", "Tor exit node")]))
    out, inbound, internal = _doc("10.0.0.5", "8.8.8.8"), _doc("185.220.101.7", "10.0.0.5"), _doc("10.0.0.5", "10.0.0.6")
    hits = e.apply([out, inbound, internal])
    assert out["remote_ip"] == "8.8.8.8" and out["remote_country"] == "US" and out["remote_asn"] == 15169
    assert "ioc_ip" not in out
    assert inbound["remote_ip"] == "185.220.101.7" and inbound["ioc_reason"] == "Tor exit node"
    assert "remote_ip" not in internal
    assert [h.ip for _, h in hits] == ["185.220.101.7"]


def test_own_public_networks_count_as_internal():
    try:
        assert aggregate.direction("103.204.15.20", "8.8.8.8") == "external"
        assert aggregate.set_internal_networks(aggregate.parse_networks("103.204.15.0/24, 2001:db8::/32"))
        assert aggregate.direction("103.204.15.20", "8.8.8.8") == "outbound"
        assert not aggregate.set_internal_networks(aggregate.parse_networks("103.204.15.0/24 2001:db8::/32"))
        with pytest.raises(ValueError):
            aggregate.parse_networks("10.0.0.0/8, nonsense")
    finally:
        aggregate.set_internal_networks([])
    assert aggregate.direction("103.204.15.20", "8.8.8.8") == "external"


def test_ioc_matches_one_alert_per_pair():
    hit = enrich.IocHit("185.220.101.7", "185.220.101.7/32", "feed", "Tor exit node")
    docs = [_doc("10.0.0.5", "185.220.101.7"), _doc("185.220.101.7", "10.0.0.5", port=443),
            _doc("10.0.0.9", "185.220.101.7")]
    alerts = detect.ioc_matches([(d, hit) for d in docs])
    assert len(alerts) == 2
    first = next(a for a in alerts if a["source_ip"] == "10.0.0.5")
    assert first["match"]["title"] == "[NetFlow] Threat-intel match: 10.0.0.5 contacted 185.220.101.7 (Tor exit node)"
    assert first["match"]["matched_fields"]["network.bytes"] == 2000
    assert first["match"]["mitre_tags"] == ["attack.t1071"]
    inbound = detect.ioc_matches([(_doc("185.220.101.7", "10.0.0.5"), hit)])[0]
    assert "reached 10.0.0.5" in inbound["match"]["title"] and inbound["match"]["mitre_tags"] == []


def test_flush_raises_threat_intel_alerts(monkeypatch):
    async def write(docs):
        return 0

    raised = []

    async def create_alert(**kw):
        raised.append(kw)

    async def get_setting(key, default=""):
        return default

    import worker.alert_manager as am
    monkeypatch.setattr(store, "write", write)
    monkeypatch.setattr(am, "create_alert", create_alert)
    monkeypatch.setattr(detect, "get_setting", get_setting)
    c = collector.Collector(_table(), enricher=enrich.Enricher(
        FakeGeo(), enrich.IocIndex([("*", "185.220.101.7/32", "feed", "Tor exit node")])))
    c.submit("10.0.0.1", v5_packet([("10.0.0.5", "185.220.101.7", 51000, 443, 6, 4, 900),
                                    ("10.0.0.5", "8.8.8.8", 51001, 53, 17, 1, 80)]), T0)
    assert asyncio.run(c.flush(T0.replace(minute=1))) == 2
    assert len(raised) == 1 and raised[0]["source_ip"] == "10.0.0.5" and raised[0]["group_id"] == "blue"


def test_silent_exporters_once_per_silence():
    now = T0.replace(minute=30)
    entries = {"10.0.0.1": {"name": "fw-01", "last_seen": T0.isoformat()},
               "10.0.0.2": {"name": "fw-02", "last_seen": now.isoformat()},
               "10.0.0.3": {"name": "gone", "last_seen": T0.isoformat()}}
    registered = lambda ip: ip != "10.0.0.3"  # noqa: E731
    due, clear = detect.silent_exporters(entries, {}, now, 15, registered)
    assert [(ip, mins) for ip, _, mins in due] == [("10.0.0.1", 30)] and clear == []
    due, clear = detect.silent_exporters(entries, {"10.0.0.1": T0.isoformat()}, now, 15, registered)
    assert due == [] and clear == []                                     # already reported
    entries["10.0.0.1"]["last_seen"] = now.isoformat()
    due, clear = detect.silent_exporters(entries, {"10.0.0.1": T0.isoformat()}, now, 15, registered)
    assert due == [] and clear == ["10.0.0.1"]                           # it came back
    assert detect.silent_exporters(entries, {"10.0.0.1": "x"}, now, 0, registered) == ([], ["10.0.0.1"])


def test_testgen_packets_decode():
    import random
    records = testgen.make_records(random.Random(1), "10.20.30.0/24", 5, "185.220.101.7")
    pkt = testgen.v5_packet(records[:testgen.MAX_RECORDS], 0, 90_000)
    flows = decode(pkt, "127.0.0.1", TemplateCache(), DecodeStats())
    assert len(flows) == len(records) == 12
    assert {f["dst"] for f in flows} >= {"185.220.101.7"}


def test_silence_whitelist_hides_a_listed_address():
    from worker.ioc_whitelist import Entry
    listed = [("*", "185.220.101.0/24", "feed", "Tor exit node")]
    trusted = [("blue", Entry("1", "ip", "185.220.101.7", "silence", "our scanner"))]
    idx = enrich.IocIndex(listed, trusted)
    assert idx.match("blue", "185.220.101.7") is None           # whitelisted for blue
    assert idx.match("red", "185.220.101.7") is not None        # not for another group
    assert idx.match("blue", "185.220.101.8") is not None       # the rest of the listed network
    every = enrich.IocIndex(listed, [("*", Entry("2", "cidr", "185.220.101.0/24", "silence", ""))])
    assert every.match("red", "185.220.101.9") is None
    e = enrich.Enricher(FakeGeo(), idx)
    doc = {"src_ip": "10.0.0.5", "dst_ip": "185.220.101.7", "direction": "outbound", "group_id": "blue"}
    assert e.apply([doc]) == [] and "ioc_ip" not in doc


@pytest.mark.parametrize("dst", ["ff02::16", "224.0.0.251", "239.255.255.250", "255.255.255.255"])
def test_multicast_and_broadcast_stay_local(dst):
    src = "fe80::1" if ":" in dst else "192.168.1.5"
    assert aggregate.direction(src, dst) == "internal"


# template: src dst sport dport proto bytes pkts, input/output ifIndex (10, 14), post-NAT src/dst (225, 226)
NAT_FIELDS = FIELDS + [(10, 2), (14, 2), (225, 4), (226, 4)]


def nat_record(src, dst, in_if, out_if, nat_src="0.0.0.0", nat_dst="0.0.0.0", nbytes=1000):
    return record(src, dst, 50000, 443, 6, nbytes, 10) + struct.pack("!HH", in_if, out_if) + ip4(nat_src) + ip4(nat_dst)


def test_v9_interfaces_and_post_nat_addresses():
    cache, stats = TemplateCache(), DecodeStats()
    data = flowset(256, nat_record("192.168.1.20", "1.1.1.1", 5, 3, nat_src="103.204.15.99")
                   + nat_record("1.1.1.1", "103.204.15.10", 3, 5, nat_dst="192.168.1.30")
                   + nat_record("192.168.1.20", "192.168.2.9", 5, 6, nat_src="192.168.1.20"))
    flows = decode(v9_packet(template_set(0, fields=NAT_FIELDS), data), "10.0.0.1", cache, stats)
    assert [(f["in_if"], f["out_if"], f["nat_src"], f["nat_dst"]) for f in flows] == [
        (5, 3, "103.204.15.99", None), (3, 5, None, "192.168.1.30"),
        (5, 6, None, None)]                       # unchanged by NAT: not repeated
    assert stats.new_templates == [("10.0.0.1", 9, 256, False, [f for f, _ in NAT_FIELDS])]
    stats.new_templates.clear()
    decode(v9_packet(template_set(0, fields=NAT_FIELDS)), "10.0.0.1", cache, stats)
    assert stats.new_templates == []              # the same template again is not news

    agg = aggregate.Aggregator()
    agg.add("blue", "10.0.0.1", flows, T0)
    docs = aggregate.documents(agg.take_if_due(T0.replace(minute=1)), {}, {"10.0.0.1": {5: "internal", 3: "wan1"}})
    out = next(d for d in docs if d["dst_ip"] == "1.1.1.1")
    assert (out["in_iface"], out["out_iface"], out["in_if"], out["nat_src_ip"]) == ("internal", "wan1", 5, "103.204.15.99")
    assert "nat_dst_ip" not in out
    lan = next(d for d in docs if d["dst_ip"] == "192.168.2.9")
    assert lan["out_iface"] == "if6" and "nat_src_ip" not in lan   # no name sent for ifIndex 6


def test_same_conversation_on_two_interfaces_stays_apart():
    agg = aggregate.Aggregator()
    f = dict(flow("192.168.1.20", "1.1.1.1", 50000, 443), in_if=5, out_if=3)
    agg.add("g", "e", [f, dict(f, in_if=7, out_if=3), dict(f)], T0)
    assert len(agg.current.rows) == 2 and sum(r[2] for r in agg.current.rows.values()) == 3


def test_v9_options_records_name_interfaces():
    # options template 257: scope Interface (v9 scope type 2, 4 bytes), then IF_NAME (82, 16) and an unrelated field
    tmpl = struct.pack("!HHH", 257, 4, 8) + struct.pack("!HHHHHH", 2, 4, 82, 16, 34, 4)
    rec = struct.pack("!I", 3) + b"wan1".ljust(16, b"\0") + struct.pack("!I", 1)
    rec += struct.pack("!I", 5) + b"internal".ljust(16, b"\0") + struct.pack("!I", 1)
    cache = TemplateCache()
    assert decode(v9_packet(flowset(1, tmpl), flowset(257, rec)), "10.0.0.1", cache) == []
    assert cache.interfaces == {"10.0.0.1": {3: "wan1", 5: "internal"}}


def test_ipfix_options_records_name_interfaces():
    # scope ingressInterface (10), then interfaceName (82, variable length) and interfaceDescription (83)
    opt = struct.pack("!HHH", 400, 3, 1) + struct.pack("!HHHHHH", 10, 4, 82, 65535, 83, 65535)
    rec = struct.pack("!I", 12) + bytes([4]) + b"port" + bytes([3]) + b"LAN"
    rec += struct.pack("!I", 13) + bytes([0]) + bytes([5]) + b"DMZ-1"   # no name: the description stands in
    cache = TemplateCache()
    assert decode(ipfix_packet(flowset(3, opt), flowset(400, rec)), "10.0.0.1", cache) == []
    assert cache.interfaces["10.0.0.1"] == {12: "port", 13: "DMZ-1"}


def test_collector_names_interfaces_in_documents():
    c = collector.Collector(_table(), enricher=enrich.Enricher(FakeGeo()))
    tmpl = struct.pack("!HHH", 257, 4, 4) + struct.pack("!HHHH", 2, 4, 82, 16)
    names = flowset(1, tmpl) + flowset(257, struct.pack("!I", 3) + b"wan1".ljust(16, b"\0"))
    flows = flowset(256, nat_record("192.168.1.20", "1.1.1.1", 5, 3))
    assert c.submit("10.0.0.1", v9_packet(template_set(0, fields=NAT_FIELDS), names, flows), T0) == 1
    docs = aggregate.documents(c.agg.take_if_due(T0.replace(minute=1)), c.names, c.cache.interfaces)
    assert docs[0]["out_iface"] == "wan1" and docs[0]["in_iface"] == "if5"


def test_beacon_score_regular_and_irregular():
    every5 = list(range(0, 120, 5))                               # 24 contacts, one every 5 minutes
    found = detect.beacon_score(every5, [300.0] * len(every5), 12)
    assert found["interval"] == 5 and found["score"] == 1.0 and found["span"] == 115 and found["bytes_cv"] == 0
    jitter = [0, 5, 9, 15, 20, 26, 30, 35, 41, 45, 50, 55, 61, 65, 70]   # +-1 minute of jitter still counts
    assert detect.beacon_score(jitter, [1.0] * len(jitter), 12)["score"] == 1.0
    assert detect.beacon_score(list(range(0, 90)), [1.0] * 90, 12) is None            # open all the time
    assert detect.beacon_score(every5[:8], [1.0] * 8, 12) is None                     # too few contacts
    assert detect.beacon_score(list(range(0, 50, 4)), [1.0] * 13, 12) is None         # spans under an hour
    browsing = [0, 3, 4, 20, 22, 41, 47, 48, 70, 90, 91, 130, 135]
    assert detect.beacon_score(browsing, [1.0] * len(browsing), 12) is None


def test_beacon_ignore_list():
    assert detect.parse_ignore("AS40934, 13335 173.243.128.0/20 nonsense") == (["173.243.128.0/20"], [40934, 13335])
    q = detect.beacon_pairs_query(12, (["173.243.128.0/20"], [40934]))
    assert q["query"]["bool"]["must_not"] == [{"terms": {"dst_ip": ["173.243.128.0/20"]}}, {"terms": {"remote_asn": [40934]}}]
    assert "must_not" not in detect.beacon_pairs_query(12)["query"]["bool"]


def test_beacon_round_alerts_once_per_pair(monkeypatch):
    minute = 60_000
    pairs = {"buckets": [
        {"key": ["blue", "10.0.0.5", "45.9.1.1", 443], "doc_count": 30},
        {"key": ["blue", "10.0.0.6", "45.9.1.1", 443], "doc_count": 30},
        {"key": ["blue", "10.0.0.5", "8.8.8.8", 53], "doc_count": 30}]}
    popular = {"buckets": [{"key": "8.8.8.8", "hosts": {"value": 40}}, {"key": "45.9.1.1", "hosts": {"value": 2}}]}
    beacon = [{"key": t * minute, "bytes": {"value": 420.0}} for t in range(1000, 1150, 5)]
    noisy = [{"key": t * minute, "bytes": {"value": 420.0}} for t in (1000, 1001, 1013, 1040, 1041, 1077, 1099, 1100,
                                                                     1130, 1131, 1140, 1149)]
    calls = []

    async def search(body):
        calls.append(body)
        if "pairs" in body["aggs"] and "multi_terms" in body["aggs"]["pairs"]:
            return {"aggregations": {"pairs": pairs, "popular": popular}}
        filters = body["aggs"]["pairs"]["filters"]["filters"]
        assert len(filters) == 2                                  # 8.8.8.8 reached by 40 hosts: skipped
        return {"aggregations": {"pairs": {"buckets": {
            "0": {"minutes": {"buckets": beacon}, "country": {"buckets": [{"key": "NL"}]},
                  "org": {"buckets": [{"key": "Bad Hosting"}]}, "asn": {"buckets": []}},
            "1": {"minutes": {"buckets": noisy}, "country": {"buckets": []}, "org": {"buckets": []},
                  "asn": {"buckets": []}}}}}}

    monkeypatch.setattr(store, "search", search)
    monkeypatch.setattr(detect, "_beacon_alerted", {})
    found = asyncio.run(detect.beacon_round(12, now=1000.0))
    assert [(f.src, f.target, f.detail["port"], f.detail["interval"]) for f in found] == [("10.0.0.5", "45.9.1.1", 443, 5)]
    match = detect.rule_match(found[0])
    assert match["title"] == "[NetFlow] Beaconing: 10.0.0.5 contacted 45.9.1.1 on port 443 at a regular interval"
    assert match["matched_fields"]["remote_country"] == "NL" and "attack.t1071" in match["mitre_tags"]
    assert asyncio.run(detect.beacon_round(12, now=2000.0)) == []                    # already reported today
    assert len(asyncio.run(detect.beacon_round(12, now=1000.0 + 25 * 3600))) == 1    # a day later, again


def test_detect_does_not_reregister_collector_metrics():
    # compose runs `python -m worker.netflow.collector`, so the collector module already defines the
    # Prometheus metrics under __main__; importing detect used to import the collector a second time
    # and fail with "Duplicated timeseries" on every silent-exporter check. Reproduce that order:
    # execute the collector source under another name first, then import detect.
    import subprocess
    worker_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../worker"))
    code = ("import runpy, sys\n"
            "runpy.run_path('worker/netflow/collector.py', run_name='collector_as_main')\n"
            "from worker.netflow import detect\n"
            "assert detect.EXPORTERS_KEY == 'siem:netflow:exporters'\n"
            "print('ok')\n")
    out = subprocess.run([sys.executable, "-c", code], cwd=worker_dir, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-2000:]
    assert "Duplicated timeseries" not in out.stderr
