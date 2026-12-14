# worker/worker/netflow/collector.py
"""NetFlow v5/v9 and IPFIX collector.

Routers, switches and firewalls export flow records over UDP (NetFlow on
NETFLOW_PORT, IPFIX on IPFIX_PORT; either port takes any version). Only
exporters inside a CIDR registered (and enabled) under Syslog devices are
accepted: the registration picks the group, whatever its log type, so one
entry covers both a device's syslog and its flows. Other exporters are
dropped and listed in Redis (UNKNOWN_KEY) for the Network flows page.

Flows are summed per minute (aggregate.py), written straight to the
netflow-* indices (store.py) and checked by detect.py; they do not pass
through the log pipeline, so flow volume does not use worker capacity.

Run: python -m worker.netflow.collector
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone

import structlog
from prometheus_client import Counter, Gauge, start_http_server

from worker import config
from worker.netflow import aggregate, detect, enrich, store
from worker.singleton import run_singleton
from worker.netflow.decode import DecodeError, DecodeStats, TemplateCache, decode
from worker.syslog_parse import SourceTable, normalize_ip

log = structlog.get_logger()

EXPORTERS_KEY = detect.EXPORTERS_KEY  # defined in detect: importing this module from there would register metrics twice
UNKNOWN_KEY = "siem:netflow:unknown"
STATS_TTL = 7 * 86400
UNKNOWN_MAX = 500
RELOAD_INTERVAL = 15
IOC_RELOAD_EVERY = 4          # housekeeping rounds (one minute) between blocklist reloads
FLUSH_CHECK = 5
MAX_PENDING_WINDOWS = 30      # windows kept for retry while Elasticsearch is down

packets_total = Counter("siem_netflow_packets_total", "Export packets received", ["version"])
flows_total = Counter("siem_netflow_flows_total", "Flow records decoded")
dropped_total = Counter("siem_netflow_dropped_total", "Export packets or flows dropped", ["reason"])
docs_total = Counter("siem_netflow_docs_total", "Flow summaries written to Elasticsearch")
ioc_hits_total = Counter("siem_netflow_ioc_hits_total", "Flow summaries touching a blocklisted address")
iocs_gauge = Gauge("siem_netflow_iocs", "IP IoC blocklist entries matched against flows")
templates_gauge = Gauge("siem_netflow_templates", "v9/IPFIX templates held")


class Collector:
    def __init__(self, table: SourceTable | None = None, window_seconds: int = 60,
                 enricher: enrich.Enricher | None = None):
        self.table = table or SourceTable()
        self.enricher = enricher if enricher is not None else enrich.Enricher()
        self.cache = TemplateCache()
        self.stats = DecodeStats()
        self.agg = aggregate.Aggregator(window_seconds)
        self.pending: list[aggregate.Window] = []
        self.names: dict[str, str] = {}
        self.exporters: dict[str, dict] = {}
        self.unknown: dict[str, dict] = {}

    def submit(self, peer_ip: str, data: bytes, now: datetime | None = None) -> int:
        """One export packet; never raises. Returns the number of flows kept."""
        now = now or datetime.now(timezone.utc)
        try:
            ip = normalize_ip(peer_ip)
        except ValueError:
            dropped_total.labels(reason="bad_peer").inc()
            return 0
        version = int.from_bytes(data[:2], "big") if len(data) >= 2 else 0
        packets_total.labels(version=str(version) if version in (5, 9, 10) else "other").inc()
        source = self.table.lookup(ip)
        if source is None:
            dropped_total.labels(reason="unknown_exporter").inc()
            entry = self.unknown.get(ip)
            if entry is None:
                if len(self.unknown) >= UNKNOWN_MAX:
                    return 0
                entry = self.unknown[ip] = {"count": 0, "version": version}
            entry["count"] += 1
            entry["last_seen"] = now.isoformat()
            return 0
        no_template = self.stats.no_template
        try:
            flows = decode(data, ip, self.cache, self.stats)
        except DecodeError as exc:
            dropped_total.labels(reason="malformed").inc()
            log.debug("netflow_malformed", exporter=ip, error=str(exc))
            return 0
        if self.stats.no_template > no_template:
            dropped_total.labels(reason="no_template").inc(self.stats.no_template - no_template)
        for exporter, ver, tid, options, ids in self.stats.new_templates:
            # which fields a device sends (NAT, interfaces, ...): logged once per new or changed template
            log.info("netflow_template", exporter=exporter, name=source.name, version=ver, template=tid,
                     options=options, fields=ids)
        self.stats.new_templates.clear()
        flows_total.inc(len(flows))
        self.names[ip] = source.name
        stat = self.exporters.get(ip)
        if stat is None:
            stat = self.exporters[ip] = {"name": source.name, "group_id": source.group_id,
                                         "packets": 0, "flows": 0, "bytes": 0}
        stat.update(name=source.name, group_id=source.group_id, version=version, last_seen=now.isoformat())
        stat["packets"] += 1
        stat["flows"] += len(flows)
        stat["bytes"] += sum(f["bytes"] for f in flows)
        before = self.agg.current.dropped if self.agg.current else 0
        self.pending.extend(self.agg.add(source.group_id, ip, flows, now))
        after = self.agg.current.dropped if self.agg.current else 0
        if after > before:
            dropped_total.labels(reason="window_full").inc(after - before)
        return len(flows)

    async def flush(self, now: datetime | None = None) -> int:
        """Write closed windows; on an Elasticsearch error they stay queued."""
        due = self.agg.take_if_due(now)
        if due is not None:
            self.pending.append(due)
        if len(self.pending) > MAX_PENDING_WINDOWS:
            lost = self.pending[:-MAX_PENDING_WINDOWS]
            self.pending = self.pending[-MAX_PENDING_WINDOWS:]
            dropped_total.labels(reason="es_backlog").inc(sum(len(w.rows) for w in lost))
        written = 0
        while self.pending:
            docs = aggregate.documents(self.pending[0], self.names, self.cache.interfaces)
            hits = self.enricher.apply(docs)
            refused = await store.write(docs)
            if refused:
                dropped_total.labels(reason="es_refused").inc(refused)
            docs_total.inc(len(docs) - refused)
            written += len(docs) - refused
            self.pending.pop(0)
            if hits:
                ioc_hits_total.inc(len(hits))
                try:
                    await detect.raise_ioc_alerts(hits)
                except Exception as exc:  # noqa: BLE001 — the minute is written; only its alert is lost
                    log.warning("netflow_ioc_alerts_failed", error=str(exc))
        return written

    async def publish_stats(self, redis) -> None:
        templates_gauge.set(len(self.cache))
        if self.exporters:
            pending, self.exporters = self.exporters, {}
            existing = await redis.hmget(EXPORTERS_KEY, list(pending)) or [None] * len(pending)
            mapping = {}
            for (ip, entry), old in zip(pending.items(), existing):
                try:
                    prev = json.loads(old) if old else {}
                except ValueError:
                    prev = {}
                for k in ("packets", "flows", "bytes"):
                    entry[k] += int(prev.get(k, 0) or 0)
                mapping[ip] = json.dumps(entry)
            await redis.hset(EXPORTERS_KEY, mapping=mapping)
            await redis.expire(EXPORTERS_KEY, STATS_TTL)
        if self.unknown:
            pending, self.unknown = self.unknown, {}
            existing = await redis.hmget(UNKNOWN_KEY, list(pending)) or [None] * len(pending)
            mapping = {}
            for (ip, entry), old in zip(pending.items(), existing):
                try:
                    entry["count"] += int(json.loads(old).get("count", 0)) if old else 0
                except (ValueError, TypeError, AttributeError):
                    pass
                mapping[ip] = json.dumps(entry)
            await redis.hset(UNKNOWN_KEY, mapping=mapping)
            await redis.expire(UNKNOWN_KEY, STATS_TTL)


class UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, collector: Collector):
        self.collector = collector

    def datagram_received(self, data: bytes, addr) -> None:
        self.collector.submit(addr[0], data)


async def flush_loop(collector: Collector) -> None:
    delay = FLUSH_CHECK
    while True:
        await asyncio.sleep(delay)
        try:
            await collector.flush()
            delay = FLUSH_CHECK
        except Exception as exc:  # noqa: BLE001 — Elasticsearch down: keep the windows, back off
            log.warning("netflow_write_failed", error=str(exc), pending=len(collector.pending))
            delay = min(delay * 2, 60)


async def load_internal_networks() -> None:
    from worker.settings_cache import get_setting
    try:
        nets = aggregate.parse_networks(await get_setting("netflow_internal_networks", ""))
    except ValueError as exc:  # the API validates; a bad value written by hand keeps the last good list
        log.warning("netflow_internal_networks_invalid", error=str(exc))
        return
    if aggregate.set_internal_networks(nets):
        log.info("netflow_internal_networks", networks=[str(n) for n in nets])


async def housekeeping_loop(collector: Collector, session_factory, redis) -> None:
    from worker.syslog_receiver import load_table
    rounds = 0
    while True:
        try:
            collector.table = await load_table(session_factory)
        except Exception as exc:  # noqa: BLE001 — keep the last good table
            log.warning("netflow_source_reload_failed", error=str(exc))
        if rounds % IOC_RELOAD_EVERY == 0:
            try:
                collector.enricher.iocs = await enrich.load_iocs(session_factory)
                iocs_gauge.set(collector.enricher.iocs.size)
            except Exception as exc:  # noqa: BLE001 — keep the last good blocklist
                log.warning("netflow_ioc_reload_failed", error=str(exc))
            await load_internal_networks()
        try:
            await collector.publish_stats(redis)
        except Exception as exc:  # noqa: BLE001
            log.warning("netflow_stats_failed", error=str(exc))
        rounds += 1
        await asyncio.sleep(RELOAD_INTERVAL)


async def silent_loop(collector: Collector, redis) -> None:
    """Alert on exporters that went quiet. Cluster-wide (one alert per exporter),
    so main runs it under a lease like detection and retention."""
    while True:
        try:
            await detect.check_silent(redis, lambda ip: collector.table.lookup(ip) is not None)
        except Exception as exc:  # noqa: BLE001
            log.warning("netflow_silent_check_failed", error=str(exc))
        await asyncio.sleep(RELOAD_INTERVAL)


async def main() -> None:
    from worker.database import AsyncSessionLocal
    from worker.redis_client import get_redis

    collector = Collector()
    start_http_server(config.NETFLOW_METRICS_PORT)
    try:
        await store.ensure_template()
    except Exception as exc:  # noqa: BLE001 — Elasticsearch still starting; indices fall back to dynamic mapping
        log.warning("netflow_template_initial_failed", error=str(exc))
    loop = asyncio.get_running_loop()
    transports = []
    for port in sorted({config.NETFLOW_PORT, config.IPFIX_PORT}):
        transport, _ = await loop.create_datagram_endpoint(lambda: UDPProtocol(collector),
                                                           local_addr=(config.NETFLOW_BIND, port))
        transports.append(transport)
    log.info("netflow_collector_listening", bind=config.NETFLOW_BIND,
             ports=sorted({config.NETFLOW_PORT, config.IPFIX_PORT}), geoip=collector.enricher.geo.available)
    try:
        redis = await get_redis()
        # flushing and table reloads serve this collector; detection, retention and the
        # silent-exporter check act on the whole cluster's data, so one collector runs them
        await asyncio.gather(flush_loop(collector),
                             housekeeping_loop(collector, AsyncSessionLocal, redis),
                             run_singleton("netflow_detect", detect.detect_loop),
                             run_singleton("netflow_retention", retention_loop),
                             run_singleton("netflow_silent", lambda: silent_loop(collector, redis)))
    finally:
        for t in transports:
            t.close()


async def retention_loop() -> None:
    from worker.settings_cache import get_setting
    while True:
        try:
            days = int(await get_setting("retention_netflow_days", "30"))
            await store.purge(days)
        except (TypeError, ValueError):
            log.warning("retention_setting_invalid", setting="retention_netflow_days")
        except Exception as exc:  # noqa: BLE001
            log.warning("netflow_retention_failed", error=str(exc))
        await asyncio.sleep(6 * 3600)


if __name__ == "__main__":
    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(config.LOG_LEVEL.upper())),
        processors=[structlog.processors.TimeStamper(fmt="iso"), structlog.processors.JSONRenderer()],
    )
    asyncio.run(main())
