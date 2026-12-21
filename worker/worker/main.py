# worker/worker/main.py
import asyncio
import json
import time
import logging
import structlog
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from prometheus_client import CONTENT_TYPE_LATEST, Gauge, generate_latest

from worker.config import LOG_LEVEL
from worker import es_client, es_snapshots, pipeline_health
from worker.database import AsyncSessionLocal, engine
from worker.decoder_engine import DecoderEngine
from worker.redis_client import get_redis
from worker.control import control_loop
from worker.instance import health_host, health_port
from worker.loop_modes import MODES
from worker.singleton import run_singleton
from worker.seeder import seed_if_empty
from worker.sigma_engine import SigmaEngine
from worker.consumer import consume_loop, load_engines, reload_loop, dlq_retry_loop
from worker.adaptive import adaptive_loop
from worker.webhook_sender import webhook_retry_loop
from worker.ai_consumer import ai_analysis_loop, ai_backfill_loop
from worker.ai_retry import ai_retry_loop
from worker.ueba.loops import ueba_score_loop, ueba_snapshot_loop, ueba_train_loop
from worker.hunter import hunt_loop
from worker.agent_monitor import agent_monitor_loop
from worker.maintenance import maintenance_loop
from worker.es_disk_guard import es_disk_guard_loop
from worker.es_index_tuning import es_index_tuning_loop
from worker.audit_checkpoint import audit_checkpoint_loop
from worker.retro_hunt import retro_hunt_loop
from worker.report_sender import report_loop
from worker.hunt_scheduler import hunt_scheduler_loop
from worker.rag_indexer import rag_index_loop, sop_index_loop
from worker.stream_maintenance import stream_maintenance_loop
from worker.evidence_inbox import evidence_dispatch_loop, evidence_retention_loop
from worker.knowledge import knowledge_loop
from worker.loldrivers_feed import loldrivers_feed_loop
from worker.malware_feed import malware_feed_loop
from worker.tor_feed import tor_feed_loop
from worker.vuln_intel import vuln_intel_loop
from worker.vuln_scan import vuln_scan_loop
from worker.webblock_feeds import webblock_feeds_loop
from worker.soar.engine import soar_loop
from worker.cip_sync import cip_sync_loop
from worker.ti_lookup import ti_lookup_loop
from worker.es_client import ensure_index as ensure_es_index
from worker.alert_iocs import ensure_index as ensure_alert_iocs_index, backfill_once as alert_iocs_backfill

structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(
        logging.getLevelName(LOG_LEVEL.upper())
    ),
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ],
)
log = structlog.get_logger()

_start_time = time.time()
active_agents_gauge = Gauge("siem_active_agents", "Active agents count")

# Shared health state updated by the async health probe loop.
_health_state: dict = {"postgres": "ok", "redis": "ok", "elasticsearch": "ok"}


class HealthHandler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        if self.path == "/health":
            state = dict(_health_state)
            payload = {
                "status": pipeline_health.overall_status(state),
                **state,
                "uptime_seconds": int(time.time() - _start_time),
            }
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/metrics":
            body = generate_latest()
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE_LATEST)
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


async def _supervise(name: str, factory):
    """Run a loop forever, restarting it if it ever raises out of its body. A loop
    whose mode is 'once' (worker.loop_modes) runs only while this process holds
    its cluster lease."""
    once = MODES[name] == "once"
    backoff = 1
    while True:
        try:
            if once:
                await run_singleton(name, factory)
            else:
                await factory()
            log.warning("loop_returned", loop=name)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.error("loop_crashed", loop=name, error=str(exc), restart_in=backoff)
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 60)


async def health_probe_loop():
    """Periodically check postgres, redis and the log pipeline (Elasticsearch,
    stream backlog, DLQ) and update the gauges /health and /metrics report."""
    import sqlalchemy
    while True:
        try:
            redis = await get_redis()
            pg_status = "ok"
            rd_status = "ok"
            try:
                async with engine.connect() as conn:
                    await conn.execute(sqlalchemy.text("SELECT 1"))
            except Exception:
                pg_status = "error"
            try:
                await redis.ping()
            except Exception:
                rd_status = "error"
            pipeline = await pipeline_health.collect(redis, es_client.ping)
            _health_state.update(postgres=pg_status, redis=rd_status, **pipeline)

            # Update active agents gauge from DB
            try:
                async with AsyncSessionLocal() as db:
                    from sqlalchemy import select, func
                    from worker.models import Agent
                    result = await db.execute(select(func.count()).where(Agent.status == "online"))
                    active_agents_gauge.set(result.scalar() or 0)
            except Exception:
                pass
        except Exception as exc:
            log.error("health_probe_error", error=str(exc))

        await asyncio.sleep(30)


def start_health_server():
    port = health_port()
    server = HTTPServer((health_host(), port), HealthHandler)
    Thread(target=server.serve_forever, daemon=True).start()
    log.info("health_server_started", port=port)

async def main():
    log.info("worker_starting")
    start_health_server()

    await seed_if_empty()
    await ensure_es_index()
    await ensure_alert_iocs_index()
    try:  # best-effort: snapshots are off until path.repo/BACKUP_DIR are set up
        await es_snapshots.ensure(es_client._get_client())
    except Exception as exc:  # noqa: BLE001
        log.warning("es_snapshot_setup_failed", error=str(exc))

    async with AsyncSessionLocal() as db:
        dec_engine, sig_engine = await load_engines(db)

    state = {"dec_engine": dec_engine, "sig_engine": sig_engine}
    log.info("engines_loaded", decoders=len(dec_engine._decoders), rules=len(sig_engine._rules))

    async def _consume():
        while True:
            await consume_loop(state)

    redis = await get_redis()

    await asyncio.gather(
        _supervise("control", lambda: control_loop(redis)),
        _supervise("consume", _consume),
        _supervise("adaptive", lambda: adaptive_loop(state)),
        _supervise("reload", lambda: reload_loop(state)),
        _supervise("dlq_retry", lambda: dlq_retry_loop(state)),
        _supervise("stream_maintenance", stream_maintenance_loop),
        _supervise("evidence_dispatch", evidence_dispatch_loop),
        _supervise("evidence_retention", evidence_retention_loop),
        _supervise("webhook_retry", webhook_retry_loop),
        _supervise("soar", soar_loop),
        _supervise("ai_analysis", ai_analysis_loop),
        _supervise("ai_backfill", ai_backfill_loop),
        _supervise("ai_retry", ai_retry_loop),
        _supervise("ueba_score", ueba_score_loop),
        _supervise("ueba_snapshot", ueba_snapshot_loop),
        _supervise("ueba_train", ueba_train_loop),
        _supervise("hunt", hunt_loop),
        _supervise("agent_monitor", agent_monitor_loop),
        _supervise("maintenance", maintenance_loop),
        _supervise("es_disk_guard", es_disk_guard_loop),
        _supervise("es_index_tuning", es_index_tuning_loop),
        _supervise("audit_checkpoint", audit_checkpoint_loop),
        _supervise("retro_hunt", retro_hunt_loop),
        _supervise("report", lambda: report_loop(redis)),
        _supervise("hunt_scheduler", hunt_scheduler_loop),
        _supervise("rag_index", rag_index_loop),
        _supervise("sop_index", sop_index_loop),
        _supervise("knowledge", knowledge_loop),
        _supervise("malware_feed", malware_feed_loop),
        _supervise("loldrivers_feed", loldrivers_feed_loop),
        _supervise("tor_feed", tor_feed_loop),
        _supervise("vuln_intel", vuln_intel_loop),
        _supervise("vuln_scan", vuln_scan_loop),
        _supervise("webblock_feeds", webblock_feeds_loop),
        _supervise("ti_lookup", ti_lookup_loop),
        _supervise("cip_sync", cip_sync_loop),
        _supervise("health_probe", health_probe_loop),
        alert_iocs_backfill(),
        return_exceptions=True,
    )

if __name__ == "__main__":
    asyncio.run(main())
