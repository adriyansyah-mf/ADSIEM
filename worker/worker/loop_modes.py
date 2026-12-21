"""How each loop worker.main supervises may run when there are several worker
processes (replicas, hosts). main._supervise reads this; a loop missing here
fails tests/worker/test_loop_modes.py.

- replica: must run in every process (it serves that process).
- shared:  safe in every process: work is claimed atomically, or the effect is idempotent.
- once:    runs in one process in the whole cluster, under a lease (worker.singleton).
"""
from typing import Literal

Mode = Literal["replica", "shared", "once"]

MODES: dict[str, Mode] = {
    "control": "replica",            # this process's heartbeat and restart request
    "consume": "replica",            # the Redis consumer group splits the entries
    "adaptive": "replica",           # tunes this process's concurrency
    "reload": "replica",             # reloads this process's engines
    "health_probe": "replica",       # this process's /health gauges
    "ai_analysis": "shared",         # BLPOP hands each item to one process
    "ai_retry": "shared",            # ZREM guard: only the process that removes an entry requeues it
    "ti_lookup": "shared",           # BLPOP
    "evidence_dispatch": "shared",   # FOR UPDATE SKIP LOCKED
    "soar": "shared",                # _claim and _expire_and_reap use SKIP LOCKED
    "stream_maintenance": "shared",  # XAUTOCLAIM is atomic; trimming is idempotent
    "ueba_score": "shared",          # the dirty hash is read and deleted in one MULTI
    "agent_monitor": "shared",       # claims with SKIP LOCKED, per-event NX keys
    "es_index_tuning": "shared",     # sets index settings to a target
    "audit_checkpoint": "shared",    # op_type=create on _doc/{seq}: a second write is refused
    "evidence_retention": "once",    # pressure release counts down from one 'used' figure per process
    "dlq_retry": "once",             # XRANGE then XADD+XDEL: two processes re-inject the same lines
    "webhook_retry": "once",         # pending deliveries are read without a claim: sent twice
    "report": "once",                # 'last sent' is read then written in Redis: digest mailed twice
    "ai_backfill": "once",           # both would pick the same 'new' alerts for the LLM
    "hunt": "once",                  # no claim; startup recovery resets other processes' running hunts
    "retro_hunt": "once",            # same as hunt
    "hunt_scheduler": "once",        # both would create a hunt for the same due schedule
    "rag_index": "once",             # the periodic batch would embed the same cases twice
    "sop_index": "once",             # both would index the same pending SOP documents
    "ueba_snapshot": "once",         # hourly snapshot rows written twice
    "ueba_train": "once",            # models retrained twice, racing on the stored model
    "maintenance": "once",           # purges and archive writing (its flock only covers one host)
    "es_disk_guard": "once",         # deletes indices
    "knowledge": "once",             # had only a Redis NX lock
    "malware_feed": "once",          # had only a Redis NX lock
    "tor_feed": "once",              # had only a Redis NX lock
    "loldrivers_feed": "once",       # one download a day for the cluster
    "vuln_intel": "once",            # had only a Redis NX lock
    "vuln_scan": "once",             # had only a Redis NX lock
    "cip_sync": "once",              # one sender: the signed counter must not race
    "webblock_feeds": "once",        # had only a Redis NX lock
}
