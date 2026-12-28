# Ingest throughput

How log lines move from agents and syslog to Elasticsearch, what can be tuned from
**Settings > Data & retention**, and what has to be sized in Docker Compose.

```
agents / syslog-receiver ──► Redis stream siem:logs ──► worker replicas ──► Elasticsearch "logs"
                              (consumer group              (decode, Sigma,      (one _bulk per batch)
                               siem-workers)                alerts → Postgres)
```

## Settings (no restart)

| Setting | Default | What it does |
|---|---|---|
| `ingest_batch_size` | empty = `CONSUME_BATCH` env (100) | Most lines one worker reads from the stream per batch (10–5000). Each batch is one `_bulk` request to Elasticsearch. 500–1000 suits high EPS. |
| `ingest_concurrency_min` | empty = `CONSUME_CONCURRENCY_MIN` env (4) | Fewest log sources one worker processes at once. |
| `ingest_concurrency_max` | empty = `CONSUME_CONCURRENCY_MAX` env (16) | Most log sources one worker processes at once. The worker climbs toward it while the stream lags and its container has CPU and memory to spare, and backs off under memory pressure. |
| `es_logs_replicas` | empty = leave as is | Replica copies of the `logs` index (0–5), capped at data nodes − 1. **A single-node install should set 0**: a replica cannot be placed on the node that holds the primary, so the cluster stays yellow. |
| `es_logs_refresh_seconds` | empty = leave as is | How often new lines become searchable (0–300, 0 = Elasticsearch's 1 s). 30 cuts indexing CPU and I/O a lot at high EPS; searches and correlation see new lines that much later. |
| `redis_stream_maxlen` | 2,000,000 | Most lines the stream buffers before the oldest are dropped. Needs Redis memory to match (roughly 1 KB per line). |

The worker reads the ingest settings within a minute; the Elasticsearch settings
are applied within five minutes (`es_logs_index_tuned` in the worker log).
Concurrency helps while lines wait on I/O (Postgres, Elasticsearch). Detection is
CPU-bound Python, so beyond one CPU per worker, throughput comes from **more worker
replicas**, not a higher concurrency.

## Compose sizing (restart needed)

Replica counts, CPU and memory limits and the Elasticsearch heap live in
`docker-compose.override.yml` (or `docker-compose.prod.yml`). They are not in
Settings on purpose: changing them needs the Docker socket, which is root on the
host. An example for a single host with 32 cores and 64 GB that also runs other
services:

```yaml
services:
  elasticsearch:
    environment:
      ES_JAVA_OPTS: -Xms8g -Xmx8g     # heap ≈ half the limit, never above ~31g
    deploy:
      resources:
        limits: { memory: 16g, cpus: '6.0' }
  worker:
    deploy:
      replicas: 6
      resources:
        limits: { memory: 2g, cpus: '2.0' }
  server-api:
    deploy:
      replicas: 3
      resources:
        limits: { memory: 1g, cpus: '1.0' }
  postgres:
    command: postgres -c shared_buffers=1536MB -c effective_cache_size=4GB -c work_mem=16MB -c maintenance_work_mem=512MB
    deploy:
      resources:
        limits: { memory: 6g, cpus: '4.0' }
```

Disk is usually the first limit: about 1,000 EPS at ~300 bytes a line is ~25 GB a
day in Elasticsearch. Set `retention_logs_days` and keep `es_disk_guard_percent`
on, or give Elasticsearch its own volume.

The disk guard measures the whole disk Elasticsearch stores its data on, which
is often shared with the database, backups and other services. Its alerts
carry `es_size`, `disk_used` and `disk_total`, and `cause=other_data` when
Elasticsearch is the smaller part (deleting logs cannot help: free the other
data). "Elasticsearch Disk Full - Ingest At Risk" is raised once when the disk
goes over the threshold, again when it climbs 3 more points, and once a day
while it stays there; worker restarts do not raise it again.

## Checking for stuck lines

```sh
docker compose exec redis redis-cli XINFO GROUPS siem:logs                 # lag: lines not yet read
docker compose exec redis redis-cli XPENDING siem:logs siem-workers - + 20 # read, not yet acked (id, consumer, idle ms, deliveries)
docker compose exec redis redis-cli XLEN siem:logs:failed                  # dead-letter queue
```

A pending line idle for more than ten minutes is handed back to the stream by
`stream_maintenance` (`log_stream_maintained requeued=N` in the worker log). A
steady trickle of requeues means lines are being read and then lost on the way
to the worker; check the worker log for `consume_loop_error`.

The worker's Redis client reads with a 30 s socket timeout, and no blocking read
waits longer than 20 s (`worker/redis_client.py`). redis-py 8 defaults the
socket timeout to 5 s, the same as the stream read's `block=5000`: lines that
arrived as the block ended were delivered but never read, and sat pending for
ten minutes.
