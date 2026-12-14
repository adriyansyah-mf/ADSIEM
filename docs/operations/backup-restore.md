# Backup and restore

ADSIEM keeps state in two places. Both are backed up into `BACKUP_DIR` (default
`./backups` next to `docker-compose.yml`):

| Store | Holds | Backed up by | Lands in |
|---|---|---|---|
| Postgres | agents, alerts, cases, rules, policies, users, settings | `backup` service: `pg_dump -Fc` every `BACKUP_INTERVAL_HOURS` (24), newest `BACKUP_KEEP` (14) kept | `BACKUP_DIR/postgres/adsiem-<UTC>.dump` |
| Elasticsearch | every ingested log (`logs`), alert IoCs (`alert_iocs`) | Elasticsearch's own SLM policy `adsiem-daily`, 01:30 UTC, kept `ES_SNAPSHOT_RETAIN_DAYS` (14) days | `BACKUP_DIR/elasticsearch` (an `fs` snapshot repository) |

Redis isn't backed up: it holds the in-flight queue and caches, and it persists
them with AOF (`redis/start.sh`).

**Copy `BACKUP_DIR` off the host.** Backups on the same disk survive a bad
upgrade or an accidental delete, but not a lost disk. Any file-level tool works
(rsync, restic, rclone to object storage). Elasticsearch snapshot files are
immutable once written, so incremental copies are cheap.

## Settings

| Variable | Default | |
|---|---|---|
| `BACKUP_DIR` | `./backups` | host directory for both |
| `BACKUP_INTERVAL_HOURS` | `24` | Postgres dump interval |
| `BACKUP_START_DELAY_SECONDS` | `900` | wait before the first dump after the container starts; it then also waits until server-api's startup migrations are done (a running dump blocks their `ALTER TABLE`) |
| `BACKUP_KEEP` | `14` | fallback only: the setting **Postgres Dumps Kept** (Settings > Data & retention) wins |
| `ES_SNAPSHOT_SCHEDULE` (worker) | `0 30 1 * * ?` | SLM cron (UTC), before the daily retention purge |
| `ES_SNAPSHOT_RETAIN_DAYS` (worker) | `14` | fallback only: the setting **Elasticsearch Snapshots Kept (days)** wins; snapshots expire after this many days (at least 3 kept) |
| `ES_SNAPSHOTS` (worker) | `on` | `off` stops the worker from (re)creating the policy |

**Upgrading:** `BACKUP_KEEP`, `ES_SNAPSHOT_RETAIN_DAYS`, `REDIS_STREAM_MAXLEN` and `DLQ_MAXLEN` are now settings in the UI, and the setting is what is used. `REDIS_STREAM_MAXLEN` seeds the setting from your environment on first start; for the other three, copy a value you had changed into Settings > Data & retention. None of them needs a restart. Settings > Platform health shows the state of the platform and has a button that restarts the workers.

The worker registers the repository and the policy at startup and again on
every daily maintenance run. A recreated cluster therefore gets them back, and
`maintenance_done` log lines report `snapshot_last_success` and
`snapshot_last_failure`. If the worker starts before the `backup` service has
made the snapshot directory writable (uid 1000), the first registration fails
with `es_snapshot_repository_unavailable` and the next maintenance run retries.

## Check the backups

```bash
ls -lt backups/postgres | head                       # newest dumps
cat backups/postgres/.last-success                   # epoch of the last good dump
docker compose logs backup | tail                    # dump results
docker compose exec elasticsearch curl -s localhost:9200/_slm/policy/adsiem-daily?pretty   # last_success / last_failure
docker compose exec elasticsearch curl -s 'localhost:9200/_snapshot/adsiem-backups/_all?pretty' | grep '"snapshot"'
```

Take one now (before an upgrade, for example):

```bash
docker compose exec backup sh /usr/local/bin/backup.sh --once
docker compose exec elasticsearch curl -s -XPOST localhost:9200/_slm/policy/adsiem-daily/_execute
```

## Restore Postgres

```bash
docker compose stop server-api worker syslog-receiver   # nothing writes while restoring
DUMP=backups/postgres/adsiem-20261112T013000Z.dump      # pick one
docker compose exec -T postgres sh -c 'dropdb -U "$POSTGRES_USER" --if-exists soc_restore && createdb -U "$POSTGRES_USER" soc_restore'
docker compose exec -T postgres pg_restore -U soc -d soc_restore --no-owner < "$DUMP"
# check it, then swap: rename the live DB away and the restored one in
docker compose exec -T postgres psql -U soc -d postgres -c 'ALTER DATABASE soc_platform RENAME TO soc_platform_old' -c 'ALTER DATABASE soc_restore RENAME TO soc_platform'
docker compose start server-api worker syslog-receiver
```

Restoring into a fresh database and renaming keeps the old one until you're
sure. Drop `soc_platform_old` afterwards.

## Restore Elasticsearch

```bash
docker compose stop worker syslog-receiver   # stop new writes
docker compose exec elasticsearch curl -s 'localhost:9200/_snapshot/adsiem-backups/_all?pretty' | grep '"snapshot"'
SNAP=adsiem-2026.11.12-xxxxxxxx                          # pick one
# an open index can't be restored over: close (or delete) it first
docker compose exec elasticsearch curl -s -XPOST 'localhost:9200/logs,alert_iocs/_close'
docker compose exec elasticsearch curl -s -XPOST "localhost:9200/_snapshot/adsiem-backups/$SNAP/_restore" \
  -H 'Content-Type: application/json' -d '{"indices": "logs,alert_iocs"}'
docker compose start worker syslog-receiver
```

If the restore answers `"failed": 1` for a shard, check
`curl -s -XPOST localhost:9200/_cluster/allocation/explain -H 'Content-Type: application/json' -d '{"index":"logs","shard":0,"primary":true}'`.
The usual cause is a disk past Elasticsearch's low watermark (85% used), where
it won't place a restored shard. Free space first, then close or delete the
index and restore again.

Lines that arrived after the snapshot was taken aren't in it. Alerts in Postgres
still point at those events, and the SOAR "alert event" step reports them as no
longer in the index.

## Log and alert archive

Before logs or closed alerts are deleted, the worker writes them to gzip files
in `BACKUP_DIR/archive` (`/archive` in the worker). Logs are archived one UTC
day at a time once the day is finished, and are purged only after their day is
archived. The count check happens at export: the archive file must hold as many
documents as Elasticsearch has for the day. At purge time the gate requires the
day's file, then compares the day's ids with Elasticsearch and exports any
late documents as a further part before deleting. Closed alerts are written
when retention purges them, into the file for the day the purge ran (not the
alert's creation day); a second run on the same day writes the next part. Because purge works in whole UTC
days, logs can live up to one day longer than `retention_logs_days`.

```
archive/2026/Nov/logs-13.ndjson.gz     one JSON document per line: {"_id": ..., "_source": ...}
archive/2026/Nov/logs-13.sum           file, day, seq, records, first, last, sha256, previous, previous_sha256
archive/2026/Nov/logs-13.2.ndjson.gz   a late part: lines that reached Elasticsearch after the day was archived
archive/2026/Nov/alerts-13.ndjson.gz   alerts purged on Nov 13 (by purge day, not creation day); a second run that day adds alerts-13.2
```

Each `.sum` holds the sha256 of its `.gz` and of the previous `.sum` in the
chain (`seq` is write order, so a late part of an old day sits at the end).
There are two chains, `logs` and `alerts`. A `.gz` without its `.sum` does not
exist as far as the worker is concerned.

**Access.** The files hold raw logs and alerts with their notes, in clear text.
The worker creates them with the default umask, so anyone who can read
`BACKUP_DIR` on the host can read them. Restrict the directory to root and the
account the worker runs as (for example `chmod 750 "$BACKUP_DIR"` with that
group), and do the same on any copy.

**Filesystem.** Every worker replica writes to the same archive. One writer at a
time per chain is enforced with an exclusive `flock` on `archive/.lock-logs` and
`archive/.lock-alerts`, so `BACKUP_DIR` must be a local filesystem, or one that
honours `flock`. NFS may not: two replicas could then write the same `seq` and
break the chain. On such storage, run one worker replica, or keep the archive on
local disk and copy it off the host (below). The lock files are empty and safe
to leave in place.

### Verify

```bash
docker compose exec worker python -m worker.archive verify                 # reads every .gz, checks the hashes
docker compose exec worker python -m worker.archive verify --links-only    # links between .sum files only (what the daily run does)
```

It prints the anchor (the oldest file still in the chain) for each chain, every
problem, and every day of the logs chain missing between the anchor and
yesterday. Exit code 1 on any problem. A missing day is printed as
`warning: missing day <date>` and does not change the exit code: a day with
no logs is never archived, and yesterday has no file until the maintenance run
after 02:00 UTC, so treating them as failures would raise false alarms. Look at
the warnings for a stretch of days you expected to have logs. The daily maintenance run checks the
links and raises the health event `archive_chain_broken` (SIEM rule
`rule-siem-archive-chain-broken`) on a break. Pruning moves the anchor forward,
which is not a break.

### Restore a day of logs

```bash
docker compose exec worker python -m worker.archive restore 2026-11-13
```

This re-indexes that day into `logs` under the original `_id`s, so running it
twice is safe, and prints `restored <n> documents from <k> files`. Every
restored document carries `restored_at`: normal retention never counts or
deletes it, and the maintenance run deletes it again `retention_restored_days`
after `restored_at`. Restore covers logs only. Alerts are read from the files, as below.

Restoring a day that is still in Elasticsearch overwrites those documents in
place (same `_id`) and marks them restored too. They then leave with the
restored documents, `retention_restored_days` after the restore, which can be
sooner than `retention_logs_days` would have removed them. Nothing is lost: the
archive still holds them, and a further restore brings them back.

Do not count on the Elasticsearch disk guard to free restored documents. It
picks what to delete by the oldest log that is *not* restored, so a restored day
newer than that is reached only after older live days are gone, and with only
restored documents left it deletes nothing and reports `blocked`. The
maintenance run's restored-log expiry is what frees them. If a large restore
fills the disk, lower `retention_restored_days` or delete the restored
documents by hand.

### Read a day without Elasticsearch

```bash
zcat archive/2026/Nov/logs-13.ndjson.gz | jq -c 'select(._source.raw_message | test("failed"))'
zcat archive/2026/Nov/alerts-13.ndjson.gz | jq .   # alerts purged on Nov 13, whatever day they were raised
```

Include the `logs-13.N` and `alerts-13.N` further parts of the same day if there are any.

### What the chain proves

It detects a file that was edited, removed or swapped, and a gap in the chain.
It does **not** stop someone who can write to the archive directory and rewrites
every file from that day on, with new hashes. Nothing is signed with a key kept
elsewhere. For protection against that, copy the archive off the host to
storage the host cannot write to (see below) and compare.

### Settings

Under **Settings**, "Data & retention":

| Setting | Default | |
|---|---|---|
| `archive_enabled` | `true` | `false` = retention as before, no archive and no gate. Any value but `false` counts as on |
| `retention_archive_days` | `365` | archive files older than this are deleted (0 = forever). Log days still in Elasticsearch are never pruned; alert files are pruned by age only |
| `retention_restored_days` | `7` | restored logs are deleted again after this many days (0 = until deleted by hand) |
| `ARCHIVE_DIR` (worker) | `/archive` | where the worker reads and writes the archive. The compose mount is `${BACKUP_DIR:-./backups}/archive:/archive` |

### Store the archive in S3

By default the archive is files on local disk (`ARCHIVE_BACKEND=local`). A
single node should stay on `local`. A multi-node install uses `s3`, so every
node reads and writes the same archive in an S3-compatible store (such as MinIO,
or your own S3 service). Set these in `.env`; compose passes them to both the
worker and server-api:

| Variable | Meaning |
|---|---|
| `ARCHIVE_BACKEND` | `local` (default) or `s3` |
| `ARCHIVE_S3_ENDPOINT` | for example `https://<minio-host>:9000`; empty for AWS |
| `ARCHIVE_S3_BUCKET`, `ARCHIVE_S3_PREFIX` | bucket (`<bucket>`) and an optional key prefix |
| `ARCHIVE_S3_REGION` | default `us-east-1` |
| `ARCHIVE_S3_ACCESS_KEY`, `ARCHIVE_S3_SECRET_KEY` | the keys for that bucket |
| `ARCHIVE_S3_CA_BUNDLE` | path to a CA file, if the endpoint uses a private CA |
| `ARCHIVE_S3_OBJECT_LOCK_DAYS` | `0` = off; see below |
| `ARCHIVE_SPOOL_DIR` | scratch directory for building a day's file; empty = the system temp dir |

**Switching backends does not move files.** The old archive stays where it
was, and the new backend starts a new chain. Verify and restore each chain
against the backend that holds it.

**Object lock.** With `ARCHIVE_S3_OBJECT_LOCK_DAYS=N` every object is written
in COMPLIANCE mode, locked until now + N days. The lock protects object
versions, not keys: every version written is kept until its lock expires and
can be recovered by version id, but anyone holding `s3:PutObject` can still
write a new current version of a key or hide one behind a delete marker.
Verify, the Log Archive page and restore read the current versions, so they
check what is current, not every version ever written. The bucket must be created with
object lock enabled; that cannot be added later and implies versioning. Under
object lock, deleting (pruning by `retention_archive_days`) only hides the
current version behind a delete marker. The old versions stay until a
noncurrent-version lifecycle rule on the bucket removes them, so add one that
expires noncurrent versions after your lock period.

**Conditional writes.** The store must support conditional writes
(`If-None-Match: *` on PutObject). The archive relies on it to claim a chain
position exactly once; a store that ignores the header would turn
create-if-absent into overwrite. AWS S3 and current MinIO support it.

**Permissions.** The keys need `s3:ListBucket`, `s3:GetObject`,
`s3:PutObject` and `s3:DeleteObject` on the bucket and prefix, plus
`s3:PutObjectRetention` when object lock is on. Without `s3:ListBucket`, a
missing key returns 403 instead of 404 and the archive fails.

**Spool space.** On `s3`, each day's file is built in `ARCHIVE_SPOOL_DIR`
before upload. That disk needs room for one day's compressed logs.

**One writer per chain.** On `s3`, a Postgres advisory lock per chain
(`archive:logs`, `archive:alerts`) allows only one writer at a time across all
nodes. A second node waits, and reports `lock_timeout` if it waits too long.

### When the archive fails

| Health event | Meaning | What happens to data |
|---|---|---|
| `archive_failed` | a day could not be archived (directory missing or read-only, disk full, count mismatch). `reason=backup_disk_low`: the backup disk lacked room for the next day (its estimate plus 1 GiB), so the backfill stopped. `chain=alerts`: closed alerts could not be archived | logs newer than the last archived day are not purged and closed alerts are kept, so Elasticsearch and Postgres keep growing. Fix the cause: the next daily run retries |
| `archive_skipped_disk_full` | the Elasticsearch disk guard had to free space and the backup disk had no room (the day's estimate plus 1 GiB) | the oldest day was deleted **without** an archive copy and cannot be restored. Free space on `BACKUP_DIR` |
| `archive_chain_broken` | the daily link check found a missing or altered `.sum` | nothing is deleted because of it. Run `verify` to see which file |

Each one raises a SIEM alert at level `high` (`rules/siem_archive.yaml`). The
hourly disk guard archives the oldest day before it deletes it. If archiving
fails for any other reason it still deletes, because a full Elasticsearch disk
stops ingest, and reports `archive_failed`. That includes `reason=lock_timeout`:
another replica held the logs chain for more than 300 seconds.

### Copy it off the host

The archive lives in `BACKUP_DIR`, so the advice at the top applies: copy
`BACKUP_DIR` off the host (rsync, restic, rclone). Archive files are never
modified once written, so incremental copies are cheap. Keep the off-host copy
out of reach of the host's credentials, or the chain proves less.

## On a new host

1. Copy the repository and `BACKUP_DIR`.
2. `docker compose up -d postgres elasticsearch` and wait for both to be healthy.
3. Restore Postgres as above. With a fresh volume, `soc_platform` was just
   created by `db/init.sql`, so restore into it after dropping it, or use the
   rename swap.
4. Start the worker once so it registers the snapshot repository, then restore
   Elasticsearch as above.
5. `docker compose up -d`.
