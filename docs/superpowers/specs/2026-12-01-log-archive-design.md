# Compressed, signed daily archive of logs and alerts

Status: draft for review, 2026-12-01. Builds on PR #328 (retention registry, `retention_logs_days`).

## Why

Today retention is a cliff: once a log passes `retention_logs_days`, or a closed alert passes
`retention_alerts_days`, it is gone. The only copies left are ES snapshots, and those are kept
for just 14 days. So operators have to pick between keeping Elasticsearch big, which is
expensive and fills the disk, and losing history that an audit or a late investigation needs.

Wazuh solves this with two tiers: a short hot tier in the indexer, and a cold tier of daily
`.gz` files on disk, signed with checksums chained day to day, kept for as long as the
operator likes. This design brings that cold tier to ADSIEM.

## Goals

- Every day of logs is written once to a gzip NDJSON file before Elasticsearch may delete it.
- Every closed alert is written to the archive before Postgres deletes it.
- Each file has a `.sum` file. It carries the file's SHA-256 and the SHA-256 of the previous
  `.sum` in the same chain, so a removed or edited day shows up as a broken chain.
- A command verifies the chain, and one restores a day so it can be searched again.
- Archive age has its own UI setting, separate from hot retention, so ES can be kept short
  (e.g. 30 days) while the archive keeps a year.

## Non-goals

- Searching the archive in place. A day has to be restored first.
- Shipping the archive off the host. It lands in `BACKUP_DIR`, like the dumps, and the
  existing runbook already says to copy that directory elsewhere.
- Daily indices or ILM in Elasticsearch (approach B below). That comes later, if at all.
- Archiving the Postgres tables in the retention registry (telemetry, jobs). They are
  operational data. The Postgres dumps cover their short-term recovery.

## Anti-goals (a failure even if it works)

- **A purge that deletes data the archive does not hold.** The one exception is the disk
  guard, and it has to say so loudly.
- **An archive job that fills the disk it is protecting.** That is the same disk ES uses
  when `BACKUP_DIR` is local.
- **Signing that looks secure but is not.** `.sum` detects tampering with a single file or
  a gap in the chain. It does not stop someone who can rewrite every file from that day
  on. The docs say so plainly.

## Approaches

| | What | Trade-off |
|---|---|---|
| **A. Daily gzip files + chained `.sum` (chosen)** | Worker exports each finished UTC day from `logs`, and each batch of purged alerts, to `BACKUP_DIR/archive/` | Readable without ES (`zcat`, `jq`), cheap (~10× smaller), independent of the ES version. Needs a restore step to search again. |
| B. Daily indices + ILM, `best_compression` on old indices | Delete whole indices instead of `delete_by_query` | Fast deletes, data stays searchable. But all ES queries, the disk guard and the retention code change, and the data is still gone once the policy deletes it. |
| C. Longer ES snapshot retention | Raise `ES_SNAPSHOT_RETAIN_DAYS` | No code change. But snapshots can only be read through ES, a single day cannot be verified or restored on its own, and the snapshots grow with the index. |

The user chose A (2026-12-01).

## Design

### Layout

`BACKUP_DIR/archive/` is mounted into the worker at `/archive`, read-write. Files are grouped
by year and month, like Wazuh:

```
archive/2026/Nov/logs-13.ndjson.gz      archive/2026/Nov/logs-13.sum
archive/2026/Nov/logs-13.2.ndjson.gz    (late part, see below)
archive/2026/Nov/alerts-13.ndjson.gz    archive/2026/Nov/alerts-13.sum
```

- **Chains.** There are two: `logs` and `alerts`. A file's place in its chain is its `seq`
  in the `.sum`, the order in which files were written. Date order would not work: a late
  part of an old day is written after newer days.
- **Day boundaries.** Days are UTC, and the `logs` date comes from `created_at`, which is the
  ingest time (`consumer.py`).
- **Alert files.** An alert file holds the alerts purged on that day. The file is named by
  purge date, not by when the alert was created. A second purge on the same day (a restart)
  writes the next part, `alerts-13.2.ndjson.gz`. Files are never appended to once written.

### File content

- **Logs.** One line per document: `{"_id": ..., "_source": {...}}`. The source is exactly
  what was indexed.
- **Alerts.** One line per alert row as JSON, with `alert_notes` nested under it. Notes
  cascade away with the alert, so they have to be inside the file.
- **Writing.** Files are written to `*.partial` and then renamed. A crash leaves a
  `.partial` file, which is ignored and rewritten on the next run.

### `.sum`

Plain text, one `key: value` per line:

```
file: logs-13.ndjson.gz
seq: 412
records: 1834221
first: 2026-11-13T00:00:00.004Z
last: 2026-11-13T23:59:59.871Z
sha256: <hex of the .gz>
previous: logs-12.sum
previous_sha256: <hex of that .sum file>
```

`previous` is the file with `seq - 1`. The file with the lowest `seq` still on disk is the
chain's anchor, and its `previous` cannot be checked. Deleting old archives moves the anchor
forward. That is expected, and verify reports it.

### When it runs

The archive step runs inside `maintenance_loop`, before any purge.

1. **Logs.** Archive every finished UTC day that has no file yet, oldest first. A day is
   finished once it ended at least 2 hours ago, so DLQ retries have landed.
   - **How the export works.** It uses a point-in-time with `search_after`, sorted by
     `created_at` and then `_id`, streamed straight into gzip. Memory use stays flat
     whatever the size of the day.
   - **Check after writing.** Read the file back. Its record count must equal the ES count
     for the day. If it does not, delete the file and log `archive_failed`.
2. **Logs purge.** The purge from #328 deletes only up to the end of the newest day that is
   archived and verified, and never past the retention cutoff.
   - **Late arrivals.** Before deleting a day, compare the ES count with the archived
     count. If ES holds more, write the extra documents as the next part
     (`logs-13.2.ndjson.gz`) and add it to the chain.
3. **Alerts.** `_purge_alerts` first selects every alert it is about to delete, writes them
   to today's alert file (or the next part), and only then deletes those ids. If the write
   fails, nothing is deleted.
4. **Archive age.** Files are deleted from the anchor forward, in `seq` order, while their
   date is older than `retention_archive_days`, the `.gz` and `.sum` together. Deletion stops
   at the first file that is young enough, so a late part never leaves a hole in the chain.

The first run on an existing install backfills every day still in ES. This can take a long
time, so it is done one day at a time, and progress is logged.

### Disk guard

The disk guard (`es_disk_guard`) still has to free space when ES nears the flood stage,
because stopping ingest is worse.

- It archives the oldest day first, but only if `BACKUP_DIR` has room for an estimate of
  that day: the size of the ES day ÷ 8.
- Otherwise it deletes the day without archiving, and emits the health event
  `archive_skipped_disk_full`. That event becomes a SIEM alert, the same way
  `siem_es_disk_pressure` does today.
- If archiving fails for any other reason, it still deletes, and emits `archive_failed`.

### Restore

- **Command.** `docker compose exec worker python -m worker.archive restore 2026-11-13`
  re-indexes that day into `logs`, keeping the same `_id`s, so running it twice is safe.
- **Marking.** Each restored document gets `restored_at`.
- **Retention.** Retention skips documents that have `restored_at`. Instead, it deletes
  them once `restored_at` is older than `retention_restored_days`, which defaults to 7.
- **Effect.** A restored day shows up in every existing search and view, with no change to
  the dashboard. It also cleans itself up.

### Verify

- **Command.** `python -m worker.archive verify` walks both chains, checks each `.gz`
  against its `.sum`, and checks the `previous_sha256` links. It prints the anchor, any
  break, and any day missing between the anchor and yesterday.
- **Daily run.** The maintenance loop runs a cheap version: it checks the links only, not
  the `.gz` hashes. A break raises the health event `archive_chain_broken`.

### Settings (UI, "Data & retention")

- `archive_enabled`. Default: `true`. With `false`, retention behaves as in #328, with no
  archive and no archive gate.
- `retention_archive_days`. Default: `365`. Set it to `0` to keep the archive forever.
- `retention_restored_days`. Default: `7`.

### Compose and docs

- **Compose.** The worker gets `${BACKUP_DIR:-./backups}/archive:/archive`.
- **Runbook.** `docs/operations/backup-restore.md` gets a section on the archive: the layout,
  verify, restore, what the chain does and does not prove, and a reminder to copy
  `BACKUP_DIR` off the host.

## Left to the builder

- Batch size for the export and for restore bulk requests.
- The gzip level. Default level 6 is fine.
- The exact log fields, as long as the event names above are kept.

## Calls I made (check these)

- **Alerts are archived when they are purged, not when they are created.** The archived
  copy therefore holds the final status, notes and assignee.
- **Restored documents go back into `logs` with `restored_at` and a 7-day life.** I chose
  this over a separate index so that every search finds them without dashboard changes.
- **The disk guard may delete an unarchived day when the backup disk is full.** It always
  raises an alert when it does.
- **The archive is on by default.** It costs about 1/8 of the ES log size per day of
  archive age.
