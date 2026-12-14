#!/bin/sh
# Scheduled backups (docker-compose.yml, backup service).
#
# - Postgres: pg_dump -Fc every BACKUP_INTERVAL_HOURS into /backups/postgres,
#   keeping the newest BACKUP_KEEP dumps. A dump is written to a .partial file
#   and renamed only when pg_dump succeeded, so a half-written file never looks
#   like a backup.
# - Elasticsearch: the snapshots themselves are taken by Elasticsearch's own
#   SLM policy (worker/worker/es_snapshots.py). This script only makes sure the
#   shared snapshot directory is writable by the elasticsearch user (uid 1000).
#
# - The first dump waits BACKUP_START_DELAY_SECONDS, then for server-api's
#   startup migrations. pg_dump holds a share lock on every table until it
#   finishes, and a migration's ALTER TABLE waits behind it: a dump that starts
#   together with the stack (compose up, host reboot) kept server-api in
#   "Waiting for application startup" until the healthcheck failed it.
#
# Restore: docs/operations/backup-restore.md
set -eu

BACKUP_ROOT="${BACKUP_ROOT:-/backups}"  # native installs: /var/lib/adsiem/backups
DUMPS="$BACKUP_ROOT/postgres"
SNAPSHOTS="$BACKUP_ROOT/elasticsearch"
INTERVAL_HOURS="${BACKUP_INTERVAL_HOURS:-24}"
KEEP="${BACKUP_KEEP:-14}"
START_DELAY="${BACKUP_START_DELAY_SECONDS:-900}"
# server-api/app/main.py _STARTUP_LOCK_KEY: held while server-api runs migrations
MIGRATION_LOCK_KEY=727501001

mkdir -p "$DUMPS" "$SNAPSHOTS"
chown "${ES_SNAPSHOT_OWNER:-1000:0}" "$SNAPSHOTS"  # native: elasticsearch:elasticsearch
chmod 0770 "$SNAPSHOTS"

# BACKUP_KEEP from the environment is the fallback; the UI setting (backup_keep) wins
keep_count() {
    n=$(psql -Atqc "SELECT value FROM platform_settings WHERE key = 'backup_keep'" 2>/dev/null || true)
    case "$n" in
        ''|*[!0-9]*|0) echo "$KEEP" ;;
        *) echo "$n" ;;
    esac
}

# Optional off-host copy (BACKUP_S3_ENABLED=true). This image has no Python or boto3 and no
# docker access, so the default hand-off is a request file in the shared volume that the
# backup-upload service (compose profile s3-backup, worker image) picks up. BACKUP_UPLOAD_CMD
# overrides it with a command that takes the dump path. A failed hand-off never touches the dump.
upload_dump() {
    if [ -n "${BACKUP_UPLOAD_CMD:-}" ]; then
        $BACKUP_UPLOAD_CMD "$1"
    else
        mkdir -p "$DUMPS/.upload-pending" && echo "$1" > "$DUMPS/.upload-pending/$(basename "$1").req"
    fi
}

dump_once() {
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    target="$DUMPS/adsiem-$stamp.dump"
    if pg_dump -Fc --no-owner --file "$target.partial"; then
        mv "$target.partial" "$target"
        echo "backup.sh: postgres dump $target ($(du -h "$target" | cut -f1))"
        # keep the newest $KEEP dumps
        ls -1t "$DUMPS"/adsiem-*.dump 2>/dev/null | tail -n +"$(( $(keep_count) + 1 ))" | while read -r old; do
            rm -f "$old" && echo "backup.sh: removed old dump $old"
        done
        date -u +%s > "$DUMPS/.last-success"
        if [ "${BACKUP_S3_ENABLED:-}" = "true" ]; then
            upload_dump "$target" || echo "backup.sh: s3 upload FAILED for $target (local dump kept)" >&2
        fi
    else
        rm -f "$target.partial"
        echo "backup.sh: postgres dump FAILED" >&2
        return 1
    fi
}

if [ "${1:-}" = "--once" ]; then
    dump_once
    exit $?
fi

until pg_isready -q; do sleep 5; done
sleep "$START_DELAY"
# pg_advisory_lock(bigint) shows in pg_locks as classid = high, objid = low 32 bits
while [ "$(psql -Atqc "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = $MIGRATION_LOCK_KEY AND objsubid = 1" 2>/dev/null || echo 0)" != "0" ]; do
    echo "backup.sh: server-api is running migrations; first dump waits"
    sleep 30
done
while true; do
    dump_once || true  # a failed run is logged; the next interval retries
    sleep "$((INTERVAL_HOURS * 3600))"
done
