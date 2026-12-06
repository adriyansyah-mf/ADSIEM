# Task 8 report: pg_dump to object storage

RED: test_backup_upload.py failed at collection (ImportError: cannot import name 'backup_upload'); test_backup_sh.py: 2 failed (upload not invoked when enabled, no "upload FAILED" message), 2 passed (skip cases).
GREEN: 8 new tests pass; full worker suite 1734 passed, 138 skipped (baseline 1726 + 8).

Design: backup.sh (pgvector image, no Python or docker) hands off via BACKUP_UPLOAD_CMD if set, else writes a request file to /backups/postgres/.upload-pending/<dump>.req. The backup-upload compose service (profiles: ["s3-backup"], worker image, /backups read-only plus the pending dir rw) runs python -m worker.backup_upload per request and renames it to .done on success, so failures retry. Local dump is never deleted; a failed hand-off logs and the backup still succeeds. Unset BACKUP_S3_ENABLED leaves backup.sh unchanged. New config BACKUP_S3_PREFIX (default backups/postgres). docker is unavailable here, so compose was not validated with `docker compose config`.
Note: .done request files are not pruned (tiny; no delete step added).
