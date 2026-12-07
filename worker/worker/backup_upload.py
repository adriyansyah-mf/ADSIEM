"""One-shot: upload a pg_dump file to object storage (`python -m worker.backup_upload <file>`).

Uses the ARCHIVE_S3_* connection settings and BACKUP_S3_PREFIX as the key prefix. After
the upload the object's size must equal the local file's size, else ValueError. The
local file is never touched."""
from __future__ import annotations

import sys
from pathlib import Path

from worker import config
from worker.archive.store import S3Store, s3_client_config


def upload_dump(store: S3Store, path: Path) -> str:
    path = Path(path)
    key = path.name
    store.client.upload_file(str(path), store.bucket, store._k(key))
    remote, local = store.size(key), path.stat().st_size
    if remote != local:
        raise ValueError(f"uploaded {key} is {remote} bytes, local file is {local}")
    return key


def _store() -> S3Store:
    if not config.ARCHIVE_S3_BUCKET:
        raise ValueError("backup upload needs ARCHIVE_S3_BUCKET")
    import boto3

    client = boto3.client(
        "s3",
        config=s3_client_config(config.ARCHIVE_S3_OBJECT_LOCK_DAYS),
        endpoint_url=config.ARCHIVE_S3_ENDPOINT or None,
        region_name=config.ARCHIVE_S3_REGION,
        aws_access_key_id=config.ARCHIVE_S3_ACCESS_KEY or None,
        aws_secret_access_key=config.ARCHIVE_S3_SECRET_KEY or None,
        verify=config.ARCHIVE_S3_CA_BUNDLE or None,
    )
    return S3Store(client, config.ARCHIVE_S3_BUCKET, config.BACKUP_S3_PREFIX)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m worker.backup_upload <dump file>", file=sys.stderr)
        return 2
    path = Path(argv[0])
    if not path.is_file():
        print(f"backup_upload: {path} not found", file=sys.stderr)
        return 1
    try:
        key = upload_dump(_store(), path)
    except Exception as e:  # the caller retries; the local dump stays
        print(f"backup_upload: FAILED: {e}", file=sys.stderr)
        return 1
    print(f"backup_upload: uploaded {path.name} as {key}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
