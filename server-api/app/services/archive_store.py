"""Read-only mirror of the worker's archive store (worker/worker/archive/store.py).

The server-api image shares no code with the worker, so the read side is repeated here: the same
`/`-separated keys (`2026/Dec/logs-01.sum`), the same claim-blind `sum_keys`, and a missing object
raised as FileNotFoundError / reported as None by `size`. There is deliberately no write method.
Methods are sync; callers run them through asyncio.to_thread."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import BinaryIO, Protocol


class ArchiveReader(Protocol):
    name: str

    def usable(self) -> bool: ...
    def sum_keys(self, chain: str) -> list[str]: ...
    def read_bytes(self, key: str) -> bytes: ...
    def open(self, key: str) -> BinaryIO: ...
    def size(self, key: str) -> int | None: ...
    def exists(self, key: str) -> bool: ...


class LocalReader:
    name = "local"

    def __init__(self, root: Path):
        self.root = Path(root)

    def path(self, key: str) -> Path:
        return self.root.joinpath(*key.split("/"))

    def usable(self) -> bool:
        return self.root.is_dir() and os.access(self.root, os.R_OK)

    def sum_keys(self, chain: str) -> list[str]:
        return [p.relative_to(self.root).as_posix() for p in self.root.glob(f"*/*/{chain}-*.sum")]

    def read_bytes(self, key: str) -> bytes:
        return self.path(key).read_bytes()

    def open(self, key: str) -> BinaryIO:
        return self.path(key).open("rb")

    def size(self, key: str) -> int | None:
        try:
            return self.path(key).stat().st_size
        except OSError:
            return None

    def exists(self, key: str) -> bool:
        return self.path(key).is_file()


_MISSING = {"NoSuchKey", "404", "NotFound"}


def _code(e: Exception) -> str | None:
    """The S3 error code of a botocore ClientError, None for any other exception."""
    resp = getattr(e, "response", None)
    return str(resp.get("Error", {}).get("Code")) if isinstance(resp, dict) else None


class S3Reader:
    """The archive in an S3-compatible bucket. `client` is a boto3 S3 client."""
    name = "s3"

    def __init__(self, client, bucket: str, prefix: str = ""):
        self.client = client
        self.bucket = bucket
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""

    def _k(self, key: str) -> str:
        return self.prefix + key

    def usable(self) -> bool:
        try:
            self.client.head_bucket(Bucket=self.bucket)
            return True
        except Exception:
            return False

    def sum_keys(self, chain: str) -> list[str]:
        pat = re.compile(rf"^[^/]+/[^/]+/{re.escape(chain)}-[^/]*\.sum$")  # `.seq/` claims never match
        out = []
        for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=self.prefix):
            for o in page.get("Contents", []):
                k = o["Key"][len(self.prefix):]
                if pat.match(k):
                    out.append(k)
        return out

    def _get(self, key: str):
        try:
            return self.client.get_object(Bucket=self.bucket, Key=self._k(key))["Body"]
        except Exception as e:
            if _code(e) in _MISSING:
                raise FileNotFoundError(key) from None
            raise

    def read_bytes(self, key: str) -> bytes:
        with self._get(key) as body:
            return body.read()

    def open(self, key: str) -> BinaryIO:
        return self._get(key)

    def size(self, key: str) -> int | None:
        try:
            return self.client.head_object(Bucket=self.bucket, Key=self._k(key))["ContentLength"]
        except Exception as e:
            if _code(e) in _MISSING:
                return None
            raise

    def exists(self, key: str) -> bool:
        return self.size(key) is not None


def from_settings(settings) -> ArchiveReader:
    """The archive store the settings ask for."""
    backend = settings.ARCHIVE_BACKEND
    if backend == "local":
        return LocalReader(Path(settings.ARCHIVE_DIR))
    if backend == "s3":
        if not settings.ARCHIVE_S3_BUCKET:
            raise ValueError("ARCHIVE_BACKEND=s3 needs ARCHIVE_S3_BUCKET")
        import boto3  # only an s3 install needs it
        from botocore.config import Config

        # Path-style addressing; the reader only reads, so the checksum relaxation always applies.
        cfg = Config(s3={"addressing_style": "path"}, request_checksum_calculation="when_required",
                     response_checksum_validation="when_required")
        client = boto3.client(
            "s3",
            config=cfg,
            endpoint_url=settings.ARCHIVE_S3_ENDPOINT or None,
            region_name=settings.ARCHIVE_S3_REGION,
            aws_access_key_id=settings.ARCHIVE_S3_ACCESS_KEY or None,
            aws_secret_access_key=settings.ARCHIVE_S3_SECRET_KEY or None,
            verify=settings.ARCHIVE_S3_CA_BUNDLE or None,
        )
        return S3Reader(client, settings.ARCHIVE_S3_BUCKET, settings.ARCHIVE_S3_PREFIX)
    raise ValueError(f"unknown ARCHIVE_BACKEND {backend!r} (expected 'local' or 's3')")
