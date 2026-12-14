"""Where the archive's bytes live: a small object-store interface and its local-disk backend.

Keys are `/`-separated paths relative to the archive root (`2026/Dec/logs-01.sum`),
whatever the OS, so the same key works on a directory and in a bucket. Methods
are sync, like the rest of the archive layer; callers run them through
asyncio.to_thread. `if_absent=True` is create-if-absent: it raises Exists
instead of replacing, and that is what keeps two writers from both claiming
one chain position.

S3Store with object lock needs a versioned bucket. There a delete without a version id
succeeds and only writes a delete marker: it hides the current version, which is what
lets chain.discard drop a rejected head. Versions stay until a noncurrent-version
lifecycle rule on the bucket removes them. PermissionError means a real AccessDenied
(for example an IAM denial)."""
from __future__ import annotations

import errno
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO, Protocol

from worker import config


# os.link failures that mean "this filesystem has no hard links" (exFAT/FAT, some FUSE and NAS mounts)
_NO_LINKS = {getattr(errno, n) for n in ("EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV", "EACCES", "ENOSYS")
             if hasattr(errno, n)}


class Exists(Exception):
    """A create-if-absent put found the key taken."""


class Store(Protocol):
    name: str

    def usable(self) -> bool: ...
    def sum_keys(self, chain: str) -> list[str]: ...
    def read_bytes(self, key: str) -> bytes: ...
    def open(self, key: str) -> BinaryIO: ...
    def size(self, key: str) -> int | None: ...
    def exists(self, key: str) -> bool: ...
    def spool(self, key: str) -> Path: ...
    def put_file(self, key: str, src: Path, *, if_absent: bool) -> None: ...
    def put_bytes(self, key: str, data: bytes, *, if_absent: bool) -> None: ...
    def delete(self, key: str) -> None: ...
    def free_bytes(self) -> int | None: ...


class LocalStore:
    name = "local"

    def __init__(self, root: Path):
        self.root = Path(root)

    def _path(self, key: str) -> Path:
        return self.root.joinpath(*key.split("/"))

    def usable(self) -> bool:
        return self.root.is_dir() and os.access(self.root, os.W_OK)

    def sum_keys(self, chain: str) -> list[str]:
        return [p.relative_to(self.root).as_posix() for p in self.root.glob(f"*/*/{chain}-*.sum")]

    def read_bytes(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def open(self, key: str) -> BinaryIO:
        return self._path(key).open("rb")

    def size(self, key: str) -> int | None:
        try:
            return self._path(key).stat().st_size
        except FileNotFoundError:
            return None

    def exists(self, key: str) -> bool:
        return self._path(key).exists()

    def spool(self, key: str) -> Path:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p.with_name(p.name + ".partial")

    def put_file(self, key: str, src: Path, *, if_absent: bool) -> None:
        dst = self._path(key)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not if_absent:
            os.replace(src, dst)
            return
        try:
            os.link(src, dst)  # fails if dst exists, atomically
        except FileExistsError:
            Path(src).unlink(missing_ok=True)  # a refused put still consumes src
            raise Exists(key) from None
        except OSError as e:
            if e.errno not in _NO_LINKS:
                raise  # src stays for a retry
            # No hard links here. LocalStore writers run under the archive flock, so the
            # exists-then-replace below cannot race another writer.
            if dst.exists():
                Path(src).unlink(missing_ok=True)
                raise Exists(key) from None
            os.replace(src, dst)
            return
        Path(src).unlink(missing_ok=True)  # any other error leaves src for a retry

    def put_bytes(self, key: str, data: bytes, *, if_absent: bool) -> None:
        if not if_absent:
            src = self.spool(key)
            src.write_bytes(data)
            self.put_file(key, src, if_absent=False)
            return
        tmp = self.spool(f"{key}.{uuid.uuid4().hex}")  # unique, so writers never share a temp
        try:
            tmp.write_bytes(data)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        self.put_file(key, tmp, if_absent=True)  # readers never see a partial object

    def delete(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def free_bytes(self) -> int | None:
        return shutil.disk_usage(self.root).free


_MISSING = {"NoSuchKey", "404", "NotFound"}
_TAKEN = {"PreconditionFailed", "412", "ConditionalRequestConflict", "409"}


def _code(e: Exception) -> str | None:
    """The S3 error code of a botocore ClientError, None for any other exception."""
    resp = getattr(e, "response", None)
    return str(resp.get("Error", {}).get("Code")) if isinstance(resp, dict) else None


class S3Store:
    """The archive in an S3-compatible bucket (AWS, MinIO). `client` is a boto3 S3 client.
    Create-if-absent is a conditional put (`If-None-Match: *`). With lock_days > 0 every
    put carries a COMPLIANCE retention, so a delete before it ends fails with
    PermissionError. Calls are sync; callers run them in threads."""
    name = "s3"

    def __init__(self, client, bucket: str, prefix: str = "", spool_dir: Path | None = None, lock_days: int = 0):
        self.client = client
        self.bucket = bucket
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self.spool_dir = Path(spool_dir) if spool_dir else None
        self.lock_days = lock_days

    def _k(self, key: str) -> str:
        return self.prefix + key

    def _lock(self) -> dict:
        if self.lock_days <= 0:
            return {}
        return {"ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": datetime.now(timezone.utc) + timedelta(days=self.lock_days)}

    def free_bytes(self) -> int | None:
        """Free space where the day's file is built: the spool needs local disk even though the archive does not."""
        d = self.spool_dir or Path(tempfile.gettempdir())
        d.mkdir(parents=True, exist_ok=True)
        return shutil.disk_usage(d).free

    def usable(self) -> bool:
        try:
            self.client.head_bucket(Bucket=self.bucket)
            return True
        except Exception:
            return False

    def sum_keys(self, chain: str) -> list[str]:
        pat = re.compile(rf"^[^/]+/[^/]+/{re.escape(chain)}-[^/]*\.sum$")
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

    def spool(self, key: str) -> Path:
        d = self.spool_dir or Path(tempfile.gettempdir())
        d.mkdir(parents=True, exist_ok=True)
        return d / f"archive-{uuid.uuid4().hex}.partial"

    def _put(self, key: str, body, if_absent: bool) -> None:
        extra = {"IfNoneMatch": "*"} if if_absent else {}
        try:
            self.client.put_object(Bucket=self.bucket, Key=self._k(key), Body=body, **extra, **self._lock())
        except Exception as e:
            if if_absent and _code(e) in _TAKEN:
                raise Exists(key) from None
            raise

    def put_file(self, key: str, src: Path, *, if_absent: bool) -> None:
        if not if_absent:
            extra = self._lock()
            self.client.upload_file(str(src), self.bucket, self._k(key), ExtraArgs=extra or None)
            Path(src).unlink(missing_ok=True)
            return
        try:
            with open(src, "rb") as f:
                self._put(key, f, True)
        except Exists:
            Path(src).unlink(missing_ok=True)  # a refused put still consumes src
            raise
        Path(src).unlink(missing_ok=True)  # any other error leaves src for a retry

    def put_bytes(self, key: str, data: bytes, *, if_absent: bool) -> None:
        self._put(key, data, if_absent)

    def delete(self, key: str) -> None:
        """Under object lock (versioned bucket) this hides the current version behind a
        delete marker; older versions stay until a noncurrent-version lifecycle rule
        removes them. PermissionError is raised for a real AccessDenied (e.g. IAM)."""
        try:
            self.client.delete_object(Bucket=self.bucket, Key=self._k(key))
        except Exception as e:
            if _code(e) == "AccessDenied":
                raise PermissionError(f"{key} is locked") from None
            raise


def as_store(x: Store | Path | str) -> Store:
    return LocalStore(Path(x)) if isinstance(x, (Path, str)) else x


def from_config() -> Store:
    """The archive store the environment asks for."""
    backend = config.ARCHIVE_BACKEND
    if backend == "local":
        return LocalStore(Path(config.ARCHIVE_DIR))
    if backend == "s3":
        return _s3_from_config()
    raise ValueError(f"unknown ARCHIVE_BACKEND {backend!r} (expected 'local' or 's3')")


def s3_client_config(lock_days: int):
    """Path-style addressing (endpoints like http://minio:9000). boto3 >= 1.36 adds CRC32 checksums
    to every request, which some S3-compatible stores reject; only object lock needs them."""
    from botocore.config import Config

    extra = {} if lock_days > 0 else {"request_checksum_calculation": "when_required",
                                      "response_checksum_validation": "when_required"}
    return Config(s3={"addressing_style": "path"}, **extra)


def _s3_from_config() -> S3Store:
    if not config.ARCHIVE_S3_BUCKET:
        raise ValueError("ARCHIVE_BACKEND=s3 needs ARCHIVE_S3_BUCKET")
    import boto3  # only an s3 install needs it

    client = boto3.client(
        "s3",
        config=s3_client_config(config.ARCHIVE_S3_OBJECT_LOCK_DAYS),
        endpoint_url=config.ARCHIVE_S3_ENDPOINT or None,
        region_name=config.ARCHIVE_S3_REGION,
        aws_access_key_id=config.ARCHIVE_S3_ACCESS_KEY or None,
        aws_secret_access_key=config.ARCHIVE_S3_SECRET_KEY or None,
        verify=config.ARCHIVE_S3_CA_BUNDLE or None,
    )
    return S3Store(client, config.ARCHIVE_S3_BUCKET, config.ARCHIVE_S3_PREFIX,
                   Path(config.ARCHIVE_SPOOL_DIR) if config.ARCHIVE_SPOOL_DIR else None,
                   config.ARCHIVE_S3_OBJECT_LOCK_DAYS)
