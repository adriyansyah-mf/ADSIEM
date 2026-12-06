"""Where the archive's bytes live: a small object-store interface and its local-disk backend.

Keys are `/`-separated paths relative to the archive root (`2026/Dec/logs-01.sum`),
whatever the OS, so the same key works on a directory and in a bucket. Methods
are sync, like the rest of the archive layer; callers run them through
asyncio.to_thread. `if_absent=True` is create-if-absent: it raises Exists
instead of replacing, and that is what keeps two writers from both claiming
one chain position."""
from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from typing import BinaryIO, Protocol

from worker import config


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


def as_store(x: Store | Path | str) -> Store:
    return LocalStore(Path(x)) if isinstance(x, (Path, str)) else x


def from_config() -> Store:
    """The archive store the environment asks for."""
    backend = config.ARCHIVE_BACKEND
    if backend == "local":
        return LocalStore(Path(config.ARCHIVE_DIR))
    if backend == "s3":
        raise NotImplementedError("s3 archive backend arrives in a later release")
    raise ValueError(f"unknown ARCHIVE_BACKEND {backend!r} (expected 'local' or 's3')")
