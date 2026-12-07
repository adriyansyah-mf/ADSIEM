"""Offline bundle verification. Runs before any `docker load`: a bundle is trusted only if every
file matches the manifest and nothing unlisted sits beside it."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath

MANIFEST = "manifest.json"


class BundleError(Exception):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_manifest(bundle_dir: Path) -> None:
    bundle_dir = Path(bundle_dir)
    try:
        manifest = json.loads((bundle_dir / MANIFEST).read_text())
        entries = manifest["files"]
        listed = {}
        for e in entries:
            rel = PurePosixPath(e["path"])
            if rel.is_absolute() or ".." in rel.parts or str(rel) in ("", ".") or rel.as_posix() == MANIFEST:
                raise BundleError(f"manifest lists an unsafe path: {e['path']!r}")
            listed[rel.as_posix()] = (str(e["sha256"]).lower(), int(e["size"]))
    except BundleError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BundleError(f"cannot read bundle manifest: {exc!r}") from exc

    for rel, (digest, size) in sorted(listed.items()):
        p = bundle_dir / rel
        if p.is_symlink() or not p.is_file():
            raise BundleError(f"listed file is missing: {rel}")
        if p.stat().st_size != size or _sha256(p) != digest:
            raise BundleError(f"file does not match the manifest: {rel}")

    for p in bundle_dir.rglob("*"):
        if p.is_dir() and not p.is_symlink():
            continue
        rel = p.relative_to(bundle_dir).as_posix()
        if rel != MANIFEST and rel not in listed:
            raise BundleError(f"file is not in the manifest: {rel}")
