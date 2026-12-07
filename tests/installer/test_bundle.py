"""Offline bundle: manifest verification and scripts/build-bundle.sh (docker is always a stub)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from adsiem_installer.bundle import BundleError, verify_manifest

REPO = Path(__file__).resolve().parents[2]
SH = shutil.which("sh") or shutil.which("bash")


def _make_bundle(root: Path) -> Path:
    files = {"images/images.tar": b"tar-bytes", "compose/base.yml": b"services: {}\n", "rules/r.yaml": b"id: 1\n"}
    entries = []
    for rel, data in sorted(files.items()):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        entries.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
    (root / "manifest.json").write_text(json.dumps({"version": "1.0.0", "files": entries}))
    return root


def test_intact_bundle_passes(tmp_path):
    verify_manifest(_make_bundle(tmp_path))


def test_altered_file_is_refused(tmp_path):
    b = _make_bundle(tmp_path)
    (b / "images/images.tar").write_bytes(b"tar-bytez")
    with pytest.raises(BundleError, match="images/images.tar"):
        verify_manifest(b)


def test_file_absent_from_manifest_is_refused(tmp_path):
    b = _make_bundle(tmp_path)
    (b / "rules/extra.yaml").write_text("id: 2\n")
    with pytest.raises(BundleError, match="extra.yaml"):
        verify_manifest(b)


def test_missing_listed_file_is_refused(tmp_path):
    b = _make_bundle(tmp_path)
    (b / "rules/r.yaml").unlink()
    with pytest.raises(BundleError, match="r.yaml"):
        verify_manifest(b)


def test_missing_manifest_is_refused(tmp_path):
    with pytest.raises(BundleError):
        verify_manifest(tmp_path)


def test_path_escaping_the_bundle_is_refused(tmp_path):
    b = _make_bundle(tmp_path / "b")
    m = json.loads((b / "manifest.json").read_text())
    m["files"].append({"path": "../outside", "sha256": "0" * 64, "size": 0})
    (b / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(BundleError):
        verify_manifest(b)


# ---- scripts/build-bundle.sh ----

needs_sh = pytest.mark.skipif(SH is None, reason="needs a POSIX shell")


def _sandbox(tmp_path):
    """A repo copy holding the real compose files and the script, with a recording docker stub."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(REPO / "scripts" / "build-bundle.sh", repo / "scripts")
    shutil.copytree(REPO / "compose", repo / "compose")
    for f in ("docker-compose.yml", "docker-compose.prod.yml"):
        shutil.copy(REPO / f, repo / f)
    for d in ("rules", "decoders"):
        (repo / d).mkdir()
        (repo / d / "x.yaml").write_text("a: 1\n")
    (repo / "installer").mkdir()
    (repo / "installer" / "Dockerfile").write_text("FROM scratch\n")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    calls = tmp_path / "docker-calls"
    (bin_ / "docker").write_text(
        '#!/bin/sh\necho "$*" >> ' + calls.as_posix() + '\n'
        'if [ "$1" = save ]; then while [ $# -gt 0 ]; do [ "$1" = -o ] && echo img > "$2"; shift; done; fi\nexit 0\n')
    (bin_ / "docker").chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_.as_posix()}:{os.environ['PATH']}"}
    return repo, env, calls


def _expected_images(repo):
    images, build_only = set(), set()
    for f in ("compose/base.yml", "compose/role-data.yml", "compose/role-app.yml", "compose/single.yml",
              "docker-compose.yml", "docker-compose.prod.yml"):
        for name, svc in ((yaml.safe_load((repo / f).read_text()) or {}).get("services") or {}).items():
            if svc.get("image"):
                images.add(svc["image"])
            elif svc.get("build"):
                build_only.add(name)
    return images, build_only


@needs_sh
def test_build_bundle_refuses_without_version(tmp_path):
    repo, env, calls = _sandbox(tmp_path)
    r = subprocess.run([SH, str(repo / "scripts" / "build-bundle.sh"), "--out", str(tmp_path / "out")],
                       env=env, capture_output=True, text=True)
    assert r.returncode != 0
    assert "version" in r.stderr.lower()
    assert not calls.exists()


@needs_sh
def test_build_bundle_saves_every_compose_image_and_writes_a_valid_manifest(tmp_path):
    repo, env, calls = _sandbox(tmp_path)
    out = tmp_path / "out"
    r = subprocess.run([SH, str(repo / "scripts" / "build-bundle.sh"), "--version", "9.9.9", "--out", str(out)],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    save = [ln for ln in calls.read_text().splitlines() if ln.startswith("save ")]
    assert len(save) == 1
    images, build_only = _expected_images(repo)
    assert images and build_only
    for img in images:
        assert img in save[0].split()
    for svc in build_only:
        assert f"adsiem-{svc}:9.9.9" in save[0].split()
    assert "adsiem-installer:9.9.9" in save[0].split()
    bundle = out / "adsiem-bundle-9.9.9"
    verify_manifest(bundle)
    assert (bundle / "compose" / "base.yml").is_file()
    assert (bundle / "rules" / "x.yaml").is_file()
    assert (bundle / "decoders" / "x.yaml").is_file()
