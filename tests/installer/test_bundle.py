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


def _set_files(b, files):
    m = json.loads((b / "manifest.json").read_text())
    m["files"] = files
    (b / "manifest.json").write_text(json.dumps(m))
    return m


def test_symlinked_directory_is_refused_before_reading(tmp_path):
    b = _make_bundle(tmp_path / "b")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_bytes(b"s")
    try:
        (b / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    m = json.loads((b / "manifest.json").read_text())
    m["files"].append({"path": "link/secret", "sha256": hashlib.sha256(b"s").hexdigest(), "size": 1})
    (b / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(BundleError, match="outside"):
        verify_manifest(b)


def test_backslash_path_is_refused(tmp_path):
    b = _make_bundle(tmp_path / "b")
    m = json.loads((b / "manifest.json").read_text())
    m["files"].append({"path": "sub\\..\\x", "sha256": "0" * 64, "size": 0})
    (b / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(BundleError, match="unsafe"):
        verify_manifest(b)


def test_duplicate_entry_is_refused(tmp_path):
    b = _make_bundle(tmp_path / "b")
    m = json.loads((b / "manifest.json").read_text())
    m["files"].append(dict(m["files"][0]))
    (b / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(BundleError, match="duplicate"):
        verify_manifest(b)


def test_empty_file_list_is_refused(tmp_path):
    b = _make_bundle(tmp_path / "b")
    _set_files(b, [])
    with pytest.raises(BundleError, match="empty"):
        verify_manifest(b)


@pytest.mark.parametrize("size", [True, "9", 9.5])
def test_non_int_size_is_refused(tmp_path, size):
    b = _make_bundle(tmp_path / "b")
    m = json.loads((b / "manifest.json").read_text())
    m["files"][0]["size"] = size
    (b / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(BundleError):
        verify_manifest(b)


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
    for d in ("db", "redis", "scripts", "nginx", "postgres", "searxng"):
        if (REPO / d).is_dir():
            shutil.copytree(REPO / d, repo / d, dirs_exist_ok=True)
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


@needs_sh
def test_build_bundle_builds_and_pulls_only_images_never_bind_mount_paths(tmp_path):
    repo, env, calls = _sandbox(tmp_path)
    r = subprocess.run([SH, str(repo / "scripts" / "build-bundle.sh"), "--version", "9.9.9", "--out", str(tmp_path / "out")],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    builds = [ln for ln in calls.read_text().splitlines() if ln.startswith("build ")]
    assert builds
    for ln in builds:
        assert "-t adsiem-" in ln, f"docker build for a non-image entry: {ln}"
    pulls = [ln.split()[1] for ln in calls.read_text().splitlines() if ln.startswith("pull ")]
    assert all(":" in ref or "/" in ref for ref in pulls)


@needs_sh
def test_build_bundle_passes_the_agent_context_to_the_worker_build(tmp_path):
    # worker/Dockerfile builds yaracheck from the named context "agent" (additional_contexts)
    repo, env, calls = _sandbox(tmp_path)
    r = subprocess.run([SH, str(repo / "scripts" / "build-bundle.sh"), "--version", "9.9.9", "--out", str(tmp_path / "out")],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    worker = [ln for ln in calls.read_text().splitlines() if ln.startswith("build ") and "-t adsiem-worker:" in ln]
    assert worker, "no worker build"
    assert "--build-context agent=" in worker[0] and worker[0].split("--build-context agent=")[1].split()[0].endswith("/agent")
    others = [ln for ln in calls.read_text().splitlines() if ln.startswith("build ") and "-t adsiem-server-api:" in ln]
    assert others and "--build-context" not in others[0]


def test_worker_image_installs_yaracheck_from_the_agent_context():
    dockerfile = (REPO / "worker" / "Dockerfile").read_text()
    assert "COPY --from=agent cmd/yaracheck/" in dockerfile
    assert "COPY --from=yaracheck /out/yaracheck /usr/local/bin/yaracheck" in dockerfile
    for f in ("docker-compose.yml", "compose/base.yml"):
        services = (yaml.safe_load((REPO / f).read_text()) or {}).get("services") or {}
        for name, svc in services.items():
            b = svc.get("build")
            if isinstance(b, dict) and b.get("context") == "./worker":
                assert (b.get("additional_contexts") or {}).get("agent") == "./agent", f"{f}: {name}"


def _run_script(repo, env, tmp_path, *args):
    return subprocess.run([SH, str(repo / "scripts" / "build-bundle.sh"), *args],
                          env=env, capture_output=True, text=True)


@needs_sh
def test_build_bundle_copies_every_bind_mount_source(tmp_path):
    repo, env, _ = _sandbox(tmp_path)
    (repo / "extra").mkdir()
    (repo / "extra" / "a.conf").write_text("a\n")
    (repo / "extra" / "b.conf").write_text("b\n")
    prod = repo / "docker-compose.prod.yml"
    prod.write_text(prod.read_text() + (
        "  zz-short:\n    image: busybox:1\n    volumes:\n    - ./extra/a.conf:/a:ro\n"
        "  zz-long:\n    image: busybox:1\n    volumes:\n    - type: bind\n      source: ./extra/b.conf\n      target: /b\n"))
    out = tmp_path / "out"
    r = _run_script(repo, env, tmp_path, "--version", "1.0.0", "--out", str(out))
    assert r.returncode == 0, r.stderr
    b = out / "adsiem-bundle-1.0.0"
    for rel in ("db/init.sql", "redis/start.sh", "scripts/backup.sh", "scripts/update-geoip.sh",
                "postgres/pg_hba.conf", "nginx/nginx.prod.conf", "searxng", "extra/a.conf", "extra/b.conf"):
        assert (b / rel).exists(), rel
    verify_manifest(b)


@needs_sh
def test_build_bundle_refuses_a_missing_bind_mount_source(tmp_path):
    repo, env, _ = _sandbox(tmp_path)
    prod = repo / "docker-compose.prod.yml"
    prod.write_text(prod.read_text() + "  zz:\n    image: busybox:1\n    volumes:\n    - ./nope/file:/x:ro\n")
    r = _run_script(repo, env, tmp_path, "--version", "1.0.0", "--out", str(tmp_path / "out"))
    assert r.returncode == 2
    assert "nope/file" in r.stderr


@needs_sh
@pytest.mark.parametrize("bad", ["../x", "a/b", "", "a b"])
def test_build_bundle_refuses_a_bad_version_and_removes_nothing(tmp_path, bad):
    repo, env, calls = _sandbox(tmp_path)
    out = tmp_path / "out"
    keep = out / "x"
    keep.mkdir(parents=True)
    (keep / "keep").write_text("k")
    r = _run_script(repo, env, tmp_path, "--version", bad, "--out", str(out))
    assert r.returncode != 0
    assert (keep / "keep").exists() and not calls.exists()


@needs_sh
def test_build_bundle_refuses_an_empty_out(tmp_path):
    repo, env, calls = _sandbox(tmp_path)
    r = _run_script(repo, env, tmp_path, "--version", "1.0.0", "--out", "")
    assert r.returncode != 0 and not calls.exists()


@needs_sh
def test_build_bundle_without_installer_dockerfile_exits_2(tmp_path):
    repo, env, calls = _sandbox(tmp_path)
    (repo / "installer" / "Dockerfile").unlink()
    r = _run_script(repo, env, tmp_path, "--version", "1.0.0", "--out", str(tmp_path / "out"))
    assert r.returncode == 2 and not calls.exists()


@needs_sh
def test_failed_docker_save_leaves_no_manifest(tmp_path):
    repo, env, calls = _sandbox(tmp_path)
    stub = Path(env["PATH"].split(os.pathsep)[0]) if False else tmp_path / "bin" / "docker"
    stub.write_text('#!/bin/sh\nif [ "$1" = save ]; then exit 1; fi\nexit 0\n')
    out = tmp_path / "out"
    r = _run_script(repo, env, tmp_path, "--version", "1.0.0", "--out", str(out))
    assert r.returncode != 0
    assert not (out / "adsiem-bundle-1.0.0" / "manifest.json").exists()


def test_path_resolving_outside_is_refused_without_hashing(tmp_path, monkeypatch):
    """Portable M1 check (real symlinks are unavailable on some hosts)."""
    from adsiem_installer import bundle as bmod
    b = _make_bundle(tmp_path / "b")
    m = json.loads((b / "manifest.json").read_text())
    m["files"].append({"path": "link/secret", "sha256": "0" * 64, "size": 1})
    (b / "manifest.json").write_text(json.dumps(m))
    real = Path.resolve
    monkeypatch.setattr(Path, "resolve",
                        lambda self, *a, **k: tmp_path / "outside" / "secret" if "link" in self.parts else real(self, *a, **k))
    hashed = []
    real_sha = bmod._sha256
    monkeypatch.setattr(bmod, "_sha256", lambda p: hashed.append(p) or real_sha(p))
    with pytest.raises(BundleError, match="outside"):
        verify_manifest(b)
    assert not any("link" in Path(p).parts for p in hashed)


@needs_sh
def test_build_bundle_never_ships_runtime_cert_key_or_geoip_dirs(tmp_path):
    repo, env, _ = _sandbox(tmp_path)
    for rel, name in (("nginx/certs", "privkey.pem"), ("mmdb", "x.mmdb"), ("nginx/acme", "tok")):
        (repo / rel).mkdir(parents=True, exist_ok=True)
        (repo / rel / name).write_text("secret\n")
    out = tmp_path / "out"
    r = _run_script(repo, env, tmp_path, "--version", "1.0.0", "--out", str(out))
    assert r.returncode == 0, r.stderr
    b = out / "adsiem-bundle-1.0.0"
    for rel in ("nginx/certs", "mmdb", "nginx/acme"):
        assert (b / rel).is_dir() and not any((b / rel).iterdir()), rel
