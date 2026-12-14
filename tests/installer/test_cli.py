import subprocess
import sys
from pathlib import Path

import yaml

PKG = Path(__file__).resolve().parents[2] / "installer"


def cli(*args):
    return subprocess.run([sys.executable, "-m", "adsiem_installer.cli", *args],
                          capture_output=True, text=True, cwd=PKG)


def write_inv(tmp_path, data):
    p = tmp_path / "inventory.yml"
    p.write_text(yaml.safe_dump(data))
    return p


SCALE = {"topology": "scale", "nodes": [
    {"name": "node1", "address": "192.0.2.10", "roles": ["data"]},
    {"name": "node2", "address": "192.0.2.11", "roles": ["app"]}]}
GOOD = {"topology": "single", "nodes": [{"name": "node1", "address": "192.0.2.10"}]}


def test_validate_ok(tmp_path):
    assert cli("validate", "--inventory", str(write_inv(tmp_path, GOOD))).returncode == 0


def test_validate_bad(tmp_path):
    r = cli("validate", "--inventory", str(write_inv(tmp_path, {**GOOD, "nodes": []})))
    assert r.returncode == 1 and "exactly one node" in r.stderr


def test_validate_ha_rejected(tmp_path):
    r = cli("validate", "--inventory", str(write_inv(tmp_path, {**GOOD, "topology": "ha"})))
    assert r.returncode == 1 and "not available in this release" in r.stderr


def test_validate_missing_file(tmp_path):
    assert cli("validate", "--inventory", str(tmp_path / "nope.yml")).returncode == 1


def test_render_writes_tree_and_prints_no_secret(tmp_path):
    inv, vault, out = write_inv(tmp_path, GOOD), tmp_path / "vault", tmp_path / "out"
    r = cli("render", "--inventory", str(inv), "--vault", str(vault), "--out", str(out))
    assert r.returncode == 0, r.stderr
    assert (out / "node1" / "docker-compose.yml").is_file() and (out / "node1" / ".env").is_file()
    secrets = (vault / "secrets.env").read_text().splitlines()
    values = [ln.partition("=")[2] for ln in secrets if "=" in ln]
    assert values
    for v in filter(None, values):
        assert v not in r.stdout + r.stderr


def test_render_with_bad_bundle_fails(tmp_path):
    inv = write_inv(tmp_path, GOOD)
    r = cli("render", "--inventory", str(inv), "--vault", str(tmp_path / "v"),
            "--out", str(tmp_path / "o"), "--bundle", str(tmp_path / "nobundle"), "--bundle-tag", "1")
    assert r.returncode == 1


def test_init_vault_creates_vault(tmp_path):
    inv, vault = write_inv(tmp_path, GOOD), tmp_path / "vault"
    r = cli("init-vault", "--inventory", str(inv), "--vault", str(vault))
    assert r.returncode == 0, r.stderr
    assert (vault / "secrets.env").is_file() and (vault / "ca" / "ca.crt").is_file()


def test_unknown_command_exits_2():
    r = cli("frobnicate")
    assert r.returncode == 2


def test_playbook_commands_reject_ha(tmp_path):
    inv = write_inv(tmp_path, {**GOOD, "topology": "ha"})
    r = cli("preflight", "--inventory", str(inv))
    assert r.returncode == 1 and "not available in this release" in r.stderr


# ---- review round 1 ----
import json
import os

from adsiem_installer import cli as cli_mod
from adsiem_installer.inventory import load_inventory, validate

ROOT = Path(__file__).resolve().parents[2]


def test_dockerfile_sets_pythonpath():
    assert "PYTHONPATH=/installer" in (ROOT / "installer" / "Dockerfile").read_text()


def test_module_runs_from_other_directory(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(PKG)}
    r = subprocess.run([sys.executable, "-m", "adsiem_installer.cli", "--help"],
                       capture_output=True, text=True, cwd=tmp_path, env=env)
    assert r.returncode == 0, r.stderr


def test_ansible_inventory_has_ansible_user(tmp_path):
    inv = load_inventory(str(write_inv(tmp_path, {**GOOD, "ssh_user": "deploy", "ssh_key": "/work/k"})))
    assert validate(inv) == []
    host = cli_mod._ansible_inventory(inv)["all"]["hosts"]["node1"]
    assert host["ansible_user"] == "deploy" and host["ansible_ssh_private_key_file"] == "/work/k"


def test_ssh_user_validated(tmp_path):
    inv = load_inventory(str(write_inv(tmp_path, {**GOOD, "ssh_user": "a b;"})))
    assert any("ssh_user" in e for e in validate(inv))


def test_node_name_rules(tmp_path):
    bad = {**GOOD, "nodes": [{"name": "../x", "address": "192.0.2.10"}]}
    assert any("name" in e for e in validate(load_inventory(str(write_inv(tmp_path, bad)))))


def test_gitattributes():
    t = (ROOT / ".gitattributes").read_text()
    assert "installer/adsiem text eol=lf" in t and "*.sh text eol=lf" in t


def _bundle(tmp_path, tamper=False):
    b = tmp_path / "bundle"
    b.mkdir()
    (b / "a.txt").write_text("hello")
    import hashlib
    d = hashlib.sha256(b"hello").hexdigest()
    (b / "manifest.json").write_text(json.dumps(
        {"version": "1.2.3", "files": [{"path": "a.txt", "size": 5, "sha256": d}]}))
    if tamper:
        (b / "a.txt").write_text("HELLO")
    return b


def test_install_bundle_tampered_refuses_before_ansible(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    inv = write_inv(tmp_path, SCALE)
    rc = cli_mod.main(["install", "--inventory", str(inv), "--vault", str(tmp_path / "v"),
                       "--bundle", str(_bundle(tmp_path, tamper=True))])
    assert rc == 1 and not calls


def test_install_bundle_passes_tag(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a[0]) or 0)
    inv = write_inv(tmp_path, SCALE)
    rc = cli_mod.main(["install", "--inventory", str(inv), "--vault", str(tmp_path / "v"),
                       "--bundle", str(_bundle(tmp_path))])
    assert rc == 0
    extra = json.loads(calls[0][calls[0].index("-e") + 1])
    assert extra["bundle_tag"] == "1.2.3" and extra["bundle_dir"].endswith("bundle")


def test_render_refuses_nonempty_out(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "stale").write_text("x")
    r = cli("render", "--inventory", str(write_inv(tmp_path, GOOD)), "--vault", str(tmp_path / "v"),
            "--out", str(out))
    assert r.returncode == 1 and "not empty" in r.stderr


def test_site_clears_render_dir():
    assert "state: absent" in (ROOT / "installer" / "ansible" / "site.yml").read_text()


# ---- final review ----
def test_install_requires_bundle(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    inv = write_inv(tmp_path, SCALE)
    rc = cli_mod.main(["install", "--inventory", str(inv), "--vault", str(tmp_path / "v")])
    assert rc == 1 and not calls
    assert "install needs --bundle <dir>" in capsys.readouterr().err


def test_install_refuses_single(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    inv = write_inv(tmp_path, GOOD)
    rc = cli_mod.main(["install", "--inventory", str(inv), "--vault", str(tmp_path / "v"),
                       "--bundle", str(_bundle(tmp_path))])
    assert rc == 1 and not calls
    assert ("install is not for single; use docker compose -f docker-compose.yml "
            "-f docker-compose.prod.yml up -d") in capsys.readouterr().err


def test_gitignore_has_installer_state():
    lines = (ROOT / ".gitignore").read_text().splitlines()
    for entry in ("/vault/", "/inventory.yml", "/dist/"):
        assert entry in lines


def test_minio_keys_never_prints_keys():
    t = (ROOT / "compose" / "role-data.yml").read_text()
    assert 'adsiem "$$MINIO_ROOT_USER" >/dev/null' in t
    task = (ROOT / "installer" / "ansible" / "roles" / "data" / "tasks" / "main.yml").read_text()
    assert "no_log:" in task.split("one-shot setup jobs")[1]


def test_doc_final_review_items():
    d = (ROOT / "docs" / "operations" / "multi-node-install.md").read_text()
    for needle in ("sha256sum", "unsigned", "Redis", "no TLS", "s3-backup", "root policy",
                   "index pattern", "install needs --bundle"):
        assert needle in d, needle
