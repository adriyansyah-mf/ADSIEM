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


def test_add_node_and_upgrade_not_implemented():
    for args in (["add-node", "node2", "192.0.2.21"], ["upgrade", "bundle"]):
        r = cli(*args)
        assert r.returncode == 2 and "not implemented in this task" in r.stderr


def test_playbook_commands_reject_ha(tmp_path):
    inv = write_inv(tmp_path, {**GOOD, "topology": "ha"})
    r = cli("preflight", "--inventory", str(inv))
    assert r.returncode == 1 and "not available in this release" in r.stderr
