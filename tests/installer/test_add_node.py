import pytest
import yaml

from adsiem_installer import cli as cli_mod
from adsiem_installer.inventory import Inventory, Node, add_app_node, validate
from adsiem_installer.render import render
from adsiem_installer.secrets import ensure_vault

DATA = Node("node1", "192.0.2.10", frozenset({"data"}))
APP = Node("node2", "192.0.2.11", frozenset({"app"}))


def scale():
    return Inventory(topology="scale", nodes=[DATA, APP])


def test_adds_app_node_and_renders_one_data_node(tmp_path):
    inv = scale()
    new = add_app_node(inv, "node3", "192.0.2.12")
    assert len(new.nodes) == 3 and len(inv.nodes) == 2  # input not mutated
    assert new.nodes[-1] == Node("node3", "192.0.2.12", frozenset({"app"}))
    assert validate(new) == []
    vault = tmp_path / "vault"
    ensure_vault(vault, new)
    out = tmp_path / "out"
    render(new, vault, out)
    assert (out / "node3" / "docker-compose.yml").is_file()
    assert sum("data" in n.roles for n in new.nodes) == 1


def test_duplicate_refused_twice_in_a_row():
    inv = scale()
    for _ in range(2):
        with pytest.raises(ValueError, match="duplicate node name node2"):
            add_app_node(inv, "node2", "192.0.2.50")


def test_second_add_of_same_name_refused_against_same_file(tmp_path):
    p = tmp_path / "inventory.yml"
    p.write_text(yaml.safe_dump({"topology": "scale", "nodes": [
        {"name": "node1", "address": "192.0.2.10", "roles": ["data"]},
        {"name": "node2", "address": "192.0.2.11", "roles": ["app"]}]}))
    cli_mod.write_node(str(p), "node3", "192.0.2.12")
    with pytest.raises(ValueError, match="duplicate node name node3"):
        cli_mod.write_node(str(p), "node3", "192.0.2.12")
    assert len(yaml.safe_load(p.read_text())["nodes"]) == 3


def test_single_refused():
    inv = Inventory(topology="single", nodes=[Node("node1", "192.0.2.10", frozenset({"data", "app"}))])
    with pytest.raises(ValueError, match="add-node needs topology scale"):
        add_app_node(inv, "node2", "192.0.2.11")


def test_data_node_refused():
    with pytest.raises(ValueError, match="only app nodes can be added"):
        add_app_node(scale(), "node3", "192.0.2.12", roles=("data",))
    with pytest.raises(ValueError, match="only app nodes can be added"):
        add_app_node(scale(), "node3", "192.0.2.12", roles=("data", "app"))


def test_bad_name_or_address_refused():
    with pytest.raises(ValueError):
        add_app_node(scale(), "Bad_Name", "192.0.2.12")
    with pytest.raises(ValueError):
        add_app_node(scale(), "node3", "300.1.1.1")


def test_ca_and_secrets_unchanged_after_add(tmp_path):
    inv = scale()
    vault = tmp_path / "vault"
    ensure_vault(vault, inv)
    ca = (vault / "ca" / "ca.crt").read_bytes()
    cakey = (vault / "ca" / "ca.key").read_bytes()
    sec = (vault / "secrets.env").read_bytes()
    n2 = (vault / "nodes" / "node2" / "tls.crt").read_bytes()
    new = add_app_node(inv, "node3", "192.0.2.12")
    ensure_vault(vault, new)
    assert (vault / "ca" / "ca.crt").read_bytes() == ca
    assert (vault / "ca" / "ca.key").read_bytes() == cakey
    assert (vault / "secrets.env").read_bytes() == sec
    assert (vault / "nodes" / "node2" / "tls.crt").read_bytes() == n2
    assert (vault / "nodes" / "node3" / "tls.crt").is_file()


def test_cli_add_node_limits_playbook_to_new_host(tmp_path, monkeypatch):
    p = tmp_path / "inventory.yml"
    p.write_text(yaml.safe_dump({"topology": "scale", "nodes": [
        {"name": "node1", "address": "192.0.2.10", "roles": ["data"]},
        {"name": "node2", "address": "192.0.2.11", "roles": ["app"]}]}))
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a[0]) or 0)
    rc = cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p),
                       "--vault", str(tmp_path / "v")])
    assert rc == 0
    argv = calls[0]
    assert argv[argv.index("--limit") + 1] == "node3,localhost"
    assert argv[-1].endswith("site.yml")
    assert "node3" in p.read_text()


# ---- review round 1 ----
import json

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from test_cli import _bundle


def _scale_file(tmp_path, **extra):
    p = tmp_path / "inventory.yml"
    p.write_text(yaml.safe_dump({"topology": "scale", **extra, "nodes": [
        {"name": "node1", "address": "192.0.2.10", "roles": ["data"]},
        {"name": "node2", "address": "192.0.2.11", "roles": ["app"]}]}))
    return p


def test_add_node_requires_bundle_when_cluster_installed_from_bundle(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    p = _scale_file(tmp_path, bundle_tag="1.2.3")
    rc = cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p),
                       "--vault", str(tmp_path / "v")])
    assert rc == 1 and not calls and "node3" not in p.read_text()


def test_add_node_requires_bundle_message(tmp_path, capsys):
    p = _scale_file(tmp_path, bundle_tag="1.2.3")
    cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p), "--vault", str(tmp_path / "v")])
    assert "add-node needs --bundle <dir> (this cluster was installed from bundle 1.2.3)" in capsys.readouterr().err


def test_add_node_with_bundle_passes_it_to_playbook(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a[0]) or 0)
    p = _scale_file(tmp_path, bundle_tag="1.2.3")
    rc = cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p),
                       "--vault", str(tmp_path / "v"), "--bundle", str(_bundle(tmp_path))])
    assert rc == 0
    argv = calls[0]
    assert json.loads(argv[argv.index("-e") + 1])["bundle_tag"] == "1.2.3"


def test_add_node_tampered_bundle_records_nothing(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    p = _scale_file(tmp_path, bundle_tag="1.2.3")
    rc = cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p),
                       "--vault", str(tmp_path / "v"), "--bundle", str(_bundle(tmp_path, tamper=True))])
    assert rc == 1 and not calls and "node3" not in p.read_text()
    assert not (tmp_path / "v" / "nodes" / "node3").exists()


def test_add_node_failure_prints_recovery(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: 4)
    p = _scale_file(tmp_path)
    rc = cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p),
                       "--vault", str(tmp_path / "v")])
    err = capsys.readouterr().err
    assert rc == 4
    assert "node node3 is recorded in inventory.yml; finish with: ./adsiem install" in err
    assert "--bundle" not in err


def test_add_node_failure_recovery_mentions_bundle(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: 4)
    p = _scale_file(tmp_path, bundle_tag="1.2.3")
    b = _bundle(tmp_path)
    rc = cli_mod.main(["add-node", "node3", "192.0.2.12", "--inventory", str(p),
                       "--vault", str(tmp_path / "v"), "--bundle", str(b)])
    assert rc == 4
    assert "finish with: ./adsiem install --bundle <dir>" in capsys.readouterr().err


def test_install_with_bundle_records_tag(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: 0)
    p = _scale_file(tmp_path)
    rc = cli_mod.main(["install", "--inventory", str(p), "--vault", str(tmp_path / "v"),
                       "--bundle", str(_bundle(tmp_path))])
    assert rc == 0
    assert yaml.safe_load(p.read_text())["bundle_tag"] == "1.2.3"
