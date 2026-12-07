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
