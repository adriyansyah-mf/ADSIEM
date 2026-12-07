"""Non-standard ports: SSH per node (ssh_port) and the app nodes' web ports (ports.http/https)."""
import textwrap
from pathlib import Path

import yaml

from adsiem_installer import cli
from adsiem_installer.inventory import load_inventory, validate
from adsiem_installer.render import render
from adsiem_installer.secrets import ensure_vault

ROOT = Path(__file__).resolve().parents[2]

BASE = """\
topology: scale
nodes:
  - {name: node1, address: 192.0.2.10, roles: [data], ssh_port: 2201}
  - {name: node2, address: 192.0.2.11, roles: [app]}
"""


def load(tmp_path, body):
    p = tmp_path / "inventory.yml"
    p.write_text(textwrap.dedent(body))
    return load_inventory(str(p))


def rendered(tmp_path, inv):
    v = tmp_path / "vault"
    ensure_vault(v, inv)
    out = tmp_path / "out"
    render(inv, v, out)
    return out


def nginx(out, node="node2"):
    return yaml.safe_load((out / node / "docker-compose.yml").read_text())["services"]["nginx"]


def test_ssh_port_is_read_and_valid(tmp_path):
    inv = load(tmp_path, BASE)
    assert validate(inv) == []
    assert inv.nodes[0].ssh_port == 2201 and inv.nodes[1].ssh_port is None


def test_ssh_port_out_of_range_is_rejected(tmp_path):
    for bad in ("0", "70000", "abc", "true"):
        inv = load(tmp_path, BASE.replace("ssh_port: 2201", f"ssh_port: {bad}"))
        assert any("ssh_port" in e for e in validate(inv)), bad


def test_ansible_inventory_sets_ansible_port_only_when_given(tmp_path):
    hosts = cli._ansible_inventory(load(tmp_path, BASE))["all"]["hosts"]
    assert hosts["node1"]["ansible_port"] == 2201
    assert "ansible_port" not in hosts["node2"]
    data_group = cli._ansible_inventory(load(tmp_path, BASE))["all"]["children"]["data"]["hosts"]
    assert data_group["node1"]["ansible_port"] == 2201


def test_default_web_ports_are_80_and_443(tmp_path):
    inv = load(tmp_path, BASE)
    assert inv.ports == {"http": 80, "https": 443}
    n = nginx(rendered(tmp_path, inv))
    assert n["ports"] == ["80:80", "443:443"]
    assert "https://$$host:" not in " ".join(n["command"])  # default port: redirect untouched


def test_custom_web_ports_are_published_on_app_nodes(tmp_path):
    inv = load(tmp_path, BASE + "ports: {http: 8080, https: 8444}\n")
    assert validate(inv) == []
    n = nginx(rendered(tmp_path, inv))
    assert n["ports"] == ["8080:80", "8444:443"]


def test_custom_https_port_keeps_the_http_redirect_on_that_port(tmp_path):
    inv = load(tmp_path, BASE + "ports: {https: 8444}\n")
    n = nginx(rendered(tmp_path, inv))
    assert n["ports"] == ["80:80", "8444:443"]
    cmd = " ".join(n["command"])
    assert "https://$$host:8444$$request_uri" in cmd
    # the redirect it rewrites must exist in the shipped config
    assert "return 301 https://$host$request_uri;" in (ROOT / "nginx/nginx.prod.conf").read_text()


def test_bad_web_ports_are_rejected(tmp_path):
    cases = {"{http: 0}": "ports.http", "{https: 65536}": "ports.https", "{ssh: 22}": "unknown key",
             "{http: 8080, https: 8080}": "differ", "[80]": "mapping"}
    for body, msg in cases.items():
        inv = load(tmp_path, BASE + f"ports: {body}\n")
        assert any(msg in e for e in validate(inv)), (body, validate(inv))


def test_web_ports_are_scale_only(tmp_path):
    inv = load(tmp_path, "topology: single\nnodes: [{name: node1, address: 192.0.2.10}]\n"
                         "ports: {https: 8444}\n")
    assert any("ports" in e and "scale" in e for e in validate(inv))


def test_playbooks_get_the_app_ports(tmp_path, monkeypatch):
    p = tmp_path / "inventory.yml"
    p.write_text(BASE + "ports: {http: 8080, https: 8444}\n")
    seen = {}

    def fake_call(argv, **kw):
        seen["extra"] = yaml.safe_load(argv[argv.index("-e") + 1])
        return 0

    monkeypatch.setattr(cli.subprocess, "call", fake_call)
    assert cli.main(["preflight", "--inventory", str(p), "--vault", str(tmp_path / "v")]) == 0
    assert seen["extra"]["app_ports"] == [8080, 8444]


def test_preflight_checks_the_configured_app_ports():
    text = (ROOT / "installer/ansible/roles/preflight/tasks/main.yml").read_text()
    # 80 and 443 appear only as the fallback when app_ports is not passed
    assert text.count("[80, 443]") == text.count("app_ports | default([80, 443])") == 3


def test_add_node_records_ssh_port(tmp_path, monkeypatch):
    p = tmp_path / "inventory.yml"
    p.write_text(BASE)
    monkeypatch.setattr(cli.subprocess, "call", lambda argv, **kw: 0)
    rc = cli.main(["add-node", "--inventory", str(p), "--vault", str(tmp_path / "v"),
                   "node3", "192.0.2.12", "--ssh-port", "2203"])
    assert rc == 0
    nodes = yaml.safe_load(p.read_text())["nodes"]
    assert nodes[-1] == {"name": "node3", "address": "192.0.2.12", "roles": ["app"], "ssh_port": 2203}
    assert load_inventory(str(p)).nodes[-1].ssh_port == 2203


def _run_nginx_script(tmp_path, command):
    """Run the rendered nginx start script against the shipped nginx.prod.conf, minus the exec."""
    import shutil, subprocess
    sh = shutil.which("sh")
    if not sh or not shutil.which("awk"):
        import pytest
        pytest.skip("sh and awk are needed to run the nginx start script")
    script = command[2].replace("$$", "$").split(" && exec nginx")[0]
    conf, out = (ROOT / "nginx/nginx.prod.conf").as_posix(), (tmp_path / "nginx.adsiem.conf").as_posix()
    script = script.replace("/etc/nginx/nginx.adsiem.conf", out).replace("/etc/nginx/nginx.conf", conf)
    subprocess.run([sh, "-c", script], check=True)
    return Path(out).read_text()


def test_installer_nginx_drops_the_public_domain_block(tmp_path):
    # nginx.prod.conf also serves the hosted site's Let's Encrypt cert; an on-prem node has
    # no such file, so the installer starts nginx from a copy without that server block.
    for body in (BASE, BASE + "ports: {https: 8444}\n"):
        n = nginx(rendered(tmp_path, load(tmp_path, body)))
        conf = _run_nginx_script(tmp_path, n["command"])
        assert "letsencrypt" not in conf
        assert "ssl_certificate     /etc/nginx/certs/cert.pem;" in conf
        assert "listen 443 ssl default_server;" in conf and "listen 80;" in conf
        assert conf.count("{") == conf.count("}")
    assert "https://$host:8444$request_uri" in conf
