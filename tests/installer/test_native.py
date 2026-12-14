"""Native runtime (no Docker): inventory `runtime`, per-node env rendering, CLI routing,
the native playbook and the host installer script."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from adsiem_installer import cli
from adsiem_installer.inventory import load_inventory, validate
from adsiem_installer.render_native import render_native

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "installer" / "native"
ANS = ROOT / "installer" / "ansible"

SCALE = {"topology": "scale", "runtime": "native", "nodes": [
    {"name": "db1", "address": "192.0.2.10", "roles": ["data"]},
    {"name": "app1", "address": "192.0.2.11", "roles": ["app"]},
    {"name": "app2", "address": "192.0.2.12", "roles": ["app"]}]}
SINGLE = {"topology": "single", "runtime": "native", "nodes": [{"name": "n1", "address": "192.0.2.10"}]}


def inv_file(tmp_path, data):
    p = tmp_path / "inventory.yml"
    p.write_text(yaml.safe_dump(data))
    return p


def env_of(path: Path) -> dict:
    out = {}
    for line in path.read_text().splitlines():
        if line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k] = v
    return out


# ------------------------------------------------------------------ inventory

def test_runtime_defaults_to_docker(tmp_path):
    inv = load_inventory(str(inv_file(tmp_path, {k: v for k, v in SINGLE.items() if k != "runtime"})))
    assert inv.runtime == "docker" and validate(inv) == []


@pytest.mark.parametrize("data", [SINGLE, SCALE])
def test_native_runtime_is_valid(tmp_path, data):
    inv = load_inventory(str(inv_file(tmp_path, data)))
    assert inv.runtime == "native" and validate(inv) == []


def test_unknown_runtime_is_rejected(tmp_path):
    inv = load_inventory(str(inv_file(tmp_path, {**SINGLE, "runtime": "podman"})))
    assert any("runtime" in e for e in validate(inv))


# ------------------------------------------------------------------ render

def test_render_native_writes_env_files_per_node(tmp_path):
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, SCALE))), out)
    for node in ("db1", "app1", "app2"):
        assert (out / node / "adsiem.env").is_file()
    assert (out / "app1" / "server-api.env").is_file() and (out / "app1" / "worker.env").is_file()


def test_app_env_points_at_the_data_node_over_tls(tmp_path):
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, SCALE))), out)
    env = env_of(out / "app1" / "adsiem.env")
    assert env["DATABASE_URL"] == ("postgresql+asyncpg://soc:${POSTGRES_PASSWORD}@192.0.2.10:5432/"
                                   "soc_platform?sslmode=verify-full")
    assert env["PGSSLROOTCERT"] == "/etc/adsiem/tls/ca.crt"
    assert env["REDIS_URL"] == "redis://:${REDIS_PASSWORD}@192.0.2.10:6379/0"
    assert env["ELASTICSEARCH_URL"] == "https://192.0.2.10:9200"
    assert env["ELASTICSEARCH_CA_CERTS"] == "/etc/adsiem/tls/ca.crt"
    assert env["ARCHIVE_STORE"] == "s3" and env["ARCHIVE_S3_ENDPOINT"] == "https://192.0.2.10:9000"
    assert env["ADSIEM_RUNTIME"] == "native" and env["ADSIEM_NODE"] == "app1"


def test_each_client_gets_its_own_elasticsearch_account(tmp_path):
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, SCALE))), out)
    api, wrk = env_of(out / "app1" / "server-api.env"), env_of(out / "app1" / "worker.env")
    assert api == {"ELASTICSEARCH_USERNAME": "server-api", "ELASTICSEARCH_PASSWORD": "${ES_SERVER_API_PASSWORD}"}
    assert wrk == {"ELASTICSEARCH_USERNAME": "worker", "ELASTICSEARCH_PASSWORD": "${ES_WORKER_PASSWORD}"}


def test_app_nodes_never_hold_store_root_credentials(tmp_path):
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, SCALE))), out)
    text = (out / "app1" / "adsiem.env").read_text()
    for name in ("ELASTIC_PASSWORD", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"):
        assert "${" + name + "}" not in text
    data = env_of(out / "db1" / "adsiem.env")
    for name in ("POSTGRES_PASSWORD", "REDIS_PASSWORD", "ELASTIC_PASSWORD", "MINIO_ROOT_PASSWORD"):
        assert data[name] == "${" + name + "}"
    assert data["DATA_HOST"] == "192.0.2.10"


def test_render_native_holds_only_placeholders(tmp_path):
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, SCALE))), out)
    for f in out.rglob("*.env"):
        for line in f.read_text().splitlines():
            if "PASSWORD=" in line or "SECRET" in line.split("=")[0]:
                assert "${" in line, f"{f}: {line}"


def test_external_s3_drops_minio(tmp_path):
    data = {**SCALE, "archive": {"s3": {"endpoint": "https://s3.example.com", "bucket": "logs"}}}
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, data))), out)
    db, app = env_of(out / "db1" / "adsiem.env"), env_of(out / "app1" / "adsiem.env")
    assert "MINIO_ROOT_PASSWORD" not in db
    assert app["ARCHIVE_S3_ENDPOINT"] == "https://s3.example.com" and app["ARCHIVE_S3_BUCKET"] == "logs"


def test_custom_ports_reach_nginx(tmp_path):
    out = tmp_path / "out"
    render_native(load_inventory(str(inv_file(tmp_path, {**SCALE, "ports": {"http": 8080, "https": 8443}}))), out)
    env = env_of(out / "app2" / "adsiem.env")
    assert env["HTTP_PORT"] == "8080" and env["HTTPS_PORT"] == "8443"


def test_render_native_is_for_scale(tmp_path):
    with pytest.raises(ValueError, match="single"):
        render_native(load_inventory(str(inv_file(tmp_path, SINGLE))), tmp_path / "out")


# ------------------------------------------------------------------ CLI routing

def _capture(monkeypatch):
    calls = []

    def fake_call(argv, **kw):
        calls.append(argv)
        return 0
    monkeypatch.setattr(cli.subprocess, "call", fake_call)
    return calls


def test_native_install_runs_the_native_playbook_without_a_bundle(tmp_path, monkeypatch):
    calls = _capture(monkeypatch)
    p = inv_file(tmp_path, SCALE)
    assert cli.main(["install", "--inventory", str(p), "--vault", str(tmp_path / "vault")]) == 0
    argv = calls[0]
    assert argv[-1].endswith("site-native.yml")
    assert json.loads(argv[argv.index("-e") + 1])["runtime"] == "native"


def test_native_install_creates_the_vault(tmp_path, monkeypatch):
    _capture(monkeypatch)
    p = inv_file(tmp_path, SCALE)
    assert cli.main(["install", "--inventory", str(p), "--vault", str(tmp_path / "vault")]) == 0
    assert (tmp_path / "vault" / "secrets.env").is_file()
    assert (tmp_path / "vault" / "nodes" / "app2" / "tls.crt").is_file()


def test_native_install_refuses_a_bundle(tmp_path, monkeypatch):
    _capture(monkeypatch)
    p = inv_file(tmp_path, SCALE)
    assert cli.main(["install", "--inventory", str(p), "--vault", str(tmp_path / "v"), "--bundle", str(tmp_path)]) == 1


def test_native_upgrade_reruns_the_native_playbook(tmp_path, monkeypatch):
    calls = _capture(monkeypatch)
    p = inv_file(tmp_path, SCALE)
    assert cli.main(["upgrade", "--inventory", str(p), "--vault", str(tmp_path / "v")]) == 0
    assert calls[0][-1].endswith("site-native.yml")


def test_native_status_and_preflight(tmp_path, monkeypatch):
    calls = _capture(monkeypatch)
    p = inv_file(tmp_path, SCALE)
    assert cli.main(["status", "--inventory", str(p), "--vault", str(tmp_path / "v")]) == 0
    assert cli.main(["preflight", "--inventory", str(p), "--vault", str(tmp_path / "v")]) == 0
    assert calls[0][-1].endswith("status-native.yml")
    assert calls[1][-1].endswith("preflight.yml")
    assert json.loads(calls[1][calls[1].index("-e") + 1])["runtime"] == "native"


def test_single_native_is_installed_on_the_host_not_by_ansible(tmp_path, monkeypatch):
    _capture(monkeypatch)
    p = inv_file(tmp_path, SINGLE)
    assert cli.main(["install", "--inventory", str(p), "--vault", str(tmp_path / "v")]) == 1


# ------------------------------------------------------------------ playbook and host script

def test_native_playbook_order():
    site = yaml.safe_load((ANS / "site-native.yml").read_text())
    names = [play["name"] for play in site]
    assert names.index("Data node") < names.index("First app node") < names.index("Other app nodes")
    first = next(p for p in site if p["name"] == "First app node")
    assert first["hosts"] == "app[0]"
    rest = next(p for p in site if p["name"] == "Other app nodes")
    assert rest["hosts"] == "app[1:]:!data" and rest["serial"] == 1


def test_native_role_runs_the_host_installer():
    t = (ANS / "roles" / "native" / "tasks" / "main.yml").read_text()
    assert "installer/native/install.sh" in t and "--tls-dir" in t and "--env" in t
    assert "no_log: true" in t


def test_preflight_skips_docker_checks_for_native():
    t = (ANS / "roles" / "preflight" / "tasks" / "main.yml").read_text()
    for block in re.split(r"\n- name: ", t):
        if block.startswith("Docker") or "docker compose" in block:
            assert "runtime" in block, block.splitlines()[0]


def test_install_sh_syntax():
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not installed")
    r = subprocess.run([bash, "-n", str(NATIVE / "install.sh")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_units_use_only_installed_paths():
    for unit in (NATIVE / "systemd").iterdir():
        text = unit.read_text()
        for path in re.findall(r"/opt/adsiem/[\w./@-]+", text):
            assert path.startswith(("/opt/adsiem/app", "/opt/adsiem/venv", "/opt/adsiem/bin",
                                    "/opt/adsiem/node", "/opt/adsiem/dashboard")), (unit.name, path)


def test_every_unit_the_installer_names_exists():
    script = (NATIVE / "install.sh").read_text()
    for name in set(re.findall(r"(adsiem[\w@-]*\.(?:service|timer|target))", script)):
        assert (NATIVE / "systemd" / name).is_file(), name


def test_worker_instances_get_distinct_names_and_ports():
    unit = (NATIVE / "systemd" / "adsiem-worker@.service").read_text()
    assert "WORKER_INSTANCE=%i" in unit and "WORKER_HEALTH_PORT=1800%i" in unit


@pytest.mark.parametrize("playbook", ["site-native.yml", "status-native.yml"])
def test_native_playbook_syntax(playbook):
    exe = shutil.which("ansible-playbook")
    if not exe:
        pytest.skip("ansible-playbook not installed")
    if subprocess.run([exe, "--version"], capture_output=True).returncode != 0:
        pytest.skip("ansible-playbook cannot run on this platform (Windows controller unsupported)")
    r = subprocess.run([exe, "--syntax-check", "-i", "localhost,", playbook], cwd=ANS,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
