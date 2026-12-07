import re
import shutil
import subprocess
from pathlib import Path

import pytest

ANS = Path(__file__).resolve().parents[2] / "installer" / "ansible"
ROLES = ANS / "roles"


def _text(*parts):
    return (ANS.joinpath(*parts)).read_text(encoding="utf-8")


def _all_yaml():
    return sorted(ANS.rglob("*.yml"))


def test_syntax_check():
    exe = shutil.which("ansible-playbook")
    if not exe:
        pytest.skip("ansible-playbook not installed")
    if subprocess.run([exe, "--version"], capture_output=True).returncode != 0:
        pytest.skip("ansible-playbook installed but cannot run on this platform (Windows controller unsupported)")
    r = subprocess.run([exe, "--syntax-check", "-i", "localhost,", "site.yml"], cwd=ANS,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_roles_exist():
    for role in ("preflight", "data", "app", "status"):
        assert (ROLES / role / "tasks" / "main.yml").is_file()
    assert (ANS / "site.yml").is_file()


def test_preflight_checks():
    t = _text("roles", "preflight", "tasks", "main.yml")
    assert "262144" in t and "vm.max_map_count" in t
    assert re.search(r"ntp|timedatectl|chrony", t, re.I)
    assert "Docker Compose v2" in t
    for var in ("min_cpu", "min_ram_mb", "min_disk_gb"):
        assert var in t
    assert "ansible_distribution" in t
    assert "wait_for" in t  # ports + reachability between nodes


def test_install_order_data_before_app():
    s = _text("site.yml")
    assert s.index("role: data") < s.index("role: app")
    assert s.index("role: preflight") < s.index("role: data")


def test_es_tls_key_owner_1000_mode_0400():
    t = _text("roles", "data", "tasks", "main.yml")
    m = re.search(r"- name: [^\n]*Elasticsearch[^\n]*key.*?(?=\n- name:|\Z)", t, re.S)
    assert m, "ES key copy task missing"
    block = m.group(0)
    assert re.search(r"owner:\s*['\"]?1000", block)
    assert re.search(r"mode:\s*['\"]?0400", block)


def test_runtime_dirs_recreated():
    t = _text("tasks", "deploy.yml")
    for d in ("mmdb", "nginx/certs", "nginx/acme"):
        assert d in t


def test_bundle_tag_reaches_render():
    assert "bundle_tag" in _text("site.yml") or "bundle_tag" in _text("roles", "app", "tasks", "main.yml")


def test_no_literal_secrets():
    pat = re.compile(r"[A-Z_]*(PASSWORD|SECRET|TOKEN|_KEY)\s*[:=]\s*(?!\s*$)(?!['\"]?\{\{)(?!['\"]?\$)\S+")
    for f in _all_yaml():
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            assert not pat.search(line), f"{f}:{n}: {line}"


def test_yaml_parses():
    import yaml
    for f in _all_yaml():
        assert yaml.safe_load(f.read_text(encoding="utf-8")) is not None, f


def test_dockerfile():
    d = (ANS.parent / "Dockerfile").read_text(encoding="utf-8")
    assert d.startswith("# ") and "FROM python:3.12-slim" in d
    assert "ARG ADSIEM_VERSION" in d
    assert 'ENTRYPOINT ["python", "-m", "adsiem_installer.cli"]' in d
    assert "ansible-core==" in (ANS.parent / "requirements.txt").read_text(encoding="utf-8")
