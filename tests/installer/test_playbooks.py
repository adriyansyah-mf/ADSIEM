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


REPO = Path(__file__).resolve().parents[2]


def test_data_role_not_ignored_and_tracked():
    r = subprocess.run(["git", "check-ignore", "-v", "installer/ansible/roles/data/tasks/main.yml"],
                       cwd=REPO, capture_output=True, text=True)
    assert r.stdout.strip() == "", r.stdout
    assert re.search(r"^/data/$", (REPO / ".gitignore").read_text(), re.M)


def test_waits_use_unique_health():
    for p in (("roles", "data", "tasks", "store.yml"), ("roles", "app", "tasks", "main.yml")):
        assert "unique | list) == ['healthy']" in _text(*p)


def test_compose_221_required():
    assert "version('2.21', '<')" in _text("roles", "preflight", "tasks", "main.yml")


def test_oneshots_checked():
    t = _text("roles", "data", "tasks", "main.yml")
    assert "docker compose run --rm" in t and "es-users" in t and "minio-keys" in t


def test_docker_enabled_at_boot():
    t = _text("tasks", "deploy.yml")
    assert "name: docker" in t and "enabled: true" in t and t.index("enabled: true") < t.index("docker load")


def test_probe_uses_used_ports_and_ansible_port():
    t = _text("roles", "preflight", "tasks", "main.yml")
    assert "[5432, 6379, 9200]" in t and "[9000]" in t and "archive_s3_external" in t and "[80, 443]" in t and "ansible_port" in t
    assert "failed_when: false" in t  # ICMP is a warning only


def test_dockerfile_copies_compose_and_context_is_root():
    d = (ANS.parent / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY compose /compose" in d and "COPY installer/adsiem_installer" in d
    b = (REPO / "scripts" / "build-bundle.sh").read_text(encoding="utf-8")
    assert '"$ROOT"\n' in b.split("docker build -t \"adsiem-installer")[1].split("\n")[0] + "\n"


def test_render_dir_default_and_fatal_app_play():
    assert "render_dir" in (ANS / "group_vars" / "all.yml").read_text()
    assert "any_errors_fatal: true" in _text("site.yml")


def test_minio_is_skipped_when_the_customer_has_its_own_s3():
    for rel in (("roles", "data", "tasks", "main.yml"), ("upgrade.yml",)):
        t = _text(*rel)
        assert "archive_s3_external" in t, rel
    assert "ca/ca.crt" in _text("tasks", "deploy.yml")  # where the vault really keeps the CA


def test_ntp_check_accepts_chrony():
    # Hosts running chrony (common on Ubuntu) report synced through `chronyc`,
    # not through timedatectl's NTPSynchronized (which only knows systemd-timesyncd).
    t = _text("roles", "preflight", "tasks", "main.yml")
    assert "chronyc tracking" in t
    assert "Leap status" in t


def test_app_node_gets_its_own_nginx_certificate():
    # nginx on an app node serves TLS from nginx/certs/cert.pem, which the bundle ships empty.
    # The vault already holds this node's certificate; the app role must install it there.
    t = _text("roles", "app", "tasks", "main.yml")
    assert "{{ vault_dir }}/nodes/{{ node_name }}/{{ item.src }}" in t
    assert "nginx/certs/{{ item.dest }}" in t
    assert "{src: tls.crt, dest: cert.pem" in t
    assert "{src: tls.key, dest: key.pem, mode: \"0600\"}" in t


def _task(text, name_fragment):
    m = re.search(r"- name: [^\n]*" + re.escape(name_fragment) + r"[^\n]*.*?(?=\n\s*- name:|\Z)", text, re.S)
    assert m, f"task '{name_fragment}' missing"
    return m.group(0)


def test_deploy_registers_the_ca_copy():
    # A replaced CA (e.g. Ed25519 -> ECDSA) must be noticed so the services that read it restart.
    assert re.search(r"register:\s*ca_copy", _task(_text("tasks", "deploy.yml"), "Copy the CA certificate"))


def test_data_stores_restart_when_their_certificate_changes():
    # `docker compose up -d` does not restart a running container whose mounted cert file changed:
    # MinIO/ES/postgres kept serving the old cert after a rotation and the one-shots failed.
    t = _text("roles", "data", "tasks", "main.yml")
    assert re.search(r"register:\s*node_crt", _task(t, "Copy node certificate"))
    assert re.search(r"register:\s*node_key", _task(t, "Elasticsearch tls.key"))
    assert "tls_changed" in t and "ca_copy" in t
    s = _text("roles", "data", "tasks", "store.yml")
    restart = _task(s, "Restart")
    assert "docker compose restart {{ store }}" in restart
    assert "tls_changed" in restart
    assert s.index("docker compose restart") < s.index("Wait for")


def test_app_services_restart_when_their_certificate_changes():
    t = _text("roles", "app", "tasks", "main.yml")
    assert re.search(r"register:\s*nginx_cert", _task(t, "certificate for nginx"))
    assert "tls_changed" in t and "ca_copy" in t
    # server-api on the first node must not health-wait on the old CA
    first = _task(t, "Restart server-api")
    assert "docker compose restart server-api" in first and "tls_changed" in first
    assert t.index("Restart server-api") < t.index("Wait for server-api")
    last = _task(t, "Restart the app services")
    assert "docker compose restart" in last and "tls_changed" in last
    assert t.index("Start the app services") < t.index("Restart the app services")


def test_upgrade_restarts_app_services_when_the_ca_changes():
    u = _text("upgrade.yml")
    assert "ca_copy" in u and "docker compose restart" in u
