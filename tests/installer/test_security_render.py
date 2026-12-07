"""Rendered security posture: scale data stores authenticated and TLS, single unchanged.

Elasticsearch and MinIO cannot be run in CI here, so this verifies the rendered YAML
structure only (and that no literal secret is rendered), not a live cluster.
"""
import re
import sys
from pathlib import Path

import yaml

from adsiem_installer.render import render
from adsiem_installer.secrets import SECRET_NAMES
sys.path.insert(0, str(Path(__file__).parent))
from test_render import env_file, scale_inv, services, single_inv

OPTIONAL = ("searxng", "9router")
APP_CLIENTS = ("server-api", "worker", "syslog-receiver", "netflow-collector")


def scale(tmp_path, optional=OPTIONAL):
    return render(scale_inv(2), Path("/v"), tmp_path / "out", optional=optional)


def text_of(d):
    return (d / "docker-compose.yml").read_text()


def flat(svc):
    return yaml.safe_dump(svc)


def test_single_keeps_todays_security_values(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out")
    svcs = services(out["node1"])
    es = svcs["elasticsearch"]["environment"]
    assert es["xpack.security.enabled"] == "false"
    assert not any("ssl" in k for k in es)
    assert "ELASTIC_PASSWORD" not in es
    assert svcs["redis"]["command"] == ["sh", "/usr/local/bin/redis-start.sh"]
    assert "ssl" not in flat(svcs["postgres"])
    text = text_of(out["node1"])
    assert "requirepass" not in text and "minio" not in text.lower() and "/tls" not in text
    assert ":?" not in text


def test_scale_elasticsearch_security_and_tls(tmp_path):
    es = services(scale(tmp_path)["node1"])["elasticsearch"]
    env = es["environment"]
    assert env["xpack.security.enabled"] == "true"
    assert env["xpack.security.http.ssl.enabled"] == "true"
    assert env["xpack.security.transport.ssl.enabled"] == "true"
    for kind in ("http", "transport"):
        assert env[f"xpack.security.{kind}.ssl.key"].endswith("tls.key")
        assert env[f"xpack.security.{kind}.ssl.certificate"].endswith("tls.crt")
        assert env[f"xpack.security.{kind}.ssl.certificate_authorities"].endswith("ca.crt")
    assert env["ELASTIC_PASSWORD"].startswith("${ELASTIC_PASSWORD:?")
    vols = es["volumes"]
    assert any(v.startswith("es_data:") for v in vols)  # base mounts survive the overlay
    assert any(v.startswith("${ADSIEM_TLS_DIR:?") and "tls.key" in v for v in vols)
    assert any(v.startswith("${ADSIEM_CA_FILE:?") for v in vols)
    assert "https://" in flat(es["healthcheck"]) and "http://" not in flat(es["healthcheck"])


def test_scale_es_service_users_are_created(tmp_path):
    svcs = services(scale(tmp_path)["node1"])
    boot = svcs["es-users"]
    assert boot["restart"] == "no"
    script = flat(boot)
    for name in ("ES_SERVER_API_PASSWORD", "ES_WORKER_PASSWORD", "ELASTIC_PASSWORD"):
        assert f"${{{name}:?" in script
    assert "_security/user/" in script and "_security/role/" in script
    assert "elasticsearch" in boot["depends_on"]


def test_scale_redis_requires_password(tmp_path):
    redis = services(scale(tmp_path)["node1"])["redis"]
    assert "--requirepass" in flat(redis["command"])
    assert redis["environment"]["REDIS_PASSWORD"].startswith("${REDIS_PASSWORD:?")
    assert redis["environment"]["REDISCLI_AUTH"].startswith("${REDIS_PASSWORD:?")
    assert any("redis-start.sh" in v for v in redis["volumes"])


def test_scale_postgres_tls_and_scram(tmp_path):
    pg = services(scale(tmp_path)["node1"])["postgres"]
    cmd = flat(pg["command"])
    assert "ssl=on" in cmd and "ssl_cert_file" in cmd and "ssl_key_file" in cmd
    assert "hba_file" in cmd and "password_encryption=scram-sha-256" in cmd
    assert pg["environment"]["POSTGRES_PASSWORD"].startswith("${POSTGRES_PASSWORD:?")
    hba_mount = [v for v in pg["volumes"] if "pg_hba.conf" in v]
    assert hba_mount
    hba = Path(__file__).resolve().parents[2] / "postgres" / "pg_hba.conf"
    rules = [l.split() for l in hba.read_text().splitlines() if l.strip() and not l.startswith("#")]
    assert any(r[0] == "hostssl" and r[-1] == "scram-sha-256" for r in rules)
    assert not any(r[0] == "host" and r[-1] != "reject" for r in rules)
    assert not any(r[-1] == "trust" and r[0] != "local" for r in rules)


def test_scale_minio_tls_and_per_service_keys(tmp_path):
    svcs = services(scale(tmp_path)["node1"])
    minio = svcs["minio"]
    vols = flat(minio["volumes"])
    assert "/root/.minio/certs/public.crt" in vols and "/root/.minio/certs/private.key" in vols
    assert minio["environment"]["MINIO_SERVER_URL"].startswith("https://")
    assert minio["environment"]["MINIO_ROOT_PASSWORD"].startswith("${MINIO_ROOT_PASSWORD:?")
    keys = flat(svcs["minio-keys"])
    assert "ARCHIVE_S3_ACCESS_KEY" in keys and "ARCHIVE_S3_SECRET_KEY" in keys
    assert "svcacct" in keys
    assert svcs["minio-keys"]["restart"] == "no"


def test_scale_clients_use_tls_and_passwords(tmp_path):
    out = scale(tmp_path)
    svcs = services(out["node2"])
    for name in APP_CLIENTS:
        env = svcs[name]["environment"]
        assert "sslmode=verify-full" in env["DATABASE_URL"], name
        assert "${POSTGRES_PASSWORD:?" in env["DATABASE_URL"], name
        assert env["PGSSLROOTCERT"] == "/tls/ca.crt", name
        assert "${REDIS_PASSWORD:?" in env["REDIS_URL"], name
        assert any(v.startswith("${ADSIEM_CA_FILE:?") and v.endswith("/tls/ca.crt:ro")
                   for v in svcs[name]["volumes"]), name
    assert svcs["server-api"]["environment"]["ELASTICSEARCH_USERNAME"] == "server-api"
    assert "${ES_SERVER_API_PASSWORD:?" in svcs["server-api"]["environment"]["ELASTICSEARCH_PASSWORD"]
    assert svcs["worker"]["environment"]["ELASTICSEARCH_USERNAME"] == "worker"
    assert "${ES_WORKER_PASSWORD:?" in svcs["worker"]["environment"]["ELASTICSEARCH_PASSWORD"]
    assert svcs["worker"]["environment"]["ARCHIVE_S3_CA_BUNDLE"] == "/tls/ca.crt"
    # base volumes survive the append
    assert any("mmdb" in v for v in svcs["server-api"]["volumes"])


def test_scale_env_points_clients_at_tls(tmp_path):
    out = scale(tmp_path)
    for name in ("node2", "node3"):
        env = env_file(out[name])
        assert env["ELASTICSEARCH_URL"].startswith("https://")
        assert env["ARCHIVE_S3_ENDPOINT"].startswith("https://")
        assert env["DATA_HOST"] == "192.0.2.10"


def test_scale_has_no_literal_password(tmp_path):
    for d in scale(tmp_path).values():
        data = yaml.safe_load(text_of(d))

        def walk(node, path=""):
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(v, f"{path}.{k}")
            elif isinstance(node, list):
                for v in node:
                    walk(v, path)
            elif isinstance(node, str) and re.search(r"(PASSWORD|SECRET|TOKEN|ACCESS_KEY)\b", path, re.I):
                if path.endswith(("_FILE", "_FILE_DIR")):
                    return
                assert node.startswith("${") or node == "", (d.name, path, node)

        walk(data["services"])
        # a URL with credentials must carry only references
        for m in re.finditer(r"://([^/\s@]*)@", text_of(d)):
            assert "$" in m.group(1) or m.group(1) == "", (d.name, m.group(0))


def test_scale_secrets_fail_closed(tmp_path):
    for d in scale(tmp_path).values():
        text = text_of(d)
        assert ":?" in text
        for fallback in (":-soc}", ":-change-me", ":-bootstrap-token"):
            assert fallback not in text.replace("${POSTGRES_USER:-soc}", ""), (d.name, fallback)
        for ref in re.findall(r"\$\{([A-Z0-9_]+)(:[-?])?", text):
            name, op = ref
            if name in SECRET_NAMES:
                assert op == ":?", (d.name, name)


# The pgvector image has no replication in 1c (single primary); the name stays in the
# vault for the HA phase.
UNUSED_IN_1C = {"POSTGRES_REPLICATION_PASSWORD"}


def test_every_secret_name_is_referenced_by_scale(tmp_path):
    out = scale(tmp_path)
    text = "".join(text_of(d) for d in out.values())
    for name in set(SECRET_NAMES) - UNUSED_IN_1C:
        assert f"${{{name}:?" in text, name


def test_minio_healthcheck_uses_https_without_literal_secret(tmp_path):
    minio = services(scale(tmp_path)["node1"])["minio"]
    hc = flat(minio["healthcheck"])
    assert "http://" not in hc
    env = flat(minio["environment"])
    assert "MC_HOST_local" in env and "https://" in minio["environment"]["MC_HOST_local"]
    assert "${MINIO_ROOT_PASSWORD:?" in minio["environment"]["MC_HOST_local"]
    assert "--insecure" in hc


def test_env_carries_node_local_tls_paths_not_vault(tmp_path):
    out = render(scale_inv(2), Path("/ctl/vault"), tmp_path / "out")
    for d in out.values():
        env = env_file(d)
        assert env["ADSIEM_TLS_DIR"] == "/etc/adsiem/tls"
        assert env["ADSIEM_CA_FILE"] == "/etc/adsiem/tls/ca.crt"
        assert "/ctl/vault" not in (d / ".env").read_text()


def test_env_secret_placeholders_are_per_role(tmp_path):
    out = scale(tmp_path)
    data = env_file(out["node1"])
    app = env_file(out["node2"])
    for n in ("ELASTIC_PASSWORD", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD",
              "POSTGRES_REPLICATION_PASSWORD"):
        assert n not in app, n
    for n in ("JWT_SECRET", "AGENT_ENROLLMENT_TOKEN"):
        assert n not in data, n
    assert "ELASTIC_PASSWORD" in data and "REDIS_PASSWORD" in app
    # every secret an overlay requires has a placeholder on that node
    for d in out.values():
        refs = set(re.findall(r"\$\{([A-Z0-9_]+):\?", text_of(d))) & set(SECRET_NAMES)
        assert refs <= set(env_file(d)), (d.name, refs - set(env_file(d)))
        assert set(env_file(d)) & set(SECRET_NAMES) <= refs, d.name
