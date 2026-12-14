"""archive.s3 in the inventory: archive to the customer's own S3, no bundled MinIO."""
import textwrap

import pytest
import yaml

from adsiem_installer import cli
from adsiem_installer.inventory import Inventory, Node, add_app_node, load_inventory, validate
from adsiem_installer.render import render
from adsiem_installer.secrets import ensure_vault

S3 = {"endpoint": "https://s3.example.test", "bucket": "adsiem-archive", "region": "eu-west-1"}


def inv(s3=None, topology="scale"):
    if topology == "single":
        return Inventory("single", [Node("node1", "192.0.2.10", frozenset({"data", "app"}))], archive_s3=s3 or {})
    return Inventory("scale", [Node("node1", "192.0.2.10", frozenset({"data"})),
                               Node("node2", "192.0.2.11", frozenset({"app"}))], archive_s3=s3 or {})


def load(tmp_path, body):
    p = tmp_path / "inventory.yml"
    p.write_text(textwrap.dedent(body))
    return load_inventory(str(p))


def vault_with_keys(tmp_path, ca=None):
    v = tmp_path / "vault"
    v.mkdir()
    (v / "archive-s3.env").write_text("ARCHIVE_S3_ACCESS_KEY=AKIAEXAMPLE\nARCHIVE_S3_SECRET_KEY=s3cr3t\n")
    return v


def rendered(tmp_path, i):
    v = vault_with_keys(tmp_path)
    ensure_vault(v, i)
    out = tmp_path / "out"
    render(i, v, out)
    return out


def test_inventory_reads_archive_s3(tmp_path):
    i = load(tmp_path, """
        topology: scale
        archive: {s3: {endpoint: "https://s3.example.test", bucket: adsiem-archive}}
        nodes:
          - {name: node1, address: 192.0.2.10, roles: [data]}
          - {name: node2, address: 192.0.2.11, roles: [app]}
    """)
    assert i.archive_s3["bucket"] == "adsiem-archive" and validate(i) == []


@pytest.mark.parametrize("bad, msg", [
    ({**S3, "endpoint": "http://s3.example.test"}, "https://"),
    ({**S3, "bucket": "Bad_Bucket"}, "bucket"),
    ({**S3, "colour": "red"}, "unknown key"),
    ({"bucket": "adsiem-archive"}, "endpoint"),
])
def test_invalid_archive_s3(bad, msg):
    assert any(msg in e for e in validate(inv(bad)))


def test_archive_s3_rejected_on_single():
    assert any("only for topology scale" in e for e in validate(inv(S3, "single")))


def test_add_node_keeps_archive_s3():
    assert add_app_node(inv(S3), "node3", "192.0.2.12").archive_s3 == S3


def test_external_s3_drops_minio_and_points_apps_at_it(tmp_path):
    out = rendered(tmp_path, inv(S3))
    data = yaml.safe_load((out / "node1/docker-compose.yml").read_text())
    assert set(data["services"]) == {"postgres", "redis", "elasticsearch", "es-users"}
    assert "minio_data" not in data.get("volumes", {})
    assert "MINIO" not in (out / "node1/.env").read_text()
    env = dict(l.split("=", 1) for l in (out / "node2/.env").read_text().splitlines() if "=" in l)
    assert env["ARCHIVE_S3_ENDPOINT"] == "https://s3.example.test"
    assert env["ARCHIVE_S3_BUCKET"] == "adsiem-archive" and env["ARCHIVE_S3_REGION"] == "eu-west-1"
    app = yaml.safe_load((out / "node2/docker-compose.yml").read_text())["services"]
    for name in ("server-api", "worker"):
        assert "ARCHIVE_S3_CA_BUNDLE" not in app[name]["environment"]  # system roots


def test_bundled_minio_unchanged_without_archive_s3(tmp_path):
    v = tmp_path / "vault"
    ensure_vault(v, inv())
    render(inv(), v, tmp_path / "out")
    data = yaml.safe_load((tmp_path / "out/node1/docker-compose.yml").read_text())
    assert {"minio", "minio-keys"} <= set(data["services"])
    env = dict(l.split("=", 1) for l in (tmp_path / "out/node2/.env").read_text().splitlines() if "=" in l)
    assert env["ARCHIVE_S3_ENDPOINT"] == "https://192.0.2.10:9000"


def test_custom_ca_is_mounted_for_the_archive_only(tmp_path):
    ca = tmp_path / "s3-ca.pem"
    from cryptography import x509  # reuse the vault CA as a valid PEM certificate
    base = tmp_path / "base"
    ensure_vault(base, inv())  # only to obtain a PEM
    ca.write_bytes((base / "ca/ca.crt").read_bytes())
    i = inv({**S3, "ca_file": str(ca)})
    out = rendered(tmp_path, i)
    assert (tmp_path / "vault/archive-s3-ca.crt").read_bytes() == ca.read_bytes()
    app = yaml.safe_load((out / "node2/docker-compose.yml").read_text())["services"]
    worker = app["worker"]
    assert worker["environment"]["ARCHIVE_S3_CA_BUNDLE"] == "/tls/archive-s3-ca.crt"
    assert any(v.endswith(":/tls/archive-s3-ca.crt:ro") for v in worker["volumes"])
    assert any(v.endswith(":/tls/ca.crt:ro") for v in worker["volumes"])  # PG/ES trust unchanged


def test_vault_refuses_without_the_s3_keys(tmp_path):
    with pytest.raises(RuntimeError, match="archive-s3.env"):
        ensure_vault(tmp_path / "vault", inv(S3))


def test_generated_secrets_skip_the_bundled_s3_ones(tmp_path):
    v = vault_with_keys(tmp_path)
    ensure_vault(v, inv(S3))
    names = {l.split("=")[0] for l in (v / "secrets.env").read_text().splitlines()}
    assert not names & {"MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "ARCHIVE_S3_ACCESS_KEY", "ARCHIVE_S3_SECRET_KEY"}
    assert "JWT_SECRET" in names


def test_missing_ca_file_is_an_error(tmp_path):
    with pytest.raises(RuntimeError, match="does not exist"):
        ensure_vault(vault_with_keys(tmp_path), inv({**S3, "ca_file": str(tmp_path / "nope.pem")}))
