import os
from pathlib import Path

from cryptography import x509

from adsiem_installer.inventory import Inventory, Node
from adsiem_installer.secrets import SECRET_NAMES, ensure_vault


def _inv(*names):
    nodes = [Node("node1", "192.0.2.10", frozenset({"data"}))]
    for i, n in enumerate(names, start=11):
        nodes.append(Node(n, f"192.0.2.{i}", frozenset({"app"})))
    return Inventory(topology="scale", nodes=nodes)


def _snapshot(vault: Path):
    return {p: p.read_bytes() for p in vault.rglob("*") if p.is_file()}


def test_first_run_creates_everything(tmp_path):
    vault = tmp_path / "vault"
    ensure_vault(vault, _inv("node2"))
    for rel in [
        "secrets.env",
        "ca/ca.key",
        "ca/ca.crt",
        "nodes/node1/tls.key",
        "nodes/node1/tls.crt",
        "nodes/node2/tls.key",
        "nodes/node2/tls.crt",
    ]:
        assert (vault / rel).is_file(), rel
    env = dict(
        line.split("=", 1)
        for line in (vault / "secrets.env").read_text().splitlines()
    )
    assert set(env) == set(SECRET_NAMES)
    assert all(v for v in env.values())
    cert = x509.load_pem_x509_certificate((vault / "nodes/node1/tls.crt").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "node1" in san.get_values_for_type(x509.DNSName)
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["192.0.2.10"]
    if os.name == "posix":
        for rel in ["secrets.env", "ca/ca.key", "nodes/node1/tls.key"]:
            assert (vault / rel).stat().st_mode & 0o777 == 0o600, rel
        for rel in ["", "ca", "nodes", "nodes/node1"]:
            assert (vault / rel).stat().st_mode & 0o777 == 0o700, rel


def test_second_run_changes_nothing(tmp_path):
    vault = tmp_path / "vault"
    inv = _inv("node2")
    ensure_vault(vault, inv)
    before = _snapshot(vault)
    ensure_vault(vault, inv)
    assert _snapshot(vault) == before


def test_added_node_only_gets_its_cert(tmp_path):
    vault = tmp_path / "vault"
    ensure_vault(vault, _inv())
    before = _snapshot(vault)
    ensure_vault(vault, _inv("node2"))
    after = _snapshot(vault)
    new = set(after) - set(before)
    assert new == {vault / "nodes/node2/tls.key", vault / "nodes/node2/tls.crt"}
    assert all(after[p] == b for p, b in before.items())
    ca = x509.load_pem_x509_certificate((vault / "ca/ca.crt").read_bytes())
    leaf = x509.load_pem_x509_certificate((vault / "nodes/node2/tls.crt").read_bytes())
    assert leaf.issuer == ca.subject


def test_incomplete_secrets_env_fails_closed(tmp_path):
    import pytest

    vault = tmp_path / "vault"
    inv = _inv("node2")
    ensure_vault(vault, inv)
    path = vault / "secrets.env"
    lines = path.read_text().splitlines()
    last = lines[-1].split("=", 1)[0]
    path.write_text("\n".join(lines[:-1]) + "\n")
    before = _snapshot(vault)
    with pytest.raises(RuntimeError) as exc:
        ensure_vault(vault, inv)
    assert last in str(exc.value)
    assert _snapshot(vault) == before


def test_no_temp_files_left_behind(tmp_path):
    vault = tmp_path / "vault"
    ensure_vault(vault, _inv("node2"))
    assert not [p for p in vault.rglob("*") if ".tmp" in p.name]


def test_node_keys_and_ca_are_ecdsa_p256(tmp_path):
    # Windows (Schannel) browsers reject Ed25519 certificates, so the CA and node keys are P-256.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    vault = tmp_path / "vault"
    ensure_vault(vault, _inv("node2"))
    for node in ("node1", "node2"):
        key = serialization.load_pem_private_key((vault / f"nodes/{node}/tls.key").read_bytes(), None)
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        assert isinstance(key.curve, ec.SECP256R1)
        cert = x509.load_pem_x509_certificate((vault / f"nodes/{node}/tls.crt").read_bytes())
        assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
    ca_key = serialization.load_pem_private_key((vault / "ca/ca.key").read_bytes(), None)
    assert isinstance(ca_key, ec.EllipticCurvePrivateKey)
    assert isinstance(ca_key.curve, ec.SECP256R1)
    ca = x509.load_pem_x509_certificate((vault / "ca/ca.crt").read_bytes())
    assert ca.signature_hash_algorithm is not None  # ECDSA-signed, not Ed25519 (no hash)


def test_archive_access_key_fits_the_s3_limit(tmp_path):
    """MinIO takes a 3-20 char access key and an 8-40 char secret key for a service account."""
    vault = tmp_path / "vault"
    ensure_vault(vault, _inv("node2"))
    env = dict(
        line.split("=", 1)
        for line in (vault / "secrets.env").read_text().splitlines()
    )
    key = env["ARCHIVE_S3_ACCESS_KEY"]
    assert 3 <= len(key) <= 20 and key.isalnum()
    secret = env["ARCHIVE_S3_SECRET_KEY"]
    assert len(secret) == 40 and secret.isalnum()
