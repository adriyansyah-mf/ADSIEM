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
