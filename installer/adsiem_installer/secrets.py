"""Generate secrets and a private CA into the vault. Never rotates existing files."""
from __future__ import annotations

import datetime
import ipaddress
import os
import secrets as _secrets
import string
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .inventory import Inventory

# Names from the multi-node spec, section 5: Postgres (client + replication), Redis,
# ES (a service account per client), MinIO (root + per-service access keys), plus the
# app secrets the renderer's .env references.
SECRET_NAMES = (
    "POSTGRES_PASSWORD",
    "POSTGRES_REPLICATION_PASSWORD",
    "REDIS_PASSWORD",
    "ELASTIC_PASSWORD",
    "ES_SERVER_API_PASSWORD",
    "ES_WORKER_PASSWORD",
    "MINIO_ROOT_USER",
    "MINIO_ROOT_PASSWORD",
    "ARCHIVE_S3_ACCESS_KEY",
    "ARCHIVE_S3_SECRET_KEY",
    "JWT_SECRET",
    "AGENT_ENROLLMENT_TOKEN",
    # opt-in app services (searxng, 9router): no shipped default is allowed on scale
    "SEARXNG_SECRET",
    "NINEROUTER_JWT_SECRET",
    "NINEROUTER_INITIAL_PASSWORD",
    "NINEROUTER_API_KEY_SECRET",
)
# With the customer's own S3 (inventory archive.s3) the installer neither runs MinIO nor
# invents an access key: the operator supplies it in <vault>/archive-s3.env.
BUNDLED_S3_SECRETS = ("MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD",
                      "ARCHIVE_S3_ACCESS_KEY", "ARCHIVE_S3_SECRET_KEY")
EXTERNAL_S3_ENV = "archive-s3.env"
EXTERNAL_S3_CA = "archive-s3-ca.crt"
_ACCESS_KEY_CHARS = string.ascii_uppercase + string.digits
_SECRET_KEY_CHARS = string.ascii_letters + string.digits
_CA_DAYS = 3650
_NODE_DAYS = 825


def _mkdir(path: Path) -> None:
    """Create path and every missing parent with mode 0700 (mkdir mode is masked by umask)."""
    missing = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        cur = cur.parent
    for d in reversed(missing):
        d.mkdir(mode=0o700, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def _write_new(path: Path, data: bytes) -> None:
    """Atomically create path (0600). Never overwrites: os.link fails if it exists."""
    _mkdir(path.parent)
    tmp = path.with_name(f"{path.name}.tmp.{_secrets.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _secret_names(inv: Inventory) -> tuple[str, ...]:
    if inv.archive_s3:
        return tuple(n for n in SECRET_NAMES if n not in BUNDLED_S3_SECRETS)
    return SECRET_NAMES


def _ensure_external_s3(vault: Path, inv: Inventory) -> None:
    """The operator's S3 access key must already be in the vault; their CA is copied in."""
    path = vault / EXTERNAL_S3_ENV
    found = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                found[k.strip()] = v.strip()
    bad = [n for n in ("ARCHIVE_S3_ACCESS_KEY", "ARCHIVE_S3_SECRET_KEY") if not found.get(n)]
    if bad:
        raise RuntimeError(
            f"archive.s3 is set in the inventory: put {', '.join(bad)} in {path} "
            "(lines NAME=value, mode 0600)")
    ca_file = inv.archive_s3.get("ca_file")
    if ca_file and not (vault / EXTERNAL_S3_CA).exists():
        src = Path(ca_file)
        if not src.is_file():
            raise RuntimeError(f"archive.s3.ca_file {ca_file} does not exist")
        cert = src.read_bytes()
        x509.load_pem_x509_certificate(cert)  # a PEM certificate, not some other file
        _write_new(vault / EXTERNAL_S3_CA, cert)


def _ensure_secrets(vault: Path, inv: Inventory) -> None:
    names = _secret_names(inv)
    path = vault / "secrets.env"
    if path.exists():
        found = {}
        for line in path.read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                found[k] = v
        bad = [n for n in names if not found.get(n)]
        if bad:
            raise RuntimeError(
                f"{path} is incomplete or empty for: {', '.join(bad)}; refusing to continue"
            )
        return
    lines = []
    for name in names:
        if name == "MINIO_ROOT_USER":
            value = "adsiem"
        elif name == "ARCHIVE_S3_ACCESS_KEY":
            # MinIO service accounts: access key 3-20 chars, secret key 8-40 chars.
            value = "".join(_secrets.choice(_ACCESS_KEY_CHARS) for _ in range(20))
        elif name == "ARCHIVE_S3_SECRET_KEY":
            value = "".join(_secrets.choice(_SECRET_KEY_CHARS) for _ in range(40))
        else:
            value = _secrets.token_urlsafe(32)
        lines.append(f"{name}={value}")
    _write_new(path, ("\n".join(lines) + "\n").encode())


def _ensure_ca(vault: Path):
    key_p, crt_p = vault / "ca" / "ca.key", vault / "ca" / "ca.crt"
    if key_p.exists() and crt_p.exists():
        key = serialization.load_pem_private_key(key_p.read_bytes(), None)
        return key, x509.load_pem_x509_certificate(crt_p.read_bytes())
    if key_p.exists() or crt_p.exists():
        raise RuntimeError(f"incomplete CA in {vault / 'ca'}: need both ca.key and ca.crt")
    # ECDSA P-256, not Ed25519: Windows (Schannel) browsers reject Ed25519 in the TLS chain.
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("ADSIEM private CA"))
        .issuer_name(_name("ADSIEM private CA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=_CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    _write_new(key_p, _pem_key(key))
    _write_new(crt_p, cert.public_bytes(serialization.Encoding.PEM))
    return key, cert


def _san(name: str, address: str) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = [x509.DNSName(name)]
    try:
        entries.append(x509.IPAddress(ipaddress.ip_address(address)))
    except ValueError:
        if address != name:
            entries.append(x509.DNSName(address))
    return x509.SubjectAlternativeName(entries)


def _ensure_node_cert(vault: Path, ca_key, ca_cert, name: str, address: str) -> None:
    key_p, crt_p = vault / "nodes" / name / "tls.key", vault / "nodes" / name / "tls.crt"
    if key_p.exists() and crt_p.exists():
        return
    if key_p.exists() or crt_p.exists():
        raise RuntimeError(f"incomplete TLS pair for node {name} in {key_p.parent}")
    # ECDSA P-256: the JDK TLS stack (Elasticsearch) may reject Ed25519 PKCS8 keys.
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=_NODE_DAYS))
        .add_extension(_san(name, address), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage(
                [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write_new(key_p, _pem_key(key))
    _write_new(crt_p, cert.public_bytes(serialization.Encoding.PEM))


def ensure_vault(vault: Path, inv: Inventory) -> None:
    """Create missing secrets, CA and node certs. Existing files are never rewritten."""
    vault = Path(vault)
    _mkdir(vault)
    _ensure_secrets(vault, inv)
    if inv.archive_s3:
        _ensure_external_s3(vault, inv)
    ca_key, ca_cert = _ensure_ca(vault)
    for node in inv.nodes:
        _ensure_node_cert(vault, ca_key, ca_cert, node.name, node.address)
