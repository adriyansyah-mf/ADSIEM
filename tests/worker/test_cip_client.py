"""The CIP signing vector: canonical string and Ed25519 signature must match the frozen
fixture byte for byte (the CIP backend checks the same file)."""
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from worker.cip_client import CipError, canonical, sign

VECTOR = json.load(open(os.path.join(os.path.dirname(__file__), "../fixtures/cip_signing_vector.json")))


def test_vector_matches():
    body = VECTOR["body"].encode()
    c = canonical(VECTOR["method"], VECTOR["path"], VECTOR["timestamp"], VECTOR["counter"], body)
    assert c == VECTOR["canonical"]
    seed = base64.b64decode(VECTOR["seed_b64"])
    assert sign(seed, c) == VECTOR["signature_b64"]
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    pub.verify(base64.b64decode(VECTOR["signature_b64"]), c.encode())


def test_canonical_empty_body_and_query():
    c = canonical("get", "/a?b=1", 5, 2, b"")
    assert c == "CIP1\nGET\n/a?b=1\n5\n2\n" + hashlib.sha256(b"").hexdigest()


def test_cip_error_attrs():
    e = CipError(401, "revoked", "msg")
    assert (e.status, e.code) == (401, "revoked")


def test_tls_verify_uses_cip_ca_file_when_set(monkeypatch):
    from worker import cip_client

    monkeypatch.delenv("CIP_CA_FILE", raising=False)
    assert cip_client.tls_verify() is True
    monkeypatch.setenv("CIP_CA_FILE", " /etc/adsiem/cip-ca.pem ")
    assert cip_client.tls_verify() == "/etc/adsiem/cip-ca.pem"
    monkeypatch.setenv("CIP_CA_FILE", "  ")
    assert cip_client.tls_verify() is True


VECTOR_GET = json.load(open(os.path.join(os.path.dirname(__file__), "../fixtures/cip_signing_vector_get.json")))


def test_get_vector_matches():
    c = canonical(VECTOR_GET["method"], VECTOR_GET["path"], VECTOR_GET["timestamp"],
                  VECTOR_GET["counter"], VECTOR_GET["body"].encode())
    assert c == VECTOR_GET["canonical"]
    seed = base64.b64decode(VECTOR_GET["seed_b64"])
    assert sign(seed, c) == VECTOR_GET["signature_b64"]
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    pub.verify(base64.b64decode(VECTOR_GET["signature_b64"]), c.encode())


VECTOR_PUT = json.load(open(os.path.join(os.path.dirname(__file__), "../fixtures/cip_signing_vector_put.json")))


def test_put_vector_matches():
    from worker.cip_client import canonical_with_hash

    sha = VECTOR_PUT["path"].rsplit("/", 1)[1]
    assert sha == hashlib.sha256(VECTOR_PUT["body"].encode()).hexdigest()
    c = canonical_with_hash(VECTOR_PUT["method"], VECTOR_PUT["path"], VECTOR_PUT["timestamp"],
                            VECTOR_PUT["counter"], sha)
    assert c == VECTOR_PUT["canonical"]
    seed = base64.b64decode(VECTOR_PUT["seed_b64"])
    assert sign(seed, c) == VECTOR_PUT["signature_b64"]
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    pub.verify(base64.b64decode(VECTOR_PUT["signature_b64"]), c.encode())
