"""Builds signed Central Intel content packages for the tests, with throwaway Ed25519 keys
generated at run time. The layout is the one backend/crates/content produces: manifest.json
(canonical: sorted keys, no whitespace), manifest.sig (raw 64 bytes), objects/<sha256>."""
import base64
import hashlib
import io
import itertools
import json
import tarfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SIGMA = """title: {title}
id: 00000000-0000-4000-8000-000000000001
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\{exe}'
  condition: selection
level: {level}
"""
BAD_SIGMA = "title: broken\nlogsource: {product: windows}\ndetection:\n  condition: nosuchselection\n"
DECODER = """name: {name}
log_type: {log_type}
type: regex
pattern: '(?P<user>\\w+) logged in'
fields:
  user.name: user
priority: 50
"""
BAD_DECODER = "name: broken\nlog_type: syslog\ntype: regex\npattern: '(unclosed'\n"
YARA = 'rule {name} {{ strings: $a = "needle" condition: $a }}'


def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def pub_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def sha(body: str) -> str:
    return hashlib.sha256(body.encode()).hexdigest()


def item(kind, name, body, *, ext=None, deprecated=False, sha256_hex=None):
    return {"kind": kind, "name": name, "version": "1.0.0", "sha256_hex": sha256_hex or sha(body),
            "external_id": ext or f"ext-{name}", "deprecated": deprecated, "_body": body}


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


_clock = itertools.count(1_700_000_000)  # each package is newer than the last, as CIP serves them


def build(items, key, *, channel="stable", generated_at=None, sign_other=None, bodies=None):
    """A signed tar.gz. `bodies` maps sha256_hex -> text and overrides what goes into objects/
    (to plant a body that does not match its manifest hash)."""
    generated_at = next(_clock) if generated_at is None else generated_at
    manifest = {"channel": channel, "generated_at": generated_at,
                "items": [{k: v for k, v in i.items() if k != "_body"} for i in items]}
    mj = canonical(manifest)
    sig = (sign_other or key).sign(mj)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        def add(name, data: bytes):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        add("manifest.json", mj)
        add("manifest.sig", sig)
        seen = {}
        for i in items:
            seen.setdefault(i["sha256_hex"], i["_body"])
        for h, body in (seen if bodies is None else bodies).items():
            add(f"objects/{h}", body.encode())
    return buf.getvalue(), base64.b64encode(sig).decode()
