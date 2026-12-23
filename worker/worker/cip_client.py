# worker/worker/cip_client.py
"""Signed HTTP client for Central Intel (CIP).

Every request carries an Ed25519 signature and a counter that only goes up. The
protocol is in the CIP repo (docs/protocol/signing.md); tests/fixtures/cip_signing_vector.json
is the shared test vector.
"""
import base64
import hashlib
import json
import os
import time
from collections.abc import AsyncIterator

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import update

from worker.models import CipConnection

TIMEOUT = 15.0
PUT_TIMEOUT = 600.0  # a sample of up to 100 MiB over a slow link


def tls_verify() -> bool | str:
    """TLS trust for CIP, same rule as server-api: CIP_CA_FILE (read at call time)
    names a PEM file to trust for a self-signed or private-CA CIP; unset is
    standard verification."""
    ca_file = os.environ.get("CIP_CA_FILE", "").strip()
    return ca_file if ca_file else True


class CipError(Exception):
    """A non-2xx answer from CIP. code comes from {"error":{"code","message"}}."""

    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(f"CIP {status} {code}: {message}" if message else f"CIP {status} {code}")
        self.status = status
        self.code = code
        self.message = message


def canonical_with_hash(method: str, path_and_query: str, ts: int, counter: int, body_sha256_hex: str) -> str:
    return "\n".join([
        "CIP1",
        method.upper(),
        path_and_query,
        str(ts),
        str(counter),
        body_sha256_hex,
    ])


def canonical(method: str, path_and_query: str, ts: int, counter: int, body: bytes) -> str:
    return canonical_with_hash(method, path_and_query, ts, counter, hashlib.sha256(body).hexdigest())


def sign(seed: bytes, canonical_str: str) -> str:
    return base64.b64encode(Ed25519PrivateKey.from_private_bytes(seed).sign(canonical_str.encode())).decode()


def retriable(exc: Exception) -> bool:
    """Connection errors and 5xx only. A read timeout is never retried: the first request
    may still reach CIP, and a second counter could then look like a duplicate identity."""
    if isinstance(exc, CipError):
        return exc.status >= 500
    return isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout))


def _error_from(resp: httpx.Response) -> CipError:
    code, message = "unknown", ""
    try:
        err = resp.json()["error"]
        code, message = str(err["code"]), str(err.get("message", ""))
    except (ValueError, KeyError, TypeError):
        pass
    return CipError(resp.status_code, code, message)


async def _next_identity(db):
    """Bump the counter and commit it before anything is sent, so a retry after a timeout
    (the request may have arrived) never reuses a value."""
    row = (await db.execute(
        update(CipConnection).where(CipConnection.id == 1)
        .values(counter=CipConnection.counter + 1)
        .returning(CipConnection.counter, CipConnection.cip_url,
                   CipConnection.installation_id, CipConnection.private_key)
    )).one_or_none()
    await db.commit()
    if row is None or not (row.cip_url and row.installation_id and row.private_key):
        raise CipError(0, "not_connected", "no CIP identity stored")
    return row


async def signed_request(db, method: str, path_and_query: str, payload: dict | None = None, *,
                         client: httpx.AsyncClient | None = None) -> httpx.Response:
    """Send a signed request to CIP. The counter is bumped and committed first, so a retry
    after a timeout (the request may have arrived) never reuses a value. httpx errors
    propagate. GET has an empty body; path_and_query is signed and sent exactly as given."""
    row = await _next_identity(db)

    method = method.upper()
    # hashed and sent as is
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
    ts = int(time.time())
    sig = sign(base64.b64decode(row.private_key), canonical(method, path_and_query, ts, row.counter, body))
    headers = {
        "X-CIP-Installation": str(row.installation_id),
        "X-CIP-Timestamp": str(ts),
        "X-CIP-Counter": str(row.counter),
        "X-CIP-Signature": sig,
    }
    if body:
        headers["Content-Type"] = "application/json"
    url = row.cip_url.rstrip("/") + path_and_query  # whole string, never params=
    kwargs = {"headers": headers}
    if body:
        kwargs["content"] = body
    if client is None:
        async with httpx.AsyncClient(timeout=TIMEOUT, verify=tls_verify()) as c:
            resp = await c.request(method, url, **kwargs)
    else:
        resp = await client.request(method, url, timeout=TIMEOUT, **kwargs)
    if not resp.is_success:
        raise _error_from(resp)
    return resp


async def signed_post(db, path: str, payload: dict, *,
                      client: httpx.AsyncClient | None = None) -> httpx.Response:
    """POST payload to CIP (see signed_request)."""
    return await signed_request(db, "POST", path, payload, client=client)


async def signed_put_stream(db, path: str, sha256: str, chunks: AsyncIterator[bytes], size: int, *,
                            client: httpx.AsyncClient | None = None) -> httpx.Response:
    """PUT a sample to CIP. The signature covers the method, the path and `sha256` (the last
    path segment) instead of a body hash: the body is never held in memory, and CIP hashes
    it while it streams in and rejects it when it differs. Content-Length is `size`. The
    counter is bumped and committed first (see signed_request); chunks is consumed once, so
    a retry needs a new iterator. Total timeout PUT_TIMEOUT."""
    row = await _next_identity(db)
    ts = int(time.time())
    sig = sign(base64.b64decode(row.private_key), canonical_with_hash("PUT", path, ts, row.counter, sha256))
    headers = {
        "X-CIP-Installation": str(row.installation_id),
        "X-CIP-Timestamp": str(ts),
        "X-CIP-Counter": str(row.counter),
        "X-CIP-Signature": sig,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(size),
    }
    url = row.cip_url.rstrip("/") + path
    timeout = httpx.Timeout(PUT_TIMEOUT, connect=TIMEOUT)
    if client is None:
        async with httpx.AsyncClient(timeout=timeout, verify=tls_verify()) as c:
            resp = await c.request("PUT", url, headers=headers, content=chunks)
    else:
        resp = await client.request("PUT", url, headers=headers, content=chunks, timeout=timeout)
    if not resp.is_success:
        raise _error_from(resp)
    return resp
