"""Postgres engine construction with an optional multi-host list.

SQLAlchemy cannot parse a host list in the URL, so the hosts go through
connect_args (asyncpg tries them in order and, with target_session_attrs
read-write, settles on the primary). A libpq sslmode in the URL becomes the
asyncpg `ssl` argument (split_sslmode).

The server-api image shares no code with the worker, so this file is a copy of
worker/worker/db_engine.py (parse_hostports inlined).
"""
import os
import ssl

from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine



def parse_hostports(value: str, default_port: int) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            raise ValueError("empty host item")
        host, sep, port = item.partition(":")
        host = host.strip()
        if not host:
            raise ValueError(f"missing host in {item!r}")
        out.append((host, int(port.strip()) if sep else default_port))
    return out


_VERIFY_MODES = ("verify-ca", "verify-full")
_PASSTHROUGH_MODES = ("disable", "allow", "prefer")


def _ca_file() -> str:
    return os.environ.get("DATABASE_CA_CERTS") or os.environ.get("PGSSLROOTCERT") or ""


def ssl_connect_arg(mode: str) -> ssl.SSLContext | str:
    """The asyncpg `ssl` argument for a libpq sslmode. verify-ca/verify-full verify
    against DATABASE_CA_CERTS (else PGSSLROOTCERT), verify-full also checks the host
    name; require verifies with that CA when one is set and only encrypts otherwise.
    disable/allow/prefer pass through, as asyncpg takes them as strings."""
    if mode in _PASSTHROUGH_MODES:
        return mode
    if mode not in ("require", *_VERIFY_MODES):
        raise ValueError(f"unsupported sslmode {mode!r}")
    ca = _ca_file()
    if mode in _VERIFY_MODES and not ca:
        raise ValueError(f"sslmode={mode} needs a CA file: set DATABASE_CA_CERTS or PGSSLROOTCERT")
    if ca:
        ctx = ssl.create_default_context(cafile=ca)
        ctx.check_hostname = mode == "verify-full"
        return ctx
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def split_sslmode(url: str) -> tuple[str | URL, dict]:
    """(url without sslmode, connect_args with asyncpg `ssl`). SQLAlchemy would hand
    sslmode to asyncpg.connect(), which has no such argument. No sslmode: unchanged."""
    u = make_url(url)
    if "sslmode" not in u.query:
        return url, {}
    mode = u.query["sslmode"]
    if not isinstance(mode, str):
        raise ValueError("sslmode given more than once")
    return u.difference_update_query(["sslmode"]), {"ssl": ssl_connect_arg(mode)}


def engine_args(url: str, hosts: str) -> tuple[str | URL, dict]:
    """Return (url, kwargs) for create_async_engine. Empty hosts and no sslmode:
    unchanged."""
    url, connect_args = split_sslmode(url)
    if hosts.strip():
        items = parse_hostports(hosts, 5432)
        url = make_url(url)._replace(host=None, port=None)
        connect_args = {
            "host": [h for h, _ in items],
            "port": [p for _, p in items],
            "target_session_attrs": "read-write",
            **connect_args,
        }
    return url, ({"connect_args": connect_args} if connect_args else {})


def build_engine(url: str, hosts: str, **kwargs) -> AsyncEngine:
    u, extra = engine_args(url, hosts)
    connect_args = {**kwargs.pop("connect_args", {}), **extra.get("connect_args", {})}
    if connect_args:
        kwargs["connect_args"] = connect_args
    kwargs.setdefault("pool_pre_ping", True)
    return create_async_engine(u, **kwargs)
