"""Postgres engine construction with an optional multi-host list.

SQLAlchemy cannot parse a host list in the URL, so the hosts go through
connect_args (asyncpg tries them in order and, with target_session_attrs
read-write, settles on the primary).
"""
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from worker.hosts import parse_hostports


def engine_args(url: str, hosts: str) -> tuple[str | URL, dict]:
    """Return (url, kwargs) for create_async_engine. Empty hosts: unchanged."""
    if not hosts.strip():
        return url, {}
    items = parse_hostports(hosts, 5432)
    return make_url(url)._replace(host=None, port=None), {
        "connect_args": {
            "host": [h for h, _ in items],
            "port": [p for _, p in items],
            "target_session_attrs": "read-write",
        }
    }


def build_engine(url: str, hosts: str, **kwargs) -> AsyncEngine:
    u, extra = engine_args(url, hosts)
    connect_args = {**kwargs.pop("connect_args", {}), **extra.get("connect_args", {})}
    if connect_args:
        kwargs["connect_args"] = connect_args
    kwargs.setdefault("pool_pre_ping", True)
    return create_async_engine(u, **kwargs)
