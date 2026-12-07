"""Elasticsearch host rotation: round-robin over several nodes, skipping a node
that failed until its cooldown passes. This is a copy of worker/worker/es_hosts.py,
kept separate because the worker and server-api images share no code; change both
together."""
import ssl
import time
from typing import Callable

import httpx

_DOWN_STATUSES = (502, 503, 504)


def client_kwargs(ca_certs: str = "", username: str = "", password: str = "") -> dict:
    """Extra httpx.AsyncClient kwargs for a secured cluster: verify against the CA file
    at `ca_certs`, basic auth when `username` is set. All empty (single topology): {}."""
    kwargs: dict = {}
    if ca_certs:
        kwargs["verify"] = ssl.create_default_context(cafile=ca_certs)
    if username:
        kwargs["auth"] = httpx.BasicAuth(username, password)
    return kwargs


class HostPool:
    def __init__(self, urls: list[str], cooldown: float = 30.0, clock: Callable[[], float] = time.monotonic,
                 client_factory: Callable[[str], httpx.AsyncClient] | None = None,
                 client_kwargs: dict | None = None):
        if not urls:
            raise ValueError("HostPool needs at least one url")
        self.urls = [u.rstrip("/") for u in urls]
        self.cooldown = cooldown
        self._clock = clock
        self._down_until: dict[str, float] = {}
        self._turn = 0
        extra = client_kwargs or {}
        self._factory = client_factory or (lambda base: httpx.AsyncClient(base_url=base, timeout=15, **extra))
        self._clients: dict[str, httpx.AsyncClient] = {}

    def order(self) -> list[str]:
        """Healthy hosts in round-robin order, then the cooling-down hosts last."""
        now = self._clock()
        healthy = [u for u in self.urls if self._down_until.get(u, 0.0) <= now]
        cooling = [u for u in self.urls if u not in healthy]
        if healthy:
            shift = self._turn % len(healthy)
            healthy = healthy[shift:] + healthy[:shift]
        self._turn += 1
        return healthy + cooling

    def mark_down(self, url: str) -> None:
        self._down_until[url.rstrip("/")] = self._clock() + self.cooldown

    def client(self, url: str) -> httpx.AsyncClient:
        if url not in self._clients:
            self._clients[url] = self._factory(url)
        return self._clients[url]

    async def aclose(self) -> None:
        for c in self._clients.values():
            await c.aclose()
        self._clients.clear()


async def request(pool: HostPool, method: str, path: str, **kwargs) -> httpx.Response:
    """Try the pool's hosts in order. A transport error or 502/503/504 marks the
    host down and moves on; any other response returns as is. When every host
    fails, the last exception (or the last 502/503/504 response) comes back."""
    last_exc: Exception | None = None
    last_resp: httpx.Response | None = None
    for base in pool.order():
        try:
            resp = await pool.client(base).request(method, path, **kwargs)
        except httpx.TransportError as exc:
            pool.mark_down(base)
            last_exc, last_resp = exc, None
            continue
        if resp.status_code in _DOWN_STATUSES:
            pool.mark_down(base)
            last_exc, last_resp = None, resp
            continue
        return resp
    if last_resp is not None:
        return last_resp
    assert last_exc is not None
    raise last_exc


class RotatingClient:
    """The slice of httpx.AsyncClient the ES callers use, routed through request()."""

    def __init__(self, pool: HostPool):
        self.pool = pool

    async def request(self, method: str, path: str, **kwargs) -> httpx.Response:
        return await request(self.pool, method, path, **kwargs)

    async def get(self, path: str, **kwargs) -> httpx.Response:
        return await self.request("GET", path, **kwargs)

    async def head(self, path: str, **kwargs) -> httpx.Response:
        return await self.request("HEAD", path, **kwargs)

    async def post(self, path: str, **kwargs) -> httpx.Response:
        return await self.request("POST", path, **kwargs)

    async def put(self, path: str, **kwargs) -> httpx.Response:
        return await self.request("PUT", path, **kwargs)

    async def delete(self, path: str, **kwargs) -> httpx.Response:
        return await self.request("DELETE", path, **kwargs)

    async def aclose(self) -> None:
        await self.pool.aclose()
