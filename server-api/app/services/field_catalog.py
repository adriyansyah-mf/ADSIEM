"""Field discovery for the Search sidebar: every indexed field in `logs`."""
import time
from typing import TypedDict

from app.core import es_client

_TTL_SECONDS = 300
_CACHE_KEY = "logs"
_cache: dict[str, tuple[float, list]] = {}


class FieldInfo(TypedDict):
    name: str
    type: str
    aggregatable: bool


async def list_fields() -> list[FieldInfo]:
    now = time.monotonic()
    hit = _cache.get(_CACHE_KEY)
    if hit and now - hit[0] < _TTL_SECONDS:
        return hit[1]
    caps = await es_client.field_caps()
    out: list[FieldInfo] = []
    for name, by_type in caps.items():
        if name.startswith("_") or name.endswith(".keyword"):
            continue
        # Object containers have only an "object" entry with no aggregatable flag.
        entries = [v for v in by_type.values() if v.get("type") and v["type"] not in ("object", "nested")]
        if not entries:
            continue
        info = entries[0]  # multi-type field: first non-object type wins
        out.append({"name": name, "type": info["type"], "aggregatable": bool(info.get("aggregatable", False))})
    out.sort(key=lambda f: f["name"])
    _cache[_CACHE_KEY] = (now, out)
    return out
