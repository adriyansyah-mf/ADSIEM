# worker/worker/exclusion_match.py
"""Whether a policy exclusion (server-api services/agent_policy.py) matches
an event's fields. No database access: policy_exclusions.py applies it to
alerts, and server-api's policy simulation counts what a new exclusion
would hide (server-api copies this module into its image)."""
from __future__ import annotations

import re

IMAGE_FIELDS = ("Image", "process.executable", "SourceImage", "process.name")
PATH_FIELDS = ("TargetFilename", "file.path", "ImageLoaded", "dll.path", "Image", "process.executable",
               "SourceFilename")
HASH_FIELDS = ("file.hash.sha256", "process.hash.sha256", "sha256", "SHA256")
CMD_FIELDS = ("CommandLine", "process.command_line")
_SHA_IN_HASHES = re.compile(r"SHA256=([0-9A-Fa-f]{64})")


def _base(p: str) -> str:
    return re.split(r"[\\/]", p)[-1]


def matches(exclusion: dict, event: dict) -> bool:
    kind, value = exclusion.get("kind"), str(exclusion.get("value") or "")
    if not value:
        return False
    v = value.lower()
    if kind == "image":
        full = "/" in value or "\\" in value
        for f in IMAGE_FIELDS:
            got = str(event.get(f) or "").lower()
            if got and (got == v if full else _base(got) == v):
                return True
    elif kind == "path_prefix":
        return any(str(event.get(f) or "").lower().startswith(v) for f in PATH_FIELDS)
    elif kind == "sha256":
        if any(str(event.get(f) or "").lower() == v for f in HASH_FIELDS):
            return True
        m = _SHA_IN_HASHES.search(str(event.get("Hashes") or event.get("process.hash") or ""))
        return bool(m and m.group(1).lower() == v)
    elif kind == "command_line":
        return any(v in str(event.get(f) or "").lower() for f in CMD_FIELDS)
    return False
