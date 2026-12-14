"""Which worker process this is.

Under Docker every replica is its own container, so the hostname tells them apart.
A native install runs several workers on one host (systemd adsiem-worker@<i>):
WORKER_INSTANCE suffixes the name, WORKER_HEALTH_PORT moves the health server."""
from __future__ import annotations

import os
import socket


def replica_name() -> str:
    host = socket.gethostname()
    inst = os.environ.get("WORKER_INSTANCE", "").strip()
    return f"{host}-{inst}" if inst else host


def health_port() -> int:
    return int(os.environ.get("WORKER_HEALTH_PORT", "8001"))


def health_host() -> str:
    """0.0.0.0 in a container; a native unit binds loopback (the port is local only)."""
    return os.environ.get("WORKER_HEALTH_HOST", "0.0.0.0")
