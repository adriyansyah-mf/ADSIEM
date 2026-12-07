"""Inventory model and topology rules for the multi-node installer."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Literal

import yaml

ROLES = frozenset({"data", "app"})
SUPPORTED_TOPOLOGIES = ("single", "scale")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


@dataclass(frozen=True)
class Node:
    name: str
    address: str
    roles: frozenset[str]


@dataclass
class Inventory:
    topology: Literal["single", "scale"]
    nodes: list[Node]
    domain: str | None = None
    vip: str | None = None
    storage: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def load_inventory(path: str) -> Inventory:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raise ValueError("inventory must be a YAML mapping")

    topology = raw.get("topology")
    nodes = []
    for item in raw.get("nodes") or []:
        item = item if isinstance(item, dict) else {}
        roles = item.get("roles")
        if roles is None:
            roles = ["data", "app"] if topology == "single" else []
        elif isinstance(roles, str):
            roles = [roles]
        nodes.append(
            Node(
                name=str(item.get("name", "")),
                address=str(item.get("address", "")),
                roles=frozenset(str(r) for r in roles),
            )
        )

    warnings = []
    vip = raw.get("vip")
    if vip:
        warnings.append("vip is ignored in this release (only used by ha)")

    return Inventory(
        topology=topology,
        nodes=nodes,
        domain=raw.get("domain"),
        vip=vip,
        storage=raw.get("storage") or {},
        warnings=warnings,
    )


def _valid_address(address: str) -> bool:
    if not address:
        return False
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", address):  # looks like an IPv4, but is not valid
        return False
    return bool(_HOSTNAME_RE.match(address))


def validate(inv: Inventory) -> list[str]:
    errors: list[str] = []

    if inv.topology == "ha":
        return ["topology 'ha' is not available in this release (use single or scale)"]
    if inv.topology not in SUPPORTED_TOPOLOGIES:
        return [f"unknown topology {inv.topology!r} (expected single or scale)"]

    seen = set()
    for n in inv.nodes:
        label = n.name or "<unnamed>"
        if not n.name:
            errors.append("node without a name")
        elif n.name in seen:
            errors.append(f"duplicate node name {n.name}")
        seen.add(n.name)
        if not _valid_address(n.address):
            errors.append(f"node {label}: address {n.address!r} is not an IP or hostname")
        unknown = n.roles - ROLES
        if unknown:
            errors.append(f"node {label}: unknown role(s) {', '.join(sorted(unknown))}")
        if inv.topology == "scale" and not n.roles:
            errors.append(f"node {label}: roles are required for topology scale")

    if inv.topology == "single":
        if len(inv.nodes) != 1:
            errors.append("topology single needs exactly one node")
    else:
        data = [n for n in inv.nodes if "data" in n.roles]
        app = [n for n in inv.nodes if "app" in n.roles]
        if len(data) != 1:
            errors.append("topology scale needs exactly one data node")
        if not app:
            errors.append("topology scale needs at least one app node")
    return errors
