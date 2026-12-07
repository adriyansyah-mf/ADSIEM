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
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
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
    load_errors: list[str] = field(default_factory=list)


def load_inventory(path: str) -> Inventory:
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: malformed YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: inventory must be a YAML mapping")

    topology = raw.get("topology")
    load_errors: list[str] = []
    nodes = []
    raw_nodes = raw.get("nodes")
    if raw_nodes is None:
        raw_nodes = []
    if not isinstance(raw_nodes, list):
        load_errors.append("nodes must be a list")
        raw_nodes = []
    for idx, item in enumerate(raw_nodes, start=1):
        if not isinstance(item, dict):
            load_errors.append(f"node {idx} must be a mapping")
            continue
        roles = item.get("roles")
        if roles is None:
            roles = ["data", "app"] if topology == "single" else []
        elif not isinstance(roles, list):
            load_errors.append(f"node {idx}: roles must be a list")
            roles = []
        name, address = item.get("name"), item.get("address")
        nodes.append(
            Node(
                name="" if name is None else str(name),
                address="" if address is None else str(address),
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
        load_errors=load_errors,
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
    return bool(_HOSTNAME_RE.fullmatch(address))


def validate(inv: Inventory) -> list[str]:
    errors: list[str] = list(inv.load_errors)

    if inv.topology == "ha":
        return errors + ["topology 'ha' is not available in this release (use single or scale)"]
    if inv.topology not in SUPPORTED_TOPOLOGIES:
        return errors + [f"unknown topology {inv.topology!r} (expected single or scale)"]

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
        if inv.topology == "single" and n.roles != ROLES:
            errors.append(f"node {label}: topology single requires roles data and app")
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
