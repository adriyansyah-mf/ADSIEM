"""Inventory model and topology rules for the multi-node installer."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Literal

import yaml

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]*")
ROLES = frozenset({"data", "app"})
SUPPORTED_TOPOLOGIES = ("single", "scale")
# docker: compose projects (default). native: systemd units on the host, no Docker
# (installer/native/install.sh, docs/operations/native-install.md).
RUNTIMES = ("docker", "native")
DEFAULT_PORTS = {"http": 80, "https": 443}

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


@dataclass(frozen=True)
class Node:
    name: str
    address: str
    roles: frozenset[str]
    ssh_port: int | None = None  # None: the SSH default (22 or ssh_config)


@dataclass
class Inventory:
    topology: Literal["single", "scale"]
    nodes: list[Node]
    runtime: str = "docker"
    domain: str | None = None
    vip: str | None = None
    ssh_user: str | None = None
    ssh_key: str | None = None
    storage: dict = field(default_factory=dict)
    # optional (scale): archive to the customer's own S3 instead of the bundled MinIO
    archive_s3: dict = field(default_factory=dict)
    # web ports published by nginx on every app node (scale); default 80 and 443
    ports: dict = field(default_factory=lambda: dict(DEFAULT_PORTS))
    bundle_tag: str | None = None
    explicit_ports: bool = False  # the inventory has a ports: block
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
                ssh_port=item.get("ssh_port"),
            )
        )

    archive = raw.get("archive") or {}
    archive_s3 = archive.get("s3") if isinstance(archive, dict) else None
    if archive and not isinstance(archive, dict):
        load_errors.append("archive must be a mapping")
    if archive_s3 is not None and not isinstance(archive_s3, dict):
        load_errors.append("archive.s3 must be a mapping")
        archive_s3 = None

    raw_ports = raw.get("ports")
    ports = dict(DEFAULT_PORTS)
    if raw_ports is not None and not isinstance(raw_ports, dict):
        load_errors.append("ports must be a mapping")
    elif raw_ports:
        ports.update(raw_ports)

    warnings = []
    vip = raw.get("vip")
    if vip:
        warnings.append("vip is ignored in this release (only used by ha)")

    return Inventory(
        topology=topology,
        nodes=nodes,
        runtime="docker" if raw.get("runtime") is None else str(raw.get("runtime")),
        domain=raw.get("domain"),
        vip=vip,
        ssh_user=raw.get("ssh_user"),
        ssh_key=raw.get("ssh_key"),
        storage=raw.get("storage") or {},
        archive_s3=archive_s3 or {},
        ports=ports,
        explicit_ports=bool(raw_ports),
        bundle_tag=None if raw.get("bundle_tag") is None else str(raw["bundle_tag"]),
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


def _valid_port(val) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= 65535


def _validate_ports(inv: Inventory) -> list[str]:
    if not inv.explicit_ports:
        return []
    if inv.topology != "scale":
        return ["ports is only for topology scale (single is started with docker compose directly)"]
    errors = [f"ports: unknown key {k!r} (expected http, https)"
              for k in sorted(set(inv.ports) - set(DEFAULT_PORTS), key=str)]
    for key in DEFAULT_PORTS:
        if not _valid_port(inv.ports.get(key)):
            errors.append(f"ports.{key} must be a port number 1-65535")
    if not errors and inv.ports["http"] == inv.ports["https"]:
        errors.append("ports.http and ports.https must differ")
    return errors


S3_KEYS = frozenset({"endpoint", "bucket", "region", "prefix", "ca_file"})


def _validate_archive_s3(inv: Inventory) -> list[str]:
    cfg = inv.archive_s3
    if not cfg:
        return []
    if inv.topology != "scale":
        return ["archive.s3 is only for topology scale (single archives to local disk)"]
    errors = [f"archive.s3: unknown key {k!r}" for k in sorted(set(cfg) - S3_KEYS)]
    endpoint = cfg.get("endpoint")
    if not (isinstance(endpoint, str) and re.fullmatch(r"https://[^\s/?#]+(/[^\s?#]*)?", endpoint)):
        errors.append("archive.s3.endpoint must be an https:// URL")
    bucket = cfg.get("bucket")
    if not (isinstance(bucket, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)):
        errors.append("archive.s3.bucket must be a valid bucket name")
    for key in ("region", "prefix", "ca_file"):
        val = cfg.get(key)
        if val is not None and not (isinstance(val, str) and val and val.isprintable()):
            errors.append(f"archive.s3.{key} must be a non-empty string")
    return errors


def validate(inv: Inventory) -> list[str]:
    errors: list[str] = list(inv.load_errors)

    if inv.topology == "ha":
        return errors + ["topology 'ha' is not available in this release (use single or scale)"]
    if inv.topology not in SUPPORTED_TOPOLOGIES:
        return errors + [f"unknown topology {inv.topology!r} (expected single or scale)"]

    if inv.runtime not in RUNTIMES:
        errors.append(f"unknown runtime {inv.runtime!r} (expected docker or native)")
    if inv.ssh_user is not None and not (isinstance(inv.ssh_user, str) and NAME_RE.fullmatch(inv.ssh_user)):
        errors.append(f"ssh_user {inv.ssh_user!r} must match [a-z0-9][a-z0-9-]*")
    if inv.ssh_key is not None and not (
            isinstance(inv.ssh_key, str) and inv.ssh_key and inv.ssh_key.isprintable()):
        errors.append("ssh_key must be a path")
    seen = set()
    for n in inv.nodes:
        label = n.name or "<unnamed>"
        if not n.name:
            errors.append("node without a name")
        elif n.name in seen:
            errors.append(f"duplicate node name {n.name}")
        elif not NAME_RE.fullmatch(n.name):
            errors.append(f"node name {n.name!r} must match [a-z0-9][a-z0-9-]*")
        seen.add(n.name)
        if n.ssh_port is not None and not _valid_port(n.ssh_port):
            errors.append(f"node {label}: ssh_port must be a port number 1-65535")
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
    return errors + _validate_ports(inv) + _validate_archive_s3(inv)


def add_app_node(inv: Inventory, name: str, address: str,
                 roles: tuple[str, ...] | frozenset[str] = ("app",),
                 ssh_port: int | None = None) -> Inventory:
    """Return a copy of a scale inventory with one more app node. Never mutates inv."""
    if inv.topology != "scale":
        raise ValueError("add-node needs topology scale")
    if frozenset(roles) != frozenset({"app"}):
        raise ValueError("only app nodes can be added (a scale install has exactly one data node)")
    if any(n.name == name for n in inv.nodes):
        raise ValueError(f"duplicate node name {name}")
    new = Inventory(
        topology=inv.topology,
        runtime=inv.runtime,
        nodes=[*inv.nodes, Node(name=name, address=address, roles=frozenset({"app"}), ssh_port=ssh_port)],
        domain=inv.domain, vip=inv.vip, ssh_user=inv.ssh_user, ssh_key=inv.ssh_key,
        storage=dict(inv.storage), archive_s3=dict(inv.archive_s3), ports=dict(inv.ports),
        explicit_ports=inv.explicit_ports, bundle_tag=inv.bundle_tag, warnings=list(inv.warnings), load_errors=list(inv.load_errors),
    )
    errors = validate(new)
    if errors:
        raise ValueError("; ".join(errors))
    return new
