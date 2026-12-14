"""Command line used by the ./adsiem entrypoint inside the installer image.

Run as ``python -m adsiem_installer.cli``. Never prints secret values.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from .bundle import BundleError, verify_manifest
from .inventory import Inventory, add_app_node, load_inventory, validate
from .render import render
from .render_native import render_native
from .secrets import ensure_vault

ANSIBLE_DIR = Path(__file__).resolve().parents[1] / "ansible"
PLAYBOOKS = {"preflight": "preflight.yml", "install": "site.yml", "status": "status.yml",
             "upgrade": "upgrade.yml"}
# runtime native: systemd units on the hosts (installer/native/install.sh), no images
NATIVE_PLAYBOOKS = {"preflight": "preflight.yml", "install": "site-native.yml",
                    "status": "status-native.yml", "upgrade": "site-native.yml"}
NOT_IMPLEMENTED = ()


def _fail(msg: str, code: int = 1) -> int:
    print(f"adsiem: {msg}", file=sys.stderr)
    return code


def _load_valid(path: str) -> Inventory:
    inv = load_inventory(path)
    errors = validate(inv)
    if errors:
        raise ValueError("; ".join(errors))
    return inv


def _ansible_inventory(inv: Inventory) -> dict:
    extra = {}
    if inv.ssh_user:
        extra["ansible_user"] = inv.ssh_user
    if inv.ssh_key:
        extra["ansible_ssh_private_key_file"] = inv.ssh_key
    groups: dict = {"data": {"hosts": {}}, "app": {"hosts": {}}}
    hosts = {}
    for n in inv.nodes:
        host = {"ansible_host": n.address, "node_name": n.name, **extra}
        if n.ssh_port is not None:
            host["ansible_port"] = n.ssh_port
        hosts[n.name] = host
        for role in n.roles:
            groups[role]["hosts"][n.name] = dict(host)
    return {"all": {"hosts": hosts, "children": {k: v for k, v in groups.items() if v["hosts"]}}}


def _verified_bundle(path: str) -> tuple[Path, str]:
    """Verify the bundle manifest and return (dir, version tag)."""
    bundle = Path(path)
    verify_manifest(bundle)
    tag = str(json.loads((bundle / "manifest.json").read_text()).get("version", ""))
    if not re.fullmatch(r"[A-Za-z0-9._-]+", tag):
        raise BundleError("bundle manifest has no valid version")
    return bundle, tag


def _atomic_write_yaml(path: str, raw: dict) -> None:
    """Write YAML to a temp file in the same dir, then rename over path."""
    target = Path(path)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.safe_dump(raw, fh, sort_keys=False)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, target.stat().st_mode & 0o777)
        except OSError:
            pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _record_bundle_tag(path: str, tag: str) -> None:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    if raw.get("bundle_tag") != tag:
        raw["bundle_tag"] = tag
        _atomic_write_yaml(path, raw)


def _run_playbook(name: str, args: argparse.Namespace, limit: str | None = None) -> int:
    inv = _load_valid(args.inventory)
    if inv.runtime == "native":
        return _run_native_playbook(name, args, inv, limit)
    if name == "upgrade" and not getattr(args, "bundle", None):
        raise ValueError("upgrade needs <bundle-dir> (runtime docker)")
    if name == "upgrade" and inv.topology != "scale":
        raise ValueError("upgrade needs topology scale")
    if name == "install" and limit is None:
        if inv.topology == "single":
            raise ValueError("install is not for single; use docker compose -f docker-compose.yml "
                             "-f docker-compose.prod.yml up -d")
        if not getattr(args, "bundle", None):
            raise ValueError("install needs --bundle <dir>")
    extra = {"inventory_file": str(Path(args.inventory).resolve()),
             "vault_dir": str(Path(args.vault).resolve()),
             "app_ports": [inv.ports["http"], inv.ports["https"]]}
    tag = None
    if getattr(args, "bundle", None):
        bundle, tag = _verified_bundle(args.bundle)
        extra["bundle_dir"] = str(bundle.resolve())
        extra["bundle_tag"] = tag
    if inv.archive_s3:
        extra["archive_s3_external"] = True
        extra["archive_s3_ca"] = bool(inv.archive_s3.get("ca_file"))
    if getattr(args, "restart_data", False):
        extra["restart_data"] = True
    with tempfile.TemporaryDirectory() as tmp:
        hosts = Path(tmp) / "hosts.yml"
        hosts.write_text(yaml.safe_dump(_ansible_inventory(inv)), encoding="utf-8")
        argv = ["ansible-playbook", "-i", str(hosts), "-e", json.dumps(extra),
                str(ANSIBLE_DIR / PLAYBOOKS[name])]
        if limit:
            argv[1:1] = ["--limit", limit]
        if os.environ.get("ADSIEM_ASK_BECOME"):
            argv.insert(1, "--ask-become-pass")
        env = {**os.environ, "PYTHONPATH": str(ANSIBLE_DIR.parent)}
        rc = subprocess.call(argv, cwd=ANSIBLE_DIR, env=env)
    if rc == 0 and tag and name in ("install", "upgrade") and limit is None:
        _record_bundle_tag(args.inventory, tag)
    return rc


def _run_native_playbook(name: str, args: argparse.Namespace, inv: Inventory,
                         limit: str | None) -> int:
    """runtime native: the same inventory and vault, systemd instead of compose.
    install and upgrade are one idempotent playbook (no bundle: packages come from the
    distro and vendor repositories)."""
    if inv.topology == "single" and name in ("install", "upgrade"):
        raise ValueError("a single native node is installed on the host itself: "
                         "sudo installer/native/install.sh (./adsiem install does this)")
    if getattr(args, "bundle", None):
        raise ValueError("offline bundles are for runtime docker; a native install uses package repositories")
    if name in ("install", "upgrade"):
        ensure_vault(Path(args.vault), inv)  # missing secrets and certificates only; never rotates
    extra = {"inventory_file": str(Path(args.inventory).resolve()),
             "vault_dir": str(Path(args.vault).resolve()),
             "app_ports": [inv.ports["http"], inv.ports["https"]],
             "runtime": "native",
             # the controller's checkout is what every node installs
             "source_dir": str(ANSIBLE_DIR.parents[1])}
    if inv.archive_s3:
        extra["archive_s3_external"] = True
        extra["archive_s3_ca"] = bool(inv.archive_s3.get("ca_file"))
    for key in ("with_9router", "workers", "api_workers"):
        val = getattr(args, key, None)
        if val not in (None, False):
            extra[key] = val
    with tempfile.TemporaryDirectory() as tmp:
        hosts = Path(tmp) / "hosts.yml"
        hosts.write_text(yaml.safe_dump(_ansible_inventory(inv)), encoding="utf-8")
        argv = ["ansible-playbook", "-i", str(hosts), "-e", json.dumps(extra),
                str(ANSIBLE_DIR / NATIVE_PLAYBOOKS[name])]
        if limit:
            argv[1:1] = ["--limit", limit]
        if os.environ.get("ADSIEM_ASK_BECOME"):
            argv.insert(1, "--ask-become-pass")
        env = {**os.environ, "PYTHONPATH": str(ANSIBLE_DIR.parent)}
        return subprocess.call(argv, cwd=ANSIBLE_DIR, env=env)


def write_node(path: str, name: str, address: str, roles=("app",),
               ssh_port: int | None = None) -> Inventory:
    """Add an app node to the inventory file atomically (temp file in the same dir, then rename)."""
    inv = add_app_node(_load_valid(path), name, address, roles, ssh_port)
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    node = {"name": name, "address": address, "roles": ["app"]}
    if ssh_port is not None:
        node["ssh_port"] = ssh_port
    raw["nodes"] = [*raw["nodes"], node]
    _atomic_write_yaml(path, raw)
    return inv


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="adsiem_installer.cli")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, vault=True):
        sp.add_argument("--inventory", default="/work/inventory.yml")
        if vault:
            sp.add_argument("--vault", default="/work/vault")

    sp = sub.add_parser("validate")
    common(sp, vault=False)
    sp = sub.add_parser("render")
    common(sp)
    sp.add_argument("--out", required=True)
    sp.add_argument("--bundle")
    sp.add_argument("--bundle-tag")
    sp = sub.add_parser("render-native")
    common(sp, vault=False)
    sp.add_argument("--out", required=True)
    sp = sub.add_parser("init-vault")
    common(sp)
    for name in PLAYBOOKS:
        sp = sub.add_parser(name)
        common(sp)
        if name == "install":
            sp.add_argument("--bundle")
        if name in ("install", "upgrade"):
            # runtime native only; passed through to installer/native/install.sh
            sp.add_argument("--with-9router", action="store_true", help="native: also install 9router")
            sp.add_argument("--workers", type=int, help="native: worker processes per app node (1-9)")
            sp.add_argument("--api-workers", type=int, help="native: uvicorn workers per app node")
        if name == "upgrade":
            sp.add_argument("bundle", nargs="?", help="bundle directory (runtime docker)")
            sp.add_argument("--restart-data", action="store_true",
                            help="also recreate data stores whose image changed")
    sp = sub.add_parser("add-node")
    common(sp)
    sp.add_argument("name")
    sp.add_argument("address")
    sp.add_argument("--role", default="app", help="only app is accepted")
    sp.add_argument("--ssh-port", type=int, help="SSH port of the new node (default 22)")
    sp.add_argument("--bundle")
    for name in NOT_IMPLEMENTED:
        sub.add_parser(name).add_argument("rest", nargs="*")

    args = p.parse_args(argv)
    if args.cmd in NOT_IMPLEMENTED:
        return _fail(f"{args.cmd}: not implemented in this task", 2)
    try:
        if args.cmd == "add-node":
            current = _load_valid(args.inventory)
            roles = (args.role,)
            new = add_app_node(current, args.name, args.address, roles, args.ssh_port)
            if current.bundle_tag and not args.bundle:
                raise ValueError(f"add-node needs --bundle <dir> (this cluster was installed from bundle {current.bundle_tag})")
            if args.bundle:
                _verified_bundle(args.bundle)  # before anything is recorded
            # Create only the new node's cert (CA and secrets are never rewritten).
            ensure_vault(Path(args.vault), new)
            write_node(args.inventory, args.name, args.address, roles, args.ssh_port)
            rc = _run_playbook("install", args, limit=f"{args.name},localhost")
            if rc != 0:
                hint = " --bundle <dir>" if (args.bundle or current.bundle_tag) else ""
                print(f"adsiem: node {args.name} is recorded in inventory.yml; "
                      f"finish with: ./adsiem install{hint}", file=sys.stderr)
            return rc
        if args.cmd == "validate":
            _load_valid(args.inventory)
            return 0
        if args.cmd == "render-native":
            out = Path(args.out)
            if out.is_dir() and any(out.iterdir()):
                raise ValueError(f"--out {args.out} is not empty")
            render_native(_load_valid(args.inventory), out)
            return 0
        if args.cmd == "init-vault":
            ensure_vault(Path(args.vault), _load_valid(args.inventory))
            return 0
        if args.cmd == "render":
            inv = _load_valid(args.inventory)
            if args.bundle:
                verify_manifest(Path(args.bundle))
            if Path(args.out).is_dir() and any(Path(args.out).iterdir()):
                raise ValueError(f"--out {args.out} is not empty")
            ensure_vault(Path(args.vault), inv)
            render(inv, Path(args.vault), Path(args.out), bundle_tag=args.bundle_tag)
            return 0
        return _run_playbook(args.cmd, args)
    except (ValueError, OSError, BundleError) as exc:
        return _fail(str(exc))


if __name__ == "__main__":
    sys.exit(main())
