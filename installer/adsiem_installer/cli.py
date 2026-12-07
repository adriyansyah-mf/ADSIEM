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
from .secrets import ensure_vault

ANSIBLE_DIR = Path(__file__).resolve().parents[1] / "ansible"
PLAYBOOKS = {"preflight": "preflight.yml", "install": "site.yml", "status": "status.yml",
             "upgrade": "upgrade.yml"}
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
    for n in inv.nodes:
        host = {"ansible_host": n.address, "node_name": n.name, **extra}
        for role in n.roles:
            groups[role]["hosts"][n.name] = host
    hosts = {n.name: {"ansible_host": n.address, "node_name": n.name, **extra} for n in inv.nodes}
    return {"all": {"hosts": hosts, "children": {k: v for k, v in groups.items() if v["hosts"]}}}


def _run_playbook(name: str, args: argparse.Namespace, limit: str | None = None) -> int:
    inv = _load_valid(args.inventory)
    extra = {"inventory_file": str(Path(args.inventory).resolve()),
             "vault_dir": str(Path(args.vault).resolve())}
    if getattr(args, "bundle", None):
        bundle = Path(args.bundle)
        verify_manifest(bundle)
        tag = str(json.loads((bundle / "manifest.json").read_text()).get("version", ""))
        if not re.fullmatch(r"[A-Za-z0-9._-]+", tag):
            raise BundleError("bundle manifest has no valid version")
        extra["bundle_dir"] = str(bundle.resolve())
        extra["bundle_tag"] = tag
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
        return subprocess.call(argv, cwd=ANSIBLE_DIR, env=env)


def write_node(path: str, name: str, address: str, roles=("app",)) -> Inventory:
    """Add an app node to the inventory file atomically (temp file in the same dir, then rename)."""
    inv = add_app_node(_load_valid(path), name, address, roles)
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    raw["nodes"] = [*raw["nodes"], {"name": name, "address": address, "roles": ["app"]}]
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
    sp = sub.add_parser("init-vault")
    common(sp)
    for name in PLAYBOOKS:
        sp = sub.add_parser(name)
        common(sp)
        if name == "install":
            sp.add_argument("--bundle")
        if name == "upgrade":
            sp.add_argument("bundle")
    sp = sub.add_parser("add-node")
    common(sp)
    sp.add_argument("name")
    sp.add_argument("address")
    sp.add_argument("--role", default="app", help="only app is accepted")
    sp.add_argument("--bundle")
    for name in NOT_IMPLEMENTED:
        sub.add_parser(name).add_argument("rest", nargs="*")

    args = p.parse_args(argv)
    if args.cmd in NOT_IMPLEMENTED:
        return _fail(f"{args.cmd}: not implemented in this task", 2)
    try:
        if args.cmd == "add-node":
            current = _load_valid(args.inventory)
            # Validate and create only the new node's cert (CA and secrets are never rewritten)
            # before touching the inventory file.
            ensure_vault(Path(args.vault), add_app_node(current, args.name, args.address, (args.role,)))
            write_node(args.inventory, args.name, args.address, (args.role,))
            return _run_playbook("install", args, limit=f"{args.name},localhost")
        if args.cmd == "validate":
            _load_valid(args.inventory)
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
