"""Command line used by the ./adsiem entrypoint inside the installer image.

Run as ``python -m adsiem_installer.cli``. Never prints secret values.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from .bundle import BundleError, verify_manifest
from .inventory import Inventory, load_inventory, validate
from .render import render
from .secrets import ensure_vault

ANSIBLE_DIR = Path(__file__).resolve().parents[1] / "ansible"
PLAYBOOKS = {"preflight": "preflight.yml", "install": "site.yml", "status": "status.yml"}
NOT_IMPLEMENTED = ("add-node", "upgrade")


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
    groups: dict = {"data": {"hosts": {}}, "app": {"hosts": {}}}
    for n in inv.nodes:
        host = {"ansible_host": n.address, "node_name": n.name}
        for role in n.roles:
            groups[role]["hosts"][n.name] = host
    hosts = {n.name: {"ansible_host": n.address, "node_name": n.name} for n in inv.nodes}
    return {"all": {"hosts": hosts, "children": {k: v for k, v in groups.items() if v["hosts"]}}}


def _run_playbook(name: str, args: argparse.Namespace) -> int:
    inv = _load_valid(args.inventory)
    extra = {"inventory_file": str(Path(args.inventory).resolve()),
             "vault_dir": str(Path(args.vault).resolve())}
    if getattr(args, "bundle", None):
        extra["bundle_dir"] = str(Path(args.bundle).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        hosts = Path(tmp) / "hosts.yml"
        hosts.write_text(yaml.safe_dump(_ansible_inventory(inv)), encoding="utf-8")
        argv = ["ansible-playbook", "-i", str(hosts), "-e", json.dumps(extra),
                str(ANSIBLE_DIR / PLAYBOOKS[name])]
        return subprocess.call(argv, cwd=ANSIBLE_DIR)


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
        sp.add_argument("--bundle")
    for name in NOT_IMPLEMENTED:
        sub.add_parser(name).add_argument("rest", nargs="*")

    args = p.parse_args(argv)
    if args.cmd in NOT_IMPLEMENTED:
        return _fail(f"{args.cmd}: not implemented in this task", 2)
    try:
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
            ensure_vault(Path(args.vault), inv)
            render(inv, Path(args.vault), Path(args.out), bundle_tag=args.bundle_tag)
            return 0
        return _run_playbook(args.cmd, args)
    except (ValueError, OSError, BundleError) as exc:
        return _fail(str(exc))


if __name__ == "__main__":
    sys.exit(main())
