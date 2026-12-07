"""python -m worker.archive verify [--links-only] | restore YYYY-MM-DD"""
from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx

from worker import es_client
from worker.archive import chain
from worker.archive import es as arch_es
from worker.archive import store as archive_store
from worker.archive.store import LocalStore, Store


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # usage errors exit 2 (argparse default), on stderr
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")


def _day(s: str) -> date:
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a date (YYYY-MM-DD): {s!r}")


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="python -m worker.archive")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    v = sub.add_parser("verify", help="check both chains")
    v.add_argument("--links-only", action="store_true", help="check the links, not the .gz hashes")
    r = sub.add_parser("restore", help="re-index one day of logs into Elasticsearch")
    r.add_argument("day", type=_day, metavar="YYYY-MM-DD")
    for s in (v, r):
        s.add_argument("--root", default=None,
                       help="local archive directory (default: the configured archive store)")
    return p


def _where(store: Store) -> str:
    return str(store.root) if isinstance(store, LocalStore) else store.name


def _verify(root: Store, links_only: bool) -> int:
    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
    bad = False
    for name in chain.CHAINS:
        v = chain.verify(root, name, hashes=not links_only, until=yesterday)
        if v.anchor:
            print(f"{name}: anchor {v.anchor.key.rsplit('/', 1)[-1]} seq {v.anchor.seq}")
        else:
            print(f"{name}: no files")
        for prob in v.problems:
            print(f"{name}: {prob}")
        for d in v.missing_days:
            print(f"{name}: warning: missing day {d.isoformat()}")
        bad = bad or bool(v.problems)  # missing days are warnings: zero-log days are never archived
    return 1 if bad else 0


async def _restore(root: Store, day: date) -> int:
    files = chain.day_sums(root, "logs", day)
    if not files:
        print(f"no archive file for {day.isoformat()} in {_where(root)}", file=sys.stderr)
        return 2
    client = es_client._get_client()
    try:
        n = await arch_es.restore_day(root, client, day)
    except (httpx.HTTPError, arch_es.ArchiveError) as exc:
        print(f"restore failed: {str(exc) or type(exc).__name__}", file=sys.stderr)
        return 1
    finally:
        await client.aclose()
    print(f"restored {n} documents from {len(files)} files")
    return 0


def main(argv: list[str]) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:  # argparse exits; callers get the code (2 on usage errors, 0 on --help)
        return int(e.code or 0)
    root = LocalStore(Path(args.root)) if args.root else archive_store.from_config()
    if args.cmd == "verify":
        return _verify(root, args.links_only)
    return asyncio.run(_restore(root, args.day))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
