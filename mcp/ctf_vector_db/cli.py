"""Command line entrypoint for ctf-vector-db."""

from __future__ import annotations

import argparse
import json
from typing import Any

from .tools import (
    build_exp_index,
    get_exp_record,
    index_status,
    list_exp_filters,
    search_exp,
    search_failures,
    search_success,
    update_exp_index,
)


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)
    result = _dispatch(args)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ctf-vector-db", description="Local exp vector DB CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser("status", help="Show index status")
    status.add_argument("--check-exp", action="store_true", help="Check exp changes against manifest")

    build = subparsers.add_parser("build", help="Build full exp index")
    build.add_argument("--exp-dir", default=None)
    build.add_argument("--dry-run", action="store_true", help="Do not write vectors/index")

    update = subparsers.add_parser("update", help="Incrementally update exp index")
    update.add_argument("--exp-dir", default=None)
    update.add_argument("--dry-run", action="store_true", help="Do not write changes")

    for name, help_text in [
        ("search", "Search all chunks"),
        ("success", "Search success chunks"),
        ("failures", "Search failure chunks"),
    ]:
        search = subparsers.add_parser(name, help=help_text)
        search.add_argument("query")
        search.add_argument("--challenge", default=None)
        search.add_argument("--status", default=None)
        search.add_argument("--technique-tag", action="append", default=None)
        search.add_argument("--limit", type=int, default=5)

    get = subparsers.add_parser("get", help="Get full record chunk")
    get.add_argument("--id", default=None)
    get.add_argument("--name", default=None)
    get.add_argument("--challenge", default=None)

    subparsers.add_parser("filters", help="List available filters")
    return parser


def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "status":
        return index_status(check_exp=args.check_exp)
    if args.command == "build":
        return build_exp_index(exp_dir=args.exp_dir, dry_run=args.dry_run)
    if args.command == "update":
        return update_exp_index(exp_dir=args.exp_dir, dry_run=args.dry_run)
    if args.command == "search":
        return search_exp(
            query=args.query,
            challenge=args.challenge,
            technique_tag=args.technique_tag,
            status=args.status,
            limit=args.limit,
        )
    if args.command == "success":
        return search_success(
            query=args.query,
            challenge=args.challenge,
            technique_tag=args.technique_tag,
            status=args.status,
            limit=args.limit,
        )
    if args.command == "failures":
        return search_failures(
            query=args.query,
            challenge=args.challenge,
            technique_tag=args.technique_tag,
            status=args.status,
            limit=args.limit,
        )
    if args.command == "get":
        return get_exp_record(id=args.id, name=args.name, challenge=args.challenge)
    if args.command == "filters":
        return list_exp_filters()
    raise SystemExit(f"unknown command: {args.command}")


if __name__ == "__main__":
    main()
