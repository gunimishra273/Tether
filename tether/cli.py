"""Tether command line entry point. Owned by WP0; subcommands register through their own modules."""

from __future__ import annotations

import argparse
import sys

from tether.gateway import cli as gateway_cli
from tether.harness import cli as harness_cli
from tether.receipt import cli as receipt_cli

SUBTITLE = "task-bound contracts for AI coding agents"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tether", description=f"Tether: {SUBTITLE}")
    sub = parser.add_subparsers(dest="command")
    for module in (gateway_cli, harness_cli, receipt_cli):
        module.register(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2 if args.command else 0
    return int(handler(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
