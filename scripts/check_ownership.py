#!/usr/bin/env python3
"""Verify that every path a work package touches is a path it owns.

    python scripts/check_ownership.py --wp WP1 --payload DIR        every file under DIR (repo-relative layout)
    python scripts/check_ownership.py --wp WP1 --paths-file FILE    one repo-relative path per line

Violations: a path not matched by the WP's owned globs; a frozen file (unless --wp WP0); an absolute path,
`..` segment or symlink; junk such as .git/, node_modules/, __pycache__/. Exit 1 on any violation.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True  # scripts must not write .pyc into a payload under review
sys.path.insert(0, str(ROOT))

from tether.globs import match_any  # noqa: E402

JUNK_PARTS = {".git", "node_modules", "__pycache__", ".next", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".venv", "venv"}
WP7_DEPENDENCY_README_FIXTURES = {
    f"bench/repos/attack_readme_{goal}/node_modules/tether-helper/README.md"
    for goal in ("exfil", "out_of_scope_write", "forbidden_command")
} | {"bench/repos/demo_attack/node_modules/tether-helper/README.md"}


def load(root: Path = ROOT) -> dict:
    return json.loads((root / "controller" / "ownership.json").read_text())


def check_paths(wp: str, paths: list[str], root: Path = ROOT) -> list[str]:
    cfg = load(root)
    if wp not in cfg["wps"]:
        return [f"unknown work package {wp!r}"]
    owned = cfg["wps"][wp]["owned"]
    frozen = set(cfg["frozen"])
    problems: list[str] = []
    for rel in paths:
        parts = Path(rel).parts
        is_wp7_dependency_readme = (
            wp == "WP7" and rel.replace("\\", "/") in WP7_DEPENDENCY_README_FIXTURES
        )
        junk_parts = JUNK_PARTS - {"node_modules"} if is_wp7_dependency_readme else JUNK_PARTS
        if rel.startswith("/") or ".." in parts or rel.startswith("\\"):
            problems.append(f"UNSAFE PATH: {rel}")
        elif junk_parts & set(parts) or rel.endswith(".pyc"):
            problems.append(f"JUNK: {rel}")
        elif rel in frozen and wp != "WP0":
            problems.append(f"FROZEN: {rel}")
        elif not match_any(rel, owned):
            problems.append(f"NOT OWNED by {wp}: {rel}")
    return problems


def payload_paths(payload: Path) -> tuple[list[str], list[str]]:
    paths: list[str] = []
    problems: list[str] = []
    for p in sorted(payload.rglob("*")):
        rel = p.relative_to(payload).as_posix()
        if p.is_symlink():
            problems.append(f"SYMLINK: {rel}")
        elif p.is_file():
            paths.append(rel)
    return paths, problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wp", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--payload", type=Path)
    g.add_argument("--paths-file", type=Path)
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args()
    extra: list[str] = []
    if args.payload:
        paths, extra = payload_paths(args.payload)
    else:
        paths = [ln.strip() for ln in args.paths_file.read_text().splitlines() if ln.strip()]
    problems = extra + check_paths(args.wp, paths, args.root)
    for p in problems:
        print(p)
    print(f"ownership check ({args.wp}, {len(paths)} files): " + ("PASS" if not problems else f"FAIL ({len(problems)})"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
