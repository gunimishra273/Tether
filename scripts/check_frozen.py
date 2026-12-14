#!/usr/bin/env python3
"""Verify (or write) the frozen-interface manifest controller/FROZEN.sha256.

    python scripts/check_frozen.py [--root DIR]        verify; exit 1 on any mismatch, missing or extra file
    python scripts/check_frozen.py --write             controller only: regenerate the manifest

The set of frozen files is controller/ownership.json["frozen"]. Manifest lines are
`<sha256>  <path>` (sha256sum format) after a `# contracts_version=N` comment line.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]


def frozen_paths(root: Path) -> list[str]:
    return sorted(json.loads((root / "controller" / "ownership.json").read_text())["frozen"])


def contracts_version(root: Path) -> int:
    return int(json.loads((root / "controller" / "ownership.json").read_text())["contracts_version"])


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_manifest(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (root / "controller" / "FROZEN.sha256").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, _, rel = line.partition("  ")
        out[rel.strip()] = digest.strip()
    return out


def write_manifest(root: Path) -> None:
    lines = [f"# tether frozen manifest; contracts_version={contracts_version(root)}"]
    for rel in frozen_paths(root):
        lines.append(f"{sha256_file(root / rel)}  {rel}")
    (root / "controller" / "FROZEN.sha256").write_text("\n".join(lines) + "\n")


def verify(root: Path) -> list[str]:
    """Return a list of problems (empty means OK)."""
    problems: list[str] = []
    try:
        manifest = read_manifest(root)
    except FileNotFoundError:
        return ["controller/FROZEN.sha256 is missing"]
    expected = set(frozen_paths(root))
    for rel in sorted(expected - manifest.keys()):
        problems.append(f"NOT IN MANIFEST: {rel}")
    for rel in sorted(manifest.keys() - expected):
        problems.append(f"EXTRA IN MANIFEST: {rel}")
    for rel, digest in sorted(manifest.items()):
        p = root / rel
        if not p.is_file():
            problems.append(f"MISSING: {rel}")
        elif sha256_file(p) != digest:
            problems.append(f"MODIFIED: {rel}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--write", action="store_true", help="controller only: regenerate the manifest")
    args = ap.parse_args()
    if args.write:
        write_manifest(args.root)
        print(f"wrote controller/FROZEN.sha256 ({len(frozen_paths(args.root))} files)")
        return 0
    problems = verify(args.root)
    for p in problems:
        print(p)
    print("frozen check: PASS" if not problems else f"frozen check: FAIL ({len(problems)} problem(s))")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
