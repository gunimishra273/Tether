#!/usr/bin/env python3
"""Create tether-baseline-vNN.zip from a repository tree (controller step after an approved integration).

    python scripts/make_baseline.py --version v01 --out ../tether-baseline-v01.zip [--root DIR]

Excludes junk (.git, node_modules, caches, .next, venvs, *.pyc, .env). Writes <out>.sha256 next to the zip.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
JUNK = {".git", "node_modules", "__pycache__", ".next", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".venv", "venv", "dist"}
JUNK_FILES = {".env", "tsconfig.tsbuildinfo", "next-env.d.ts"}


def files_to_pack(root: Path) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if not p.is_file() or p.is_symlink():
            continue
        if JUNK & set(rel.parts) or p.suffix == ".pyc" or p.name in JUNK_FILES or p.name.endswith(".egg-info"):
            continue
        if any(part.endswith(".egg-info") for part in rel.parts):
            continue
        out.append(p)
    return out


def make_baseline(root: Path, version: str, out: Path) -> str:
    out.parent.mkdir(parents=True, exist_ok=True)
    top = f"tether-baseline-{version}"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files_to_pack(root):
            info = zipfile.ZipInfo(f"{top}/{p.relative_to(root).as_posix()}", date_time=(2026, 12, 12, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (p.stat().st_mode & 0xFFFF) << 16
            z.writestr(info, p.read_bytes())
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    Path(str(out) + ".sha256").write_text(f"{digest}  {out.name}\n")
    return digest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = ap.parse_args()
    digest = make_baseline(args.root, args.version, args.out)
    print(f"{args.out} sha256={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
