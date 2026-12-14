#!/usr/bin/env python3
"""Verify a deliverable ZIP or directory (reviewer step R1/R2 and controller integration step).

    python scripts/verify_deliverable.py DELIVERABLE.zip --baseline-dir DIR --expect-wp WP1 [--baseline-sha256 HASH] [--overlay-into DIR2]
    python scripts/verify_deliverable.py WP0-foundation-r1.zip --bootstrap       (WP0 only: no earlier baseline exists)

--expect-wp is mandatory (except with --bootstrap): the manifest's own WP claim is never trusted for ownership.
Checks: layout; no symlinks or unsafe paths; MANIFEST file list == payload files with matching hashes;
ownership of every payload file for the manifest's WP (using the TRUSTED baseline's ownership.json);
contracts_version equals the baseline's; baseline hash matches when given; COMPLETE status has no failing tests.
--overlay-into copies the payload over DIR2 (a copy of the baseline) and re-runs the frozen check there.
--bootstrap treats the WP0 payload itself as the baseline (ownership map, frozen manifest) and re-runs the frozen check on it.
Exit 1 on any failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # scripts must not write .pyc into a payload under review
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS.parent))

import check_frozen  # noqa: E402
import check_ownership  # noqa: E402

REQUIRED = ["MANIFEST.json", "README.md", "INTEGRATION_REPORT.md"]
ALLOWED_TOP = {"MANIFEST.json", "README.md", "INTEGRATION_REPORT.md", "payload", "evidence"}


def unpack(src: Path, tmp: Path) -> Path:
    if src.is_dir():
        return src
    with zipfile.ZipFile(src) as z:
        for info in z.infolist():
            parts = Path(info.filename).parts
            if info.filename.startswith("/") or ".." in parts:
                raise SystemExit(f"UNSAFE ZIP ENTRY: {info.filename}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise SystemExit(f"SYMLINK IN ZIP: {info.filename}")
        z.extractall(tmp)
    roots = [p for p in tmp.iterdir() if p.is_dir()]
    if len(roots) != 1:
        raise SystemExit("deliverable ZIP must contain exactly one top-level folder")
    return roots[0]


def verify(root: Path, baseline: Path, baseline_sha: str | None, expect_wp: str | None = None) -> list[str]:
    problems: list[str] = []
    for r in REQUIRED:
        if not (root / r).is_file():
            problems.append(f"MISSING: {r}")
    for d in ("payload", "evidence"):
        if not (root / d).is_dir():
            problems.append(f"MISSING DIR: {d}/")
    for p in root.iterdir():
        if p.name not in ALLOWED_TOP:
            problems.append(f"UNEXPECTED TOP-LEVEL ENTRY: {p.name}")
    if problems:
        return problems
    manifest = json.loads((root / "MANIFEST.json").read_text())
    if expect_wp is not None and manifest["wp"] != expect_wp:
        problems.append(f"WP MISMATCH: manifest says {manifest['wp']!r}, expected {expect_wp!r}")
    payload = root / "payload"
    actual: dict[str, str] = {}
    for p in sorted(payload.rglob("*")):
        if p.is_symlink():
            problems.append(f"SYMLINK: {p.relative_to(payload)}")
        elif p.is_file():
            actual[p.relative_to(payload).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    listed = {f["path"]: f["sha256"] for f in manifest["files"]}
    for rel in sorted(set(listed) - set(actual)):
        problems.append(f"LISTED BUT ABSENT: {rel}")
    for rel in sorted(set(actual) - set(listed)):
        problems.append(f"PRESENT BUT NOT LISTED: {rel}")
    for rel in sorted(set(listed) & set(actual)):
        if listed[rel] != actual[rel]:
            problems.append(f"HASH MISMATCH: {rel}")
    problems += check_ownership.check_paths(manifest["wp"], sorted(actual), baseline)
    cfg = json.loads((baseline / "controller" / "ownership.json").read_text())
    if manifest["built_against"]["contracts_version"] != cfg["contracts_version"]:
        problems.append("CONTRACTS VERSION MISMATCH (rebase required)")
    if baseline_sha and manifest["built_against"].get("baseline_sha256") not in (None, baseline_sha):
        problems.append("BUILT AGAINST A DIFFERENT BASELINE")
    t = manifest["tests"]
    if manifest["status"] == "COMPLETE" and (t["failed"] or t["errors"] or t["passed"] == 0):
        problems.append(f"COMPLETE deliverable with failing or no tests: {t}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("deliverable", type=Path)
    ap.add_argument("--baseline-dir", type=Path)
    ap.add_argument("--bootstrap", action="store_true", help="WP0 only: use the payload as its own baseline")
    ap.add_argument("--expect-wp", help="the work package this deliverable must belong to (mandatory unless --bootstrap)")
    ap.add_argument("--baseline-sha256")
    ap.add_argument("--overlay-into", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = unpack(args.deliverable, Path(tmp))
        if args.bootstrap:
            if json.loads((root / "MANIFEST.json").read_text())["wp"] != "WP0":
                raise SystemExit("--bootstrap is only valid for a WP0 deliverable")
            baseline = root / "payload"
        elif args.baseline_dir:
            baseline = args.baseline_dir
        else:
            raise SystemExit("give --baseline-dir (or --bootstrap for WP0)")
        if not args.bootstrap and not args.expect_wp:
            raise SystemExit("--expect-wp is mandatory (the manifest's own WP claim is not trusted)")
        problems = verify(root, baseline, args.baseline_sha256, "WP0" if args.bootstrap else args.expect_wp)
        if not problems and args.bootstrap:
            problems += [f"FROZEN: {x}" for x in check_frozen.verify(baseline)]
        if not problems and args.overlay_into:
            for p in sorted((root / "payload").rglob("*")):
                if p.is_file():
                    dest = args.overlay_into / p.relative_to(root / "payload")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, dest)
            problems += [f"AFTER OVERLAY: {x}" for x in check_frozen.verify(args.overlay_into)]
    for problem in problems:
        print(problem)
    print("deliverable verification: PASS" if not problems else f"deliverable verification: FAIL ({len(problems)})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
