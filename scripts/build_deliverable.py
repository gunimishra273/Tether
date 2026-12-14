#!/usr/bin/env python3
"""Package a work-package deliverable ZIP (specialist step).

    python scripts/build_deliverable.py --wp WP1 --tasks T4,T5,T6 --slug checks --revision 1 \
        --work-dir . --baseline-dir ../baseline-v00 --baseline v00 [--baseline-sha256 HASH] \
        --readme README_WP.md --report INTEGRATION_REPORT.md \
        --test-output pytest.txt [--test-output vitest.txt] [--test-command "pytest ..."] \
        [--lint-output lint.txt] [--evidence-extra FILE ...] [--not-run not_run.md] [--ac-results ac.json] [--status COMPLETE|INCOMPLETE] \
        [--out-dir out]

The payload is every file in --work-dir that is new or different compared with --baseline-dir (all files when
no baseline is given, used for WP0). Packaging is refused when: a baseline file was deleted; a changed file is
not owned by the WP or is frozen; a frozen file was modified; tests failed in a COMPLETE deliverable; a required
document is missing. Layout and manifest are described in controller/workflow-protocol.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.dont_write_bytecode = True  # scripts must not write .pyc into a payload under review
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(ROOT))

import check_frozen  # noqa: E402
import check_ownership  # noqa: E402

JUNK = {".git", "node_modules", "__pycache__", ".next", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".venv", "venv", "dist"}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tree_files(root: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if not p.is_file() or JUNK & set(rel.parts) or p.suffix == ".pyc" or p.name in {".env", "tsconfig.tsbuildinfo", "next-env.d.ts"}:
            continue
        if any(part.endswith(".egg-info") for part in rel.parts):
            continue
        out[rel.as_posix()] = p
    return out


def collect_changed(work: Path, baseline: Path | None) -> tuple[list[str], list[str]]:
    w = tree_files(work)
    if baseline is None:
        return sorted(w), []
    b = tree_files(baseline)
    changed = [r for r, p in w.items() if r not in b or sha256_file(p) != sha256_file(b[r])]
    deleted = sorted(set(b) - set(w))
    return sorted(changed), deleted


def parse_counts(text: str) -> dict[str, int] | None:
    """Parse the summary line of pytest (`12 passed, 1 skipped in 0.5s`) or vitest (`Tests  2 failed | 3 passed (5)`)."""
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)  # strip ANSI colour codes (vitest, pytest --color)
    for line in reversed(text.splitlines()):
        is_pytest = re.search(r"\b(passed|failed|error|errors)\b", line) and re.search(r"\bin [\d.]+s", line)
        is_vitest = re.match(r"\s*Tests\s+.*\b(passed|failed)\b", line)
        if is_pytest or is_vitest:
            counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0}
            for n, word in re.findall(r"(\d+) (passed|failed|skipped|errors?)\b", line):
                counts["errors" if word.startswith("error") else word] += int(n)
            return counts
    return None


def build(args: argparse.Namespace) -> Path:
    work: Path = args.work_dir.resolve()
    baseline: Path | None = args.baseline_dir.resolve() if args.baseline_dir else None
    refusals: list[str] = []

    changed, deleted = collect_changed(work, baseline)
    refusals += [f"DELETED baseline file: {d}" for d in deleted]
    own_problems = check_ownership.check_paths(args.wp, changed, ROOT)
    refusals += own_problems
    frozen_problems: list[str] = []
    if args.wp != "WP0":
        frozen_problems = check_frozen.verify(work)
        refusals += frozen_problems

    for label, p in (("--readme", args.readme), ("--report", args.report)):
        if not p or not Path(p).is_file():
            refusals.append(f"missing required file {label}")
    if not args.test_output:
        refusals.append("missing --test-output")

    totals = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0}
    outputs = []
    for t in args.test_output or []:
        text = Path(t).read_text()
        outputs.append((Path(t).name, text))
        c = parse_counts(text)
        if c is None:
            refusals.append(f"cannot find a pytest/vitest summary line in {t}")
        else:
            for k, v in c.items():
                totals[k] += v
    if args.status == "COMPLETE" and (totals["failed"] or totals["errors"] or totals["passed"] == 0):
        refusals.append(f"COMPLETE deliverable needs passing tests (got {totals})")

    if refusals:
        for r in refusals:
            print("REFUSED:", r)
        raise SystemExit(2)

    name = f"{args.wp}-{args.slug}-r{args.revision}"
    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    zpath = out_dir / f"{name}.zip"
    files = [{"path": r, "sha256": sha256_file(work / r), "bytes": (work / r).stat().st_size} for r in changed]

    sys.path.insert(0, str(ROOT))
    from tether.models import CONTRACTS_VERSION

    manifest = {
        "wp": args.wp,
        "tasks": args.tasks.split(","),
        "revision": args.revision,
        "built_against": {"baseline": args.baseline, "baseline_sha256": args.baseline_sha256, "contracts_version": CONTRACTS_VERSION},
        "status": args.status,
        "owned_paths_checked": True,
        "frozen_check": "SKIPPED (WP0 defines the frozen set)" if args.wp == "WP0" else "PASS",
        "files": files,
        "tests": {"command": args.test_command, **{k: totals[k] for k in ("passed", "failed", "skipped", "errors")}},
        "not_run": [],
        "ac_results": json.loads(Path(args.ac_results).read_text()) if args.ac_results else [],
        "change_requests": [],
        "deviations": [],
        "tool_versions": {"python": platform.python_version()},
    }
    not_run_text = Path(args.not_run).read_text() if args.not_run else "Nothing was skipped.\n"
    evidence_test = "".join(f"===== {n} =====\n{t}\n" for n, t in outputs)

    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        def put(arc: str, data: bytes) -> None:
            info = zipfile.ZipInfo(f"{name}/{arc}", date_time=(2026, 12, 12, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)

        put("MANIFEST.json", (json.dumps(manifest, indent=2) + "\n").encode())
        put("README.md", Path(args.readme).read_bytes())
        put("INTEGRATION_REPORT.md", Path(args.report).read_bytes())
        for r in changed:
            put(f"payload/{r}", (work / r).read_bytes())
        put("evidence/test_output.txt", evidence_test.encode())
        put("evidence/lint_output.txt", (Path(args.lint_output).read_bytes() if args.lint_output else b"not provided\n"))
        put("evidence/frozen_check.txt", b"frozen check: PASS\n" if args.wp != "WP0" else b"WP0 defines the frozen set; see controller/FROZEN.sha256\n")
        put("evidence/ownership_check.txt", f"ownership check ({args.wp}, {len(changed)} files): PASS\n".encode())
        put("evidence/not_run.md", not_run_text.encode())
        for extra in args.evidence_extra or []:
            put(f"evidence/{Path(extra).name}", Path(extra).read_bytes())
    print(f"built {zpath} ({len(changed)} payload files; tests {totals})")
    return zpath


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wp", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--slug", required=True)
    ap.add_argument("--revision", type=int, default=1)
    ap.add_argument("--work-dir", type=Path, required=True)
    ap.add_argument("--baseline-dir", type=Path)
    ap.add_argument("--baseline", required=True, help="baseline version label, e.g. v00")
    ap.add_argument("--baseline-sha256")
    ap.add_argument("--readme", type=Path)
    ap.add_argument("--report", type=Path)
    ap.add_argument("--test-output", type=Path, action="append")
    ap.add_argument("--test-command", default="")
    ap.add_argument("--lint-output", type=Path)
    ap.add_argument("--evidence-extra", type=Path, action="append", help="extra file copied into evidence/ (repeatable)")
    ap.add_argument("--not-run", type=Path)
    ap.add_argument("--ac-results", type=Path)
    ap.add_argument("--status", choices=["COMPLETE", "INCOMPLETE"], default="COMPLETE")
    ap.add_argument("--out-dir", type=Path, default=Path("."))
    return 0 if build(ap.parse_args()) else 1


if __name__ == "__main__":
    sys.exit(main())
