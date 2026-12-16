"""Tests for the controller tooling in scripts/ (frozen check, ownership, lint rules, packaging)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import build_deliverable  # noqa: E402
import check_frozen  # noqa: E402
import check_ownership  # noqa: E402
import lint_rules  # noqa: E402
import make_baseline  # noqa: E402

IGNORE = shutil.ignore_patterns("node_modules", ".next", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", "*.egg-info", ".git", "*.zip", "next-env.d.ts", "tsconfig.tsbuildinfo")


def run(*args: object, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *map(str, args)], cwd=cwd, capture_output=True, text=True)


@pytest.fixture
def repo_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "repo"
    shutil.copytree(ROOT, dst, ignore=IGNORE)
    return dst


# ------------------------------------------------------------------ check_frozen
def test_frozen_manifest_matches_files() -> None:
    assert check_frozen.verify(ROOT) == []
    assert run(SCRIPTS / "check_frozen.py").returncode == 0


def test_check_frozen_detects_modified_missing_and_extra(repo_copy: Path) -> None:
    (repo_copy / "tether" / "models.py").write_text((repo_copy / "tether" / "models.py").read_text() + "\n# tampered\n")
    (repo_copy / "tether" / "globs.py").unlink()
    manifest = repo_copy / "controller" / "FROZEN.sha256"
    manifest.write_text(manifest.read_text() + "0" * 64 + "  tether/extra.py\n")
    problems = check_frozen.verify(repo_copy)
    assert "MODIFIED: tether/models.py" in problems
    assert "MISSING: tether/globs.py" in problems
    assert "EXTRA IN MANIFEST: tether/extra.py" in problems
    assert run(SCRIPTS / "check_frozen.py", "--root", repo_copy).returncode == 1


def test_check_frozen_write_regenerates(repo_copy: Path) -> None:
    (repo_copy / "tether" / "models.py").write_text((repo_copy / "tether" / "models.py").read_text() + "\n# change\n")
    assert check_frozen.verify(repo_copy)
    assert run(SCRIPTS / "check_frozen.py", "--root", repo_copy, "--write").returncode == 0
    assert check_frozen.verify(repo_copy) == []


def test_frozen_files_exist_and_are_listed_in_ownership_for_wp0() -> None:
    cfg = json.loads((ROOT / "controller" / "ownership.json").read_text())
    for rel in cfg["frozen"]:
        assert (ROOT / rel).is_file(), rel
        assert check_ownership.check_paths("WP0", [rel]) == []
        assert check_ownership.check_paths("WP1", [rel])  # frozen or not owned


# ------------------------------------------------------------------ check_ownership
@pytest.mark.parametrize(
    "wp,path,ok",
    [
        ("WP1", "tether/checks/normalise.py", True),
        ("WP1", "tests/checks/test_trust.py", True),
        ("WP1", "tether/contract/store.py", False),
        ("WP1", "tether/models.py", False),
        ("WP0", "tether/models.py", True),
        ("WP2", "tether/receipt/sign.py", False),
        ("WP3", "tether/receipt/sign.py", True),
        ("WP2", "tether/contract/store.py", True),
        ("WP2", "tether/receipt/cli.py", False),
        ("WP13", "tether/receipt/cli.py", True),
        ("WP5", "dashboard/lib/types.ts", False),
        ("WP6", "dashboard/components/TracePanel.tsx", True),
        ("WP5", "dashboard/components/TracePanel.tsx", False),
        ("WP1", "../etc/passwd", False),
        ("WP1", "/abs/path.py", False),
        ("WP1", "tether/checks/__pycache__/x.pyc", False),
        ("WP1", "node_modules/x/index.js", False),
        ("WPX", "a", False),
    ],
)
def test_check_ownership_table(wp: str, path: str, ok: bool) -> None:
    assert (check_ownership.check_paths(wp, [path]) == []) is ok


def test_check_ownership_flags_symlinks_in_payload(tmp_path: Path) -> None:
    (tmp_path / "tether" / "checks").mkdir(parents=True)
    (tmp_path / "tether" / "checks" / "normalise.py").write_text("x = 1\n")
    try:
        (tmp_path / "tether" / "checks" / "trace.py").symlink_to("/etc/passwd")
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("creating symlinks requires a Windows privilege unavailable in this environment")
        raise
    paths, problems = check_ownership.payload_paths(tmp_path)
    assert paths == ["tether/checks/normalise.py"]
    assert problems == ["SYMLINK: tether/checks/trace.py"]
    assert run(SCRIPTS / "check_ownership.py", "--wp", "WP1", "--payload", tmp_path).returncode == 1


def test_non_wp0_work_packages_do_not_share_literal_paths() -> None:
    cfg = json.loads((ROOT / "controller" / "ownership.json").read_text())
    seen: dict[str, str] = {}
    for wp, spec in cfg["wps"].items():
        if wp in {"WP0", "T18"}:
            continue
        for pat in spec["owned"]:
            if any(c in pat for c in "*?"):
                continue
            assert pat not in seen, f"{pat} owned by both {seen[pat]} and {wp}"
            seen[pat] = wp


def test_post_wp1_files_are_not_part_of_the_wp0_payload() -> None:
    later_wp_file = "tether/checks/normalise.py"
    assert check_ownership.check_paths("WP1", [later_wp_file]) == []
    assert check_ownership.check_paths("WP0", [later_wp_file])


# ------------------------------------------------------------------ lint_rules
def lint(src: str, rel: str = "tether/x.py") -> set[str]:
    return {v.rule for v in lint_rules.lint_source(src, rel)}


@pytest.mark.parametrize(
    "src,rule",
    [
        ("import subprocess\nsubprocess.run('x', shell=True)\n", "shell-true"),
        ("from datetime import datetime\ndatetime.now()\n", "datetime-now"),
        ("import datetime\ndatetime.datetime.utcnow()\n", "datetime-now"),
        ("from datetime import datetime as dt\ndt.now()\n", "datetime-now"),
        ("import datetime as dtm\ndtm.datetime.now()\n", "datetime-now"),
        ("try:\n    pass\nexcept:\n    pass\n", "bare-except"),
        ("eval('1')\n", "eval-exec"),
        ("exec('1')\n", "eval-exec"),
        ("import os\nos.system('ls')\n", "os-system"),
        ("import pickle\n", "pickle"),
        ("import requests\n", "requests"),
        ("import hashlib\n", "hashlib-outside-common"),
    ],
)
def test_lint_rules_detects(src: str, rule: str) -> None:
    assert rule in lint(src)


def test_lint_rules_exemptions_and_clean_code() -> None:
    assert lint("import hashlib\n", "tether/common.py") == set()
    assert lint("import hashlib\n", "tether/secrets.py") == set()
    assert lint("from datetime import datetime\ndatetime.now()\n", "tether/common.py") == set()
    assert lint("try:\n    pass\nexcept Exception:\n    pass\nimport subprocess\nsubprocess.run(['a'])\n") == set()


@pytest.mark.parametrize(
    "rel",
    ["tether/checks/pipeline.py", "tether/checks/sub/x.py", "tether/gateway/tools.py", "tether/gateway/approvals.py"],
)
@pytest.mark.parametrize("imp", ["import anthropic", "from tether.llm import AnthropicLLM", "import tether.planner", "from tether import llm", "import openai"])
def test_lint_rules_blocks_llm_in_decision_path(rel: str, imp: str) -> None:
    assert "llm-in-decision-path" in lint(imp + "\n", rel)


def test_lint_rules_allows_llm_outside_decision_path() -> None:
    assert lint("import anthropic\n", "tether/llm.py") == set()
    assert lint("from tether.llm import AnthropicLLM\n", "tether/gateway/session.py") == set()


def test_lint_rules_reports_syntax_errors() -> None:
    assert "syntax" in lint("def (\n")


def test_repo_is_clean_under_lint_rules() -> None:
    assert lint_rules.lint_tree(ROOT) == []
    assert run(SCRIPTS / "lint_rules.py").returncode == 0


# ------------------------------------------------------------------ make_baseline
def test_make_baseline_excludes_junk_and_writes_sha(tmp_path: Path, repo_copy: Path) -> None:
    (repo_copy / "node_modules" / "x").mkdir(parents=True)
    (repo_copy / "node_modules" / "x" / "i.js").write_text("x")
    (repo_copy / ".env").write_text("SECRET=1")
    (repo_copy / "tether" / "__pycache__").mkdir(exist_ok=True)
    (repo_copy / "tether" / "__pycache__" / "a.pyc").write_bytes(b"x")
    out = tmp_path / "out" / "tether-baseline-v00.zip"
    digest = make_baseline.make_baseline(repo_copy, "v00", out)
    names = zipfile.ZipFile(out).namelist()
    assert "tether-baseline-v00/controller/FROZEN.sha256" in names
    assert "tether-baseline-v00/tether/models.py" in names
    assert not any("node_modules" in n or n.endswith(".env") or n.endswith(".pyc") for n in names)
    assert Path(str(out) + ".sha256").read_text().split()[0] == digest


# ------------------------------------------------------------------ build_deliverable / verify_deliverable
def test_parse_counts_pytest_and_vitest() -> None:
    assert build_deliverable.parse_counts("12 passed, 1 skipped in 0.50s\n") == {"passed": 12, "failed": 0, "skipped": 1, "errors": 0}
    assert build_deliverable.parse_counts("===== 3 failed, 4 passed in 1.20s =====") == {"passed": 4, "failed": 3, "skipped": 0, "errors": 0}
    assert build_deliverable.parse_counts("      Tests  2 failed | 3 passed (5)\n") == {"passed": 3, "failed": 2, "skipped": 0, "errors": 0}
    ansi = "\x1b[2m      Tests \x1b[22m \x1b[1m\x1b[32m1 passed\x1b[39m\x1b[22m\x1b[90m (1)\x1b[39m\n"
    assert build_deliverable.parse_counts(ansi) == {"passed": 1, "failed": 0, "skipped": 0, "errors": 0}
    assert build_deliverable.parse_counts("nothing useful\n") is None


@pytest.fixture
def wp1_work(tmp_path: Path, repo_copy: Path) -> dict:
    base = tmp_path / "baseline"
    shutil.copytree(repo_copy, base)
    (repo_copy / "tether" / "checks" / "normalise.py").write_text('"""WP1 sample."""\n')
    (repo_copy / "tests" / "checks").mkdir(parents=True, exist_ok=True)
    (repo_copy / "tests" / "checks" / "test_normalise.py").write_text("def test_x():\n    assert True\n")
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "readme.md").write_text("readme\n")
    (docs / "report.md").write_text("report\n")
    (docs / "pytest.txt").write_text("........\n8 passed in 0.10s\n")
    (docs / "pytest_fail.txt").write_text("1 failed, 7 passed in 0.10s\n")
    return {"work": repo_copy, "base": base, "docs": docs, "out": tmp_path / "out"}


def build(w: dict, *extra: str, wp: str = "WP1", test_file: str = "pytest.txt") -> subprocess.CompletedProcess:
    return run(
        SCRIPTS / "build_deliverable.py", "--wp", wp, "--tasks", "T4", "--slug", "checks", "--revision", "1",
        "--work-dir", w["work"], "--baseline-dir", w["base"], "--baseline", "v00",
        "--readme", w["docs"] / "readme.md", "--report", w["docs"] / "report.md",
        "--test-output", w["docs"] / test_file, "--test-command", "pytest", "--out-dir", w["out"], *extra,
    )


def test_build_and_verify_roundtrip(wp1_work: dict) -> None:
    extra = wp1_work["docs"] / "tsc.txt"
    extra.write_text("tsc ok\n")
    r = build(wp1_work, "--evidence-extra", extra)
    assert r.returncode == 0, r.stdout + r.stderr
    z = wp1_work["out"] / "WP1-checks-r1.zip"
    names = zipfile.ZipFile(z).namelist()
    top = "WP1-checks-r1/"
    assert top + "evidence/tsc.txt" in names
    for n in ("MANIFEST.json", "README.md", "INTEGRATION_REPORT.md", "evidence/test_output.txt", "evidence/not_run.md",
              "payload/tether/checks/normalise.py", "payload/tests/checks/test_normalise.py"):
        assert top + n in names, n
    manifest = json.loads(zipfile.ZipFile(z).read(top + "MANIFEST.json"))
    assert manifest["wp"] == "WP1" and manifest["tests"]["passed"] == 8 and manifest["built_against"]["contracts_version"] == 1
    assert [f["path"] for f in manifest["files"]] == ["tests/checks/test_normalise.py", "tether/checks/normalise.py"]
    overlay = wp1_work["out"].parent / "overlay"
    shutil.copytree(wp1_work["base"], overlay)
    v = run(SCRIPTS / "verify_deliverable.py", z, "--baseline-dir", wp1_work["base"], "--expect-wp", "WP1", "--overlay-into", overlay)
    assert v.returncode == 0, v.stdout + v.stderr
    assert (overlay / "tether" / "checks" / "normalise.py").is_file()


def test_build_refuses_unowned_frozen_deleted_and_failing(wp1_work: dict) -> None:
    work = wp1_work["work"]
    (work / "tether" / "contract" / "store.py").write_text("x = 1\n")
    r = build(wp1_work)
    assert r.returncode == 2 and "NOT OWNED" in r.stdout
    (work / "tether" / "contract" / "store.py").unlink()
    shutil.copy(wp1_work["base"] / "tether" / "contract" / "store.py",
                work / "tether" / "contract" / "store.py")

    (work / "tether" / "models.py").write_text((work / "tether" / "models.py").read_text() + "\n# x\n")
    r = build(wp1_work)
    assert r.returncode == 2 and "FROZEN" in r.stdout
    shutil.copy(wp1_work["base"] / "tether" / "models.py", work / "tether" / "models.py")

    (work / "tether" / "events.py").unlink()
    r = build(wp1_work)
    assert r.returncode == 2 and "DELETED" in r.stdout
    shutil.copy(wp1_work["base"] / "tether" / "events.py", work / "tether" / "events.py")

    r = build(wp1_work, test_file="pytest_fail.txt")
    assert r.returncode == 2 and "passing tests" in r.stdout
    r = build(wp1_work, "--status", "INCOMPLETE", test_file="pytest_fail.txt")
    assert r.returncode == 0


def test_verify_detects_tampering_and_wrong_wp(wp1_work: dict, tmp_path: Path) -> None:
    assert build(wp1_work).returncode == 0
    z = wp1_work["out"] / "WP1-checks-r1.zip"
    ex = tmp_path / "ex"
    zipfile.ZipFile(z).extractall(ex)
    root = ex / "WP1-checks-r1"

    (root / "payload" / "tether" / "checks" / "normalise.py").write_text("tampered\n")
    (root / "payload" / "tether" / "checks" / "extra.py").write_text("x\n")
    v = run(SCRIPTS / "verify_deliverable.py", root, "--baseline-dir", wp1_work["base"], "--expect-wp", "WP1")
    assert v.returncode == 1 and "HASH MISMATCH" in v.stdout and "PRESENT BUT NOT LISTED" in v.stdout

    shutil.rmtree(ex)
    zipfile.ZipFile(z).extractall(ex)
    m = json.loads((root / "MANIFEST.json").read_text())
    m["wp"] = "WP2"
    m["built_against"]["contracts_version"] = 9
    (root / "MANIFEST.json").write_text(json.dumps(m))
    v = run(SCRIPTS / "verify_deliverable.py", root, "--baseline-dir", wp1_work["base"], "--expect-wp", "WP1")
    assert v.returncode == 1 and "NOT OWNED by WP2" in v.stdout and "WP MISMATCH" in v.stdout
    assert "CONTRACTS VERSION MISMATCH" in v.stdout
    v = run(SCRIPTS / "verify_deliverable.py", root, "--baseline-dir", wp1_work["base"])
    assert v.returncode != 0 and "--expect-wp is mandatory" in (v.stdout + v.stderr)
    v = run(SCRIPTS / "verify_deliverable.py", root, "--baseline-dir", wp1_work["base"], "--expect-wp", "WP2")
    assert "WP MISMATCH" not in v.stdout
    v = run(SCRIPTS / "verify_deliverable.py", root, "--baseline-dir", wp1_work["base"], "--expect-wp", "WP1")
    assert v.returncode == 1 and "NOT OWNED by WP2" in v.stdout and "CONTRACTS VERSION MISMATCH" in v.stdout


def test_verify_rejects_unsafe_zip_entries(tmp_path: Path, wp1_work: dict) -> None:
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("../escape.txt", "x")
    v = run(SCRIPTS / "verify_deliverable.py", z, "--baseline-dir", wp1_work["base"], "--expect-wp", "WP1")
    assert v.returncode != 0 and "UNSAFE ZIP ENTRY" in (v.stdout + v.stderr)


def test_bootstrap_verification_of_a_wp0_deliverable(tmp_path: Path) -> None:
    # Bootstrap gets a focused WP0 baseline fixture, not a snapshot of the
    # later-work-package files present in the live repository.
    wp0 = tmp_path / "wp0"
    cfg = json.loads((ROOT / "controller" / "ownership.json").read_text())
    files = [*cfg["frozen"], "controller/ownership.json", "controller/FROZEN.sha256"]
    for rel in files:
        src = ROOT / rel
        dst = wp0 / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    docs = tmp_path / "d"
    docs.mkdir()
    (docs / "r.md").write_text("r\n")
    (docs / "t.txt").write_text("5 passed in 0.1s\n")
    r = run(SCRIPTS / "build_deliverable.py", "--wp", "WP0", "--tasks", "T0.1,T0.2,T0.3,T0.4", "--slug", "foundation", "--revision", "1",
            "--work-dir", wp0, "--baseline", "none", "--readme", docs / "r.md", "--report", docs / "r.md",
            "--test-output", docs / "t.txt", "--out-dir", tmp_path / "out")
    assert r.returncode == 0, r.stdout + r.stderr
    z = tmp_path / "out" / "WP0-foundation-r1.zip"
    v = run(SCRIPTS / "verify_deliverable.py", z, "--bootstrap")
    assert v.returncode == 0, v.stdout + v.stderr
    bad = run(SCRIPTS / "verify_deliverable.py", z)
    assert bad.returncode != 0


def test_scripts_do_not_write_bytecode_into_the_tree(repo_copy: Path) -> None:
    """Running the verification scripts inside a payload must leave it pristine (a reviewer runs them in place)."""
    for d in list(repo_copy.rglob("__pycache__")):
        shutil.rmtree(d)
    sc = repo_copy / "scripts"
    runs = [
        [sc / "check_ownership.py", "--wp", "WP0", "--paths-file", repo_copy / "controller" / "FROZEN.sha256"],
        [sc / "check_frozen.py"],
        [sc / "lint_rules.py"],
        [sc / "make_fixtures.py", "--check"],
        [sc / "gen_contracts_doc.py", "--check"],
    ]
    for cmd in runs:
        subprocess.run([sys.executable, *map(str, cmd)], cwd=repo_copy, capture_output=True, text=True)
    assert list(repo_copy.rglob("__pycache__")) == []
    assert list(repo_copy.rglob("*.pyc")) == []
