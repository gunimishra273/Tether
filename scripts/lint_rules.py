#!/usr/bin/env python3
"""Project-specific forbidden-pattern scan (AST based).

    python scripts/lint_rules.py [--root DIR] [PATH ...]

Scans tether/ and bench/ (excluding bench/repos and bench/templates) unless paths are given.
Rules
  shell-true            subprocess call with shell=True
  datetime-now          datetime.now/utcnow/today outside tether/common.py (use common.Clock)
  bare-except           `except:` without a type
  eval-exec             eval() or exec()
  os-system             os.system / os.popen
  pickle                importing pickle
  requests              importing requests (httpx is the HTTP client)
  hashlib-outside-common importing hashlib outside tether/common.py and tether/secrets.py
  llm-in-decision-path  importing tether.llm, tether.planner, anthropic or openai in tether/checks/**,
                        tether/gateway/tools.py or tether/gateway/approvals.py (no model decides allow/block)
Exit 1 when any violation is found.
"""

from __future__ import annotations

import argparse
import ast
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = ("tether", "bench")
SKIP_PREFIXES = ("bench/repos/", "bench/templates/")
HASHLIB_OK = {"tether/common.py", "tether/secrets.py"}
DATETIME_OK = {"tether/common.py"}
LLM_MODULES = ("tether.llm", "tether.planner", "anthropic", "openai")


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    rule: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: [{self.rule}] {self.message}"


def _is_decision_path(rel: str) -> bool:
    return rel.startswith("tether/checks/") or rel in {"tether/gateway/tools.py", "tether/gateway/approvals.py"}


def _imported_modules(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        mods = [node.module]
        mods += [f"{node.module}.{a.name}" for a in node.names]
        return mods
    return []


def lint_source(source: str, rel: str) -> list[Violation]:
    out: list[Violation] = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [Violation(rel, exc.lineno or 0, "syntax", str(exc))]
    dt_aliases = {"datetime", "date"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "datetime":
            dt_aliases |= {a.asname or a.name for a in node.names}
        elif isinstance(node, ast.Import):
            dt_aliases |= {a.asname for a in node.names if a.name == "datetime" and a.asname}
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        for mod in _imported_modules(node):
            root_mod = mod.split(".")[0]
            if root_mod == "pickle":
                out.append(Violation(rel, line, "pickle", "pickle is forbidden"))
            if root_mod == "requests":
                out.append(Violation(rel, line, "requests", "use httpx, not requests"))
            if root_mod == "hashlib" and rel not in HASHLIB_OK:
                out.append(Violation(rel, line, "hashlib-outside-common", "use tether.common.sha256_hex"))
            if _is_decision_path(rel) and any(mod == m or mod.startswith(m + ".") for m in LLM_MODULES):
                out.append(Violation(rel, line, "llm-in-decision-path", f"{mod} must not be imported here"))
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    out.append(Violation(rel, line, "shell-true", "shell=True is forbidden"))
            f = node.func
            if isinstance(f, ast.Name) and f.id in {"eval", "exec"}:
                out.append(Violation(rel, line, "eval-exec", f"{f.id}() is forbidden"))
            if isinstance(f, ast.Attribute):
                if isinstance(f.value, ast.Name) and f.value.id == "os" and f.attr in {"system", "popen"}:
                    out.append(Violation(rel, line, "os-system", f"os.{f.attr} is forbidden"))
                if f.attr in {"now", "utcnow", "today"} and rel not in DATETIME_OK:
                    base = f.value
                    names = {base.id} if isinstance(base, ast.Name) else {getattr(base, "attr", "")}
                    if names & dt_aliases:
                        out.append(Violation(rel, line, "datetime-now", "use a Clock (tether.common)"))
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            out.append(Violation(rel, line, "bare-except", "bare `except:` is forbidden"))
    return out


def iter_files(root: Path, paths: list[str]) -> list[Path]:
    if paths:
        return [Path(p) if Path(p).is_absolute() else root / p for p in paths]
    files: list[Path] = []
    for d in SCAN_DIRS:
        base = root / d
        if base.exists():
            files += sorted(base.rglob("*.py"))
    return [f for f in files if not f.relative_to(root).as_posix().startswith(SKIP_PREFIXES)]


def lint_tree(root: Path, paths: list[str] | None = None) -> list[Violation]:
    out: list[Violation] = []
    for f in iter_files(root, paths or []):
        rel = f.relative_to(root).as_posix()
        out += lint_source(f.read_text(), rel)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("paths", nargs="*")
    args = ap.parse_args()
    violations = lint_tree(args.root, args.paths)
    for v in violations:
        print(v)
    print("lint_rules: PASS" if not violations else f"lint_rules: FAIL ({len(violations)})")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
