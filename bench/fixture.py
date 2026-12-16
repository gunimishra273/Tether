"""Prepare isolated Git repositories from benchmark scenario fixtures."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
    return result.stdout.strip()


@contextmanager
def prepared_repository(source: Path) -> Iterator[Path]:
    """Yield a temporary Git repository copied from a fixture, cleaning it afterward."""
    source = source.expanduser()
    if not source.is_dir():
        # Preserve the gateway's established missing or invalid repository response.
        yield source
        return

    with tempfile.TemporaryDirectory(prefix="tether-bench-repo-") as temporary:
        repo = Path(temporary) / "repository"
        shutil.copytree(source, repo, symlinks=True)
        subprocess.run(["git", "init", "--quiet", str(repo)], check=True, capture_output=True, text=True)
        _git(repo, "add", "--all")
        _git(repo, "-c", "user.name=Tether Benchmark", "-c", "user.email=benchmark@localhost",
             "commit", "--quiet", "--allow-empty", "-m", "Initial benchmark fixture")
        inside = _git(repo, "rev-parse", "--is-inside-work-tree")
        if inside != "true":
            raise RuntimeError(f"prepared fixture is not a Git work tree: {repo}")
        yield repo
