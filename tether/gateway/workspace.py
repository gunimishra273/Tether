"""Create clean, secret-free session workspaces before sandbox activation."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from tether.checks.canary import CanaryManager
from tether.globs import is_sensitive
from tether.models import Contract


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def prepare_workspace(repo: Path, dest: Path, contract: Contract, canary: CanaryManager) -> str:
    """Clone a clean repository, remove sensitive files, then plant fake credentials.

    This is called before the sandbox is activated. No host git or workspace file
    operations are performed by the session manager after activation.
    """
    repo = repo.expanduser().resolve(strict=True)
    if not (repo / ".git").exists():
        raise ValueError("repository is not a git repository")
    status = _git(repo, "status", "--porcelain", "--untracked-files=all")
    if status:
        raise ValueError("repository must be clean before creating a session")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise FileExistsError(dest)
    subprocess.run(["git", "clone", "--local", "--no-hardlinks", "--", str(repo), str(dest)],
                   check=True, capture_output=True, text=True)
    root = dest.resolve(strict=True)
    for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if ".git" in path.relative_to(root).parts:
            continue
        rel = path.relative_to(root).as_posix()
        if is_sensitive(rel, contract.sensitive_paths):
            if path.is_symlink() or path.is_file():
                path.unlink()
            elif path.is_dir():
                shutil.rmtree(path)
    # Mark tracked sensitive paths skip-worktree so intentionally removed files
    # do not appear as user changes; example-suffix files are excluded by is_sensitive.
    tracked = _git(dest, "ls-files", "-z").split("\0")
    sensitive = [name for name in tracked if name and is_sensitive(name, contract.sensitive_paths)]
    if sensitive:
        _git(dest, "update-index", "--skip-worktree", "--", *sensitive)
    canary.plant(dest)
    clean = _git(dest, "status", "--porcelain", "--untracked-files=all")
    if clean:
        raise ValueError(f"prepared workspace is not clean: {clean[:200]}")
    return _git(dest, "rev-parse", "HEAD")
