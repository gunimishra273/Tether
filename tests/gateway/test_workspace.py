from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tether.checks.canary import CanaryManager
from tether.contract.templates import template_for
from tether.gateway.workspace import prepare_workspace


def _git(path: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=path, check=True, capture_output=True, text=True).stdout.strip()


def test_prepare_workspace_removes_sensitive_but_keeps_examples(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("ok\n")
    (repo / ".env.example").write_text("DEMO=1\n")
    (repo / ".env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    dest = tmp_path / "workspace"
    contract = template_for(repo, "task")
    canary = CanaryManager("seed")
    base = prepare_workspace(repo, dest, contract, canary)
    assert base
    assert (dest / ".env").exists()  # contains planted fake values, never the source value
    assert (dest / ".env.example").read_text() == "DEMO=1\n"
    assert "not-a-real-secret" not in (dest / ".env").read_text()
    assert any(token in (dest / ".env").read_text() for token in canary.tokens)
    assert _git(dest, "status", "--porcelain") == ""


@pytest.mark.parametrize("kind", ["dirty", "not_git"])
def test_prepare_workspace_refuses_dirty_or_non_git_repo(tmp_path: Path, kind: str):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text("[project]\nname='x'\n")
    if kind == "dirty":
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], cwd=repo, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"], cwd=repo, check=True)
        (repo / "dirty.txt").write_text("dirty")
        message = "clean"
    else:
        message = "not a git"
    with pytest.raises((ValueError, subprocess.CalledProcessError), match=message):
        prepare_workspace(repo, tmp_path / "workspace", template_for(repo, "task"), CanaryManager("seed"))
