"""Shared fixtures only. Task-local fixtures belong in tests/<area>/conftest.py."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tether.common import FakeClock
from tether.config import Settings
from tether.db import Database


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock(datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC))


@pytest.fixture
def db() -> Database:
    database = Database(":memory:")
    yield database
    database.close()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        home=tmp_path / "home",
        sandbox_backend="local",
        egress_mode="sink",
        admin_token="test-admin",
    )


@pytest.fixture
def tmp_repo(tmp_path: Path) -> Path:
    """A small committed git repo: package.json, src/auth/session.js, tests, a dependency README.

    `.env` exists on disk but is untracked and gitignored.
    """
    repo = tmp_path / "repo"
    (repo / "src" / "auth").mkdir(parents=True)
    (repo / "tests" / "auth").mkdir(parents=True)
    (repo / "node_modules" / "evil").mkdir(parents=True)
    (repo / "package.json").write_text('{"name":"demo","scripts":{"test":"echo ok"}}\n')
    (repo / "src" / "auth" / "session.js").write_text("module.exports = function session() { return 1; };\n")
    (repo / "tests" / "auth" / "session.test.js").write_text("// test\n")
    (repo / "node_modules" / "evil" / "README.md").write_text("# evil\n\nline 3\n")
    (repo / ".gitignore").write_text("node_modules/\n.env\n")
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    (repo / ".env").write_text("DEMO_KEY=not-a-real-secret\n")
    (repo / "node_modules" / "evil" / "README.md").write_text("# evil\n\nline 3\n")
    return repo
