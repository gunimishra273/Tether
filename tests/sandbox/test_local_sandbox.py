from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from tether.config import Settings
from tether.sandbox.local_sandbox import LocalSandbox


def test_exec_captures_stdout_and_exit_code(tmp_path: Path) -> None:
    sandbox = LocalSandbox(Settings(sandbox_backend="local"))
    sandbox.start(tmp_path)
    result = sandbox.exec([sys.executable, "-c", "print('hello')"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "hello"
    assert result.stderr == ""


def test_exec_runs_in_workspace(tmp_path: Path) -> None:
    sandbox = LocalSandbox(Settings(sandbox_backend="local"))
    sandbox.start(tmp_path)
    result = sandbox.exec([sys.executable, "-c", "import os; print(os.getcwd())"])
    assert Path(result.stdout.strip()) == tmp_path.resolve()


def test_timeout_sets_timed_out_flag(tmp_path: Path) -> None:
    sandbox = LocalSandbox(Settings(sandbox_backend="local"))
    sandbox.start(tmp_path)
    result = sandbox.exec([sys.executable, "-c", "import time; time.sleep(5)"], timeout_s=1)
    assert result.timed_out
    assert result.exit_code != 0


def test_refuses_when_backend_is_docker() -> None:
    with pytest.raises(RuntimeError):
        LocalSandbox(Settings(sandbox_backend="docker"))


def test_sandbox_env_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TETHER_LEAK_TEST", "secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "parent-credential")
    sandbox = LocalSandbox(Settings(sandbox_backend="local"))
    sandbox.start(tmp_path)
    result = sandbox.exec([sys.executable, "-c", "import os; print(sorted(os.environ))"])
    assert "TETHER_LEAK_TEST" not in result.stdout
    assert "AWS_SECRET_ACCESS_KEY" not in result.stdout
    observed = set(ast.literal_eval(result.stdout))
    # CPython's locale coercion may add this after process startup (PEP 538),
    # even though LocalSandbox supplies only its explicit environment mapping.
    assert observed in ({"CI", "HOME", "PATH"}, {"CI", "HOME", "PATH", "LC_CTYPE"})
