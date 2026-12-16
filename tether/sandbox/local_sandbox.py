"""Unisolated subprocess sandbox for development and tests only."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

from tether.config import Settings
from tether.models import ExecResult


class LocalSandbox:
    isolation = "none"

    def __init__(self, settings: Settings) -> None:
        if settings.sandbox_backend != "local":
            raise RuntimeError("LocalSandbox requires sandbox_backend='local'")
        self._settings = settings
        self._workspace: Path | None = None

    def start(self, workspace: Path) -> None:
        self._workspace = workspace.resolve(strict=True)
        print("isolation=none (dev/test only)")

    def exec(self, argv: list[str], timeout_s: int = 60) -> ExecResult:
        if self._workspace is None:
            raise RuntimeError("sandbox is not started")
        started = time.monotonic()
        # Only PATH, HOME and CI are passed; inherited credentials stay in the gateway.
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(self._workspace), "CI": "1"}
        try:
            result = subprocess.run(argv, cwd=self._workspace, timeout=timeout_s, env=env,
                                    capture_output=True, text=True, check=False)
            return ExecResult(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr,
                              duration_ms=int((time.monotonic() - started) * 1000))
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode(errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
            return ExecResult(exit_code=-1, stdout=stdout, stderr=stderr,
                              duration_ms=int((time.monotonic() - started) * 1000), timed_out=True)

    def stop(self) -> None:
        self._workspace = None
