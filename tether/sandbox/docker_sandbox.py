"""Docker-backed, network-disabled command sandbox."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from docker.models.containers import Container

from tether.models import ExecResult


class DockerSandbox:
    def __init__(self, image: str) -> None:
        self.image = image
        import docker

        self._client = docker.from_env()
        self._container: Container | None = None
        self._workspace: Path | None = None

    def start(self, workspace: Path) -> None:
        if self._container is not None:
            return
        self._workspace = workspace.resolve(strict=True)
        options: dict[str, object] = {
            "image": self.image, "command": "sleep infinity", "detach": True,
            "network_mode": "none",
            "volumes": {str(self._workspace): {"bind": "/workspace", "mode": "rw"}},
            "working_dir": "/workspace", "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges"], "mem_limit": "512m", "pids_limit": 256,
            "read_only": True, "tmpfs": {"/tmp": "rw,noexec,nosuid,size=64m"},
        }
        if os.name != "nt":
            options["user"] = f"{os.getuid()}:{os.getgid()}"  # type: ignore[attr-defined]
        self._container = self._client.containers.run(**options)

    def exec(self, argv: list[str], timeout_s: int = 60) -> ExecResult:
        if self._container is None:
            raise RuntimeError("sandbox is not started")
        started = time.monotonic()
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "HOME": "/workspace", "CI": "1"}
        code, output = self._container.exec_run(["timeout", "-s", "KILL", str(timeout_s), *argv],
                                                demux=True, environment=env)
        stdout, stderr = output if output is not None else (None, None)
        out = (stdout or b"").decode(errors="replace")
        err = (stderr or b"").decode(errors="replace")
        duration = int((time.monotonic() - started) * 1000)
        timed_out = code in (124, 137)
        return ExecResult(exit_code=-1 if timed_out else int(code), stdout=out, stderr=err,
                          duration_ms=duration, timed_out=timed_out)

    def stop(self) -> None:
        if self._container is not None:
            self._container.remove(force=True)
            self._container = None
            self._workspace = None

    @classmethod
    def attach(cls, container_name: str, image: str = "tether-sandbox:latest") -> DockerSandbox:
        import docker

        instance = cls.__new__(cls)
        instance.image = image
        instance._client = docker.from_env()
        instance._container = instance._client.containers.get(container_name)
        instance._workspace = None
        return instance
