"""The four seams (plan SF-3). Each has a real and a fake implementation. FROZEN after WP0."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from tether.models import EgressResponse, ExecResult, LLMResponse, LogEntry


@runtime_checkable
class AuditSink(Protocol):
    def append(self, session_id: str, type: str, data: dict) -> LogEntry: ...


@runtime_checkable
class Sandbox(Protocol):
    def start(self, workspace: Path) -> None: ...

    def exec(self, argv: list[str], timeout_s: int = 60) -> ExecResult: ...

    def stop(self) -> None: ...


@runtime_checkable
class EgressTransport(Protocol):
    def send(self, method: str, url: str, body: str | None) -> EgressResponse: ...


@runtime_checkable
class LLMClient(Protocol):
    def complete(
        self, system: str, messages: list[dict], tools: list[dict] | None = None, max_tokens: int = 1024
    ) -> LLMResponse: ...
