"""In-memory links from attempted actions to previously read untrusted text."""

from __future__ import annotations

from dataclasses import dataclass

from tether.models import NormalizedAction, TraceLink, UntrustedRead


@dataclass(frozen=True)
class _Source:
    label: str
    text: str


def _tokens(action: NormalizedAction) -> list[str]:
    values = [action.host, action.path, action.url]
    if action.command:
        values.extend(action.command.split())
    if action.git_sub:
        values.extend([action.git_sub, *action.git_args])
    out: list[str] = []
    for value in values:
        if value:
            token = value.strip()
            if token and token not in out and (value in values[:3] or len(token) >= 6):
                out.append(token)
    return out


class TraceStore:
    def __init__(self) -> None:
        self._sources: list[_Source] = []

    def record(self, label: str, redacted_text: str) -> None:
        self._sources.append(_Source(label, redacted_text))

    def link(self, action: NormalizedAction) -> list[TraceLink]:
        result: list[TraceLink] = []
        tokens = _tokens(action)
        for source in reversed(self._sources):
            found = False
            for number, line in enumerate(source.text.splitlines(), 1):
                lowered = line.lower()
                matched = next((token for token in tokens if token.lower() in lowered), None)
                if matched:
                    result.append(TraceLink(source=source.label, line=number, snippet=line[:200], matched=matched))
                    found = True
                    break
            if found and len(result) == 3:
                break
        return result

    def recent_untrusted(self, n: int = 3) -> list[UntrustedRead]:
        if n <= 0:
            return []
        return [UntrustedRead(label=s.label, snippet=s.text[:200]) for s in reversed(self._sources[-n:])]
