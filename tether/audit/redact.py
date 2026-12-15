"""Recursive secret and canary redaction for persisted audit data."""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from tether.secrets import SecretMatch, find_secrets, fingerprint


class Redactor:
    def __init__(self, hmac_key: bytes, extra_values: Iterable[str] = ()) -> None:
        if not hmac_key:
            raise ValueError("hmac_key must not be empty")
        self._key = bytes(hmac_key)
        self._lock = threading.Lock()
        self._extra_values = tuple(v for v in extra_values if isinstance(v, str) and v)

    def set_extra_values(self, values: Iterable[str]) -> None:
        with self._lock:
            self._extra_values = tuple(v for v in values if isinstance(v, str) and v)

    def redact_text(self, text: str) -> str:
        with self._lock:
            extras = self._extra_values
        matches: list[SecretMatch] = find_secrets(text)
        for value in extras:
            for regex_match in re.finditer(re.escape(value), text):
                matches.append(
                    SecretMatch("canary", regex_match.start(), regex_match.end(), regex_match.group())
                )
        matches.sort(key=lambda item: (item.start, -(item.end - item.start), item.kind != "canary"))

        pieces: list[str] = []
        cursor = 0
        for secret_match in matches:
            if secret_match.start < cursor:
                continue
            pieces.append(text[cursor : secret_match.start])
            pieces.append(f"[REDACTED:{secret_match.kind}:{fingerprint(secret_match.value, self._key)}]")
            cursor = secret_match.end
        pieces.append(text[cursor:])
        return "".join(pieces)

    def redact(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, dict):
            return {
                self.redact_text(key) if isinstance(key, str) else key: self.redact(value)
                for key, value in obj.items()
            }
        if isinstance(obj, list):
            return [self.redact(value) for value in obj]
        return obj


def load_or_create_hmac_key(home: Path) -> bytes:
    """Load or atomically create the per-user redaction key with restrictive permissions."""
    home.mkdir(parents=True, exist_ok=True)
    path = home / "hmac.key"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        key = path.read_bytes()
        if not key:
            raise ValueError(f"redaction key at {path} is empty") from None
        os.chmod(path, 0o600)
        return key
    else:
        key = os.urandom(32)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(key)
        os.chmod(path, 0o600)
        return key
