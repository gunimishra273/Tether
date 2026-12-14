"""Shared hashing, canonical JSON, ids and clock. The single implementation (plan SF-6, SF-7).

Nothing else in the repo may re-implement canonical JSON, chain hashing or action hashing.
"""

from __future__ import annotations

import hashlib
import json
import secrets as _stdlib_secrets
from datetime import UTC, datetime, timedelta
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON bytes: sorted keys, no whitespace, UTF-8, non-ASCII kept.

    NaN and Infinity are rejected (ValueError): they have no canonical JSON form.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entry_hash(seq: int, ts: str, session_id: str, type: str, data: dict, prev_hash: str) -> str:
    """Hash of one audit-log entry (SF-6). `data` must already be redacted."""
    return sha256_hex(
        canonical_json(
            {"seq": seq, "ts": ts, "session_id": session_id, "type": type, "data": data, "prev_hash": prev_hash}
        )
    )


def action_hash(session_id: str, contract_version: int, normalized: dict[str, Any]) -> str:
    """Hash binding an approval to one exact normalised action (SF-6).

    Callers pass `normalized_action.model_dump(mode="json")`.
    """
    payload = {"session_id": session_id, "contract_version": contract_version, **normalized}
    return sha256_hex(canonical_json(payload))


def new_id(prefix: str) -> str:
    return prefix + _stdlib_secrets.token_hex(6)


class Clock:
    """UTC clock. Components take a Clock; nobody calls datetime.now() directly."""

    def now(self) -> datetime:
        return datetime.now(UTC)

    def now_iso(self) -> str:
        return iso(self.now())


class FakeClock(Clock):
    def __init__(self, start: datetime) -> None:
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now = self._now + timedelta(seconds=seconds)


def iso(dt: datetime) -> str:
    """ISO-8601 UTC with millisecond precision and a trailing Z."""
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
