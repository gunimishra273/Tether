"""Append-only, event-validated and hash-chained SQLite audit log."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterable

from tether.audit.redact import Redactor
from tether.common import GENESIS_HASH, Clock, entry_hash
from tether.db import Database
from tether.events import validate_event
from tether.models import ChainVerdict, LogEntry

_TRUST_CAUSES = {"untrusted_read", "sensitive_read", "canary"}


class AuditLog:
    def __init__(self, db: Database, redactor: Redactor, clock: Clock) -> None:
        self.db = db
        self.redactor = redactor
        self.clock = clock
        self._append_lock = threading.Lock()
        self._subscribers_lock = threading.Lock()
        self._subscribers: list[Callable[[LogEntry], None]] = []

    def append(self, session_id: str, type: str, data: dict) -> LogEntry:
        validated = validate_event(type, data)
        if type == "trust_changed" and validated["cause"] not in _TRUST_CAUSES:
            raise ValueError(f"invalid trust_changed cause {validated['cause']!r}")
        redacted = self.redactor.redact(validated)
        with self._append_lock:
            with self.db.transaction():
                previous = self.db.query_one(
                    "SELECT seq, hash FROM audit_log WHERE session_id = ? ORDER BY seq DESC LIMIT 1",
                    (session_id,),
                )
                seq = 1 if previous is None else int(previous["seq"]) + 1
                prev_hash = GENESIS_HASH if previous is None else str(previous["hash"])
                ts = self.clock.now_iso()
                digest = entry_hash(seq, ts, session_id, type, redacted, prev_hash)
                self.db.execute(
                    "INSERT INTO audit_log (session_id, seq, ts, type, data_json, prev_hash, hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (session_id, seq, ts, type, json.dumps(redacted, ensure_ascii=False), prev_hash, digest),
                )
                entry = LogEntry(
                    seq=seq,
                    ts=ts,
                    session_id=session_id,
                    type=type,
                    data=redacted,
                    prev_hash=prev_hash,
                    hash=digest,
                )
            with self._subscribers_lock:
                subscribers = tuple(self._subscribers)
            for subscriber in subscribers:
                subscriber(entry)
            return entry

    def entries(self, session_id: str, after_seq: int = 0) -> list[LogEntry]:
        rows = self.db.query_all(
            "SELECT seq, ts, session_id, type, data_json, prev_hash, hash FROM audit_log "
            "WHERE session_id = ? AND seq > ? ORDER BY seq ASC",
            (session_id, after_seq),
        )
        return [
            LogEntry(
                seq=row["seq"],
                ts=row["ts"],
                session_id=row["session_id"],
                type=row["type"],
                data=json.loads(row["data_json"]),
                prev_hash=row["prev_hash"],
                hash=row["hash"],
            )
            for row in rows
        ]

    def subscribe(self, fn: Callable[[LogEntry], None]) -> Callable[[], None]:
        with self._subscribers_lock:
            self._subscribers.append(fn)

        def unsubscribe() -> None:
            with self._subscribers_lock:
                if fn in self._subscribers:
                    self._subscribers.remove(fn)

        return unsubscribe

    def verify(self, session_id: str) -> ChainVerdict:
        rows = self.db.query_all(
            "SELECT seq, ts, session_id, type, data_json, prev_hash, hash FROM audit_log "
            "WHERE session_id = ? ORDER BY seq ASC",
            (session_id,),
        )
        previous_hash = GENESIS_HASH
        for expected_seq, row in enumerate(rows, start=1):
            seq = int(row["seq"])
            if seq != expected_seq:
                return ChainVerdict(ok=False, broken_seq=seq, detail=f"expected seq {expected_seq}, found {seq}")
            if row["session_id"] != session_id:
                return ChainVerdict(ok=False, broken_seq=seq, detail="session id mismatch")
            if row["prev_hash"] != previous_hash:
                return ChainVerdict(ok=False, broken_seq=seq, detail="previous hash mismatch")
            try:
                data = json.loads(row["data_json"])
            except json.JSONDecodeError as exc:
                return ChainVerdict(ok=False, broken_seq=seq, detail=f"invalid event JSON: {exc}")
            expected_hash = entry_hash(seq, row["ts"], session_id, row["type"], data, previous_hash)
            if row["hash"] != expected_hash:
                return ChainVerdict(ok=False, broken_seq=seq, detail="entry hash mismatch")
            previous_hash = row["hash"]
        return ChainVerdict(ok=True)

    def set_extra_redactions(self, values: Iterable[str]) -> None:
        self.redactor.set_extra_values(values)
