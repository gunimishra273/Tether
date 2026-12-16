from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

import pytest

from tether.audit.log import AuditLog
from tether.audit.redact import Redactor
from tether.common import GENESIS_HASH
from tether.db import Database

SESSION = "ses_audit"


def action_decided(verdict: str = "allow", args: dict | None = None) -> dict:
    return {
        "action_hash": "action-hash",
        "tool": "read_file",
        "args": args or {"path": "src/main.py"},
        "verdict": verdict,
        "rule_id": "allow",
        "stage": "pipeline",
        "reason": "test action",
        "trust_state": "clean",
    }


def make_log(db: Database, *, extra_values: tuple[str, ...] = ()) -> AuditLog:
    from datetime import UTC, datetime

    from tether.common import FakeClock

    return AuditLog(db, Redactor(b"redaction-key", extra_values), FakeClock(datetime(2026, 12, 12, tzinfo=UTC)))


def test_redacted_secret_absent_from_db_file_bytes(tmp_path: Path) -> None:
    path = tmp_path / "audit.db"
    db = Database(path)
    secret = "tether-planted-canary-secret"
    log = make_log(db, extra_values=(secret,))
    log.append(SESSION, "action_decided", action_decided(args={"token": secret}))
    raw = path.read_bytes()
    wal_path = Path(str(path) + "-wal")
    if wal_path.exists():
        raw += wal_path.read_bytes()
    assert secret.encode() not in raw
    db.close()


def test_chain_links_prev_hash(db: Database) -> None:
    log = make_log(db)
    first = log.append(SESSION, "action_decided", action_decided())
    second = log.append(SESSION, "action_decided", action_decided("block"))
    assert first.seq == 1 and first.prev_hash == GENESIS_HASH
    assert second.seq == 2 and second.prev_hash == first.hash


def test_tamper_detected(db: Database) -> None:
    log = make_log(db)
    entry = log.append(SESSION, "action_decided", action_decided())
    db.execute("DROP TRIGGER audit_log_no_update")
    db.execute(
        "UPDATE audit_log SET data_json = ? WHERE session_id = ? AND seq = ?",
        (json.dumps(action_decided("block")), SESSION, entry.seq),
    )
    verdict = log.verify(SESSION)
    assert not verdict.ok and verdict.broken_seq == entry.seq


def test_concurrent_appends_keep_chain_valid(db: Database) -> None:
    log = make_log(db)
    errors: list[BaseException] = []

    def append_many() -> None:
        try:
            for _ in range(5):
                log.append(SESSION, "action_decided", action_decided())
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=append_many) for _ in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    entries = log.entries(SESSION)
    assert [entry.seq for entry in entries] == list(range(1, 251))
    assert log.verify(SESSION).ok


def test_subscribers_notified_in_order_after_commit(db: Database) -> None:
    log = make_log(db)
    notified: list[int] = []

    def subscriber(entry) -> None:
        row = db.query_one(
            "SELECT hash FROM audit_log WHERE session_id = ? AND seq = ?",
            (entry.session_id, entry.seq),
        )
        assert row is not None and row["hash"] == entry.hash
        notified.append(entry.seq)

    log.subscribe(subscriber)
    for _ in range(4):
        log.append(SESSION, "action_decided", action_decided())
    assert notified == [1, 2, 3, 4]


def test_append_raises_when_db_fails(db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    log = make_log(db)

    def fail_execute(*args, **kwargs):
        raise sqlite3.OperationalError("disk unavailable")

    monkeypatch.setattr(db, "execute", fail_execute)
    with pytest.raises(sqlite3.OperationalError, match="disk unavailable"):
        log.append(SESSION, "action_decided", action_decided())


def test_append_rejects_unknown_event_type(db: Database) -> None:
    log = make_log(db)
    with pytest.raises(ValueError, match="unknown event type"):
        log.append(SESSION, "not_an_event", {})


def test_append_rejects_payload_violating_model(db: Database) -> None:
    log = make_log(db)
    with pytest.raises(ValueError, match="invalid payload"):
        log.append(SESSION, "action_decided", {"verdict": "maybe"})


def test_trust_changed_flags_round_trip(db: Database) -> None:
    log = make_log(db)
    data = {
        "from_state": "clean",
        "to_state": "exposed_sensitive",
        "cause": "sensitive_read",
        "flags": {"exposed": True, "sensitive_touched": True, "quarantined": False},
    }
    entry = log.append(SESSION, "trust_changed", data)
    assert log.entries(SESSION)[0].data == data
    assert entry.data["flags"] == data["flags"]


def test_trust_changed_rejects_unknown_cause(db: Database) -> None:
    log = make_log(db)
    with pytest.raises(ValueError, match="invalid trust_changed cause"):
        log.append(
            SESSION,
            "trust_changed",
            {
                "from_state": "clean",
                "to_state": "exposed",
                "cause": "unknown",
                "flags": {"exposed": True, "sensitive_touched": False, "quarantined": False},
            },
        )
