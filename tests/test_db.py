from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from tether.db import Database


def test_schema_applied(db: Database) -> None:
    names = {r["name"] for r in db.query_all("select name from sqlite_master where type='table'")}
    assert {"sessions", "contracts", "approvals", "audit_log", "receipts", "untrusted_lines"} <= names


def _insert_entry(db: Database) -> None:
    db.execute("insert into audit_log values ('s',1,'t','session_started','{}','0','h')")


def test_audit_log_update_rejected_by_trigger(db: Database) -> None:
    _insert_entry(db)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("update audit_log set type='x'")


def test_audit_log_delete_rejected_by_trigger(db: Database) -> None:
    _insert_entry(db)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("delete from audit_log")


def test_transaction_commits_and_rolls_back(db: Database) -> None:
    with db.transaction():
        db.execute("insert into receipts values ('a','{}','t')")
    assert db.query_one("select count(*) c from receipts")["c"] == 1
    with pytest.raises(RuntimeError), db.transaction():
        db.execute("insert into receipts values ('b','{}','t')")
        raise RuntimeError("boom")
    assert db.query_one("select count(*) c from receipts")["c"] == 1


def test_nested_transaction_joins_outer(db: Database) -> None:
    with pytest.raises(RuntimeError), db.transaction():
        with db.transaction():
            db.execute("insert into receipts values ('a','{}','t')")
        raise RuntimeError("outer fails")
    assert db.query_one("select count(*) c from receipts")["c"] == 0


def test_file_db_uses_wal_and_persists(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "t.db"
    d1 = Database(path)
    assert d1.query_one("pragma journal_mode")[0] == "wal"
    d1.execute("insert into receipts values ('a','{}','t')")
    d1.close()
    d2 = Database(path)
    assert d2.query_one("select count(*) c from receipts")["c"] == 1
    d2.close()


def test_concurrent_writers_do_not_corrupt(db: Database) -> None:
    def work(n: int) -> None:
        for i in range(20):
            with db.transaction():
                db.execute("insert into receipts values (?,?,?)", (f"{n}-{i}", "{}", "t"))

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert db.query_one("select count(*) c from receipts")["c"] == 160
