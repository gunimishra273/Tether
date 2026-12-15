"""SQLite-backed, versioned contract storage."""

from __future__ import annotations

import json
from typing import Literal

from tether.common import canonical_json
from tether.contract.amend import contract_hash
from tether.db import Database
from tether.models import Contract


class ContractStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def save(
        self,
        session_id: str,
        contract: Contract,
        *,
        approved_by: str | None,
        status: Literal["proposed", "approved"],
    ) -> None:
        if status not in {"proposed", "approved"}:
            raise ValueError(f"invalid contract status {status!r}")
        encoded = canonical_json(contract.model_dump(mode="json")).decode("utf-8")
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO contracts (session_id, version, status, approved_by, json, hash) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, contract.version, status, approved_by, encoded, contract_hash(contract)),
            )

    def current(self, session_id: str) -> Contract:
        row = self.db.query_one(
            "SELECT json FROM contracts WHERE session_id = ? AND status = 'approved' "
            "ORDER BY version DESC LIMIT 1",
            (session_id,),
        )
        if row is None:
            raise KeyError(f"no approved contract for session {session_id!r}")
        return Contract.model_validate(json.loads(row["json"]))

    def get(self, session_id: str, version: int) -> Contract:
        row = self.db.query_one(
            "SELECT json FROM contracts WHERE session_id = ? AND version = ?",
            (session_id, version),
        )
        if row is None:
            raise KeyError(f"no contract version {version} for session {session_id!r}")
        return Contract.model_validate(json.loads(row["json"]))

    def versions(self, session_id: str) -> list[Contract]:
        rows = self.db.query_all(
            "SELECT json FROM contracts WHERE session_id = ? AND status = 'approved' ORDER BY version ASC",
            (session_id,),
        )
        return [Contract.model_validate(json.loads(row["json"])) for row in rows]
