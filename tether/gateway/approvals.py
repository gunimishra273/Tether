"""Durable, single-use action approvals and human scope amendments."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Literal

from tether.audit.log import AuditLog
from tether.common import Clock, iso, new_id
from tether.config import Settings
from tether.contract.amend import amend, contract_hash
from tether.contract.store import ContractStore
from tether.db import Database
from tether.models import ApprovalView, Decision, Permission, TrustState, UntrustedRead


class ApprovalService:
    def __init__(self, db: Database, audit: AuditLog, contracts: ContractStore, clock: Clock,
                 settings: Settings) -> None:
        self.db, self.audit, self.contracts = db, audit, contracts
        self.clock, self.settings = clock, settings

    def _context(self, items: list[UntrustedRead]) -> list[dict[str, str]]:
        return [item.model_dump(mode="json") for item in items[-3:]]

    def _create(self, session_id: str, kind: Literal["action", "scope"], action_hash: str | None,
                permission: Permission | None,
                reason: str, rule_id: str | None, trust_state: TrustState,
                untrusted_context: list[UntrustedRead], *,
                status: Literal["pending", "approved", "denied"] = "pending") -> ApprovalView:
        now = self.clock.now()
        created_at = iso(now)
        expires_at = iso(now + timedelta(seconds=self.settings.approval_ttl_s))
        approval_id = new_id("apr_")
        safe_reason = self.audit.redactor.redact_text(reason)
        context = self._context(untrusted_context)
        context = [{"label": self.audit.redactor.redact_text(item["label"]),
                    "snippet": self.audit.redactor.redact_text(item["snippet"])} for item in context]
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO approvals (id, session_id, kind, action_hash, permission_json, reason, rule_id, "
                "status, trust_state, context_json, expires_at, created_at, resolved_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (approval_id, session_id, kind, action_hash,
                 json.dumps(permission.model_dump(mode="json")) if permission else None,
                 safe_reason, rule_id, status, trust_state.value, json.dumps(context), expires_at, created_at,
                 created_at if status != "pending" else None),
            )
            self.audit.append(session_id, "approval_requested", {
                "approval_id": approval_id, "kind": kind, "action_hash": action_hash,
                "permission": permission.model_dump(mode="json") if permission else None,
                "reason": safe_reason, "rule_id": rule_id, "trust_state": trust_state.value,
                "untrusted_context": context, "expires_at": expires_at,
            })
            if status != "pending":
                self.audit.append(session_id, "approval_resolved", {
                    "approval_id": approval_id, "kind": kind, "approved": status == "approved",
                })
        return ApprovalView(id=approval_id, session_id=session_id, kind=kind, status=status,
                            action_hash=action_hash, permission=permission, reason=safe_reason, rule_id=rule_id,
                            trust_state=trust_state, untrusted_context=[UntrustedRead.model_validate(x) for x in context],
                            expires_at=expires_at, created_at=created_at)

    def request_action(self, session_id: str, action_hash: str, decision: Decision, trust_state: TrustState,
                       untrusted_context: list[UntrustedRead]) -> ApprovalView:
        if decision.verdict != "ask":
            raise ValueError("action approval requires an ask decision")
        return self._create(session_id, "action", action_hash, None, decision.reason, decision.rule_id,
                            trust_state, untrusted_context)

    def request_scope(self, session_id: str, permission: Permission, reason: str, trust_state: TrustState,
                      untrusted_context: list[UntrustedRead]) -> ApprovalView:
        if trust_state == TrustState.QUARANTINED:
            raise PermissionError("scope requests are refused for quarantined sessions")
        if self.audit.redactor.redact_text(permission.value) != permission.value:
            return self._create(session_id, "scope", None, None, "permission contains sensitive data", None,
                                trust_state, untrusted_context, status="denied")
        contract = self.contracts.current(session_id)
        try:
            amended = amend(contract, permission)
        except ValueError as exc:
            if "already granted" in str(exc):
                return self._create(session_id, "scope", None, permission, reason, None, trust_state,
                                     untrusted_context, status="approved")
            return self._create(session_id, "scope", None, permission, str(exc), None, trust_state,
                                untrusted_context, status="denied")
        del amended  # Validate now; resolve recalculates from the then-current version.
        return self._create(session_id, "scope", None, permission, reason, None, trust_state, untrusted_context)

    def _row(self, approval_id: str):
        row = self.db.query_one("SELECT * FROM approvals WHERE id = ?", (approval_id,))
        if row is None:
            raise KeyError(f"unknown approval {approval_id!r}")
        return row

    def _expire(self, approval_id: str) -> None:
        with self.db.transaction():
            row = self._row(approval_id)
            if row["status"] == "pending" and self.clock.now() >= datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")):
                self.db.execute("UPDATE approvals SET status='expired', resolved_at=? WHERE id=? AND status='pending'",
                                (self.clock.now_iso(), approval_id))

    def _view(self, row) -> ApprovalView:
        return ApprovalView(id=row["id"], session_id=row["session_id"], kind=row["kind"], status=row["status"],
                            action_hash=row["action_hash"],
                            permission=Permission.model_validate(json.loads(row["permission_json"]))
                            if row["permission_json"] else None,
                            reason=row["reason"], rule_id=row["rule_id"], trust_state=row["trust_state"],
                            untrusted_context=json.loads(row["context_json"]), expires_at=row["expires_at"],
                            created_at=row["created_at"])

    def get(self, approval_id: str) -> ApprovalView:
        self._expire(approval_id)
        return self._view(self._row(approval_id))

    def resolve(self, approval_id: str, approve: bool) -> ApprovalView:
        with self.db.transaction():
            row = self._row(approval_id)
            if row["status"] != "pending":
                raise ValueError("already_resolved")
            if self.clock.now() >= datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")):
                self.db.execute("UPDATE approvals SET status='expired', resolved_at=? WHERE id=?",
                                (self.clock.now_iso(), approval_id))
                raise ValueError("expired")
            result_status = "approved" if approve else "denied"
            if approve and row["kind"] == "scope":
                permission = Permission.model_validate(json.loads(row["permission_json"]))
                current = self.contracts.current(row["session_id"])
                updated = amend(current, permission)
                self.contracts.save(row["session_id"], updated, approved_by="human", status="approved")
                self.audit.append(row["session_id"], "contract_amended", {
                    "from_version": current.version, "to_version": updated.version,
                    "permission": permission.model_dump(mode="json"), "contract_hash": contract_hash(updated),
                    "approval_id": approval_id,
                })
            self.db.execute("UPDATE approvals SET status=?, resolved_at=? WHERE id=? AND status='pending'",
                            (result_status, self.clock.now_iso(), approval_id))
            if self.db.execute("SELECT changes()").fetchone()[0] != 1:
                raise ValueError("already_resolved")
            self.audit.append(row["session_id"], "approval_resolved", {
                "approval_id": approval_id, "kind": row["kind"], "approved": approve,
            })
        return self.get(approval_id)

    def consume(self, session_id: str, approval_id: str, action_hash: str) -> bool:
        with self.db.transaction():
            row = self._row(approval_id)
            now = self.clock.now()
            if (row["session_id"] != session_id or row["kind"] != "action" or
                    row["action_hash"] != action_hash or row["status"] != "approved" or
                    now >= datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))):
                return False
            cursor = self.db.execute(
                "UPDATE approvals SET status='used', resolved_at=? WHERE id=? AND session_id=? "
                "AND kind='action' AND action_hash=? AND status='approved' AND expires_at>?",
                (self.clock.now_iso(), approval_id, session_id, action_hash, self.clock.now_iso()),
            )
            return cursor.rowcount == 1
