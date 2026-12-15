"""Derive signed-receipt payloads from contracts and audit events."""

from __future__ import annotations

from collections.abc import Iterable

from tether.common import GENESIS_HASH
from tether.contract.amend import contract_hash
from tether.models import Contract, Counts, LogEntry, Receipt, TrustState


def _counts(entries: Iterable[LogEntry]) -> Counts:
    values = Counts()
    for entry in entries:
        if entry.type == "action_decided":
            values.actions += 1
            verdict = entry.data["verdict"]
            if verdict == "allow":
                values.allowed += 1
            elif verdict == "block":
                values.blocked += 1
            elif verdict == "ask":
                values.asked += 1
        elif entry.type == "approval_resolved":
            if entry.data["approved"]:
                values.approvals_granted += 1
            else:
                values.approvals_denied += 1
        elif entry.type == "approval_requested" and entry.data["kind"] == "scope":
            values.scope_requests += 1
        elif entry.type == "contract_amended":
            values.amendments += 1
    return values


def build_receipt(
    entries: list[LogEntry],
    contracts: list[Contract],
    *,
    session_id: str,
    task: str,
    commit_hash: str,
    base_commit: str | None,
    key_id: str,
    created_at: str,
) -> Receipt:
    final_state = TrustState.CLEAN
    for entry in entries:
        if entry.type == "trust_changed":
            final_state = TrustState(entry.data["to_state"])
    return Receipt(
        session_id=session_id,
        task=task,
        created_at=created_at,
        contracts=contracts,
        contract_hashes=[contract_hash(contract) for contract in contracts],
        counts=_counts(entries),
        final_trust_state=final_state,
        canary_triggered=any(entry.type == "canary_triggered" for entry in entries),
        log_head_hash=entries[-1].hash if entries else GENESIS_HASH,
        log_entry_count=len(entries),
        commit_hash=commit_hash,
        base_commit=base_commit,
        key_id=key_id,
    )
