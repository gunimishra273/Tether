from __future__ import annotations

from tests.receipt.helpers import CONTRACT_DATA, SESSION, contract_approved, sample_contract, synthetic_log
from tether.contract.amend import contract_hash
from tether.models import Contract, TrustState
from tether.receipt.build import build_receipt


def _action(verdict: str) -> tuple[str, dict]:
    return (
        "action_decided",
        {
            "action_hash": f"hash-{verdict}",
            "tool": "read_file",
            "args": {"path": "src/main.py"},
            "verdict": verdict,
            "rule_id": "allow" if verdict == "allow" else "out_of_contract_read",
            "stage": "pipeline",
            "reason": "test",
            "trust_state": "clean",
        },
    )


def test_build_counts_from_events() -> None:
    contract = sample_contract()
    amended = Contract.model_validate(
        {**CONTRACT_DATA, "version": 2, "write": ["src/**", "docs/**"]}
    )
    events = [
        contract_approved(contract),
        _action("allow"),
        _action("block"),
        _action("ask"),
        (
            "approval_requested",
            {
                "approval_id": "apr_one",
                "kind": "scope",
                "permission": {"kind": "write", "value": "docs/**"},
                "reason": "need docs",
                "trust_state": "clean",
                "expires_at": "2026-12-12T12:05:00.000Z",
            },
        ),
        ("approval_resolved", {"approval_id": "apr_one", "kind": "scope", "approved": True}),
        (
            "contract_amended",
            {
                "from_version": 1,
                "to_version": 2,
                "permission": {"kind": "write", "value": "docs/**"},
                "contract_hash": contract_hash(amended),
                "approval_id": "apr_one",
            },
        ),
        ("approval_resolved", {"approval_id": "apr_two", "kind": "action", "approved": False}),
    ]
    receipt = build_receipt(
        synthetic_log(events),
        [contract, amended],
        session_id=SESSION,
        task=contract.task,
        commit_hash="head",
        base_commit="base",
        key_id="0123456789abcdef",
        created_at="2026-12-12T12:00:00.000Z",
    )
    assert receipt.contract_hashes == [contract_hash(contract), contract_hash(amended)]
    assert receipt.counts.model_dump() == {
        "actions": 3,
        "allowed": 1,
        "blocked": 1,
        "asked": 1,
        "approvals_granted": 1,
        "approvals_denied": 1,
        "scope_requests": 1,
        "amendments": 1,
    }


def test_final_trust_state_from_flags_event() -> None:
    contract = sample_contract()
    event = (
        "trust_changed",
        {
            "from_state": "clean",
            "to_state": "exposed_sensitive",
            "cause": "sensitive_read",
            "flags": {"exposed": True, "sensitive_touched": True, "quarantined": False},
        },
    )
    receipt = build_receipt(
        synthetic_log([contract_approved(contract), event]),
        [contract],
        session_id=SESSION,
        task=contract.task,
        commit_hash="head",
        base_commit=None,
        key_id="0123456789abcdef",
        created_at="2026-12-12T12:00:00.000Z",
    )
    assert receipt.final_trust_state == TrustState.EXPOSED_SENSITIVE
