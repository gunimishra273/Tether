"""Synthetic receipt fixtures built without AuditLog."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tether.common import GENESIS_HASH, entry_hash
from tether.contract.amend import contract_hash
from tether.events import validate_event
from tether.models import Contract, Counts, LogEntry, Receipt, ReceiptBundle, SignedReceipt
from tether.receipt.keys import key_id, public_key_pem
from tether.receipt.sign import sign_receipt

SESSION = "ses_receipt"
TIMESTAMP = "2026-12-12T12:00:00.000Z"
CONTRACT_DATA = {
    "task": "Fix the auth bug",
    "version": 1,
    "read": ["src/**", "tests/**"],
    "write": ["src/**"],
    "commands": ["pytest"],
    "network": "none",
    "sensitive_paths": [".env*", "**/*.pem"],
    "untrusted_sources": ["web:*", "issue:*"],
}


def sample_contract(**updates) -> Contract:
    return Contract.model_validate({**CONTRACT_DATA, **updates})


def synthetic_log(events: list[tuple[str, dict]], session_id: str = SESSION) -> list[LogEntry]:
    result: list[LogEntry] = []
    prev_hash = GENESIS_HASH
    for seq, (event_type, raw_data) in enumerate(events, start=1):
        data = validate_event(event_type, raw_data)
        digest = entry_hash(seq, TIMESTAMP, session_id, event_type, data, prev_hash)
        result.append(
            LogEntry(
                seq=seq,
                ts=TIMESTAMP,
                session_id=session_id,
                type=event_type,
                data=data,
                prev_hash=prev_hash,
                hash=digest,
            )
        )
        prev_hash = digest
    return result


def contract_approved(contract: Contract | None = None) -> tuple[str, dict]:
    contract = contract or sample_contract()
    return (
        "contract_approved",
        {
            "version": contract.version,
            "contract_hash": contract_hash(contract),
            "contract": contract.model_dump(mode="json"),
            "edited": False,
        },
    )


def make_receipt(
    *,
    events: list[tuple[str, dict]] | None = None,
    contracts: list[Contract] | None = None,
    private_key: Ed25519PrivateKey | None = None,
    session_id: str = SESSION,
    commit_hash: str = "head-sha",
    task: str = "Fix the auth bug",
) -> tuple[ReceiptBundle, bytes, Ed25519PrivateKey]:
    private_key = private_key or Ed25519PrivateKey.generate()
    pub_pem = public_key_pem(private_key)
    contracts = contracts or [sample_contract()]
    events = events or [contract_approved(contracts[-1])]
    entries = synthetic_log(events, session_id)
    contract_hashes = [event[1]["contract_hash"] for event in events if event[0] in {"contract_approved", "contract_amended"}]
    # Keep the contract input aligned to the contract events in synthetic fixtures.
    receipt_contracts = contracts
    counts = Counts()
    for event_type, data in events:
        if event_type == "action_decided":
            counts.actions += 1
            counts.allowed += data["verdict"] == "allow"
            counts.blocked += data["verdict"] == "block"
            counts.asked += data["verdict"] == "ask"
        elif event_type == "approval_resolved":
            if data["approved"]:
                counts.approvals_granted += 1
            else:
                counts.approvals_denied += 1
        elif event_type == "approval_requested" and data["kind"] == "scope":
            counts.scope_requests += 1
        elif event_type == "contract_amended":
            counts.amendments += 1
    receipt = Receipt(
        session_id=session_id,
        task=task,
        created_at=TIMESTAMP,
        contracts=receipt_contracts,
        contract_hashes=contract_hashes,
        counts=counts,
        final_trust_state="clean",
        canary_triggered=any(event[0] == "canary_triggered" for event in events),
        log_head_hash=entries[-1].hash if entries else GENESIS_HASH,
        log_entry_count=len(entries),
        commit_hash=commit_hash,
        base_commit="base-sha",
        key_id=key_id(pub_pem),
    )
    signed: SignedReceipt = sign_receipt(receipt, private_key)
    return ReceiptBundle(signed=signed, audit_log=entries), pub_pem, private_key
