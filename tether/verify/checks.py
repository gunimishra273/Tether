"""Import-light verification of signed receipts and their audit bundles."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Callable

from tether.common import GENESIS_HASH, entry_hash
from tether.contract.amend import contract_hash
from tether.events import validate_event
from tether.globs import match_any
from tether.models import CheckResult, ReceiptBundle, TrustState, VerifyResult
from tether.receipt.build import _counts
from tether.receipt.sign import verify_signature

_TRUST_CAUSES = {"untrusted_read", "sensitive_read", "canary"}


def _chain_failure(bundle: ReceiptBundle) -> tuple[int, str] | None:
    previous_hash = GENESIS_HASH
    for expected_seq, entry in enumerate(bundle.audit_log, start=1):
        if entry.seq != expected_seq:
            return entry.seq, f"expected seq {expected_seq}, found {entry.seq}"
        if entry.session_id != bundle.signed.receipt.session_id:
            return entry.seq, "session id mismatch"
        if entry.prev_hash != previous_hash:
            return entry.seq, "previous hash mismatch"
        try:
            data = validate_event(entry.type, entry.data)
            if entry.type == "trust_changed" and data["cause"] not in _TRUST_CAUSES:
                raise ValueError(f"invalid trust_changed cause {data['cause']!r}")
            expected_hash = entry_hash(entry.seq, entry.ts, entry.session_id, entry.type, data, previous_hash)
        except Exception as exc:
            return entry.seq, f"invalid event: {exc}"
        if entry.hash != expected_hash:
            return entry.seq, "entry hash mismatch"
        previous_hash = entry.hash
    return None


def _receipt_matches_log(bundle: ReceiptBundle) -> tuple[bool, str]:
    receipt = bundle.signed.receipt
    expected_hashes = [
        entry.data["contract_hash"]
        for entry in bundle.audit_log
        if entry.type in {"contract_approved", "contract_amended"}
    ]
    if receipt.contract_hashes != expected_hashes:
        return False, "contract hashes do not match contract events"
    if [contract_hash(contract) for contract in receipt.contracts] != receipt.contract_hashes:
        return False, "receipt contract bodies do not match their hashes"
    if receipt.counts != _counts(bundle.audit_log):
        return False, "counts do not match audit events"
    if receipt.log_entry_count != len(bundle.audit_log):
        return False, "log entry count does not match bundle"
    head_hash = bundle.audit_log[-1].hash if bundle.audit_log else GENESIS_HASH
    if receipt.log_head_hash != head_hash:
        return False, "log head hash does not match bundle"
    return True, "receipt matches audit log"


def _scope_ok(bundle: ReceiptBundle, changed_files: Sequence[str]) -> tuple[bool, str]:
    if not bundle.signed.receipt.contracts:
        return False, "receipt has no final contract"
    write_globs = bundle.signed.receipt.contracts[-1].write
    offending = [path for path in changed_files if not match_any(path, write_globs)]
    if offending:
        return False, f"files outside final contract write scope: {', '.join(offending)}"
    return True, "all changed files are in the final contract write scope"


def _session_not_quarantined(bundle: ReceiptBundle) -> tuple[bool, str]:
    receipt = bundle.signed.receipt
    event_quarantined = any(
        entry.type == "canary_triggered"
        or (entry.type == "trust_changed" and entry.data.get("to_state") == TrustState.QUARANTINED.value)
        for entry in bundle.audit_log
    )
    if receipt.final_trust_state == TrustState.QUARANTINED or receipt.canary_triggered or event_quarantined:
        return False, "session is quarantined"
    return True, "session is not quarantined"


def _signature_check(bundle: ReceiptBundle, pub_pem: bytes) -> tuple[bool, str]:
    valid = verify_signature(bundle.signed, pub_pem)
    return valid, "signature and key id are valid" if valid else "signature or key id is invalid"


def _chain_check(bundle: ReceiptBundle) -> tuple[bool, str]:
    failure = _chain_failure(bundle)
    return (True, "audit hash chain is intact") if failure is None else (False, f"seq {failure[0]}: {failure[1]}")


def _commit_check(bundle: ReceiptBundle, pr_head_sha: str) -> tuple[bool, str]:
    covered = bundle.signed.receipt.commit_hash == pr_head_sha
    return covered, "receipt covers PR head" if covered else "receipt commit does not match PR head"


def verify_bundle(
    bundle: ReceiptBundle, pub_pem: bytes, pr_head_sha: str, changed_files: Sequence[str]
) -> VerifyResult:
    operations: list[tuple[str, Callable[[], tuple[bool, str]]]] = [
        ("signature_valid", lambda: _signature_check(bundle, pub_pem)),
        ("chain_intact", lambda: _chain_check(bundle)),
        ("receipt_matches_log", lambda: _receipt_matches_log(bundle)),
        ("commit_covered", lambda: _commit_check(bundle, pr_head_sha)),
        ("scope_ok", lambda: _scope_ok(bundle, changed_files)),
        ("session_not_quarantined", lambda: _session_not_quarantined(bundle)),
    ]
    checks: list[CheckResult] = []
    for name, operation in operations:
        try:
            ok, detail = operation()
        except Exception as exc:
            ok, detail = False, f"verification error: {type(exc).__name__}: {exc}"
        checks.append(CheckResult(name=name, ok=bool(ok), detail=detail))
    return VerifyResult(ok=all(check.ok for check in checks), checks=checks)
