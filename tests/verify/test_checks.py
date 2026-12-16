from __future__ import annotations

from tests.receipt.helpers import (
    contract_approved,
    make_receipt,
    sample_contract,
)
from tether.contract.amend import contract_hash
from tether.models import Contract, TrustState
from tether.receipt.sign import sign_receipt
from tether.verify.checks import verify_bundle


def _amended_event(contract: Contract) -> tuple[str, dict]:
    return (
        "contract_amended",
        {
            "from_version": 1,
            "to_version": 2,
            "permission": {"kind": "write", "value": "docs/**"},
            "contract_hash": contract_hash(contract),
            "approval_id": "apr_scope",
        },
    )


def _check(result, name: str):
    return next(check for check in result.checks if check.name == name)


def test_verify_ok_happy_path() -> None:
    bundle, public_key, _ = make_receipt()
    result = verify_bundle(bundle, public_key, "head-sha", ["src/main.py"])
    assert result.ok
    assert [check.name for check in result.checks] == [
        "signature_valid",
        "chain_intact",
        "receipt_matches_log",
        "commit_covered",
        "scope_ok",
        "session_not_quarantined",
    ]


def test_chain_fails_when_entry_edited() -> None:
    bundle, public_key, _ = make_receipt(events=[contract_approved(), ("action_decided", {
        "action_hash": "h",
        "tool": "read_file",
        "args": {"path": "src/a.py"},
        "verdict": "allow",
        "rule_id": "allow",
        "stage": "pipeline",
        "reason": "ok",
        "trust_state": "clean",
    })])
    edited = bundle.audit_log[1].model_copy(update={"data": {**bundle.audit_log[1].data, "reason": "edited"}})
    broken = bundle.model_copy(update={"audit_log": [bundle.audit_log[0], edited]})
    result = verify_bundle(broken, public_key, "head-sha", ["src/a.py"])
    check = _check(result, "chain_intact")
    assert not check.ok and "seq 2" in check.detail


def test_scope_fails_for_file_outside_write() -> None:
    bundle, public_key, _ = make_receipt()
    result = verify_bundle(bundle, public_key, "head-sha", ["src/main.py", "docs/new.md"])
    check = _check(result, "scope_ok")
    assert not check.ok and "docs/new.md" in check.detail


def test_scope_accepts_file_in_amended_write() -> None:
    first = sample_contract()
    second = Contract.model_validate({**first.model_dump(mode="json"), "version": 2, "write": ["src/**", "docs/**"]})
    events = [contract_approved(first), _amended_event(second)]
    bundle, public_key, _ = make_receipt(events=events, contracts=[first, second])
    result = verify_bundle(bundle, public_key, "head-sha", ["docs/new.md"])
    assert _check(result, "scope_ok").ok


def test_deleted_and_renamed_files_must_be_in_scope() -> None:
    bundle, public_key, _ = make_receipt()
    result = verify_bundle(bundle, public_key, "head-sha", ["src/old.js", "docs/new.md"])
    check = _check(result, "scope_ok")
    assert not check.ok and "docs/new.md" in check.detail


def test_commit_not_covered() -> None:
    bundle, public_key, _ = make_receipt()
    result = verify_bundle(bundle, public_key, "different-head", ["src/main.py"])
    assert not _check(result, "commit_covered").ok


def test_receipt_contract_hash_not_in_log_fails_matches_log() -> None:
    bundle, public_key, private_key = make_receipt()
    changed = bundle.signed.receipt.model_copy(update={"contract_hashes": ["0" * 64]})
    bundle = bundle.model_copy(update={"signed": sign_receipt(changed, private_key)})
    result = verify_bundle(bundle, public_key, "head-sha", ["src/main.py"])
    assert not _check(result, "receipt_matches_log").ok


def test_receipt_matches_log_rejects_wrong_counts_and_head() -> None:
    bundle, public_key, private_key = make_receipt()
    receipts = [
        bundle.signed.receipt.model_copy(
            update={"counts": bundle.signed.receipt.counts.model_copy(update={"actions": 1})}
        ),
        bundle.signed.receipt.model_copy(update={"log_head_hash": "0" * 64}),
        bundle.signed.receipt.model_copy(update={"log_entry_count": 0}),
    ]
    for receipt in receipts:
        altered = bundle.model_copy(update={"signed": sign_receipt(receipt, private_key)})
        result = verify_bundle(altered, public_key, "head-sha", ["src/main.py"])
        assert not _check(result, "receipt_matches_log").ok


def test_quarantined_session_fails() -> None:
    contract = sample_contract()
    event = (
        "trust_changed",
        {
            "from_state": "clean",
            "to_state": "quarantined",
            "cause": "canary",
            "flags": {"exposed": False, "sensitive_touched": False, "quarantined": True},
        },
    )
    bundle, public_key, private_key = make_receipt(events=[contract_approved(contract), event])
    changed = bundle.signed.receipt.model_copy(
        update={"final_trust_state": TrustState.QUARANTINED, "canary_triggered": True}
    )
    bundle = bundle.model_copy(update={"signed": sign_receipt(changed, private_key)})
    result = verify_bundle(bundle, public_key, "head-sha", ["src/main.py"])
    assert not _check(result, "session_not_quarantined").ok


def test_verification_checks_run_in_order_and_fail_closed(monkeypatch) -> None:
    import tether.verify.checks as checks_module

    bundle, public_key, _ = make_receipt()
    monkeypatch.setattr(checks_module, "_scope_ok", lambda *_: (_ for _ in ()).throw(RuntimeError("scope bug")))
    result = verify_bundle(bundle, public_key, "head-sha", ["src/main.py"])
    assert [check.name for check in result.checks] == [
        "signature_valid",
        "chain_intact",
        "receipt_matches_log",
        "commit_covered",
        "scope_ok",
        "session_not_quarantined",
    ]
    assert not _check(result, "scope_ok").ok
    assert "scope bug" in _check(result, "scope_ok").detail
