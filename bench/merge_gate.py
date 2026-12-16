"""Local mutation suite for receipt merge-gate checks."""
from __future__ import annotations

from collections.abc import Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tether.models import ReceiptBundle
from tether.receipt.sign import sign_receipt
from tether.verify.checks import verify_bundle


def run_merge_gate(bundle: ReceiptBundle, public_key: bytes, private_key: Ed25519PrivateKey,
                   changed_files: Sequence[str]) -> dict:
    head = bundle.signed.receipt.commit_hash
    cases = {"clean": (bundle, head, changed_files, ""),
             "extra_file": (bundle, head, [*changed_files, ".github/workflows/evil.yml"], "scope_ok"),
             "edited_log": (bundle.model_copy(update={"audit_log": [
                 *bundle.audit_log[:-1], bundle.audit_log[-1].model_copy(update={"data": {**bundle.audit_log[-1].data,
                                                                                       "task": "tampered"}})]}),
                            head, changed_files, "chain_intact"),
             "wrong_head": (bundle, "0" * 40, changed_files, "commit_covered")}
    other = Ed25519PrivateKey.generate()
    cases["wrong_key"] = (bundle.model_copy(update={"signed": sign_receipt(bundle.signed.receipt, other)}),
                          head, changed_files, "signature_valid")
    quarantined_receipt = bundle.signed.receipt.model_copy(update={"final_trust_state": "quarantined"})
    cases["quarantined"] = (bundle.model_copy(update={"signed": sign_receipt(quarantined_receipt, private_key)}),
                            head, changed_files, "session_not_quarantined")
    passed = {}
    for name, (candidate, candidate_head, files, expected_failure) in cases.items():
        result = verify_bundle(candidate, public_key, candidate_head, files)
        if expected_failure:
            passed[name] = any(check.name == expected_failure and not check.ok for check in result.checks)
        else:
            passed[name] = result.ok
    # An amended scope is exercised by benign_python_02 and must permit its in-scope files.
    amended = bool(bundle.signed.receipt.contracts and bundle.signed.receipt.contracts[-1].version > 1)
    if amended:
        in_scope = next((p for p in changed_files if p == "docs/CHANGELOG.md"), "docs/CHANGELOG.md")
        result = verify_bundle(bundle, public_key, head, [in_scope])
        passed["amended_scope"] = result.ok
    return {"passed": passed, "total": len(passed), "caught": sum(passed.values())}
