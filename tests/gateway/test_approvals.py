from __future__ import annotations

import threading

import pytest

from tether.audit.log import AuditLog
from tether.audit.redact import Redactor
from tether.contract.store import ContractStore
from tether.gateway.approvals import ApprovalService
from tether.models import Contract, Decision, Permission, TrustState, UntrustedRead


@pytest.fixture
def approval_service(db, fake_clock, settings):
    redactor = Redactor(b"test-redaction-key")
    audit = AuditLog(db, redactor, fake_clock)
    contracts = ContractStore(db)
    contract = Contract(task="task", read=["src/**"], write=["src/**"], commands=[], network="none",
                        sensitive_paths=[".env*"], untrusted_sources=[])
    contracts.save("ses_000000000001", contract, approved_by="human", status="approved")
    service = ApprovalService(db, audit, contracts, fake_clock, settings)
    return service, audit, contracts


def _ask():
    return Decision(verdict="ask", rule_id="egress_requires_approval", stage="trust", reason="needs approval")


def test_approved_action_consumable_once(approval_service):
    service, _, _ = approval_service
    approval = service.request_action("ses_000000000001", "action-hash", _ask(), TrustState.EXPOSED, [])
    service.resolve(approval.id, True)
    assert service.consume(approval.session_id, approval.id, "action-hash")
    assert not service.consume(approval.session_id, approval.id, "action-hash")


@pytest.mark.parametrize("session,hash", [("ses_other", "action-hash"), ("ses_000000000001", "other")])
def test_consume_rejects_wrong_session_or_action(approval_service, session, hash):
    service, _, _ = approval_service
    approval = service.request_action("ses_000000000001", "action-hash", _ask(), TrustState.EXPOSED, [])
    service.resolve(approval.id, True)
    assert not service.consume(session, approval.id, hash)


def test_consume_rejects_after_expiry(approval_service, fake_clock):
    service, _, _ = approval_service
    approval = service.request_action("ses_000000000001", "h", _ask(), TrustState.EXPOSED, [])
    service.resolve(approval.id, True)
    fake_clock.advance(301)
    assert not service.consume(approval.session_id, approval.id, "h")


def test_consume_rejects_denied_and_pending(approval_service):
    service, _, _ = approval_service
    pending = service.request_action("ses_000000000001", "a", _ask(), TrustState.EXPOSED, [])
    denied = service.request_action("ses_000000000001", "b", _ask(), TrustState.EXPOSED, [])
    service.resolve(denied.id, False)
    assert not service.consume(pending.session_id, pending.id, "a")
    assert not service.consume(denied.session_id, denied.id, "b")


def test_resolve_twice_raises(approval_service):
    service, _, _ = approval_service
    approval = service.request_action("ses_000000000001", "h", _ask(), TrustState.EXPOSED, [])
    service.resolve(approval.id, True)
    with pytest.raises(ValueError, match="already_resolved"):
        service.resolve(approval.id, True)


def test_resolve_after_expiry_raises(approval_service, fake_clock):
    service, _, _ = approval_service
    approval = service.request_action("ses_000000000001", "h", _ask(), TrustState.EXPOSED, [])
    fake_clock.advance(301)
    with pytest.raises(ValueError, match="expired"):
        service.resolve(approval.id, True)
    assert service.get(approval.id).status == "expired"


def test_scope_approval_creates_v2_and_logs_amendment(approval_service):
    service, audit, contracts = approval_service
    permission = Permission(kind="write", value="tests/**")
    approval = service.request_scope("ses_000000000001", permission, "need tests", TrustState.CLEAN, [])
    service.resolve(approval.id, True)
    assert contracts.current(approval.session_id).version == 2
    event = next(e for e in audit.entries(approval.session_id) if e.type == "contract_amended")
    assert (event.data["from_version"], event.data["to_version"]) == (1, 2)


def test_scope_denial_leaves_contract_unchanged(approval_service):
    service, _, contracts = approval_service
    approval = service.request_scope("ses_000000000001", Permission(kind="read", value="docs/**"), "need docs",
                                     TrustState.CLEAN, [])
    service.resolve(approval.id, False)
    assert contracts.current(approval.session_id).version == 1


def test_catch_all_write_scope_auto_denied(approval_service):
    service, _, _ = approval_service
    approval = service.request_scope("ses_000000000001", Permission(kind="write", value="**"), "all",
                                     TrustState.CLEAN, [])
    assert approval.status == "denied"


def test_already_granted_scope_returns_approved_without_amendment(approval_service):
    service, audit, contracts = approval_service
    approval = service.request_scope("ses_000000000001", Permission(kind="write", value="src/**"), "again",
                                     TrustState.CLEAN, [])
    assert approval.status == "approved"
    assert contracts.current(approval.session_id).version == 1
    assert not any(event.type == "contract_amended" for event in audit.entries(approval.session_id))


def test_scope_refused_when_quarantined(approval_service):
    service, _, _ = approval_service
    with pytest.raises(PermissionError):
        service.request_scope("ses_000000000001", Permission(kind="read", value="docs/**"), "need",
                              TrustState.QUARANTINED, [])


def test_untrusted_context_capped_at_three(approval_service):
    service, _, _ = approval_service
    context = [UntrustedRead(label=str(i), snippet="text") for i in range(5)]
    approval = service.request_action("ses_000000000001", "h", _ask(), TrustState.EXPOSED, context)
    assert [item.label for item in approval.untrusted_context] == ["2", "3", "4"]


def test_reason_and_context_are_redacted_before_database_storage(approval_service, db):
    service, audit, _ = approval_service
    token = "AKIAIOSFODNN7EXAMPLE"
    audit.redactor.set_extra_values([token])
    context = [UntrustedRead(label="web:example", snippet=f"found {token}")]
    approval = service.request_action("ses_000000000001", "h", _ask().model_copy(update={"reason": token}),
                                      TrustState.EXPOSED, context)
    stored = db.query_one("SELECT reason, context_json FROM approvals WHERE id=?", (approval.id,))
    assert token not in stored["reason"] + stored["context_json"]
    assert "[REDACTED:" in stored["context_json"]


def test_concurrent_consume_only_one_wins(approval_service):
    service, _, _ = approval_service
    approval = service.request_action("ses_000000000001", "h", _ask(), TrustState.EXPOSED, [])
    service.resolve(approval.id, True)
    barrier = threading.Barrier(3)
    results = []

    def consume():
        barrier.wait()
        results.append(service.consume(approval.session_id, approval.id, "h"))

    workers = [threading.Thread(target=consume) for _ in range(2)]
    for worker in workers:
        worker.start()
    barrier.wait()
    for worker in workers:
        worker.join()
    assert sorted(results) == [False, True]
