from __future__ import annotations

import pytest

from tests.gateway.test_session_flow import build_session_env
from tether.models import ApproveContractRequest, ToolRequest, TrustState


@pytest.fixture
def session_env(tmp_path, db, fake_clock, settings):
    return build_session_env(tmp_path, db, fake_clock, settings)


def test_restart_restores_sensitive_only_read_and_canary_tokens(session_env):
    manager, view, audit, db, *_ = session_env
    contract = manager.contracts.get(view.id, 1).model_copy(update={"read": ["src/**", ".env*"],
                                                                       "sensitive_paths": [".env*"]})
    manager.approve_contract(view.id, ApproveContractRequest(contract=contract))
    manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": ".env"}))
    tokens = manager._runtimes[view.id].canary.tokens
    next_manager = type(manager)(manager.settings, db, audit, manager.contracts, manager.approvals,
                                 manager.sandbox_factory, manager.egress, manager.signing_key_path)
    restored = next_manager.get(view.id)
    assert restored.trust_state == TrustState.CLEAN  # sensitive-only access is a separate durable flag
    assert next_manager._runtimes[view.id].trust.flags == (False, True, False)
    assert next_manager._runtimes[view.id].canary.tokens == tokens


def test_restart_restores_amendment_and_pending_approval(session_env):
    manager, view, audit, db, contracts, *_ = session_env
    manager.approve_contract(view.id, ApproveContractRequest(contract=manager.contracts.get(view.id, 1).model_copy(
        update={"read": ["src/**", "node_modules/**/README*"], "network": ["docs.example"],
                "untrusted_sources": ["node_modules/**"]})))
    manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "node_modules/demo/README.md"}))
    pending = manager.handle_tool(view.id, "http_fetch", ToolRequest(args={"url": "https://docs.example/a"}))
    manager.handle_tool(view.id, "request_scope", ToolRequest(args={"kind": "read", "value": "docs/**"}))
    next_manager = type(manager)(manager.settings, db, audit, contracts, manager.approvals, manager.sandbox_factory,
                                 manager.egress, manager.signing_key_path)
    next_manager.restore(view.id)
    assert next_manager.get(view.id).contract_version == 1
    assert next_manager._runtimes[view.id].trust.flags[0]
    assert next_manager._runtimes[view.id].canary.tokens == manager._runtimes[view.id].canary.tokens
    assert next_manager.approvals.get(pending.approval_id).status == "pending"
    next_manager.resolve_approval(pending.approval_id, True)
    allowed = next_manager.handle_tool(view.id, "http_fetch", ToolRequest(args={"url": "https://docs.example/a"},
                                                                          approval_id=pending.approval_id))
    assert allowed.verdict == "allow"


def test_restart_restores_approved_contract_amendment(session_env):
    manager, view, audit, db, contracts, *_ = session_env
    manager.approve_contract(view.id, ApproveContractRequest())
    scope = manager.handle_tool(view.id, "request_scope", ToolRequest(args={
        "kind": "read", "value": "docs/**", "reason": "need docs"}))
    manager.resolve_approval(scope.approval_id, True)
    next_manager = type(manager)(manager.settings, db, audit, contracts, manager.approvals,
                                 manager.sandbox_factory, manager.egress, manager.signing_key_path)
    assert next_manager.get(view.id).contract_version == 2
    assert "docs/**" in next_manager.get(view.id).contract.read


def test_restart_broken_log_chain_quarantines(session_env):
    manager, view, audit, db, *_ = session_env
    manager.approve_contract(view.id, ApproveContractRequest())
    db.execute("DROP TRIGGER audit_log_no_update")
    db.execute("UPDATE audit_log SET data_json='{}' WHERE session_id=? AND seq=1", (view.id,))
    next_manager = type(manager)(manager.settings, db, audit, manager.contracts, manager.approvals,
                                 manager.sandbox_factory, manager.egress, manager.signing_key_path)
    next_manager.restore(view.id)
    assert next_manager.get(view.id).status == "quarantined"
    assert next_manager.get(view.id).trust_state == TrustState.QUARANTINED
