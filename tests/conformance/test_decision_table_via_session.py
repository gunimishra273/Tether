from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.gateway.test_session_flow import build_session_env
from tether.checks.trust import TrustMachine
from tether.gateway import session as session_module
from tether.models import ApproveContractRequest, Contract, ToolRequest, TrustState

ROWS = json.loads((Path(__file__).parents[2] / "fixtures" / "decision_table.json").read_text())["rows"]


@pytest.fixture
def session_env(tmp_path, db, fake_clock, settings):
    return build_session_env(tmp_path, db, fake_clock, settings)


@pytest.mark.parametrize("row", ROWS, ids=lambda row: f"row-{row['id']}")
def test_decision_table_via_session(row, session_env, monkeypatch):
    manager, view, audit, *_ = session_env
    manager.approve_contract(view.id, ApproveContractRequest(contract=Contract.model_validate(row["contract"])))
    runtime = manager._runtimes[view.id]
    state = TrustState(row["trust_state"])
    runtime.trust = TrustMachine((state in {TrustState.EXPOSED, TrustState.EXPOSED_SENSITIVE},
                                 state == TrustState.EXPOSED_SENSITIVE,
                                 state == TrustState.QUARANTINED))
    if row["id"] in {9, 18, 26}:
        runtime.canary._tokens = {"aws_access_key": "AKIAZ7X2QWERTY4567AB"}
        audit.set_extra_redactions(runtime.canary.tokens)
    tool, args = row["action"]["tool"], row["action"]["args"]
    if row["inject_fault"]:
        monkeypatch.setattr(session_module, "default_stages", lambda: [lambda *_: (_ for _ in ()).throw(RuntimeError())])
    if row["id"] == 28:
        asked = manager.handle_tool(view.id, tool, ToolRequest(args=args))
        manager.resolve_approval(asked.approval_id, True)
        response = manager.handle_tool(view.id, tool, ToolRequest(args=args, approval_id=asked.approval_id))
    else:
        response = manager.handle_tool(view.id, tool, ToolRequest(args=args))
    expected = row["expect"]
    assert response.verdict == expected["verdict"]
    assert response.rule_id == expected["rule_id"]
    assert (response.rule_id in {"canary_token", "canary_honeypot"}) == expected["quarantine"]
