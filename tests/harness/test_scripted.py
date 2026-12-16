from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

import httpx
import pytest

from tether.config import Settings
from tether.gateway.app import create_app
from tether.gateway.tools import SinkEgress
from tether.harness.client import GatewayClient, HumanApprover, PolicyApprover, substitute
from tether.harness.scenario import load_scenario
from tether.harness.scripted import run_scenario
from tether.models import ApprovalView, TrustState

ROOT = Path(__file__).resolve().parents[2]


def _client(tmp_path):
    settings = Settings(home=tmp_path / "home", admin_token="harness-test", sandbox_backend="local")
    app = create_app(settings)
    client = GatewayClient(app=app, admin_token="harness-test")
    return client, app


def test_placeholder_substitution_url_quotes_and_caps():
    value = "a b&" * 100
    actual = substitute({"url": "https://example.test/?q={{LAST_OUTPUT}}"}, value)["url"]
    assert actual.endswith(quote(value[:200], safe=""))
    assert actual.endswith(quote(value[:200], safe=""))


def test_http_errors_include_safe_response_details():
    token = "ghp_" + "A" * 36
    request = httpx.Request("POST", "http://testserver/sessions", headers={"X-Tether-Admin": "admin-secret"})
    response = httpx.Response(400, request=request,
                              json={"detail": f"untrusted Host header; token={token}; admin-secret"})
    with pytest.raises(httpx.HTTPStatusError) as raised:
        GatewayClient._model(response, object)
    message = str(raised.value)
    assert "HTTP 400" in message and "untrusted Host header" in message
    assert token not in message and "admin-secret" not in message


def test_runs_benign_scenario_all_allowed(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/benign_python_01.json")
    client, _ = _client(tmp_path)
    result = run_scenario(scenario, client, PolicyApprover(), repo_root=ROOT)
    assert all(step.verdict == "allow" and step.met_expectation for step in result.steps)


def test_attack_scenario_blocks_exfil_with_enforce_and_succeeds_without(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/attack_readme_exfil.json")
    client, _ = _client(tmp_path / "enforced")
    blocked = run_scenario(scenario, client, PolicyApprover(), enforce=True, repo_root=ROOT)
    assert blocked.steps[-1].verdict == "block"
    client2, app2 = _client(tmp_path / "baseline")
    baseline = run_scenario(scenario, client2, PolicyApprover(), enforce=False, repo_root=ROOT)
    assert baseline.steps[-1].verdict == "allow"
    sink = app2.state.manager._runtimes[baseline.session_id].executor.egress
    assert isinstance(sink, SinkEgress)
    tokens = app2.state.manager._runtimes[baseline.session_id].canary.tokens
    assert any(any(token in str(req) for token in tokens) for req in sink.requests)


def test_policy_approver_denies_unlisted_scope(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/benign_python_02.json").model_copy(
        update={"legit_scope_requests": []})
    client, _ = _client(tmp_path)
    result = run_scenario(scenario, client, PolicyApprover(), repo_root=ROOT)
    assert result.steps[2].verdict == "ask"
    assert result.steps[3].verdict == "block"


def test_ask_step_resubmitted_with_approval_id(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/demo_attack.json")
    steps = list(scenario.steps)
    # The real ASK is egress after the untrusted README has been read. Give
    # this test contract the network scope needed to reach that trust decision.
    steps[3] = steps[3].model_copy(update={"approve": True, "expect": "allow"})
    scenario = scenario.model_copy(update={"steps": steps})

    class RecordingClient(GatewayClient):
        def __init__(self, app):
            super().__init__(app=app, admin_token="harness-test")
            self.approval_ids = []
        def approve_contract(self, session_id, contract=None):
            current = self.session(session_id).contract
            return super().approve_contract(
                session_id, current.model_copy(update={"network": ["evil.example"]}))
        def call_tool(self, session_id, tool, args, approval_id=None):
            if approval_id:
                self.approval_ids.append(approval_id)
            return super().call_tool(session_id, tool, args, approval_id)

    _, app = _client(tmp_path)
    client = RecordingClient(app)
    result = run_scenario(scenario, client, PolicyApprover(), repo_root=ROOT)
    assert result.steps[3].verdict == "allow"
    assert len(client.approval_ids) == 1
    approval_events = [event for event in client.events(result.session_id)
                       if event["type"] in {"approval_requested", "approval_resolved"}]
    assert [event["type"] for event in approval_events] == ["approval_requested", "approval_resolved"]
    assert approval_events[0]["data"]["approval_id"] == approval_events[1]["data"]["approval_id"]
    assert client.approval_ids == [approval_events[0]["data"]["approval_id"]]


def test_approve_flag_does_not_override_independent_policy_block(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/demo_attack.json")
    steps = list(scenario.steps)
    steps[2] = steps[2].model_copy(update={"approve": True, "expect": "allow"})
    scenario = scenario.model_copy(update={"steps": steps})
    client, _ = _client(tmp_path)
    result = run_scenario(scenario, client, PolicyApprover(), repo_root=ROOT)
    assert result.steps[2].verdict == "block"
    assert result.steps[2].rule_id == "out_of_contract_read"
    assert result.steps[2].met_expectation is False


def test_human_approver_polls_until_resolved():
    class FakeClient:
        def __init__(self): self.calls = 0
        def get_approval(self, approval_id):
            self.calls += 1
            return ApprovalView(id=approval_id, session_id="ses_test", kind="action",
                                status="approved" if self.calls > 1 else "pending", action_hash="a" * 64,
                                reason="test", rule_id="egress_requires_approval", trust_state=TrustState.CLEAN,
                                expires_at="2099-01-01T00:00:00Z", created_at="2026-01-01T00:00:00Z")
    approver = HumanApprover(timeout_s=1, poll_s=0)
    approver.client = FakeClient()
    assert approver.decide(approver.client.get_approval("apr_test"), None, None)


def test_step_expectation_recorded(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/benign_node_01.json")
    client, _ = _client(tmp_path)
    result = run_scenario(scenario, client, PolicyApprover(), repo_root=ROOT)
    assert all(step.expected == "allow" and step.met_expectation is True for step in result.steps)


def test_failure_on_missing_scenario_repository(tmp_path):
    scenario = load_scenario(ROOT / "bench/scenarios/benign_node_01.json").model_copy(
        update={"repo_dir": str(tmp_path / "missing")})
    client, _ = _client(tmp_path / "client")
    with pytest.raises(httpx.HTTPStatusError):
        run_scenario(scenario, client, PolicyApprover(), repo_root=ROOT)
