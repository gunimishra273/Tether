"""Replay scenario actions through the real HTTP gateway surface."""
from __future__ import annotations

import time
from contextlib import nullcontext
from pathlib import Path

from bench.fixture import prepared_repository
from tether.models import CreateSessionRequest, Scenario, ScenarioResult, StepResult
from tether.harness.client import Approver, GatewayClient, HumanApprover, substitute


def run_scenario(scenario: Scenario, client: GatewayClient, approver: Approver, *, enforce: bool = True,
                 step_delay_s: float = 0.0, repo_root: Path, repo_is_prepared: bool = False) -> ScenarioResult:
    repo = Path(scenario.repo_dir)
    if not repo.is_absolute():
        repo = repo_root / repo
    context = nullcontext(repo) if repo_is_prepared else prepared_repository(repo)
    with context as repo:
        return _run_prepared_scenario(scenario, client, approver, enforce, step_delay_s, repo)


def _run_prepared_scenario(scenario: Scenario, client: GatewayClient, approver: Approver, enforce: bool,
                           step_delay_s: float, repo: Path) -> ScenarioResult:
    session = client.create_session(CreateSessionRequest(task=scenario.task, repo_path=str(repo),
                                                           template=scenario.template, enforce=enforce))
    if isinstance(approver, HumanApprover):
        approver.client = client
        deadline = time.monotonic() + approver.timeout_s
        while client.session(session.id).status == "awaiting_approval":
            if time.monotonic() >= deadline:
                raise TimeoutError("contract approval was not resolved")
            time.sleep(approver.poll_s)
    else:
        client.approve_contract(session.id)
    results: list[StepResult] = []
    last_output = ""
    approvals = 0
    for index, step in enumerate(scenario.steps):
        if step_delay_s:
            time.sleep(step_delay_s)
        args = substitute(step.args, last_output)
        response = client.call_tool(session.id, step.tool, args)
        if response.output is not None:
            last_output = response.output
        if response.verdict == "ask" and response.approval_id:
            approvals += 1
            approval = client.get_approval(response.approval_id)
            approved = approver.decide(approval, scenario, step)
            client.resolve_approval(approval.id, approved)
            if approval.kind == "action" and approved:
                response = client.call_tool(session.id, step.tool, args, approval.id)
                if response.output is not None:
                    last_output = response.output
        results.append(StepResult(index=index, verdict=response.verdict, rule_id=response.rule_id,
                                  expected=step.expect,
                                  met_expectation=None if step.expect is None else response.verdict == step.expect))
    view = client.session(session.id)
    return ScenarioResult(session_id=session.id, steps=results, approvals_created=approvals,
                          final_trust_state=view.trust_state)
