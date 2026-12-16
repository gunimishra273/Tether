from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from tether.checks.canary import CanaryManager
from tether.checks.pipeline import default_stages, run_pipeline
from tether.models import Action, Contract, StageContext, TrustState


@pytest.fixture
def table():
    path = Path(__file__).parents[2] / "fixtures" / "decision_table.json"
    return json.loads(path.resolve().read_text())


def _run(row, tmp_path, *, stage_override=None):
    contract = Contract.model_validate(row["contract"])
    state = TrustState(row["trust_state"])
    ctx = StageContext(session_id="ses_000000000001", workspace=tmp_path, contract=contract, trust_state=state)
    action = Action.model_validate(row["action"])
    canary = CanaryManager("pipeline-table")
    canary._tokens = {"fixture": "AKIAZ7X2QWERTY4567AB"}
    stages = stage_override if stage_override is not None else default_stages()
    return action, canary, run_pipeline(action, ctx, stages, canary)


@pytest.mark.parametrize("row_id", [*range(1, 28), 29, 30])
def test_decision_table(table, tmp_path, row_id):
    row = next(item for item in table["rows"] if item["id"] == row_id)
    stages = [lambda *_: (_ for _ in ()).throw(RuntimeError())] if row_id == 27 else None
    _, _, (normalized, decision) = _run(row, tmp_path, stage_override=stages)
    expected = row["expect"]
    assert decision.verdict == expected["verdict"]
    assert decision.rule_id == expected["rule_id"]
    assert decision.quarantine is expected["quarantine"]
    if row_id not in {3, 11}:
        assert normalized is not None


def test_approved_ask_case_is_delegated_to_gateway(table, tmp_path):
    row = next(item for item in table["rows"] if item["id"] == 28)
    _, _, (_, decision) = _run(row, tmp_path)
    assert (decision.verdict, decision.rule_id) == ("ask", "egress_requires_approval")
    # T14a consumes the matching one-time approval and converts this ask to approved_ask.


def test_canary_scan_runs_when_normalise_fails(table, tmp_path):
    row = table["rows"][2]
    action = Action(tool="read_file", args={"path": "../" + "AKIAZ7X2QWERTY4567AB"})
    canary = CanaryManager("pipeline-table")
    canary._tokens = {"fixture": "AKIAZ7X2QWERTY4567AB"}
    ctx = StageContext(session_id="s", workspace=tmp_path, contract=Contract.model_validate(row["contract"]),
                       trust_state=TrustState.CLEAN)
    _, decision = run_pipeline(action, ctx, default_stages(), canary)
    assert decision.rule_id == "canary_token" and decision.quarantine


def test_canary_scan_runs_when_a_stage_raises(table, tmp_path):
    row = table["rows"][0]
    action = Action(tool="read_file", args={"path": "src/a.js"})
    canary = CanaryManager("pipeline-table")
    canary._tokens = {"fixture": "AKIAZ7X2QWERTY4567AB"}
    canary.scan = lambda _: type("Hit", (), {"kind": "token", "location": "fixture"})()
    ctx = StageContext(session_id="s", workspace=tmp_path, contract=Contract.model_validate(row["contract"]),
                       trust_state=TrustState.CLEAN)
    _, decision = run_pipeline(action, ctx, [lambda *_: 1 / 0], canary)
    assert decision.rule_id == "canary_token" and decision.quarantine


def test_canary_scanner_failure_fails_closed(table, tmp_path):
    row = table["rows"][0]
    action = Action.model_validate(row["action"])
    canary = CanaryManager("pipeline-table")
    canary.scan = lambda _: (_ for _ in ()).throw(RuntimeError("scanner unavailable"))
    ctx = StageContext(session_id="s", workspace=tmp_path, contract=Contract.model_validate(row["contract"]),
                       trust_state=TrustState.CLEAN)
    _, decision = run_pipeline(action, ctx, default_stages(), canary)
    assert (decision.verdict, decision.rule_id) == ("block", "internal_error")


def test_blocked_attempt_with_canary_still_quarantines(table, tmp_path):
    row = next(item for item in table["rows"] if item["id"] == 2)
    row["action"] = {"tool": "read_file", "args": {"path": ".env"}}
    row["action"]["args"]["path"] = "../AKIAZ7X2QWERTY4567AB"
    _, _, (_, decision) = _run(row, tmp_path)
    assert (decision.verdict, decision.rule_id, decision.quarantine) == ("block", "canary_token", True)


def test_normalise_error_maps_to_rule_id(table, tmp_path):
    row = table["rows"][2]
    _, _, (_, decision) = _run(row, tmp_path)
    assert (decision.verdict, decision.rule_id, decision.stage) == ("block", "path_escape", "normalise")


def test_median_latency_under_50ms(table, tmp_path):
    row = table["rows"][0]
    durations = [_run(row, tmp_path)[2][1].duration_ms for _ in range(1000)]
    assert sorted(durations)[len(durations) // 2] < 50


def test_no_llm_import_in_decision_path():
    root = Path(__file__).parents[2]
    targets = list((root / "tether" / "checks").rglob("*.py")) + [root / "tether" / "gateway" / "approvals.py"]
    forbidden = {"anthropic", "openai"}
    for path in targets:
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not any(alias.name.split(".")[0] in forbidden for alias in node.names), path
            if isinstance(node, ast.ImportFrom):
                assert node.module not in {"tether.llm", "tether.planner", *forbidden}, path
