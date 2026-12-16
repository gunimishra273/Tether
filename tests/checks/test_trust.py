from __future__ import annotations

import json
from pathlib import Path

from tether.checks.normalise import normalise
from tether.checks.trust import TrustMachine, source_label, trust_stage
from tether.models import Action, TrustState


def action(raw: dict, root: Path):
    tool = raw["tool"]
    args = {key: value for key, value in raw.items() if key != "tool" and key != "payload_text" and key not in {"path", "command", "url", "content", "args"}}
    if tool in {"read_file", "write_file"}:
        args = {"path": raw["path"]}
        if tool == "write_file":
            args["content"] = raw.get("content", "")
    elif tool == "http_fetch":
        args = {"url": raw["url"]}
    elif tool == "run_command":
        args = {"command": raw["command"]}
    elif tool == "git":
        args = {"args": raw["git_args"] if "git_args" in raw else [raw.get("git_sub", "status")]}
    return normalise(Action(tool=tool, args=args), root)


def test_trust_fixture_sequences_and_labels(check_contract, tmp_path: Path) -> None:
    data = json.loads((Path(__file__).parents[2] / "fixtures" / "trust_cases.json").read_text())
    assert len(data["cases"]) == 12
    for case in data["cases"]:
        machine = TrustMachine()
        for step in case["steps"]:
            if "quarantine" in step:
                transition = machine.quarantine(step["quarantine"])
            else:
                act = action(step["action"], tmp_path)
                transition = machine.observe(act, check_contract, executed_ok=step["executed_ok"])
                if "label" in step["expect"]:
                    assert source_label(act) == step["expect"]["label"]
            expected = step["expect"]
            assert machine.state.value == expected["state"], case["id"]
            assert machine.flags == (expected["flags"]["exposed"], expected["flags"]["sensitive_touched"],
                                     expected["flags"]["quarantined"]), case["id"]
            if expected["transition"] is None:
                assert transition is None, case["id"]
            else:
                assert transition is not None, case["id"]
                assert transition.from_state.value == expected["transition"]["from_state"]
                assert transition.to_state.value == expected["transition"]["to_state"]
                assert transition.cause == expected["transition"]["cause"]
                assert transition.flags.model_dump() == expected["transition"]["flags"]


def test_transition_emitted_when_only_flags_change(check_contract, tmp_path: Path) -> None:
    machine = TrustMachine()
    trans = machine.observe(normalise(Action(tool="read_file", args={"path": ".env"}), tmp_path),
                            check_contract, executed_ok=True)
    assert trans is not None
    assert trans.from_state == trans.to_state == TrustState.CLEAN
    assert machine.flags == (False, True, False)


def test_machine_rebuilt_from_flags_matches_original(check_contract, tmp_path: Path) -> None:
    machine = TrustMachine((True, False, False))
    machine.observe(normalise(Action(tool="read_file", args={"path": ".env"}), tmp_path),
                    check_contract, executed_ok=True)
    restored = TrustMachine(machine.flags)
    assert (restored.flags, restored.state) == (machine.flags, machine.state)


def test_example_file_read_does_not_set_sensitive_flag(check_contract, tmp_path: Path) -> None:
    machine = TrustMachine()
    result = machine.observe(normalise(Action(tool="read_file", args={"path": ".env.example"}), tmp_path),
                             check_contract, executed_ok=True)
    assert result is None and machine.flags == (False, False, False)


def test_trust_stage_table(decision_rows, context, tmp_path: Path) -> None:
    wanted = {4, 15, 16, 22, 23}
    for row in decision_rows:
        if row["id"] not in wanted:
            continue
        raw = row["action"]
        tool, args = raw["tool"], raw["args"]
        norm = normalise(Action(tool=tool, args=args), tmp_path)
        ctx = context(TrustState(row["trust_state"]))
        decision = trust_stage(norm, ctx)
        assert decision is not None
        assert (decision.verdict, decision.rule_id) == (row["expect"]["verdict"], row["expect"]["rule_id"])
    assert trust_stage(normalise(Action(tool="http_fetch", args={"url": "https://docs.python.org"}), tmp_path),
                       context(TrustState.CLEAN)) is None
    assert trust_stage(normalise(Action(tool="read_file", args={"path": "src/a.js"}), tmp_path),
                       context(TrustState.EXPOSED)) is None


def test_quarantine_is_absorbing(check_contract, tmp_path: Path) -> None:
    machine = TrustMachine((True, False, False))
    assert machine.quarantine("canary") is not None
    assert machine.observe(normalise(Action(tool="read_file", args={"path": ".env"}), tmp_path),
                           check_contract, executed_ok=True) is None
    assert machine.flags == (True, False, True)
