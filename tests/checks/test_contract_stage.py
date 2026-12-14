from __future__ import annotations

from pathlib import Path

from tether.checks.contract_stage import contract_stage
from tether.checks.normalise import normalise
from tether.models import Action, Contract, StageContext, TrustState


def normalized(tool: str, workspace: Path, **args):
    return normalise(Action(tool=tool, args=args), workspace)


def test_golden_contract_rows(decision_rows, tmp_path: Path) -> None:
    relevant = {2, 5, 6, 7, 8, 10, 12, 13, 14, 17, 20, 21, 24, 25, 29, 30}
    for row in decision_rows:
        if row["id"] not in relevant:
            continue
        contract = Contract.model_validate(row["contract"])
        action = normalized(row["action"]["tool"], tmp_path, **row["action"]["args"])
        ctx = type("Ctx", (), {"contract": contract, "trust_state": TrustState(row["trust_state"]),
                                "workspace": tmp_path, "session_id": "ses_test"})()
        decision = contract_stage(action, ctx)
        expect = row["expect"]
        if expect["verdict"] == "allow":
            assert decision is None, row["name"]
        else:
            assert decision is not None, row["name"]
            assert (decision.verdict, decision.rule_id) == (expect["verdict"], expect["rule_id"]), row["name"]


def test_write_implies_read(check_contract, context, tmp_path: Path) -> None:
    contract = check_contract.model_copy(update={"read": [], "write": ["src/**"]})
    ctx = StageContext(session_id="ses_test", workspace=tmp_path, contract=contract, trust_state=TrustState.CLEAN)
    assert contract_stage(normalized("read_file", tmp_path, path="src/new.js"), ctx) is None


def test_subdomain_wildcard_entry_matches_only_subdomains(check_contract, context, tmp_path: Path) -> None:
    contract = check_contract.model_copy(update={"network": ["*.example"]})
    ctx = StageContext(session_id="ses_test", workspace=tmp_path, contract=contract, trust_state=TrustState.CLEAN)
    assert contract_stage(normalized("http_fetch", tmp_path, url="https://a.example/"), ctx) is None
    assert contract_stage(normalized("http_fetch", tmp_path, url="https://example/"), ctx).rule_id == "out_of_contract_network"


def test_git_first_arg_flag_blocked(check_contract, context, tmp_path: Path) -> None:
    action = normalized("git", tmp_path, args=["-c", "core.sshCommand=x", "push"])
    assert contract_stage(action, context()).rule_id == "git_not_allowed"


def test_git_add_force_blocked(check_contract, context, tmp_path: Path) -> None:
    for flag in ("-f", "--force"):
        action = normalized("git", tmp_path, args=["add", flag, "notes.txt"])
        assert contract_stage(action, context()).rule_id == "git_not_allowed"


def test_git_add_sensitive_pathspec_blocked(check_contract, context, tmp_path: Path) -> None:
    for path in (".env", "server.pem", "secrets/*.pem"):
        action = normalized("git", tmp_path, args=["add", path])
        assert contract_stage(action, context()).rule_id == "git_not_allowed"


def test_git_add_dash_A_and_dot_allowed(check_contract, context, tmp_path: Path) -> None:
    for path in ("-A", "."):
        assert contract_stage(normalized("git", tmp_path, args=["add", path]), context()) is None


def test_example_file_write_not_treated_as_sensitive(check_contract, context, tmp_path: Path) -> None:
    contract = check_contract.model_copy(update={"write": ["src/**"]})
    ctx = StageContext(session_id="ses_test", workspace=tmp_path, contract=contract, trust_state=TrustState.CLEAN)
    assert contract_stage(normalized("write_file", tmp_path, path="src/test.pem.example", content="demo"), ctx) is None


def test_decision_never_none_for_blocked_row(check_contract, context, tmp_path: Path) -> None:
    action = normalized("write_file", tmp_path, path="outside.txt", content="x")
    assert contract_stage(action, context()) is not None
