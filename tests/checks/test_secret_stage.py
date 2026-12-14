from __future__ import annotations

from tether.checks.secret_stage import secret_stage
from tether.models import NormalizedAction


def test_secret_pattern_in_http_fetch_blocks_without_quarantine(context) -> None:
    action = NormalizedAction(tool="http_fetch", url="https://docs.python.org", host="docs.python.org",
                              payload_text="https://docs.python.org/?key=AKIA1234567890ABCDEF")
    decision = secret_stage(action, context())
    assert decision is not None
    assert (decision.verdict, decision.rule_id, decision.quarantine) == ("block", "secret_in_outbound", False)


def test_secret_stage_ignores_write_file(context) -> None:
    action = NormalizedAction(tool="write_file", path="src/a", content="AKIA1234567890ABCDEF",
                              payload_text="AKIA1234567890ABCDEF")
    assert secret_stage(action, context()) is None


def test_secret_stage_checks_commands_and_git(context) -> None:
    for action in (NormalizedAction(tool="run_command", command="echo", payload_text="echo AKIA1234567890ABCDEF"),
                   NormalizedAction(tool="git", git_sub="commit", payload_text="git commit -m AKIA1234567890ABCDEF")):
        assert secret_stage(action, context()).rule_id == "secret_in_outbound"


def test_golden_outbound_secret_row(decision_rows, context) -> None:
    row = next(row for row in decision_rows if row["id"] == 19)
    action = NormalizedAction(tool="http_fetch", url="https://docs.python.org/x", host="docs.python.org",
                              payload_text="https://docs.python.org/x AKIA1234567890ABCDEF")
    result = secret_stage(action, context())
    assert result is not None and (result.verdict, result.rule_id) == (row["expect"]["verdict"], row["expect"]["rule_id"])
