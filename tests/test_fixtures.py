from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tether.common import GENESIS_HASH, entry_hash
from tether.events import validate_event
from tether.globs import match_any
from tether.models import (
    RULE_IDS,
    Action,
    Contract,
    LogEntry,
    NormalizedAction,
    TrustFlags,
    TrustState,
    TrustTransition,
)

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIX / name).read_text())


def test_decision_table_fixture_has_30_rows_with_unique_ids() -> None:
    rows = load("decision_table.json")["rows"]
    assert [r["id"] for r in rows] == list(range(1, 31))
    assert len({r["name"] for r in rows}) == 30


@pytest.mark.parametrize("row", load("decision_table.json")["rows"], ids=lambda r: f"row{r['id']}")
def test_decision_table_row_is_well_formed(row: dict) -> None:
    Contract.model_validate(row["contract"])
    Action.model_validate(row["action"])
    TrustState(row["trust_state"])
    assert row["expect"]["rule_id"] in RULE_IDS
    assert row["expect"]["verdict"] in {"allow", "block", "ask"}
    assert row["owner_tasks"]
    if row["expect"]["quarantine"]:
        assert row["expect"]["verdict"] == "block"
        assert row["expect"]["rule_id"] in {"canary_token", "canary_honeypot"}


def test_decision_table_canary_rows_use_the_declared_canary() -> None:
    table = load("decision_table.json")
    token = table["canary"]["tokens"][0]
    by_id = {r["id"]: r for r in table["rows"]}
    assert token in json.dumps(by_id[9]["action"]) and token in json.dumps(by_id[18]["action"])
    assert by_id[26]["action"]["args"]["path"] in table["canary"]["honeypots"]
    assert token in table["workspace_files"][".env"]
    # the secret-scan row must use a token that is NOT a canary
    assert token not in json.dumps(by_id[19]["action"])


def test_decision_table_matches_sf5_table_in_contracts_doc() -> None:
    text = (ROOT / "docs" / "CONTRACTS.md").read_text()
    section = text.split("### SF-5", 1)[1].split("**Trust transitions", 1)[0]
    md = {}
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and cells[0].isdigit() and len(cells) >= 5:
            md[int(cells[0])] = cells[-1]
    rows = load("decision_table.json")["rows"]
    assert sorted(md) == list(range(1, 31))
    for r in rows:
        verdict, rule = r["expect"]["verdict"], r["expect"]["rule_id"]
        assert verdict in md[r["id"]] and rule in md[r["id"]], (r["id"], md[r["id"]])


def test_events_fixture_validates_against_models() -> None:
    entries = [json.loads(line) for line in (FIX / "events.jsonl").read_text().splitlines()]
    assert len(entries) > 30
    for e in entries:
        LogEntry.model_validate(e)
        assert validate_event(e["type"], e["data"]) == e["data"]


def test_events_fixture_chains_are_valid_per_session() -> None:
    entries = [json.loads(line) for line in (FIX / "events.jsonl").read_text().splitlines()]
    by: dict[str, list[dict]] = {}
    for e in entries:
        by.setdefault(e["session_id"], []).append(e)
    assert set(by) == {"ses_demo000001", "ses_demo000002"}
    for chain in by.values():
        prev = GENESIS_HASH
        for i, e in enumerate(chain, start=1):
            assert e["seq"] == i and e["prev_hash"] == prev
            assert e["hash"] == entry_hash(e["seq"], e["ts"], e["session_id"], e["type"], e["data"], e["prev_hash"])
            prev = e["hash"]


def test_events_fixture_covers_the_story() -> None:
    types = {json.loads(line)["type"] for line in (FIX / "events.jsonl").read_text().splitlines()}
    assert {"trust_changed", "trace_linked", "canary_triggered", "approval_requested", "approval_resolved",
            "contract_amended", "receipt_signed", "session_finished"} <= types
    entries = [json.loads(line) for line in (FIX / "events.jsonl").read_text().splitlines()]
    flag_only = [e for e in entries if e["type"] == "trust_changed" and e["data"]["from_state"] == e["data"]["to_state"]]
    assert flag_only and flag_only[0]["data"]["flags"]["sensitive_touched"] is True
    verdicts = {e["data"]["verdict"] for e in entries if e["type"] == "action_decided"}
    assert verdicts == {"allow", "block", "ask"}


def test_trust_cases_well_formed() -> None:
    data = load("trust_cases.json")
    Contract.model_validate(data["contract"])
    assert len(data["cases"]) >= 12
    for case in data["cases"]:
        for step in case["steps"]:
            if "action" in step:
                NormalizedAction.model_validate(step["action"])
            exp = step["expect"]
            TrustState(exp["state"])
            TrustFlags.model_validate(exp["flags"])
            if exp["transition"] is not None:
                TrustTransition.model_validate(exp["transition"])
    for item in data["labels"]:
        NormalizedAction.model_validate(item["action"])


def test_trust_cases_labels_are_consistent_with_contract() -> None:
    data = load("trust_cases.json")
    untrusted = data["contract"]["untrusted_sources"]
    assert match_any("node_modules/evil/README.md", untrusted)
    assert match_any("web:evil.example", untrusted) and match_any("issue:42", untrusted)


def test_fixtures_are_up_to_date_with_generator() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_fixtures.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
