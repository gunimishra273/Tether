from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from tether.events import EVENT_MODELS
from tether.models import RULE_IDS

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "CONTRACTS.md").read_text()


def test_models_region_in_sync_with_code() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "gen_contracts_doc.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_contracts_doc_mentions_every_rule_id_and_event_type() -> None:
    for rule in RULE_IDS:
        assert f"`{rule}`" in DOC, rule
    for event in EVENT_MODELS:
        assert f"`{event}`" in DOC, event


def test_contracts_doc_states_version_and_precedence() -> None:
    assert "contracts_version 1" in DOC
    assert "fixtures/decision_table.json` decides verdicts" in DOC


def test_decision_table_in_doc_has_30_rows() -> None:
    section = DOC.split("### SF-5", 1)[1].split("**Trust transitions", 1)[0]
    rows = [ln for ln in section.splitlines() if ln.startswith("| ") and ln.split("|")[1].strip().isdigit()]
    assert len(rows) == 30


def test_adr_and_protocol_are_shipped() -> None:
    assert "APPROVED on 2026-12-12" in (ROOT / "docs" / "adr" / "ARCHITECTURE-DECISION-REGISTER.md").read_text()
    approval = (ROOT / "docs" / "adr" / "APPROVAL.md").read_text()
    assert "16 Dec 2026, 18:00 IST" in approval and "ChatGPT" in approval
    assert "two concurrent specialist lanes" in (ROOT / "controller" / "workflow-protocol.md").read_text()
