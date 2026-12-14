from __future__ import annotations

import pytest

from tether import events
from tether.events import EVENT_MODELS, validate_event

SF4_TYPES = {
    "session_started", "contract_proposed", "contract_approved", "action_decided", "tool_executed",
    "approval_requested", "approval_resolved", "contract_amended", "trust_changed",
    "canary_triggered", "trace_linked", "session_finished", "receipt_signed",
}

CONTRACT = {
    "task": "t", "version": 1, "read": ["src/**"], "write": ["src/**"], "commands": ["npm test"],
    "network": "none", "sensitive_paths": [".env*"], "untrusted_sources": ["web:*"],
}


def test_every_event_type_has_a_model() -> None:
    assert set(EVENT_MODELS) == SF4_TYPES


def test_validate_event_roundtrip() -> None:
    data = {"from_state": "clean", "to_state": "clean", "cause": "sensitive_read",
            "flags": {"exposed": False, "sensitive_touched": True, "quarantined": False}}
    assert validate_event("trust_changed", data) == data


def test_unknown_type_rejected() -> None:
    with pytest.raises(ValueError, match="unknown event type"):
        validate_event("made_up", {})


def test_extra_and_missing_fields_rejected() -> None:
    with pytest.raises(ValueError):
        validate_event("session_finished", {"commit_hash": "c", "base_commit": None, "x": 1})
    with pytest.raises(ValueError):
        validate_event("session_finished", {})


def test_trust_changed_requires_flags() -> None:
    with pytest.raises(ValueError):
        validate_event("trust_changed", {"from_state": "clean", "to_state": "exposed", "cause": "c"})


def test_output_preview_capped_at_200() -> None:
    base = {"action_hash": "h", "ok": True, "truncated": False}
    validate_event("tool_executed", {**base, "output_preview": "x" * 200})
    with pytest.raises(ValueError):
        validate_event("tool_executed", {**base, "output_preview": "x" * 201})


def test_action_decided_rule_id_must_be_known() -> None:
    d = {"action_hash": "h", "tool": "read_file", "args": {"path": "a"}, "verdict": "allow", "rule_id": "allow",
         "stage": "pipeline", "reason": "ok", "trust_state": "clean"}
    validate_event("action_decided", d)
    with pytest.raises(ValueError):
        validate_event("action_decided", {**d, "rule_id": "nope"})


def test_contract_events_validate_full_contract() -> None:
    validate_event("contract_proposed", {"contract": CONTRACT, "source": "template"})
    with pytest.raises(ValueError):
        validate_event("contract_proposed", {"contract": {**CONTRACT, "bogus": 1}, "source": "template"})


def test_module_exposes_models_for_all_types() -> None:
    assert events.TrustChanged is EVENT_MODELS["trust_changed"]
