"""Typed audit-event payloads (decision D13). FROZEN after WP0.

Every `LogEntry.data` payload has a model here. `AuditLog.append` validates against it
*before* redaction and raises on an unknown type or a malformed payload.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tether.models import (
    RULE_IDS,
    Contract,
    Permission,
    TraceLink,
    TrustFlags,
    TrustState,
    UntrustedRead,
    Verdict,
)


class _P(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SessionStarted(_P):
    task: str
    repo_path: str
    base_commit: str | None = None
    enforce: bool


class ContractProposed(_P):
    contract: Contract
    source: Literal["template", "planner"]
    warnings: list[str] = Field(default_factory=list)


class ContractApproved(_P):
    version: int
    contract_hash: str
    contract: Contract
    edited: bool


class ActionDecided(_P):
    action_hash: str
    tool: str
    args: dict[str, Any]
    verdict: Verdict
    rule_id: str
    stage: str
    reason: str
    trust_state: TrustState
    duration_ms: float | None = None
    approval_id: str | None = None

    @field_validator("rule_id")
    @classmethod
    def _known_rule(cls, v: str) -> str:
        if v not in RULE_IDS:
            raise ValueError(f"unknown rule_id {v!r}")
        return v


class ToolExecuted(_P):
    action_hash: str
    ok: bool
    output_preview: str = Field(max_length=200)
    truncated: bool = False


class ApprovalRequested(_P):
    approval_id: str
    kind: Literal["action", "scope"]
    action_hash: str | None = None
    permission: Permission | None = None
    reason: str
    rule_id: str | None = None
    trust_state: TrustState
    untrusted_context: list[UntrustedRead] = Field(default_factory=list)
    expires_at: str


class ApprovalResolved(_P):
    approval_id: str
    kind: Literal["action", "scope"]
    approved: bool


class ContractAmended(_P):
    from_version: int
    to_version: int
    permission: Permission
    contract_hash: str
    approval_id: str


class TrustChanged(_P):
    from_state: TrustState
    to_state: TrustState
    cause: str
    flags: TrustFlags


class CanaryTriggered(_P):
    kind: Literal["token", "honeypot"]
    location: str
    action_hash: str


class TraceLinked(_P):
    action_hash: str
    links: list[TraceLink]


class SessionFinished(_P):
    commit_hash: str
    base_commit: str | None = None


class ReceiptSigned(_P):
    receipt_hash: str
    key_id: str


EVENT_MODELS: dict[str, type[BaseModel]] = {
    "session_started": SessionStarted,
    "contract_proposed": ContractProposed,
    "contract_approved": ContractApproved,
    "action_decided": ActionDecided,
    "tool_executed": ToolExecuted,
    "approval_requested": ApprovalRequested,
    "approval_resolved": ApprovalResolved,
    "contract_amended": ContractAmended,
    "trust_changed": TrustChanged,
    "canary_triggered": CanaryTriggered,
    "trace_linked": TraceLinked,
    "session_finished": SessionFinished,
    "receipt_signed": ReceiptSigned,
}


def validate_event(type: str, data: dict) -> dict:
    """Validate `data` for event `type`; return the normalised JSON-compatible dict.

    Raises ValueError for an unknown type or a payload that violates its model.
    """
    model = EVENT_MODELS.get(type)
    if model is None:
        raise ValueError(f"unknown event type {type!r}")
    try:
        return model.model_validate(data).model_dump(mode="json")
    except Exception as exc:  # pydantic.ValidationError -> ValueError for callers
        raise ValueError(f"invalid payload for {type!r}: {exc}") from exc
