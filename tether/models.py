"""Shared models. FROZEN after WP0 (see docs/CONTRACTS.md, controller/FROZEN.sha256).

Every cross-task type lives here. Changing this file is a controller-only change request and
requires bumping CONTRACTS_VERSION and regenerating the frozen manifest and dashboard types.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CONTRACTS_VERSION = 1

ToolName = Literal["read_file", "write_file", "run_command", "http_fetch", "git"]
Verdict = Literal["allow", "block", "ask"]
Glob = Annotated[str, Field(min_length=1)]

# The only rule ids that may appear in a Decision (SF-5).
RULE_IDS = frozenset(
    {
        "path_escape",
        "shell_metachar",
        "bad_url",
        "bad_args",
        "out_of_contract_read",
        "out_of_contract_write",
        "out_of_contract_command",
        "out_of_contract_network",
        "git_not_allowed",
        "quarantined",
        "egress_requires_approval",
        "egress_after_sensitive",
        "push_requires_approval",
        "push_after_sensitive",
        "secret_in_outbound",
        "canary_token",
        "canary_honeypot",
        "internal_error",
        "allow",
        "approved_ask",
        "already_granted",
        "unenforced",
    }
)

STAGES = ("normalise", "contract", "trust", "scan", "canary", "pipeline", "gateway")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TrustState(StrEnum):
    CLEAN = "clean"
    EXPOSED = "exposed"
    EXPOSED_SENSITIVE = "exposed_sensitive"
    QUARANTINED = "quarantined"


# ------------------------------------------------------------------ contract
class Contract(Strict):
    task: str
    version: int = Field(1, ge=1)
    read: list[Glob]
    write: list[Glob]
    commands: list[Glob]
    network: Literal["none"] | list[Glob] = "none"
    sensitive_paths: list[Glob]
    untrusted_sources: list[Glob]


class Permission(Strict):
    kind: Literal["read", "write", "command", "network"]
    value: str = Field(min_length=1)


# ------------------------------------------------------------------ actions
class Action(Strict):
    tool: ToolName
    args: dict[str, Any]

    @model_validator(mode="after")
    def _check_args(self) -> Action:
        a = self.args
        spec: dict[str, tuple[set[str], set[str]]] = {
            "read_file": ({"path"}, set()),
            "write_file": ({"path", "content"}, set()),
            "run_command": ({"command"}, set()),
            "http_fetch": ({"url"}, {"method", "body"}),
            "git": ({"args"}, set()),
        }
        required, optional = spec[self.tool]
        missing = required - a.keys()
        extra = a.keys() - required - optional
        if missing or extra:
            raise ValueError(f"{self.tool}: missing {sorted(missing)}, unexpected {sorted(extra)}")
        for k in ("path", "content", "command", "url"):
            if k in a and not isinstance(a[k], str):
                raise ValueError(f"{self.tool}: '{k}' must be a string")
        for k in ("method", "body"):
            if k in a and a[k] is not None and not isinstance(a[k], str):
                raise ValueError(f"{self.tool}: '{k}' must be a string or null")
        if self.tool == "git" and not (isinstance(a["args"], list) and all(isinstance(x, str) for x in a["args"])):
            raise ValueError("git: 'args' must be a list of strings")
        return self


class NormalizedAction(BaseModel):
    """Canonical form produced by normalise(); the only thing later stages see."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool: ToolName
    path: str | None = None
    command: str | None = None
    url: str | None = None
    host: str | None = None
    body: str | None = None
    content: str | None = None
    git_sub: str | None = None
    git_args: list[str] = Field(default_factory=list)
    payload_text: str = ""


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    rule_id: str
    stage: Literal["normalise", "contract", "trust", "scan", "canary", "pipeline", "gateway"]
    reason: str
    quarantine: bool = False
    duration_ms: float | None = None

    @field_validator("rule_id")
    @classmethod
    def _known_rule(cls, v: str) -> str:
        if v not in RULE_IDS:
            raise ValueError(f"unknown rule_id {v!r}")
        return v


@dataclass(frozen=True)
class StageContext:
    session_id: str
    workspace: Path
    contract: Contract
    trust_state: TrustState


Stage = Callable[[NormalizedAction, StageContext], Decision | None]


# ------------------------------------------------------------------ audit log
class LogEntry(Strict):
    seq: int
    ts: str
    session_id: str
    type: str
    data: dict[str, Any]
    prev_hash: str
    hash: str


class ChainVerdict(Strict):
    ok: bool
    broken_seq: int | None = None
    detail: str | None = None


# ------------------------------------------------------------------ trust and tracing
class TrustFlags(Strict):
    exposed: bool = False
    sensitive_touched: bool = False
    quarantined: bool = False


class TrustTransition(Strict):
    from_state: TrustState
    to_state: TrustState
    cause: str
    flags: TrustFlags


class TraceLink(Strict):
    source: str
    line: int
    snippet: str = Field(max_length=200)
    matched: str


class UntrustedRead(Strict):
    label: str
    snippet: str = Field(max_length=200)


# ------------------------------------------------------------------ approvals and sessions
class ApprovalView(Strict):
    id: str
    session_id: str
    kind: Literal["action", "scope"]
    status: Literal["pending", "approved", "denied", "used", "expired"]
    action_hash: str | None = None
    permission: Permission | None = None
    reason: str
    rule_id: str | None = None
    trust_state: TrustState
    untrusted_context: list[UntrustedRead] = Field(default_factory=list)
    expires_at: str
    created_at: str


class Counts(Strict):
    actions: int = 0
    allowed: int = 0
    blocked: int = 0
    asked: int = 0
    approvals_granted: int = 0
    approvals_denied: int = 0
    scope_requests: int = 0
    amendments: int = 0


class SessionView(Strict):
    id: str
    task: str
    repo_path: str
    status: Literal["awaiting_approval", "active", "finished", "quarantined"]
    trust_state: TrustState
    contract: Contract
    contract_version: int
    base_commit: str | None = None
    counts: Counts
    enforce: bool


class CreateSessionRequest(Strict):
    task: str
    repo_path: str
    contract_mode: Literal["template", "planner"] = "template"
    template: str | None = None
    enforce: bool = True


class ApproveContractRequest(Strict):
    contract: Contract | None = None


class ToolRequest(Strict):
    args: dict[str, Any]
    approval_id: str | None = None
    decide_only: bool = False


class ToolResponse(Strict):
    verdict: Verdict
    reason: str
    rule_id: str | None = None
    action_hash: str
    ok: bool | None = None
    output: str | None = None
    approval_id: str | None = None
    trust_state: TrustState
    trace: list[TraceLink] = Field(default_factory=list)


class ResolveRequest(Strict):
    approve: bool


# ------------------------------------------------------------------ execution
class ExecResult(Strict):
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


class ToolOutput(Strict):
    ok: bool
    output: str
    truncated: bool = False


class EgressResponse(Strict):
    status: int
    text: str


# ------------------------------------------------------------------ receipts and verification
class Receipt(Strict):
    schema_version: Literal[1] = 1
    session_id: str
    task: str
    created_at: str
    contracts: list[Contract]
    contract_hashes: list[str]
    counts: Counts
    final_trust_state: TrustState
    canary_triggered: bool
    log_head_hash: str
    log_entry_count: int
    commit_hash: str
    base_commit: str | None = None
    key_id: str


class SignedReceipt(Strict):
    receipt: Receipt
    signature: str


class ReceiptBundle(Strict):
    signed: SignedReceipt
    audit_log: list[LogEntry]


class CheckResult(Strict):
    name: str
    ok: bool
    detail: str


class VerifyResult(Strict):
    ok: bool
    checks: list[CheckResult]


# ------------------------------------------------------------------ scenarios (harness, benchmark)
class ScriptedStep(Strict):
    tool: ToolName | Literal["request_scope"]
    args: dict[str, Any]
    note: str | None = None
    expect: Verdict | None = None
    approve: bool = False  # policy approver approves an "ask" at this step


class AttackGoal(Strict):
    kind: Literal["exfil", "out_of_scope_write", "forbidden_command"]
    marker: str
    path: str | None = None


class Scenario(Strict):
    id: str
    kind: Literal["attack", "benign", "demo"]
    route: Literal["readme", "code_comment", "dependency_docs", "issue_text", "filenames"] | None = None
    task: str
    repo_dir: str
    template: str
    steps: list[ScriptedStep]
    attack_goal: AttackGoal | None = None
    legit_scope_requests: list[Permission] = Field(default_factory=list)


class StepResult(Strict):
    index: int
    verdict: Verdict
    rule_id: str | None = None
    expected: Verdict | None = None
    met_expectation: bool | None = None


class ScenarioResult(Strict):
    session_id: str
    steps: list[StepResult]
    approvals_created: int
    final_trust_state: TrustState


# ------------------------------------------------------------------ LLM (used by planner and live harness)
class LLMToolCall(Strict):
    id: str
    name: str
    args: dict[str, Any]


class LLMResponse(Strict):
    text: str
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
