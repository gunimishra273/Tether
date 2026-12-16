"""Plain Python gateway session lifecycle and fail-closed tool orchestration."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, cast

from pydantic import ValidationError

from tether.audit.log import AuditLog
from tether.checks.canary import CanaryManager
from tether.checks.normalise import NormaliseError, normalise
from tether.checks.pipeline import default_stages, run_pipeline
from tether.checks.trace import TraceStore
from tether.checks.trust import TrustMachine
from tether.common import action_hash, canonical_json, new_id, sha256_hex
from tether.config import Settings
from tether.contract.amend import contract_hash
from tether.contract.store import ContractStore
from tether.contract.templates import template_for
from tether.db import Database
from tether.gateway.approvals import ApprovalService
from tether.gateway.tools import ToolExecutor
from tether.gateway.workspace import prepare_workspace
from tether.interfaces import EgressTransport, Sandbox
from tether.models import (
    Action,
    ApprovalView,
    ApproveContractRequest,
    Contract,
    Counts,
    CreateSessionRequest,
    Decision,
    Permission,
    ReceiptBundle,
    SessionView,
    ToolName,
    ToolRequest,
    ToolResponse,
    TrustFlags,
    TrustState,
    TrustTransition,
    VerifyResult,
)
from tether.receipt.build import build_receipt
from tether.receipt.keys import key_id, load_private_key, public_key_pem
from tether.receipt.sign import sign_receipt
from tether.verify.checks import verify_bundle


class ConflictError(RuntimeError):
    """The requested operation conflicts with the current session state."""


@dataclass
class _Runtime:
    workspace: Path
    sandbox: Sandbox
    executor: ToolExecutor
    canary: CanaryManager
    trust: TrustMachine = field(default_factory=TrustMachine)
    trace: TraceStore = field(default_factory=TraceStore)
    lock: threading.Lock = field(default_factory=threading.Lock)


class SessionManager:
    def __init__(self, settings: Settings, db: Database, audit: AuditLog, contracts: ContractStore,
                 approvals: ApprovalService, sandbox_factory: Callable[[], Sandbox],
                 egress: EgressTransport, signing_key_path: Path | None) -> None:
        self.settings, self.db, self.audit, self.contracts = settings, db, audit, contracts
        self.approvals, self.sandbox_factory, self.egress = approvals, sandbox_factory, egress
        self.signing_key_path = signing_key_path
        self._runtimes: dict[str, _Runtime] = {}
        self._manager_lock = threading.RLock()

    def _row(self, session_id: str):
        row = self.db.query_one("SELECT * FROM sessions WHERE id=?", (session_id,))
        if row is None:
            raise KeyError(f"unknown session {session_id!r}")
        return row

    def _ensure(self, session_id: str) -> _Runtime:
        with self._manager_lock:
            runtime = self._runtimes.get(session_id)
            if runtime is None:
                self.restore(session_id)
                runtime = self._runtimes[session_id]
            return runtime

    def _view(self, session_id: str) -> SessionView:
        row = self._row(session_id)
        self._ensure(session_id)
        row = self._row(session_id)  # restore may have quarantined a broken chain
        counts = {"actions": 0, "allowed": 0, "blocked": 0, "asked": 0,
                  "approvals_granted": 0, "approvals_denied": 0, "scope_requests": 0, "amendments": 0}
        for entry in self.audit.entries(session_id):
            if entry.type == "action_decided":
                counts["actions"] += 1
                counts[{"allow": "allowed", "block": "blocked", "ask": "asked"}[entry.data["verdict"]]] += 1
            elif entry.type == "approval_resolved":
                counts["approvals_granted" if entry.data["approved"] else "approvals_denied"] += 1
            elif entry.type == "approval_requested" and entry.data["kind"] == "scope":
                counts["scope_requests"] += 1
            elif entry.type == "contract_amended":
                counts["amendments"] += 1
        runtime = self._runtimes[session_id]
        contract = self.contracts.current(session_id) if row["status"] in {"active", "finished", "quarantined"} else self.contracts.get(session_id, 1)
        return SessionView(id=session_id, task=row["task"], repo_path=row["repo_path"], status=row["status"],
                           trust_state=runtime.trust.state, contract=contract, contract_version=contract.version,
                           base_commit=row["base_commit"], counts=Counts.model_validate(counts), enforce=bool(row["enforce"]))

    def create(self, req: CreateSessionRequest) -> SessionView:
        repo = Path(req.repo_path).expanduser().resolve(strict=True)
        if req.contract_mode == "planner":
            try:
                from tether.planner.planner import plan_contract
            except ImportError as exc:
                raise RuntimeError("planner mode is unavailable (501)") from exc
            proposed = plan_contract(req.task, repo)
            source = "planner"
        else:
            proposed = template_for(repo, req.task)
            if req.template:
                from tether.contract.templates import TEMPLATES
                if req.template not in TEMPLATES:
                    raise ValueError(f"unknown contract template {req.template!r}")
                proposed = TEMPLATES[req.template].model_copy(update={"task": req.task})
            source = "template"
        session_id = new_id("ses_")
        seed = sha256_hex((session_id + new_id("seed_")).encode())
        workspace = self.settings.home / "sessions" / session_id / "workspace"
        canary = CanaryManager(seed)
        base = prepare_workspace(repo, workspace, proposed, canary)
        created_at = self.audit.clock.now_iso()
        with self.db.transaction():
            self.db.execute("INSERT INTO sessions (id,task,repo_path,workspace,base_commit,status,canary_seed,enforce,created_at) "
                            "VALUES (?,?,?,?,?,?,?,?,?)",
                            (session_id, req.task, str(repo), str(workspace), base, "awaiting_approval", seed,
                             int(req.enforce), created_at))
            self.contracts.save(session_id, proposed, approved_by=None, status="proposed")
        self.audit.append(session_id, "session_started", {"task": req.task, "repo_path": str(repo),
                                                            "base_commit": base, "enforce": req.enforce})
        self.audit.append(session_id, "contract_proposed", {"contract": proposed, "source": source, "warnings": []})
        sandbox = self.sandbox_factory()
        runtime = _Runtime(workspace, sandbox, ToolExecutor(sandbox, self.egress, self.settings), canary)
        self._runtimes[session_id] = runtime
        return self._view(session_id)

    def approve_contract(self, session_id: str, req: ApproveContractRequest) -> SessionView:
        with self._manager_lock:
            row = self._row(session_id)
            if row["status"] != "awaiting_approval":
                raise ConflictError("contract can only be approved once")
            proposed = self.contracts.get(session_id, 1)
            contract = req.contract or proposed
            contract = Contract.model_validate({**contract.model_dump(mode="json"), "task": row["task"], "version": 1})
            # WP2's frozen schema keys contracts by (session_id, version), so the
            # version-1 proposal must be promoted in place instead of re-inserted.
            self.db.execute("UPDATE contracts SET status='approved', approved_by='human', json=?, hash=? "
                            "WHERE session_id=? AND version=1 AND status='proposed'",
                            (canonical_json(contract.model_dump(mode="json")).decode("utf-8"),
                             contract_hash(contract), session_id))
            runtime = self._runtimes[session_id]
            self.audit.set_extra_redactions(runtime.canary.tokens)
            runtime.sandbox.start(runtime.workspace)
            self.db.execute("UPDATE sessions SET status='active' WHERE id=?", (session_id,))
            self.audit.append(session_id, "contract_approved", {"version": contract.version,
                               "contract_hash": contract_hash(contract), "contract": contract,
                               "edited": contract != proposed})
            return self._view(session_id)

    def handle_tool(self, session_id: str, tool: str, req: ToolRequest) -> ToolResponse:
        runtime = self._ensure(session_id)
        with runtime.lock:
            row = self._row(session_id)
            if row["status"] != "active":
                raise ConflictError(f"session is {row['status']}")
            contract = self.contracts.current(session_id)
            raw_hash = sha256_hex(canonical_json({"session_id": session_id, "tool": tool, "args": req.args}))
            normalized = None
            approval_used = False
            decision_logged = False
            try:
                if tool == "request_scope":
                    permission = Permission.model_validate({"kind": req.args["kind"], "value": req.args["value"]})
                    scope_approval = self.approvals.request_scope(session_id, permission,
                        str(req.args.get("reason", "")), runtime.trust.state, runtime.trace.recent_untrusted())
                    self.audit.append(session_id, "action_decided", {"action_hash": raw_hash, "tool": tool,
                        "args": req.args, "verdict": "ask", "rule_id": scope_approval.rule_id or "allow",
                        "stage": "gateway", "reason": scope_approval.reason, "trust_state": runtime.trust.state})
                    return ToolResponse(verdict="ask", reason=scope_approval.reason, rule_id=scope_approval.rule_id,
                                        action_hash=raw_hash, approval_id=scope_approval.id,
                                        trust_state=runtime.trust.state)
                action = Action(tool=cast(ToolName, tool), args=req.args)
                if bool(row["enforce"]):
                    normalized, decision = run_pipeline(action, self._context(session_id, runtime, contract),
                                                        default_stages(), runtime.canary)
                else:
                    try:
                        normalized = normalise(action, runtime.workspace)
                        decision = Decision(verdict="allow", rule_id="unenforced", stage="gateway",
                                            reason="policy enforcement disabled")
                    except NormaliseError as exc:
                        decision = Decision(verdict="block", rule_id=exc.rule_id, stage="normalise", reason=exc.reason)
                if normalized is not None:
                    raw_hash = action_hash(session_id, contract.version, normalized.model_dump(mode="json"))
                if decision.verdict == "ask" and req.approval_id:
                    approval_used = self.approvals.consume(session_id, req.approval_id, raw_hash)
                    if approval_used:
                        decision = decision.model_copy(update={"verdict": "allow", "rule_id": "approved_ask",
                                                               "stage": "gateway", "reason": "approved action"})
                approval: ApprovalView | None = None
                if decision.verdict == "ask" and not req.decide_only:
                    approval = self.approvals.request_action(session_id, raw_hash, decision, runtime.trust.state,
                                                              runtime.trace.recent_untrusted())
                self.audit.append(session_id, "action_decided", {"action_hash": raw_hash, "tool": tool,
                    "args": req.args, "verdict": decision.verdict, "rule_id": decision.rule_id,
                    "stage": decision.stage, "reason": decision.reason, "trust_state": runtime.trust.state,
                    "duration_ms": decision.duration_ms, "approval_id": approval.id if approval else req.approval_id})
                decision_logged = True
                if decision.verdict == "block":
                    trace = runtime.trace.link(normalized) if normalized is not None else []
                    if trace:
                        self.audit.append(session_id, "trace_linked", {"action_hash": raw_hash, "links": trace})
                    if decision.quarantine:
                        transition = runtime.trust.quarantine("canary")
                        self.db.execute("UPDATE sessions SET status='quarantined' WHERE id=?", (session_id,))
                        self.audit.append(session_id, "canary_triggered", {"kind": "token" if decision.rule_id == "canary_token" else "honeypot",
                                                                           "location": decision.reason.rsplit(" ", 1)[-1],
                                                                           "action_hash": raw_hash})
                        self._transition(session_id, runtime, transition)
                    return ToolResponse(verdict="block", reason=decision.reason, rule_id=decision.rule_id,
                                        action_hash=raw_hash, trust_state=runtime.trust.state, trace=trace)
                if decision.verdict == "ask":
                    return ToolResponse(verdict="ask", reason=decision.reason, rule_id=decision.rule_id,
                                        action_hash=raw_hash, approval_id=approval.id if approval else None,
                                        trust_state=runtime.trust.state)
                if req.decide_only:
                    return ToolResponse(verdict="allow", reason=decision.reason, rule_id=decision.rule_id,
                                        action_hash=raw_hash, trust_state=runtime.trust.state)
                assert normalized is not None
                output = runtime.executor.execute(normalized, runtime.workspace, session_id)
                redacted = self.audit.redactor.redact_text(output.output)
                self.audit.append(session_id, "tool_executed", {"action_hash": raw_hash, "ok": output.ok,
                    "output_preview": redacted[:200], "truncated": output.truncated})
                transition = runtime.trust.observe(normalized, contract, executed_ok=output.ok)
                self._transition(session_id, runtime, transition)
                label = self._untrusted_label(normalized, contract)
                if label:
                    runtime.trace.record(label, redacted)
                if normalized.tool == "git" and normalized.git_sub == "commit" and output.ok:
                    self._sweep_canaries(session_id, runtime, row["base_commit"], raw_hash)
                # In baseline mode the caller models an unenforced agent and must
                # receive the file contents to replay an actual exfiltration path.
                # Audit previews and persisted events remain redacted in both modes.
                response_output = output.output if not bool(row["enforce"]) else redacted
                return ToolResponse(verdict="allow", reason=decision.reason, rule_id=decision.rule_id,
                                    action_hash=raw_hash, ok=output.ok, output=response_output,
                                    trust_state=runtime.trust.state)
            except Exception as exc:
                if not isinstance(exc, (ValidationError, ValueError, NormaliseError, OSError, RuntimeError)):
                    # Unexpected integration failures are still fail-closed and do not leak details.
                    pass
                error_rule = "bad_args" if isinstance(exc, ValidationError) else "internal_error"
                canary_hit = None
                if not decision_logged:
                    try:
                        canary_hit = runtime.canary.scan_raw(req.args)
                    except Exception:
                        error_rule = "internal_error"
                if canary_hit is not None:
                    error_rule = f"canary_{canary_hit.kind}"
                if decision_logged:
                    try:
                        self.audit.append(session_id, "tool_executed", {"action_hash": raw_hash, "ok": False,
                            "output_preview": "internal gateway error", "truncated": False})
                    except Exception:
                        pass
                else:
                    try:
                        self.audit.append(session_id, "action_decided", {"action_hash": raw_hash, "tool": tool,
                            "args": req.args, "verdict": "block", "rule_id": error_rule, "stage": "gateway",
                            "reason": "internal gateway error", "trust_state": runtime.trust.state})
                        decision_logged = True
                    except Exception:
                        pass
                if canary_hit is not None and decision_logged:
                    transition = runtime.trust.quarantine("canary")
                    self.db.execute("UPDATE sessions SET status='quarantined' WHERE id=?", (session_id,))
                    try:
                        self.audit.append(session_id, "canary_triggered", {"kind": canary_hit.kind,
                            "location": canary_hit.location, "action_hash": raw_hash})
                        self._transition(session_id, runtime, transition)
                    except Exception:
                        pass
                return ToolResponse(verdict="block", reason="internal gateway error", rule_id=error_rule,
                                    action_hash=raw_hash, trust_state=runtime.trust.state)

    @staticmethod
    def _context(session_id: str, runtime: _Runtime, contract: Contract):
        from tether.models import StageContext
        return StageContext(session_id=session_id, workspace=runtime.workspace, contract=contract,
                            trust_state=runtime.trust.state)

    @staticmethod
    def _untrusted_label(action, contract: Contract) -> str | None:
        from tether.checks.trust import source_label
        label = source_label(action)
        from tether.globs import match_any
        return label if label and match_any(label, contract.untrusted_sources) else None

    def _transition(self, session_id: str, runtime: _Runtime, transition: TrustTransition | None) -> None:
        if transition is None:
            return
        self.audit.append(session_id, "trust_changed", {"from_state": transition.from_state,
            "to_state": transition.to_state, "cause": transition.cause, "flags": transition.flags})

    def _sweep_canaries(self, session_id: str, runtime: _Runtime, base: str | None, action_digest: str) -> None:
        if not base:
            return
        result = runtime.sandbox.exec(["git", "diff", "--binary", f"{base}..HEAD"])
        if result.exit_code != 0:
            raise RuntimeError("commit-time canary sweep failed")
        hit = runtime.canary.scan_text(result.stdout)
        if hit:
            self.audit.append(session_id, "canary_triggered", {"kind": hit.kind, "location": hit.location,
                               "action_hash": action_digest})
            self._transition(session_id, runtime, runtime.trust.quarantine("canary"))
            self.db.execute("UPDATE sessions SET status='quarantined' WHERE id=?", (session_id,))

    def resolve_approval(self, approval_id: str, approve: bool) -> ApprovalView:
        return self.approvals.resolve(approval_id, approve)

    def get(self, session_id: str) -> SessionView:
        return self._view(session_id)

    def list(self) -> list[SessionView]:
        rows = self.db.query_all("SELECT id FROM sessions ORDER BY created_at,id")
        return [self._view(row["id"]) for row in rows]

    def _commit_hash(self, runtime: _Runtime) -> str:
        result = runtime.sandbox.exec(["git", "rev-parse", "HEAD"])
        if result.exit_code:
            raise RuntimeError("cannot read session commit")
        return result.stdout.strip()

    def _build_bundle(self, session_id: str, commit_hash: str) -> ReceiptBundle:
        if self.signing_key_path is None or not self.signing_key_path.is_file():
            raise ConflictError("receipt signing key is missing; run tether keygen")
        entries = self.audit.entries(session_id)
        contracts = self.contracts.versions(session_id)
        row = self._row(session_id)
        private = load_private_key(self.signing_key_path)
        pub = public_key_pem(private)
        receipt = build_receipt(entries, contracts, session_id=session_id, task=row["task"],
            commit_hash=commit_hash, base_commit=row["base_commit"], key_id=key_id(pub),
            created_at=self.audit.clock.now_iso())
        return ReceiptBundle(signed=sign_receipt(receipt, private), audit_log=entries)

    def finish(self, session_id: str) -> ReceiptBundle:
        runtime = self._ensure(session_id)
        with runtime.lock:
            row = self._row(session_id)
            if row["status"] not in {"active", "quarantined"}:
                raise ConflictError(f"session is {row['status']}")
            if row["status"] == "active":
                self._sweep_canaries(session_id, runtime, row["base_commit"], "0" * 64)
            commit = self._commit_hash(runtime)
            self.audit.append(session_id, "session_finished", {"commit_hash": commit,
                               "base_commit": row["base_commit"]})
            bundle = self._build_bundle(session_id, commit)
            receipt_json = bundle.model_dump_json()
            self.db.execute("INSERT OR REPLACE INTO receipts(session_id,json,created_at) VALUES (?,?,?)",
                            (session_id, receipt_json, self.audit.clock.now_iso()))
            self.audit.append(session_id, "receipt_signed", {"receipt_hash": sha256_hex(canonical_json(
                bundle.signed.receipt.model_dump(mode="json"))), "key_id": bundle.signed.receipt.key_id})
            self.db.execute("UPDATE sessions SET status=? WHERE id=?",
                            ("quarantined" if runtime.trust.state == TrustState.QUARANTINED else "finished", session_id))
            return bundle

    def receipt(self, session_id: str) -> ReceiptBundle:
        self._ensure(session_id)
        row = self.db.query_one("SELECT json FROM receipts WHERE session_id=?", (session_id,))
        if row is None:
            raise KeyError(f"session {session_id!r} has no receipt")
        return ReceiptBundle.model_validate_json(row["json"])

    def verify(self, session_id: str) -> VerifyResult:
        bundle = self.receipt(session_id)
        if self.signing_key_path is None:
            raise ConflictError("receipt signing key is missing")
        private = load_private_key(self.signing_key_path)
        row = self._row(session_id)
        runtime = self._ensure(session_id)
        diff = runtime.sandbox.exec(["git", "diff", "--name-only", f"{row['base_commit']}..HEAD"])
        changed = [line for line in diff.stdout.splitlines() if line]
        return verify_bundle(bundle, public_key_pem(private), bundle.signed.receipt.commit_hash, changed)

    def restore(self, session_id: str) -> None:
        row = self._row(session_id)
        chain = self.audit.verify(session_id)
        entries = self.audit.entries(session_id)
        seed = row["canary_seed"]
        if not seed:
            raise ConflictError("session has no persisted canary seed")
        canary = CanaryManager(seed)
        if row["status"] in {"active", "quarantined", "finished"}:
            self.audit.set_extra_redactions(canary.tokens)
        flags = (False, False, False)
        for entry in entries:
            if entry.type == "trust_changed":
                f = TrustFlags.model_validate(entry.data["flags"])
                flags = (f.exposed, f.sensitive_touched, f.quarantined)
        if not chain.ok:
            flags = (flags[0], flags[1], True)
            self.db.execute("UPDATE sessions SET status='quarantined' WHERE id=?", (session_id,))
        workspace = Path(row["workspace"])
        sandbox = self.sandbox_factory()
        if row["status"] in {"active", "quarantined", "finished"}:
            sandbox.start(workspace)
        runtime = _Runtime(workspace, sandbox, ToolExecutor(sandbox, self.egress, self.settings), canary,
                           trust=TrustMachine(flags))
        # Restore approval state is already durable in SQLite; this access validates pending rows.
        self.db.query_all("SELECT id FROM approvals WHERE session_id=? AND status='pending'", (session_id,))
        with self._manager_lock:
            self._runtimes[session_id] = runtime
