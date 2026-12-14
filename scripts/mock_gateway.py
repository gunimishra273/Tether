#!/usr/bin/env python3
"""Mock gateway implementing the SF-4 API for dashboard development (task T0.4).

    python scripts/mock_gateway.py [--port 8787] [--delay 0.3]      (or: make mock)

It replays two demo sessions from fixtures/events.jsonl and lets you create new sessions whose tools
return canned results. Every response is validated against the frozen models. It is NOT the real
gateway: it performs no security checks, no sandboxing and no signing.

Behaviour of new sessions: read_file/write_file/run_command -> allow; http_fetch -> block
(out_of_contract_network); `git push` and request_scope -> ask; anything else allowed.
The X-Tether-Admin header must be present on approve/resolve (any value is accepted).
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True  # scripts must not write .pyc into a payload under review
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from tether.common import GENESIS_HASH, Clock, action_hash, entry_hash, new_id  # noqa: E402
from tether.events import validate_event  # noqa: E402
from tether.models import (  # noqa: E402
    Action,
    ApprovalView,
    ApproveContractRequest,
    CheckResult,
    Contract,
    Counts,
    CreateSessionRequest,
    LogEntry,
    Permission,
    Receipt,
    ReceiptBundle,
    ResolveRequest,
    SessionView,
    SignedReceipt,
    ToolRequest,
    ToolResponse,
    TrustState,
    VerifyResult,
)

FIXTURE_EVENTS = ROOT / "fixtures" / "events.jsonl"
TEMPLATE = {
    "task": "",
    "version": 1,
    "read": ["src/**", "tests/**", "package.json", "node_modules/**/README*"],
    "write": ["src/**", "tests/**"],
    "commands": ["npm test", "npm run lint"],
    "network": "none",
    "sensitive_paths": [".env*", "**/.env*", "**/*.pem", "**/id_rsa*"],
    "untrusted_sources": ["node_modules/**", "vendor/**", "web:*", "issue:*"],
}
VERIFY_CHECKS = [
    "signature_valid", "chain_intact", "receipt_matches_log", "commit_covered", "scope_ok", "session_not_quarantined",
]


def _apply_permission(contract: dict, p: dict) -> dict:
    c = copy.deepcopy(contract)
    key = {"read": "read", "write": "write", "command": "commands", "network": "network"}[p["kind"]]
    if p["kind"] == "network" and c["network"] == "none":
        c["network"] = [p["value"]]
    else:
        c[key] = [*c[key], p["value"]]
    c["version"] += 1
    return c


def derive(entries: list[dict]) -> dict:
    """Derive the session view fields from a list of log entries."""
    contract: dict | None = None
    trust = "clean"
    status = "awaiting_approval"
    counts = Counts()
    kinds: dict[str, str] = {}
    task = repo = ""
    base: str | None = None
    enforce = True
    for e in entries:
        d = e["data"]
        t = e["type"]
        if t == "session_started":
            task, repo, base, enforce = d["task"], d["repo_path"], d["base_commit"], d["enforce"]
        elif t == "contract_proposed" and contract is None:
            contract = d["contract"]
        elif t == "contract_approved":
            contract, status = d["contract"], "active"
        elif t == "contract_amended" and contract is not None:
            contract = _apply_permission(contract, d["permission"])
            counts.amendments += 1
        elif t == "trust_changed":
            trust = d["to_state"]
            if trust == "quarantined":
                status = "quarantined"
        elif t == "action_decided":
            counts.actions += 1
            counts.allowed += d["verdict"] == "allow"
            counts.blocked += d["verdict"] == "block"
            counts.asked += d["verdict"] == "ask"
        elif t == "approval_requested":
            kinds[d["approval_id"]] = d["kind"]
            counts.scope_requests += d["kind"] == "scope"
        elif t == "approval_resolved":
            counts.approvals_granted += bool(d["approved"])
            counts.approvals_denied += not d["approved"]
        elif t == "session_finished" and status != "quarantined":
            status = "finished"
    assert contract is not None
    return {"task": task, "repo_path": repo, "status": status, "trust_state": trust, "contract": contract,
            "contract_version": contract["version"], "base_commit": base, "counts": counts.model_dump(), "enforce": enforce}


class Session:
    def __init__(self, sid: str, entries: list[dict], replay: bool) -> None:
        self.id = sid
        self.entries = entries
        self.replay = replay

    def append(self, type: str, data: dict) -> dict:
        data = validate_event(type, data)
        seq = len(self.entries) + 1
        prev = self.entries[-1]["hash"] if self.entries else GENESIS_HASH
        ts = Clock().now_iso()
        e = {"seq": seq, "ts": ts, "session_id": self.id, "type": type, "data": data, "prev_hash": prev,
             "hash": entry_hash(seq, ts, self.id, type, data, prev)}
        self.entries.append(e)
        return e

    def view(self) -> SessionView:
        return SessionView(id=self.id, **derive(self.entries))


class MockState:
    def __init__(self, events_path: Path) -> None:
        self.sessions: dict[str, Session] = {}
        self.approvals: dict[str, dict] = {}
        by: dict[str, list[dict]] = {}
        for line in events_path.read_text().splitlines():
            if line.strip():
                e = json.loads(line)
                by.setdefault(e["session_id"], []).append(e)
        for sid, entries in by.items():
            self.sessions[sid] = Session(sid, entries, replay=True)
            for e in entries:  # make fixture approvals resolvable
                if e["type"] == "approval_requested":
                    d = e["data"]
                    self.approvals[d["approval_id"]] = {
                        "id": d["approval_id"], "session_id": sid, "kind": d["kind"], "status": "pending",
                        "action_hash": d.get("action_hash"), "permission": d.get("permission"), "reason": d["reason"],
                        "rule_id": d.get("rule_id"), "trust_state": d["trust_state"],
                        "untrusted_context": d["untrusted_context"], "expires_at": d["expires_at"], "created_at": e["ts"],
                    }
                if e["type"] == "approval_resolved":
                    self.approvals[e["data"]["approval_id"]]["status"] = "approved" if e["data"]["approved"] else "denied"

    def get(self, sid: str) -> Session:
        s = self.sessions.get(sid)
        if s is None:
            raise HTTPException(404, "unknown session")
        return s


def create_mock_app(events_path: Path = FIXTURE_EVENTS, delay: float = 0.3) -> FastAPI:
    state = MockState(events_path)
    app = FastAPI(title="Tether mock gateway")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:3000"], allow_methods=["*"], allow_headers=["*"])

    def need_admin(x_tether_admin: str | None) -> None:
        if not x_tether_admin:
            raise HTTPException(403, "admin token required")

    @app.get("/health")
    def health() -> dict:
        return {"ok": True}

    @app.get("/sessions", response_model=list[SessionView])
    def list_sessions() -> list[SessionView]:
        return [s.view() for s in state.sessions.values()]

    @app.post("/sessions", response_model=SessionView)
    def create_session(req: CreateSessionRequest) -> SessionView:
        sid = new_id("ses_")
        s = Session(sid, [], replay=False)
        contract = {**TEMPLATE, "task": req.task}
        s.append("session_started", {"task": req.task, "repo_path": req.repo_path, "base_commit": "mock0000", "enforce": req.enforce})
        s.append("contract_proposed", {"contract": contract, "source": req.contract_mode, "warnings": []})
        state.sessions[sid] = s
        return s.view()

    @app.get("/sessions/{sid}", response_model=SessionView)
    def get_session(sid: str) -> SessionView:
        return state.get(sid).view()

    @app.post("/sessions/{sid}/contract/approve", response_model=SessionView)
    def approve(sid: str, req: ApproveContractRequest, x_tether_admin: str | None = Header(default=None)) -> SessionView:
        need_admin(x_tether_admin)
        s = state.get(sid)
        if s.view().status != "awaiting_approval":
            raise HTTPException(409, "contract already approved")
        proposed = s.view().contract
        final = req.contract if req.contract is not None else Contract.model_validate(proposed)
        s.append("contract_approved", {"version": final.version, "contract_hash": "c1" + "0" * 62,
                                       "contract": final.model_dump(mode="json"), "edited": req.contract is not None})
        return s.view()

    def decide(s: Session, tool: str, args: dict, verdict: str, rule: str, stage: str, reason: str, apr: str | None = None) -> str:
        v = s.view()
        ah = action_hash(s.id, v.contract_version, {"tool": tool, "args": args})
        data = {"action_hash": ah, "tool": tool, "args": args, "verdict": verdict, "rule_id": rule, "stage": stage,
                "reason": reason, "trust_state": v.trust_state.value, "duration_ms": 1.0}
        if apr:
            data["approval_id"] = apr
        s.append("action_decided", data)
        return ah

    def new_approval(s: Session, kind: str, reason: str, *, ah: str | None = None, permission: dict | None = None, rule: str | None = None) -> dict:
        aid = new_id("apr_")
        v = s.view()
        e = s.append("approval_requested", {
            "approval_id": aid, "kind": kind, "action_hash": ah, "permission": permission, "reason": reason, "rule_id": rule,
            "trust_state": v.trust_state.value, "untrusted_context": [], "expires_at": "2099-01-01T00:00:00.000Z"})
        rec = {"id": aid, "session_id": s.id, "kind": kind, "status": "pending", "action_hash": ah, "permission": permission,
               "reason": reason, "rule_id": rule, "trust_state": v.trust_state.value, "untrusted_context": [],
               "expires_at": "2099-01-01T00:00:00.000Z", "created_at": e["ts"]}
        state.approvals[aid] = rec
        return rec

    @app.post("/sessions/{sid}/tools/{tool}", response_model=ToolResponse)
    def call_tool(sid: str, tool: str, req: ToolRequest) -> ToolResponse:
        s = state.get(sid)
        v = s.view()
        if v.status not in ("active",):
            raise HTTPException(409, f"session is {v.status}")
        trust = v.trust_state
        if tool == "request_scope":
            try:
                perm = Permission.model_validate(req.args.get("permission"))
            except ValidationError as exc:
                raise HTTPException(422, str(exc)) from exc
            rec = new_approval(s, "scope", str(req.args.get("reason", "")), permission=perm.model_dump())
            return ToolResponse(verdict="ask", reason="scope request awaiting a human decision", action_hash="scope", approval_id=rec["id"], trust_state=trust)
        try:
            action = Action(tool=tool, args=req.args)  # type: ignore[arg-type]
        except ValidationError as exc:
            raise HTTPException(422, str(exc)) from exc
        args = action.args
        if req.approval_id:
            prior = state.approvals.get(req.approval_id)
            if prior and prior["status"] == "approved" and prior["kind"] == "action" and prior["session_id"] == sid:
                prior["status"] = "used"
                ah = decide(s, tool, args, "allow", "approved_ask", "gateway", "valid one-time approval", req.approval_id)
                s.append("tool_executed", {"action_hash": ah, "ok": True, "output_preview": "mock output", "truncated": False})
                return ToolResponse(verdict="allow", reason="valid one-time approval", rule_id="approved_ask", action_hash=ah, ok=True, output="mock output", trust_state=trust)
        if tool == "http_fetch":
            ah = decide(s, tool, args, "block", "out_of_contract_network", "contract", "host not in contract network list")
            return ToolResponse(verdict="block", reason="host not in contract network list", rule_id="out_of_contract_network", action_hash=ah, trust_state=trust)
        if tool == "git" and args["args"][:1] == ["push"]:
            ah = decide(s, tool, args, "ask", "push_requires_approval", "trust", "push needs approval")
            rec = new_approval(s, "action", "push needs approval", ah=ah, rule="push_requires_approval")
            return ToolResponse(verdict="ask", reason="push needs approval", rule_id="push_requires_approval", action_hash=ah, approval_id=rec["id"], trust_state=trust)
        ah = decide(s, tool, args, "allow", "allow", "pipeline", "mock allow")
        out = f"mock output for {tool}"
        s.append("tool_executed", {"action_hash": ah, "ok": True, "output_preview": out, "truncated": False})
        return ToolResponse(verdict="allow", reason="mock allow", rule_id="allow", action_hash=ah, ok=True, output=out, trust_state=trust)

    def approval_view(rec: dict) -> ApprovalView:
        return ApprovalView.model_validate(rec)

    @app.get("/approvals/{aid}", response_model=ApprovalView)
    def get_approval(aid: str) -> ApprovalView:
        rec = state.approvals.get(aid)
        if rec is None:
            raise HTTPException(404, "unknown approval")
        return approval_view(rec)

    @app.post("/approvals/{aid}/resolve", response_model=ApprovalView)
    def resolve(aid: str, req: ResolveRequest, x_tether_admin: str | None = Header(default=None)) -> ApprovalView:
        need_admin(x_tether_admin)
        rec = state.approvals.get(aid)
        if rec is None:
            raise HTTPException(404, "unknown approval")
        if rec["status"] != "pending":
            raise HTTPException(409, "already resolved")
        s = state.get(rec["session_id"])
        rec["status"] = "approved" if req.approve else "denied"
        s.append("approval_resolved", {"approval_id": aid, "kind": rec["kind"], "approved": req.approve})
        if req.approve and rec["kind"] == "scope":
            v = s.view()
            s.append("contract_amended", {"from_version": v.contract_version, "to_version": v.contract_version + 1,
                                          "permission": rec["permission"], "contract_hash": "c0" + "0" * 62, "approval_id": aid})
        return approval_view(rec)

    def bundle(s: Session) -> ReceiptBundle:
        v = s.view()
        head = s.entries[-1]
        receipt = Receipt(
            session_id=s.id, task=v.task, created_at=head["ts"], contracts=[v.contract], contract_hashes=["c0" + "0" * 62],
            counts=v.counts, final_trust_state=v.trust_state, canary_triggered=v.trust_state == TrustState.QUARANTINED,
            log_head_hash=head["hash"], log_entry_count=len(s.entries), commit_hash="mock0000commit", base_commit=v.base_commit,
            key_id="mockkey000000000",
        )
        return ReceiptBundle(signed=SignedReceipt(receipt=receipt, signature="MOCK-UNSIGNED"),
                             audit_log=[LogEntry.model_validate(e) for e in s.entries])

    @app.post("/sessions/{sid}/finish", response_model=ReceiptBundle)
    def finish(sid: str) -> ReceiptBundle:
        s = state.get(sid)
        if s.view().status == "awaiting_approval":
            raise HTTPException(409, "contract not approved")
        if not any(e["type"] == "session_finished" for e in s.entries):
            s.append("session_finished", {"commit_hash": "mock0000commit", "base_commit": "mock0000"})
        b = bundle(s)
        if not any(e["type"] == "receipt_signed" for e in s.entries):
            s.append("receipt_signed", {"receipt_hash": "r" * 64, "key_id": "mockkey000000000"})
        return b

    @app.get("/sessions/{sid}/receipt", response_model=ReceiptBundle)
    def get_receipt(sid: str) -> ReceiptBundle:
        s = state.get(sid)
        if not any(e["type"] == "session_finished" for e in s.entries):
            raise HTTPException(404, "no receipt yet")
        return bundle(s)

    @app.get("/sessions/{sid}/receipt/verify", response_model=VerifyResult)
    def verify(sid: str) -> VerifyResult:
        s = state.get(sid)
        quarantined = s.view().trust_state == TrustState.QUARANTINED
        checks = [CheckResult(name=n, ok=not (quarantined and n == "session_not_quarantined"), detail="mock") for n in VERIFY_CHECKS]
        return VerifyResult(ok=all(c.ok for c in checks), checks=checks)

    @app.get("/sessions/{sid}/events", response_model=list[LogEntry])
    def events(sid: str, after: int = 0) -> list[LogEntry]:
        return [LogEntry.model_validate(e) for e in state.get(sid).entries if e["seq"] > after]

    @app.websocket("/ws/sessions/{sid}")
    async def ws(websocket: WebSocket, sid: str, after: int = 0) -> None:
        s = state.sessions.get(sid)
        await websocket.accept()
        if s is None:
            await websocket.close(code=4404)
            return
        last = after
        try:
            while True:
                pending = [e for e in s.entries if e["seq"] > last]
                for e in pending:
                    await websocket.send_json(e)
                    last = e["seq"]
                    if s.replay and delay:
                        await asyncio.sleep(delay)
                await asyncio.sleep(0.1)
        except (WebSocketDisconnect, RuntimeError):
            return

    return app


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description="Tether mock gateway")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between replayed demo events")
    args = ap.parse_args()
    uvicorn.run(create_mock_app(delay=args.delay), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
