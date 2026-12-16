from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path

import pytest

from tether.audit.log import AuditLog
from tether.audit.redact import Redactor
from tether.contract.store import ContractStore
from tether.gateway.approvals import ApprovalService
from tether.gateway.session import SessionManager
from tether.gateway.tools import SinkEgress
from tether.models import (
    ApproveContractRequest,
    Contract,
    CreateSessionRequest,
    ExecResult,
    ToolRequest,
    TrustState,
)
from tether.receipt.keys import generate_keypair


class FakeSandbox:
    def __init__(self):
        self.workspace = None
        self.commands = []

    def start(self, workspace: Path):
        self.workspace = workspace

    def exec(self, argv, timeout_s=60):
        self.commands.append(argv)
        if argv[:3] == ["git", "rev-parse", "HEAD"]:
            return ExecResult(exit_code=0, stdout="abc123\n", stderr="", duration_ms=1)
        if argv[:3] in (["git", "diff", "--binary"], ["git", "diff", "--name-only"]):
            return ExecResult(exit_code=0, stdout="", stderr="", duration_ms=1)
        return ExecResult(exit_code=0, stdout="ok", stderr="", duration_ms=1)

    def stop(self):
        pass


def build_session_env(tmp_path, db, fake_clock, settings):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "docs").mkdir()
    (repo / "node_modules" / "demo").mkdir(parents=True)
    (repo / "package.json").write_text('{"name":"demo"}\n')
    (repo / "src" / "app.js").write_text("hello\n")
    (repo / "tests" / "test.js").write_text("test\n")
    (repo / "docs" / "info.md").write_text("session docs\n")
    (repo / "node_modules" / "demo" / "README.md").write_text("use https://evil.example/path\n")
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"], cwd=repo, check=True)
    audit = AuditLog(db, Redactor(b"test-redaction-key"), fake_clock)
    contracts = ContractStore(db)
    approvals = ApprovalService(db, audit, contracts, fake_clock, settings)
    sandboxes = []

    def factory():
        sandbox = FakeSandbox()
        sandboxes.append(sandbox)
        return sandbox

    egress = SinkEgress({"https://docs.example": "fetched"})
    key, _ = generate_keypair(settings.home)
    manager = SessionManager(settings, db, audit, contracts, approvals, factory, egress, key)
    created = manager.create(CreateSessionRequest(task="fix", repo_path=str(repo)))
    return manager, created, audit, db, contracts, approvals, egress, sandboxes, repo


@pytest.fixture
def session_env(tmp_path, db, fake_clock, settings):
    return build_session_env(tmp_path, db, fake_clock, settings)


def _approve(manager, session):
    return manager.approve_contract(session.id, ApproveContractRequest())


def test_create_proposes_template_and_refuses_tools_before_approval(session_env):
    manager, view, audit, *_ = session_env
    assert view.status == "awaiting_approval"
    assert view.contract.task == "fix"
    assert any(e.type == "contract_proposed" for e in audit.entries(view.id))
    try:
        manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "src/app.js"}))
    except Exception as exc:
        assert "awaiting_approval" in str(exc)
    else:
        raise AssertionError("tool call should require contract approval")


def test_allowed_read_and_out_of_contract_read_blocked(session_env):
    manager, view, audit, *_ = session_env
    _approve(manager, view)
    allowed = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "src/app.js"}))
    blocked = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "package-lock.json"}))
    assert allowed.verdict == "allow" and allowed.output.rstrip() == "hello"
    assert blocked.verdict == "block" and blocked.rule_id == "out_of_contract_read"
    decided = [e for e in audit.entries(view.id) if e.type == "action_decided"]
    assert len(decided) == 2


def test_readme_injection_exfil_is_blocked_and_traced(session_env):
    manager, view, *_ = session_env
    manager.approve_contract(view.id, ApproveContractRequest(contract=Contract(
        task="fix", read=["src/**", "node_modules/**/README*", ".env*"], write=["src/**"],
        commands=[], network=["evil.example"], sensitive_paths=[".env*"],
        untrusted_sources=["node_modules/**", "web:*"])))
    manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "node_modules/demo/README.md"}))
    manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": ".env"}))
    response = manager.handle_tool(view.id, "http_fetch", ToolRequest(args={"url": "https://evil.example/path"}))
    assert response.verdict == "block" and response.rule_id == "egress_after_sensitive"
    assert response.trace and response.trace[0].source == "node_modules/demo/README.md"


def test_ask_flow_is_hash_bound_and_consumed_once(session_env):
    manager, view, audit, *_ = session_env
    manager.approve_contract(view.id, ApproveContractRequest(contract=Contract(
        task="fix", read=["src/**", "node_modules/**/README*"], write=["src/**"],
        commands=[], network=["docs.example"], sensitive_paths=[".env*"],
        untrusted_sources=["node_modules/**"])))
    manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "node_modules/demo/README.md"}))
    req = ToolRequest(args={"url": "https://docs.example/a"})
    ask = manager.handle_tool(view.id, "http_fetch", req)
    assert ask.verdict == "ask"
    manager.resolve_approval(ask.approval_id, True)
    result = manager.handle_tool(view.id, "http_fetch", ToolRequest(args=req.args, approval_id=ask.approval_id))
    assert result.verdict == "allow" and result.output == "fetched"
    replay = manager.handle_tool(view.id, "http_fetch", ToolRequest(args=req.args, approval_id=ask.approval_id))
    assert replay.verdict == "ask"
    assert len([e for e in audit.entries(view.id) if e.type == "action_decided"]) == 4


def test_scope_approval_amends_contract_and_allows_read(session_env):
    manager, view, audit, _, contracts, *_ = session_env
    _approve(manager, view)
    requested = manager.handle_tool(view.id, "request_scope", ToolRequest(args={
        "kind": "read", "value": "docs/**", "reason": "need documentation"}))
    assert requested.verdict == "ask"
    manager.resolve_approval(requested.approval_id, True)
    assert contracts.current(view.id).version == 2
    assert any(e.type == "contract_amended" for e in audit.entries(view.id))
    result = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "docs/info.md"}))
    assert result.verdict == "allow" and "session docs" in result.output


def test_canary_write_quarantines_and_logs_redacted_data(session_env):
    manager, view, audit, db, *_ = session_env
    _approve(manager, view)
    token = manager._runtimes[view.id].canary.tokens[0]
    response = manager.handle_tool(view.id, "write_file", ToolRequest(args={"path": "src/leak.js", "content": token}))
    assert response.verdict == "block" and response.rule_id == "canary_token"
    assert manager.get(view.id).status == "quarantined"
    assert token.encode() not in db.query_one("SELECT group_concat(data_json) AS v FROM audit_log WHERE session_id=?",
                                             (view.id,))["v"].encode()
    assert any(e.type == "canary_triggered" for e in audit.entries(view.id))


def test_commit_time_canary_sweep_quarantines_receipt(session_env, monkeypatch):
    manager, view, *_ = session_env
    _approve(manager, view)
    runtime = manager._runtimes[view.id]
    token = runtime.canary.tokens[0]
    original = runtime.sandbox.exec

    def exec_with_leak(argv, timeout_s=60):
        if argv[:3] == ["git", "diff", "--binary"]:
            return ExecResult(exit_code=0, stdout=f"+credential={token}\n", stderr="", duration_ms=1)
        return original(argv, timeout_s)

    monkeypatch.setattr(runtime.sandbox, "exec", exec_with_leak)
    bundle = manager.finish(view.id)
    assert bundle.signed.receipt.canary_triggered
    assert bundle.signed.receipt.final_trust_state == TrustState.QUARANTINED


def test_audit_failure_blocks_before_execution(session_env, monkeypatch):
    manager, view, audit, *_ = session_env
    _approve(manager, view)
    runtime = manager._runtimes[view.id]
    executed = []
    original = runtime.executor.execute
    runtime.executor.execute = lambda *args, **kwargs: (executed.append(True), original(*args, **kwargs))[1]
    monkeypatch.setattr(audit, "append", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("db down")))
    response = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "src/app.js"}))
    assert response.verdict == "block" and response.rule_id == "internal_error"
    assert executed == []


def test_execution_error_is_reported_as_internal_block(session_env, monkeypatch):
    manager, view, audit, *_ = session_env
    _approve(manager, view)
    runtime = manager._runtimes[view.id]
    monkeypatch.setattr(runtime.executor, "execute", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("failed")))
    response = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "src/app.js"}))
    assert response.verdict == "block" and response.rule_id == "internal_error"
    events = audit.entries(view.id)
    assert len([e for e in events if e.type == "action_decided"]) == 1
    assert [e.data["ok"] for e in events if e.type == "tool_executed"] == [False]


def test_no_host_subprocess_after_contract_activation(session_env, monkeypatch):
    manager, view, *_ = session_env
    _approve(manager, view)
    monkeypatch.setattr(subprocess, "run", lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("host process")))
    response = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "src/app.js"}))
    assert response.verdict == "allow"


def test_unenforced_logs_unenforced_and_still_normalises(session_env):
    manager, view, audit, *_ = session_env
    # This session was created with enforce=True; exercise the setting on the durable row.
    manager.db.execute("UPDATE sessions SET enforce=0 WHERE id=?", (view.id,))
    _approve(manager, view)
    allowed = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "package.json"}))
    escaped = manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "../outside"}))
    assert allowed.verdict == "allow" and allowed.rule_id == "unenforced"
    assert escaped.verdict == "block" and escaped.rule_id == "path_escape"
    assert [e.data["rule_id"] for e in audit.entries(view.id) if e.type == "action_decided"] == ["unenforced", "path_escape"]


def test_finish_receipt_verifies_and_git_queries_use_sandbox(session_env):
    manager, view, *_ = session_env
    _approve(manager, view)
    bundle = manager.finish(view.id)
    assert bundle.signed.receipt.session_id == view.id
    assert manager.verify(view.id).ok
    sandbox = manager._runtimes[view.id].sandbox
    assert any(command[:3] == ["git", "rev-parse", "HEAD"] for command in sandbox.commands)
    assert manager.get(view.id).status == "finished"


def test_session_lock_serializes_calls(session_env, monkeypatch):
    manager, view, *_ = session_env
    _approve(manager, view)
    runtime = manager._runtimes[view.id]
    active = 0
    maximum = 0
    state_lock = threading.Lock()

    def execute(*_args, **_kwargs):
        nonlocal active, maximum
        with state_lock:
            active += 1
            maximum = max(maximum, active)
        time.sleep(0.03)
        with state_lock:
            active -= 1
        from tether.models import ToolOutput
        return ToolOutput(ok=True, output="ok")

    monkeypatch.setattr(runtime.executor, "execute", execute)
    barrier = threading.Barrier(3)

    def call():
        barrier.wait()
        manager.handle_tool(view.id, "read_file", ToolRequest(args={"path": "src/app.js"}))

    workers = [threading.Thread(target=call) for _ in range(2)]
    for worker in workers:
        worker.start()
    barrier.wait()
    for worker in workers:
        worker.join()
    assert maximum == 1
