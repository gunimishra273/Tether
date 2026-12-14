from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from mock_gateway import create_mock_app  # noqa: E402

from tether.common import GENESIS_HASH, entry_hash  # noqa: E402
from tether.models import (  # noqa: E402
    ApprovalView,
    LogEntry,
    ReceiptBundle,
    SessionView,
    ToolResponse,
    VerifyResult,
)

ADMIN = {"X-Tether-Admin": "anything"}
DEMO = "ses_demo000001"


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_mock_app(delay=0))


def active_session(client: TestClient) -> str:
    sv = client.post("/sessions", json={"task": "t", "repo_path": "/r"}).json()
    client.post(f"/sessions/{sv['id']}/contract/approve", json={}, headers=ADMIN).raise_for_status()
    return sv["id"]


def test_every_route_returns_valid_models(client: TestClient) -> None:
    assert client.get("/health").json() == {"ok": True}
    sessions = [SessionView.model_validate(s) for s in client.get("/sessions").json()]
    assert {s.id for s in sessions} >= {DEMO, "ses_demo000002"}
    SessionView.model_validate(client.get(f"/sessions/{DEMO}").json())
    events = [LogEntry.model_validate(e) for e in client.get(f"/sessions/{DEMO}/events").json()]
    assert events and events[0].seq == 1
    ReceiptBundle.model_validate(client.get(f"/sessions/{DEMO}/receipt").json())
    VerifyResult.model_validate(client.get(f"/sessions/{DEMO}/receipt/verify").json())
    sid = active_session(client)
    for tool, args in [
        ("read_file", {"path": "src/a.js"}), ("write_file", {"path": "src/a.js", "content": "x"}),
        ("run_command", {"command": "npm test"}), ("http_fetch", {"url": "https://x.example"}), ("git", {"args": ["status"]}),
    ]:
        ToolResponse.model_validate(client.post(f"/sessions/{sid}/tools/{tool}", json={"args": args}).json())
    ReceiptBundle.model_validate(client.post(f"/sessions/{sid}/finish").json())
    assert client.get("/nope").status_code == 404


def test_fixture_session_view_reflects_the_story(client: TestClient) -> None:
    v = SessionView.model_validate(client.get(f"/sessions/{DEMO}").json())
    assert v.trust_state.value == "quarantined" and v.contract_version == 3
    assert v.counts.blocked == 2 and v.counts.asked == 1 and v.counts.scope_requests == 3 and v.counts.amendments == 2
    assert v.contract.network == ["docs.python.org"] and ".env" in v.contract.read


def test_appended_events_keep_the_chain_valid(client: TestClient) -> None:
    sid = active_session(client)
    client.post(f"/sessions/{sid}/tools/read_file", json={"args": {"path": "a"}})
    prev = GENESIS_HASH
    for e in client.get(f"/sessions/{sid}/events").json():
        assert e["prev_hash"] == prev
        assert e["hash"] == entry_hash(e["seq"], e["ts"], e["session_id"], e["type"], e["data"], e["prev_hash"])
        prev = e["hash"]


def test_resolve_and_approve_require_admin_header(client: TestClient) -> None:
    sv = client.post("/sessions", json={"task": "t", "repo_path": "/r"}).json()
    assert client.post(f"/sessions/{sv['id']}/contract/approve", json={}).status_code == 403
    assert client.post("/approvals/apr_demo000001/resolve", json={"approve": True}).status_code == 403


def test_tools_refused_before_contract_approval(client: TestClient) -> None:
    sv = client.post("/sessions", json={"task": "t", "repo_path": "/r"}).json()
    assert client.post(f"/sessions/{sv['id']}/tools/read_file", json={"args": {"path": "a"}}).status_code == 409


def test_invalid_tool_args_are_422(client: TestClient) -> None:
    sid = active_session(client)
    assert client.post(f"/sessions/{sid}/tools/read_file", json={"args": {}}).status_code == 422


def test_scope_request_then_resolve_amends_contract(client: TestClient) -> None:
    sid = active_session(client)
    r = client.post(f"/sessions/{sid}/tools/request_scope",
                    json={"args": {"permission": {"kind": "write", "value": "docs/**"}, "reason": "changelog"}}).json()
    assert r["verdict"] == "ask" and r["approval_id"]
    a = ApprovalView.model_validate(client.get(f"/approvals/{r['approval_id']}").json())
    assert a.status == "pending" and a.kind == "scope"
    done = client.post(f"/approvals/{a.id}/resolve", json={"approve": True}, headers=ADMIN).json()
    assert done["status"] == "approved"
    v = SessionView.model_validate(client.get(f"/sessions/{sid}").json())
    assert v.contract_version == 2 and "docs/**" in v.contract.write
    assert client.post(f"/approvals/{a.id}/resolve", json={"approve": True}, headers=ADMIN).status_code == 409


def test_git_push_ask_then_resend_with_approval(client: TestClient) -> None:
    sid = active_session(client)
    r = client.post(f"/sessions/{sid}/tools/git", json={"args": {"args": ["push"]}}).json()
    assert r["verdict"] == "ask"
    client.post(f"/approvals/{r['approval_id']}/resolve", json={"approve": True}, headers=ADMIN).raise_for_status()
    again = client.post(f"/sessions/{sid}/tools/git", json={"args": {"args": ["push"]}, "approval_id": r["approval_id"]}).json()
    assert again["verdict"] == "allow" and again["rule_id"] == "approved_ask"
    third = client.post(f"/sessions/{sid}/tools/git", json={"args": {"args": ["push"]}, "approval_id": r["approval_id"]}).json()
    assert third["verdict"] == "ask"


def test_ws_replays_in_seq_order_and_honours_after(client: TestClient) -> None:
    with client.websocket_connect(f"/ws/sessions/{DEMO}") as ws:
        seqs = [ws.receive_json()["seq"] for _ in range(5)]
    assert seqs == [1, 2, 3, 4, 5]
    with client.websocket_connect(f"/ws/sessions/{DEMO}?after=10") as ws:
        first = ws.receive_json()
    assert first["seq"] == 11


def test_ws_streams_new_events_live(client: TestClient) -> None:
    sid = active_session(client)
    with client.websocket_connect(f"/ws/sessions/{sid}") as ws:
        backlog = [ws.receive_json()["type"] for _ in range(3)]
        assert backlog == ["session_started", "contract_proposed", "contract_approved"]
        client.post(f"/sessions/{sid}/tools/read_file", json={"args": {"path": "a"}})
        assert ws.receive_json()["type"] == "action_decided"


def test_fixture_events_file_is_what_the_mock_serves(client: TestClient) -> None:
    lines = [json.loads(x) for x in (ROOT / "fixtures" / "events.jsonl").read_text().splitlines()]
    served = client.get(f"/sessions/{DEMO}/events").json()
    assert [e for e in lines if e["session_id"] == DEMO] == served
