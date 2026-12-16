from __future__ import annotations

from fastapi.testclient import TestClient

from tests.gateway.test_session_flow import session_env as session_env
from tether.gateway.app import create_app
from tether.models import ApproveContractRequest, SessionView


def _client(session_env, settings):
    manager, *_ = session_env
    return TestClient(create_app(settings, manager=manager)), manager


def test_health_and_unknown_session_statuses(session_env, settings):
    client, _ = _client(session_env, settings)
    headers = {"Host": "127.0.0.1:8787"}
    assert client.get("/health", headers=headers).json() == {"ok": True}
    assert client.get("/sessions/missing", headers=headers).status_code == 404


def test_session_lifecycle_http_contract(session_env, settings):
    client, manager = _client(session_env, settings)
    created = manager.list()[0]
    headers = {"Host": "127.0.0.1:8787", "X-Tether-Admin": "test-admin"}
    response = client.get(f"/sessions/{created.id}", headers=headers)
    assert response.status_code == 200
    assert SessionView.model_validate(response.json()).id == created.id
    assert client.post(f"/sessions/{created.id}/tools/read_file", headers=headers,
                       json={"args": {"path": "src/app.js"}}).status_code == 409
    approved = client.post(f"/sessions/{created.id}/contract/approve", headers=headers,
                           json=ApproveContractRequest().model_dump(mode="json"))
    assert approved.status_code == 200
    assert approved.json()["status"] == "active"
    action = client.post(f"/sessions/{created.id}/tools/read_file", headers=headers,
                         json={"args": {"path": "src/app.js"}})
    assert action.status_code == 200
    assert action.json()["verdict"] == "allow"
    listing = client.get("/sessions", headers=headers)
    assert listing.status_code == 200 and any(row["id"] == created.id for row in listing.json())
    events = client.get(f"/sessions/{created.id}/events?after=0", headers=headers)
    assert events.status_code == 200
    assert events.json()
    finished = client.post(f"/sessions/{created.id}/finish", headers=headers)
    assert finished.status_code == 200
    assert client.get(f"/sessions/{created.id}/receipt", headers=headers).status_code == 200
    assert client.get(f"/sessions/{created.id}/receipt/verify", headers=headers).status_code == 200


def test_create_session_endpoint(session_env, settings):
    client, _ = _client(session_env, settings)
    repo = session_env[-1]
    response = client.post("/sessions", headers={"Host": "127.0.0.1:8787"},
                           json={"task": "api created", "repo_path": str(repo)})
    assert response.status_code == 200
    assert SessionView.model_validate(response.json()).status == "awaiting_approval"


def test_invalid_json_and_after_query(session_env, settings):
    client, manager = _client(session_env, settings)
    sid = manager.list()[0].id
    manager.approve_contract(sid, ApproveContractRequest())
    headers = {"Host": "localhost:8787"}
    assert client.post(f"/sessions/{sid}/tools/read_file", headers=headers,
                       json={"wrong": True}).status_code == 422
    assert client.post(f"/sessions/{sid}/tools/unknown", headers=headers,
                       json={"args": {}}).status_code == 422
    assert client.get(f"/sessions/{sid}/events?after=-1", headers=headers).status_code == 422


def test_scope_approval_uses_dashboard_request_shape(session_env, settings):
    manager, session, *_ = session_env
    manager.approve_contract(session.id, ApproveContractRequest())
    client = TestClient(create_app(settings, manager=manager))
    headers = {"Host": "localhost:8787", "X-Tether-Admin": "test-admin"}
    response = client.post(f"/sessions/{session.id}/tools/request_scope", headers=headers,
                           json={"args": {"permission": {"kind": "write", "value": "docs/new.md"},
                                           "reason": "add the requested document"}})
    assert response.status_code == 200
    assert response.json()["verdict"] == "ask"
    approval_id = response.json()["approval_id"]
    fetched = client.get(f"/approvals/{approval_id}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["permission"] == {"kind": "write", "value": "docs/new.md"}
    resolved = client.post(f"/approvals/{approval_id}/resolve", headers=headers, json={"approve": True})
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "approved"
