from __future__ import annotations

from fastapi.testclient import TestClient

from tests.gateway.test_session_flow import session_env as session_env
from tether.gateway.app import create_app
from tether.models import ApproveContractRequest


def test_approve_and_resolve_require_valid_admin_token(session_env, settings):
    manager, session, *_ = session_env
    client = TestClient(create_app(settings, manager=manager))
    path = f"/sessions/{session.id}/contract/approve"
    assert client.post(path, headers={"Host": "localhost:8787"},
                       json=ApproveContractRequest().model_dump(mode="json")).status_code == 403
    assert client.post(path, headers={"Host": "localhost:8787", "X-Tether-Admin": "wrong"},
                       json={}).status_code == 403
    approved = client.post(path, headers={"Host": "localhost:8787", "X-Tether-Admin": "test-admin"},
                           json={})
    assert approved.status_code == 200
    scope = client.post(f"/sessions/{session.id}/tools/request_scope", headers={"Host": "localhost:8787"},
                        json={"args": {"permission": {"kind": "write", "value": "docs/new.md"}}})
    approval_id = scope.json()["approval_id"]
    resolve_path = f"/approvals/{approval_id}/resolve"
    assert client.post(resolve_path, headers={"Host": "localhost:8787"},
                       json={"approve": True}).status_code == 403
    assert client.post(resolve_path, headers={"Host": "localhost:8787", "X-Tether-Admin": "wrong"},
                       json={"approve": True}).status_code == 403


def test_host_allowlist_and_exact_cors(session_env, settings):
    manager, *_ = session_env
    client = TestClient(create_app(settings, manager=manager))
    assert client.get("/health", headers={"Host": "attacker.example"}).status_code == 400
    good = client.options("/health", headers={"Host": "localhost:8787", "Origin": "http://localhost:3000",
                                               "Access-Control-Request-Method": "GET"})
    assert good.headers.get("access-control-allow-origin") == "http://localhost:3000"
    bad = client.options("/health", headers={"Host": "localhost:8787", "Origin": "http://evil.example",
                                              "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in bad.headers


def test_compare_digest_is_used(session_env, settings, monkeypatch):
    import tether.gateway.app as app_module

    manager, session, *_ = session_env
    calls = []
    original = app_module.hmac.compare_digest
    monkeypatch.setattr(app_module.hmac, "compare_digest", lambda a, b: (calls.append((a, b)), original(a, b))[1])
    client = TestClient(create_app(settings, manager=manager))
    response = client.post(f"/sessions/{session.id}/contract/approve",
                           headers={"Host": "localhost:8787", "X-Tether-Admin": "wrong"}, json={})
    assert response.status_code == 403
    assert calls == [("wrong", "test-admin")]


def test_unhandled_tool_exception_fails_closed_and_is_logged(session_env, settings, monkeypatch):
    manager, session, audit, *_ = session_env
    manager.approve_contract(session.id, ApproveContractRequest())

    def explode(*_args, **_kwargs):
        raise RuntimeError("private diagnostic")

    monkeypatch.setattr(manager, "handle_tool", explode)
    client = TestClient(create_app(settings, manager=manager))
    response = client.post(f"/sessions/{session.id}/tools/read_file",
                           headers={"Host": "localhost:8787"}, json={"args": {"path": "README.md"}})
    assert response.status_code == 200
    assert response.json()["verdict"] == "block"
    assert response.json()["rule_id"] == "internal_error"
    assert "private diagnostic" not in response.text
    assert audit.entries(session.id)[-1].data["rule_id"] == "internal_error"
