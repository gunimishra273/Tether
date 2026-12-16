from __future__ import annotations

from fastapi.testclient import TestClient

from scripts.mock_gateway import create_mock_app
from tests.gateway.test_session_flow import session_env as session_env
from tether.gateway.app import create_app
from tether.gateway.session import SessionManager


def test_response_models_match_mock(session_env, settings, tmp_path):
    manager, session, *_ = session_env
    headers = {"Host": "127.0.0.1:8787"}
    events_file = tmp_path / "empty-events.jsonl"
    events_file.write_text("")
    mock = TestClient(create_mock_app(events_file, delay=0))
    live = TestClient(create_app(settings, manager=manager))
    assert live.get("/health", headers=headers).json() == mock.get("/health", headers=headers).json()
    live_rows = live.get("/sessions", headers=headers).json()
    mock_rows = mock.get("/sessions", headers=headers).json()
    assert len(live_rows) == 1
    assert mock_rows == []
    mock_session = mock.post("/sessions", headers=headers,
                             json={"task": "demo", "repo_path": str(tmp_path)}).json()
    assert set(live_rows[0]) == set(mock_session)
    assert set(live_rows[0]) == set(session.model_dump(mode="json"))

    # A second manager over the same DB is the restart path used by a fresh app instance.
    restarted = SessionManager(manager.settings, manager.db, manager.audit, manager.contracts,
                               manager.approvals, manager.sandbox_factory, manager.egress,
                               manager.signing_key_path)
    restored = TestClient(create_app(settings, manager=restarted))
    payload = restored.get(f"/sessions/{session.id}", headers=headers).json()
    assert set(payload) == set(session.model_dump(mode="json"))
    assert payload["id"] == session.id


def test_all_sf4_http_routes_are_registered(session_env, settings):
    manager, *_ = session_env
    app = create_app(settings, manager=manager)
    paths = {(method, route.path) for route in app.routes
             for method in getattr(route, "methods", set())}
    expected = {
        ("GET", "/health"), ("POST", "/sessions"), ("GET", "/sessions"),
        ("GET", "/sessions/{session_id}"), ("POST", "/sessions/{session_id}/contract/approve"),
        ("POST", "/sessions/{session_id}/tools/{tool}"), ("GET", "/approvals/{approval_id}"),
        ("POST", "/approvals/{approval_id}/resolve"), ("POST", "/sessions/{session_id}/finish"),
        ("GET", "/sessions/{session_id}/receipt"),
        ("GET", "/sessions/{session_id}/receipt/verify"),
        ("GET", "/sessions/{session_id}/events"),
    }
    assert expected <= paths
    assert any(route.path == "/ws/sessions/{session_id}" for route in app.routes)


def test_serve_prints_admin_token_once(monkeypatch, capsys):
    import sys
    from types import SimpleNamespace

    from tether.gateway import cli

    monkeypatch.setitem(sys.modules, "uvicorn", SimpleNamespace(run=lambda *_a, **_kw: None))
    monkeypatch.setattr("tether.gateway.app.create_app", lambda settings: object())
    args = SimpleNamespace(host="127.0.0.1", port=8787, allow_remote=False)
    assert cli._serve(args) == 0
    output = capsys.readouterr().out
    assert output.count("Admin token:") == 1
    assert "Dashboard: http://localhost:3000" in output


def test_serve_refuses_remote_bind_without_override():
    import argparse

    import pytest

    from tether.gateway.cli import _serve

    with pytest.raises(SystemExit, match="--allow-remote"):
        _serve(argparse.Namespace(host="0.0.0.0", port=8787, allow_remote=False))
