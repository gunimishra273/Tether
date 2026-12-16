from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tests.gateway.test_session_flow import session_env as session_env
from tether.gateway.app import create_app


def test_ws_backlog_then_live_and_resume(session_env, settings):
    manager, session, *_ = session_env
    client = TestClient(create_app(settings, manager=manager))
    with client.websocket_connect(f"/ws/sessions/{session.id}?after=0",
                                 headers={"Host": "127.0.0.1:8787"}) as socket:
        first = socket.receive_json()
        assert first["seq"] == 1
        manager.audit.append(session.id, "session_finished", {"commit_hash": "abc", "base_commit": None})
        rows = [first]
        while rows[-1]["seq"] < 3:
            rows.append(socket.receive_json())
        assert [row["seq"] for row in rows] == list(range(1, len(rows) + 1))

    with client.websocket_connect(f"/ws/sessions/{session.id}?after={rows[-1]['seq']}",
                                 headers={"Host": "localhost:8787"}) as resumed:
        manager.audit.append(session.id, "receipt_signed", {"receipt_hash": "a" * 64,
                                                               "key_id": "test-key"})
        assert resumed.receive_json()["seq"] == rows[-1]["seq"] + 1


def test_ws_unknown_session_close_code(session_env, settings):
    manager, *_ = session_env
    client = TestClient(create_app(settings, manager=manager))
    with client.websocket_connect("/ws/sessions/missing", headers={"Host": "localhost:8787"}) as socket:
        try:
            socket.receive_json()
            raise AssertionError("unknown session websocket must close")
        except WebSocketDisconnect as exc:
            assert exc.code == 4404


def test_ws_has_no_gaps_or_duplicates_under_concurrent_appends(session_env, settings):
    manager, session, *_ = session_env
    client = TestClient(create_app(settings, manager=manager))

    def append_event(index):
        return manager.audit.append(session.id, "session_finished", {
            "commit_hash": f"commit-{index}", "base_commit": None,
        }).seq

    with client.websocket_connect(f"/ws/sessions/{session.id}?after=0",
                                 headers={"Host": "127.0.0.1:8787"}) as socket:
        received = [socket.receive_json()["seq"] for _ in range(2)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            expected = list(pool.map(append_event, range(24)))
        received.extend(socket.receive_json()["seq"] for _ in range(24))
        assert sorted(expected) == list(range(3, 27))
        assert received == list(range(1, 27))
