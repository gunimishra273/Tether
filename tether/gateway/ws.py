"""Race-safe audit-log replay and live WebSocket delivery."""

from __future__ import annotations

import asyncio

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from tether.gateway.session import SessionManager
from tether.models import LogEntry


def install_websocket(app: FastAPI, manager: SessionManager) -> None:
    @app.websocket("/ws/sessions/{session_id}")
    async def session_events(websocket: WebSocket, session_id: str, after: int = 0) -> None:
        host = websocket.headers.get("host", "").lower().rstrip(".")
        allowed_hosts = {"127.0.0.1", "localhost", "[::1]", manager.settings.gateway_host.lower()}
        port = str(manager.settings.gateway_port)
        if host not in allowed_hosts | {f"{name}:{port}" for name in allowed_hosts}:
            await websocket.close(code=4403)
            return
        if after < 0:
            await websocket.close(code=4400)
            return
        try:
            manager.get(session_id)
        except KeyError:
            await websocket.accept()
            await websocket.close(code=4404)
            return

        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[LogEntry] = asyncio.Queue()
        pending: dict[int, LogEntry] = {}

        def receive(entry: LogEntry) -> None:
            if entry.session_id == session_id and entry.seq > after:
                try:
                    loop.call_soon_threadsafe(queue.put_nowait, entry)
                except RuntimeError:
                    # The client disconnected while this append was notifying subscribers.
                    return

        unsubscribe = manager.audit.subscribe(receive)
        last_seq = after
        try:
            # Subscribe before reading backlog; duplicates at the boundary are removed by seq.
            for entry in manager.audit.entries(session_id, after):
                pending[entry.seq] = entry
            while True:
                while not queue.empty():
                    entry = queue.get_nowait()
                    if entry.seq > last_seq:
                        pending[entry.seq] = entry
                if pending:
                    for seq in sorted(pending):
                        if seq > last_seq:
                            await websocket.send_json(pending[seq].model_dump(mode="json"))
                            last_seq = seq
                    pending.clear()
                    continue
                entry = await queue.get()
                if entry.seq > last_seq:
                    pending[entry.seq] = entry
        except (WebSocketDisconnect, RuntimeError):
            return
        finally:
            unsubscribe()
