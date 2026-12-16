"""FastAPI surface for the Tether gateway session manager."""

from __future__ import annotations

import hmac
import logging

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from tether.audit.log import AuditLog
from tether.audit.redact import Redactor, load_or_create_hmac_key
from tether.common import Clock, canonical_json, sha256_hex
from tether.config import Settings
from tether.contract.store import ContractStore
from tether.db import Database
from tether.gateway.approvals import ApprovalService
from tether.gateway.session import ConflictError, SessionManager
from tether.gateway.tools import make_egress
from tether.models import (
    ApprovalView,
    ApproveContractRequest,
    CreateSessionRequest,
    LogEntry,
    Permission,
    ReceiptBundle,
    ResolveRequest,
    SessionView,
    ToolRequest,
    ToolResponse,
    VerifyResult,
)
from tether.sandbox.docker_sandbox import DockerSandbox
from tether.sandbox.local_sandbox import LocalSandbox

logger = logging.getLogger(__name__)


def _default_manager(settings: Settings) -> SessionManager:
    db = Database(settings.db_path)
    clock = Clock()
    audit = AuditLog(db, Redactor(load_or_create_hmac_key(settings.home)), clock)
    contracts = ContractStore(db)
    approvals = ApprovalService(db, audit, contracts, clock, settings)
    if settings.sandbox_backend == "local":
        def sandbox_factory():
            return LocalSandbox(settings)
    else:
        def sandbox_factory():
            return DockerSandbox(settings.sandbox_image)
    return SessionManager(settings, db, audit, contracts, approvals, sandbox_factory,
                          make_egress(settings), settings.home / "signing_key.pem")


def create_app(settings: Settings | None = None, *, manager: SessionManager | None = None) -> FastAPI:
    settings = (settings or Settings.from_env()).with_admin_token()
    manager = manager or _default_manager(settings)
    app = FastAPI(title="Tether gateway", version="0.1.0")
    app.state.settings = settings
    app.state.manager = manager
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "https://tether-umber-rho.vercel.app",
            "https://tether-by8nompbt-guni-mishras-projects.vercel.app",
        ],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def reject_untrusted_host(request: Request, call_next):
        host = request.headers.get("host", "").lower().rstrip(".")
        expected_port = str(settings.gateway_port)
        allowed = {
            "127.0.0.1",
            "localhost",
            "[::1]",
            settings.gateway_host.lower(),
            "tether-api-4rrn.onrender.com",
        }
        valid = host in allowed | {f"{name}:{expected_port}" for name in allowed}
        if not valid:
            from starlette.responses import JSONResponse
            return JSONResponse({"detail": "untrusted Host header"}, status_code=400)
        return await call_next(request)

    def admin(x_tether_admin: str | None) -> None:
        expected = settings.admin_token or ""
        supplied = x_tether_admin or ""
        if not expected or not hmac.compare_digest(supplied, expected):
            raise HTTPException(403, "admin token required")

    def session_or_404(session_id: str) -> SessionView:
        try:
            return manager.get(session_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown session") from exc

    def approval_or_404(approval_id: str) -> ApprovalView:
        try:
            return manager.approvals.get(approval_id)
        except KeyError as exc:
            raise HTTPException(404, "unknown approval") from exc

    @app.exception_handler(KeyError)
    async def missing_resource(_request: Request, exc: KeyError):
        from starlette.responses import JSONResponse
        return JSONResponse({"detail": str(exc)}, status_code=404)

    @app.exception_handler(ConflictError)
    async def conflict(_request: Request, exc: ConflictError):
        from starlette.responses import JSONResponse
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/sessions", response_model=list[SessionView])
    def list_sessions() -> list[SessionView]:
        return manager.list()

    @app.post("/sessions", response_model=SessionView)
    def create_session(req: CreateSessionRequest) -> SessionView:
        try:
            return manager.create(req)
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(409, str(exc)) from exc
        except RuntimeError as exc:
            if "501" in str(exc) or "unavailable" in str(exc):
                raise HTTPException(501, str(exc)) from exc
            raise

    @app.get("/sessions/{session_id}", response_model=SessionView)
    def get_session(session_id: str) -> SessionView:
        return session_or_404(session_id)

    @app.post("/sessions/{session_id}/contract/approve", response_model=SessionView)
    def approve_contract(session_id: str, req: ApproveContractRequest,
                         x_tether_admin: str | None = Header(default=None)) -> SessionView:
        admin(x_tether_admin)
        session_or_404(session_id)
        try:
            return manager.approve_contract(session_id, req)
        except ConflictError as exc:
            raise HTTPException(409, str(exc)) from exc
        except (ValueError, ValidationError) as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/sessions/{session_id}/tools/{tool}", response_model=ToolResponse)
    def call_tool(session_id: str, tool: str, req: ToolRequest) -> ToolResponse:
        session = session_or_404(session_id)
        if session.status != "active":
            raise HTTPException(409, f"session is {session.status}")
        if tool not in {"read_file", "write_file", "run_command", "http_fetch", "git", "request_scope"}:
            raise HTTPException(422, "unknown tool")
        if tool == "request_scope":
            try:
                permission = Permission.model_validate(req.args.get("permission"))
            except ValidationError as exc:
                raise HTTPException(422, "request_scope requires a valid permission") from exc
            req = req.model_copy(update={"args": {"kind": permission.kind, "value": permission.value,
                                                  "reason": str(req.args.get("reason", ""))}})
        try:
            return manager.handle_tool(session_id, tool, req)
        except ConflictError as exc:
            raise HTTPException(409, str(exc)) from exc
        except Exception:
            # Unexpected integration failures must be a logged, ordinary tool block.
            digest = sha256_hex(canonical_json({"session_id": session_id, "tool": tool,
                                                "args": req.args}))
            try:
                manager.audit.append(session_id, "action_decided", {
                    "action_hash": digest, "tool": tool, "args": req.args, "verdict": "block",
                    "rule_id": "internal_error", "stage": "gateway", "reason": "internal gateway error",
                    "trust_state": session.trust_state,
                })
            except Exception:
                logger.exception("could not append fail-closed tool error for session %s", session_id)
            return ToolResponse(verdict="block", reason="internal gateway error", rule_id="internal_error",
                                action_hash=digest, trust_state=session.trust_state)

    @app.get("/approvals/{approval_id}", response_model=ApprovalView)
    def get_approval(approval_id: str) -> ApprovalView:
        return approval_or_404(approval_id)

    @app.post("/approvals/{approval_id}/resolve", response_model=ApprovalView)
    def resolve_approval(approval_id: str, req: ResolveRequest,
                         x_tether_admin: str | None = Header(default=None)) -> ApprovalView:
        admin(x_tether_admin)
        approval_or_404(approval_id)
        try:
            return manager.resolve_approval(approval_id, req.approve)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/sessions/{session_id}/finish", response_model=ReceiptBundle)
    def finish(session_id: str) -> ReceiptBundle:
        session_or_404(session_id)
        try:
            return manager.finish(session_id)
        except ConflictError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/sessions/{session_id}/receipt", response_model=ReceiptBundle)
    def receipt(session_id: str) -> ReceiptBundle:
        session_or_404(session_id)
        try:
            return manager.receipt(session_id)
        except KeyError as exc:
            raise HTTPException(404, "no receipt yet") from exc

    @app.get("/sessions/{session_id}/receipt/verify", response_model=VerifyResult)
    def verify(session_id: str) -> VerifyResult:
        session_or_404(session_id)
        try:
            return manager.verify(session_id)
        except ConflictError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/sessions/{session_id}/events", response_model=list[LogEntry])
    def events(session_id: str, after: int = 0) -> list[LogEntry]:
        session_or_404(session_id)
        if after < 0:
            raise HTTPException(422, "after must be nonnegative")
        return manager.audit.entries(session_id, after)

    from tether.gateway.ws import install_websocket
    install_websocket(app, manager)
    return app
