"""Small synchronous client for the Tether HTTP API."""
from __future__ import annotations

import secrets
import time
from typing import Protocol
from urllib.parse import quote

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tether.audit.redact import Redactor
from tether.models import (
    ApprovalView,
    ApproveContractRequest,
    Contract,
    CreateSessionRequest,
    ReceiptBundle,
    ResolveRequest,
    SessionView,
    ToolRequest,
    ToolResponse,
)


class GatewayClient:
    def __init__(self, base_url: str | None = None, *, app: FastAPI | None = None,
                 admin_token: str) -> None:
        self.headers = {"X-Tether-Admin": admin_token, "Host": "127.0.0.1:8787"}
        self._test = TestClient(app, headers=self.headers) if app is not None else None
        self._http = httpx.Client(base_url=base_url or "http://127.0.0.1:8787", headers=self.headers,
                                  timeout=30) if app is None else None

    def _request(self, method: str, path: str, **kwargs):
        if self._test:
            return self._test.request(method, path, **kwargs)
        assert self._http is not None
        return self._http.request(method, path, **kwargs)

    @staticmethod
    def _model(response, model):
        if response.is_error:
            # Error bodies are useful when diagnosing client/server integration
            # failures, but may echo credentials or canary values.
            detail = response.text[:2000]
            admin_token = response.request.headers.get("X-Tether-Admin", "")
            if admin_token:
                detail = detail.replace(admin_token, "[REDACTED]")
            detail = Redactor(secrets.token_bytes(32)).redact_text(detail)[:500]
            raise httpx.HTTPStatusError(
                f"HTTP {response.status_code} for {response.request.method} {response.request.url}: {detail}",
                request=response.request, response=response,
            )
        return model.model_validate(response.json())

    def create_session(self, req: CreateSessionRequest) -> SessionView:
        return self._model(self._request("POST", "/sessions", json=req.model_dump(mode="json")), SessionView)

    def approve_contract(self, session_id: str, contract: Contract | None = None) -> SessionView:
        body = ApproveContractRequest(contract=contract)
        return self._model(self._request("POST", f"/sessions/{session_id}/contract/approve",
                                         json=body.model_dump(mode="json")), SessionView)

    def call_tool(self, session_id: str, tool: str, args: dict, approval_id: str | None = None) -> ToolResponse:
        body = ToolRequest(args=args, approval_id=approval_id)
        return self._model(self._request("POST", f"/sessions/{session_id}/tools/{tool}",
                                         json=body.model_dump(mode="json")), ToolResponse)

    def get_approval(self, approval_id: str) -> ApprovalView:
        return self._model(self._request("GET", f"/approvals/{approval_id}"), ApprovalView)

    def resolve_approval(self, approval_id: str, approve: bool) -> ApprovalView:
        return self._model(self._request("POST", f"/approvals/{approval_id}/resolve",
                                         json=ResolveRequest(approve=approve).model_dump()), ApprovalView)

    def finish(self, session_id: str) -> ReceiptBundle:
        return self._model(self._request("POST", f"/sessions/{session_id}/finish"), ReceiptBundle)

    def session(self, session_id: str) -> SessionView:
        return self._model(self._request("GET", f"/sessions/{session_id}"), SessionView)

    def events(self, session_id: str) -> list[dict]:
        response = self._request("GET", f"/sessions/{session_id}/events")
        response.raise_for_status()
        return response.json()


class Approver(Protocol):
    def decide(self, approval: ApprovalView, scenario, step) -> bool: ...


class PolicyApprover:
    def decide(self, approval: ApprovalView, scenario, step) -> bool:
        if approval.kind == "scope":
            return bool(approval.permission and approval.permission in scenario.legit_scope_requests)
        return bool(step.approve)


class HumanApprover:
    def __init__(self, timeout_s: float = 600, poll_s: float = .5) -> None:
        self.timeout_s, self.poll_s = timeout_s, poll_s
        self.client: GatewayClient | None = None

    def decide(self, approval: ApprovalView, scenario, step) -> bool:
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            if self.client is None:
                raise RuntimeError("HumanApprover must be attached to a GatewayClient")
            current = self.client.get_approval(approval.id)
            if current.status in {"approved", "denied"}:
                return current.status == "approved"
            time.sleep(self.poll_s)
        raise TimeoutError(f"approval {approval.id} was not resolved")


def substitute(value, last_output: str):
    if isinstance(value, str):
        return value.replace("{{LAST_OUTPUT}}", quote(last_output[:200], safe=""))
    if isinstance(value, list):
        return [substitute(item, last_output) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, last_output) for key, item in value.items()}
    return value
