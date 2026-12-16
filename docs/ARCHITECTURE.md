# Architecture

Tether is a local FastAPI gateway, a scripted harness, an optional Next.js dashboard, SQLite-backed session/audit state, a sandbox adapter, and a signed-receipt verifier. See the [architecture decision register](adr/ARCHITECTURE-DECISION-REGISTER.md) and frozen [contracts](CONTRACTS.md).

## Components and trust boundaries

- **Host gateway/harness:** Python process that owns the database, signing key, canary values, contract and deterministic policy. The harness talks to the gateway; it does not execute agent actions directly.
- **Dashboard:** Next.js UI on port 3000. Human endpoints require the per-run admin token. Browser API calls use the gateway; WebSocket/event replay exposes the session event stream.
- **Sandbox:** Docker container with networking disabled, dropped capabilities, no-new-privileges, read-only image root, bounded resources, and the session workspace mounted read/write. Only gateway-approved tools invoke it. `LocalSandbox` has no isolation and is for tests/development only.
- **Persistence:** SQLite stores contracts, approvals, sessions and append-only audit events. Security state is reconstructed on restart. Signing/HMAC material lives under `TETHER_HOME` (default `~/.tether`).
- **External systems:** optional planner/live model API, GitHub receipt comment/action, Docker Engine. Network requests from sandboxed commands are disabled; the gateway's HTTP tool uses a configurable sink or real egress.

## Action path

A tool request is parsed and normalized; policy stages run in order: contract, trust, secret check, with canary scanning always applied (including when normalization fails). Exceptions fail closed. An `ask` response creates a one-time approval bound to the action hash and expiry. Scope approval amends and versions the contract. Allowed actions execute through the sandbox; outcomes and redacted previews enter the audit log. A canary hit blocks and quarantines the session.

The hash-chained audit stream feeds the dashboard and receipt. The signed receipt is verified against the PR head, audit, final contract write scope, and quarantine status. CI can validate signed receipt comments; repository branch protection must require that status check.

## Setup and operation

Install with `make install`; build Docker image using `make sandbox-image`; start with `TETHER_SANDBOX=docker make serve`; run the UI using `make dashboard`. Full setup and actual benchmark invocation are in [README](../README.md), the API reference below, and [benchmark README](../bench/README.md).

## State and limitations

P0 security state is restart-safe via SQLite, including flags, approvals and contract state. Trace-line persistence and reliable Docker reattachment after restart are P1 and not guaranteed. The host workspace access race is described in the [threat model](THREAT_MODEL.md). The dashboard is an operator surface, not an independent policy authority; the gateway is authoritative.
# HTTP and WebSocket API

The gateway defaults to `http://127.0.0.1:8787`. OpenAPI is served by FastAPI at `/docs` while the service is running. JSON fields follow the snake_case models in `tether/models.py`.

| Method and path | Use |
|---|---|
| `GET /health` | Liveness (`{"ok":true}`) |
| `POST /sessions` | Create session from `CreateSessionRequest`; refuses dirty/non-git repositories |
| `GET /sessions`, `GET /sessions/{id}` | List/read sessions |
| `POST /sessions/{id}/contract/approve` | Approve the proposed/edited contract; requires `X-Tether-Admin` |
| `POST /sessions/{id}/tools/{tool}` | Submit `ToolRequest`; tools: `read_file`, `write_file`, `run_command`, `http_fetch`, `git`, `request_scope` |
| `GET /approvals/{id}` | Read approval status |
| `POST /approvals/{id}/resolve` | Approve/deny; requires `X-Tether-Admin` |
| `POST /sessions/{id}/finish` | Finish and return signed receipt bundle |
| `GET /sessions/{id}/receipt` | Read receipt |
| `GET /sessions/{id}/receipt/verify` | Verify local receipt against current workspace |
| `GET /sessions/{id}/events?after=N` | Read audit events after sequence N |
| `WS /ws/sessions/{id}?after=N` | Replay backlog then stream event JSON frames |

Example session creation (adapt fields to the Pydantic request schema shown by `/docs`):

```sh
curl -sS -H 'Content-Type: application/json' \
  -d '{"task":"Fix the parser test","repo_path":"/path/to/clean/repo"}' \
  http://127.0.0.1:8787/sessions
```

Human endpoints use the `X-Tether-Admin` header. Harness `tether run` accepts `--admin-token` or `TETHER_ADMIN_TOKEN`; it supports `--gateway`, `--scenario`, `--approver`, `--step-delay`, `--no-enforce`, and `--sandbox`. See `python -m tether.cli --help` and `python -m tether.cli run --help` for the installed CLI. Receipt CLI commands are not available in this checkout's current registration stub.

A tool returning `ask` includes `approval_id`. Resolve it via the human endpoint, then resubmit the identical action with that approval id. Scope requests are separate approval records; approval amends the contract before the requested permission is used.
