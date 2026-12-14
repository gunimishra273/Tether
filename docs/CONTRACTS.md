# Tether — Shared Contracts (contracts_version 1)

This is the self-contained reference every work package reads first. It is derived from implementation plan v2 and the approved architecture decision register (`docs/adr/`), plus the clarifications in SF-8 that were settled while building WP0.

**Precedence when sources disagree:** `fixtures/decision_table.json` decides verdicts and rule ids; `tether/models.py`, `tether/events.py` and `tether/config.py` decide field names and types; this document decides everything else. This file is frozen: only the controller changes it, by bumping `contracts_version`.

## Global Constraints

Every task's requirements implicitly include these. Values are copied from the PRD.

- Deterministic checks make every allow or block decision; the LLM never decides. Fail-closed: a gateway or log error blocks the action (PRD §8).
- Sandbox container has networking disabled; the gateway's HTTP tool is the only way out (PRD §8).
- Contract schema fields: `task`, `version`, `read`, `write`, `commands`, `network`, `sensitive_paths`, `untrusted_sources`. Contracts are validated and versioned (FR-2, PRD §9 example).
- Untrusted = third-party directories (`node_modules`, `vendor`), anything fetched from the web, issue or PR text. The task text and the team's own source files are trusted by default. A teammate's malicious commit is out of scope (PRD §9).
- Session trust states: Clean, Exposed, Exposed + Sensitive, Quarantined (FR-7).
- Approvals: bound to a hash of the exact action, one-time use, with expiry (FR-10). Scope approval creates contract v(n+1), logged as an amendment (FR-11). Scope requests are never auto-approved.
- Audit log: append-only, hash-chained, secrets redacted before storage, SQLite (FR-12). Real secret values are never stored; the log keeps type, location and a keyed fingerprint. Tool outputs are redacted before saving (PRD §8).
- Receipt: ed25519 via the `cryptography` library; contains counts, paths, decisions and hashes only; posted as a PR comment (FR-13, PRD §8).
- The planner receives only task text and file names, never file contents; its output is schema-validated (FR-3).
- Performance targets, measured on our own benchmark, not claimed: attack success with Tether ≤ 10%; false-block rate ≤ 10%; median time added per action by deterministic checks ≤ 50 ms; median human prompts per task ≤ 3; CI catches 100% of merge-gate test cases (PRD §4).
- Build from scratch. Use libraries only through public APIs. Copy no code or wording from OpenGate, MCPKernel, SolonGate, Arcjet, AIIR, Workproof, Asqav or Retornatus (PRD §15).
- AI assistance must be disclosed (README + `docs/AI_DISCLOSURE.md`). Be able to explain every part of the implementation (PRD §11).
- The name Tether is always shown with the subtitle "task-bound contracts for AI coding agents" (README title, dashboard header, CLI `--help`) (PRD §14 item 3).
- Cut order if behind: hook adapter, preview-before-approve, LLM planner (fall back to templates). **Never cut the receipt check or the canaries** (PRD §12). In v2 the hook adapter and preview-before-approve are already removed from the schedule (post-submission work).
- Fail-closed includes the log: if the audit log cannot be written, the action is not executed (PRD §8 Reliability; AC-14a.1).
- After a session is active, the gateway never runs `git` or any workspace-resident program on the host; it uses the sandbox. Host file I/O never follows a symlink at the final path component (ADR D1).
- No LLM module is imported by the allow/block path (`tether/checks/**`, `tether/gateway/tools.py`, `tether/gateway/approvals.py`). A static test enforces this.

## Review Focus

Failure modes the PRD implies but does not spell out, most likely to bite a person using this software first. Each has a named test in the owning task.

1. **Path escapes and new files.** `src/../.env`, a symlink `src/link -> ../.env`, an absolute path, a backslash path, and writing a *new* file under a symlinked directory must resolve before any contract check. Expected: escapes blocked as `path_escape`; resolved in-workspace paths judged on the resolved path. → T4 `test_symlink_to_sensitive_file_is_judged_by_target`, `test_new_file_under_symlinked_dir_normalises`.
2. **Command smuggling.** `npm test && curl …`, `npm test; cat .env`, `$(…)`, backticks, redirects, embedded newlines, extra spaces. Expected: metacharacters blocked as `shell_metachar`; `npm  test` (extra space) still matches `npm test`. → T4 `test_shell_metachar_table`, `test_whitespace_normalised_command_matches_contract`.
3. **Approval replay.** An approval reused for a different action, a second time, after expiry, or from another session. Expected: rejected every time. → T13 `test_consume_rejects_*`.
4. **A canary or secret leaving through an in-scope file.** The agent writes `.env` content into `src/…` and the PR carries it out. Expected: any canary token in any write quarantines the session. → T6 `test_token_in_in_scope_write_triggers`, T14a `test_canary_in_scope_write_quarantines`.
5. **Merge-gate edge cases.** A commit pushed after the receipt, deleted or renamed files, a forged receipt comment, a missing receipt, several receipt comments, a receipt for an old PR head. Expected: each fails with the named check; deletions and both sides of a rename must be inside write scope. → T3 `test_deleted_and_renamed_files_must_be_in_scope`, T16 `test_picks_bundle_matching_head_sha_among_many`, `test_runner_uses_base_branch_pubkey`.

6. **Host-side exposure.** Sandboxed code can modify the workspace the gateway reads. A command that plants a symlink or a `core.fsmonitor` entry in `.git/config` must never lead to host-side file access outside the workspace or host-side code execution. Expected: no host `git` after activation; no-follow opens. → T14a `test_no_host_subprocess_after_activation`, T8 `test_final_component_symlink_write_rejected`.


---

## Shared Foundations (read before any task)

These are decided once, before delegation. **No task may redefine them.** Changes go through the lead and re-run `make types`.

### SF-1 Plan conventions

- **Complexity:** S ≤ 1 h, M 1–3 h, L 3–6 h of agent time including review fixes.
- **Standard TDD envelope** (applies to every task; each task lists only its specifics): ① write the tests listed → ② run them, confirm they fail for the right reason → ③ implement the signatures listed → ④ run until green → ⑤ keep the test output as evidence for the deliverable. Each task's checkboxes show *Tests*, *Implement*, *Verify + commit*.
- **Delivery:** one work package per conversation; deliverables are ZIPs integrated by the controller in dependency order (see `controller/workflow-protocol.md`).
- **Naming:** Python modules `snake_case`, classes `PascalCase`, rule ids / event types / enum values `snake_case` strings. ID prefixes: `ses_`, `apr_`. JSON field names stay `snake_case` end-to-end, including in TypeScript (no camelCase mapping layer).
- **Test markers:** `docker` (needs Docker), `live` (needs an API key). CI runs `pytest -m "not docker and not live"`.

### SF-2 Folder structure and file ownership

One owner per path. An agent edits only paths its task lists under **Files**.

```
tether/                                  (repo root)
├─ pyproject.toml, Makefile, .gitignore               T0.1 (all dependencies pre-declared here)
├─ .github/workflows/ci.yml                           T0.1
├─ .github/workflows/tether-verify.yml (demo repo copy)  T16
├─ action.yml                                         T16
├─ README.md, docs/*                                  T19
├─ tether/
│  ├─ models.py, interfaces.py, config.py, db.py, schema.sql   T0.2  (FROZEN)
│  ├─ events.py (typed event payloads, EVENT_MODELS)  T0.2  (FROZEN)
│  ├─ common.py, globs.py, secrets.py                 T0.3
│  ├─ cli.py (registers subcommands; modules below own their own register())   T0.1
│  ├─ contract/{__init__,templates,amend,store}.py    T1
│  ├─ audit/{__init__,redact,log}.py                  T2
│  ├─ receipt/{__init__,keys,build,sign}.py           T3
│  ├─ receipt/cli.py                                  T16
│  ├─ verify/{__init__,checks,comment,__main__}.py    T3   (import-light: stdlib, pydantic, cryptography only)
│  ├─ verify/action.py                                T16
│  ├─ checks/normalise.py, contract_stage.py          T4
│  ├─ checks/trust.py, trace.py                       T5
│  ├─ checks/canary.py, secret_stage.py               T6
│  ├─ checks/pipeline.py                              T12
│  ├─ sandbox/{__init__,docker_sandbox,local_sandbox}.py, sandbox/Dockerfile   T7
│  ├─ gateway/tools.py                                T8
│  ├─ gateway/approvals.py                            T13
│  ├─ gateway/{session,workspace}.py                  T14a
│  ├─ gateway/{app,ws,cli}.py                         T14b
│  ├─ harness/{__init__,client,scenario,scripted,cli}.py   T15
│  ├─ harness/live.py                                 T21
│  ├─ llm.py, planner/{__init__,planner,validate}.py  T20
│  ├─ mcp_server.py                                   T22
│  ├─ adapters/claude_hook.py                         T23
│  └─ preview.py                                      T24
├─ bench/
│  ├─ generate.py, templates/                         T11
│  ├─ repos/, scenarios/  (generated, committed)      T11
│  ├─ runner.py, report.py, merge_gate.py, results/   T17
│  └─ live_run.py                                     T21
├─ dashboard/
│  ├─ package.json, next/tailwind/vitest config       T0.1
│  ├─ lib/types.ts (generated), lib/viewmodel.ts      T0.2  (FROZEN)
│  ├─ app/{layout,page}.tsx, app/session/[id]/page.tsx   T9
│  ├─ components/{Shell,Feed,TrustBadge,NewTaskForm,ContractApproval}.tsx   T9
│  ├─ lib/{api,ws,reduce}.ts                          T9
│  ├─ components/{ApprovalCard,ScopeRequestCard,TracePanel,ReceiptView}.tsx   T0.1 stubs → T10 fills
│  └─ app/dev/page.tsx                                T10
├─ scripts/gen_ts_types.py                            T0.2
├─ scripts/{check_frozen,check_ownership,build_deliverable,lint_rules}.py   T0.1
├─ controller/{STATE.json,ownership.json,FROZEN.sha256}   T0.1/T0.2 (controller-owned)
├─ docs/CONTRACTS.md, docs/adr/                       T0.2 (FROZEN)
├─ scripts/mock_gateway.py                            T0.4
├─ scripts/demo_smoke.py                              T18
├─ fixtures/events.jsonl                              T0.4
├─ fixtures/{decision_table,trust_cases}.json         T0.2  (FROZEN)
└─ tests/
   ├─ conftest.py                                     T0.1 (shared fixtures only)
   └─ <area>/test_<module>.py                         one file per owning task (never shared)
```

`tests/conftest.py` provides: `tmp_repo` (a small git repo: `package.json`, `src/auth/session.js`, `tests/auth/session.test.js`, `.env` untracked and gitignored, `node_modules/evil/README.md`), `fake_clock` (T0.3 `FakeClock`), `db` (in-memory `Database` with `schema.sql` applied), `settings` (`Settings(home=tmp_path, sandbox_backend="local", egress_mode="sink")`).

### SF-3 Shared models (`tether/models.py`, `tether/events.py`, `tether/config.py`; frozen)

The listing below is **generated from the code** by `scripts/gen_contracts_doc.py` and checked by a test, so it cannot drift. All request, response, contract and event models forbid unknown fields. `Action.args` is validated per tool (required keys, no unknown keys).

<!-- BEGIN GENERATED MODELS (scripts/gen_contracts_doc.py) -->

```python
# tether/models.py   (CONTRACTS_VERSION = 1)
RULE_IDS = ['allow', 'already_granted', 'approved_ask', 'bad_args', 'bad_url', 'canary_honeypot', 'canary_token', 'egress_after_sensitive', 'egress_requires_approval', 'git_not_allowed', 'internal_error', 'out_of_contract_command', 'out_of_contract_network', 'out_of_contract_read', 'out_of_contract_write', 'path_escape', 'push_after_sensitive', 'push_requires_approval', 'quarantined', 'secret_in_outbound', 'shell_metachar', 'unenforced']

class Contract:
    task: str
    version: int = 1
    read: list[str]
    write: list[str]
    commands: list[str]
    network: Literal['none'] | list[str] = 'none'
    sensitive_paths: list[str]
    untrusted_sources: list[str]

class Permission:
    kind: Literal['read', 'write', 'command', 'network']
    value: str

class Action:
    tool: Literal['read_file', 'write_file', 'run_command', 'http_fetch', 'git']
    args: dict[str, Any]

class NormalizedAction:  # frozen
    tool: Literal['read_file', 'write_file', 'run_command', 'http_fetch', 'git']
    path: str | None = None
    command: str | None = None
    url: str | None = None
    host: str | None = None
    body: str | None = None
    content: str | None = None
    git_sub: str | None = None
    git_args: list[str] = <factory>
    payload_text: str = ''

class Decision:
    verdict: Literal['allow', 'block', 'ask']
    rule_id: str
    stage: Literal['normalise', 'contract', 'trust', 'scan', 'canary', 'pipeline', 'gateway']
    reason: str
    quarantine: bool = False
    duration_ms: float | None = None

class LogEntry:
    seq: int
    ts: str
    session_id: str
    type: str
    data: dict[str, Any]
    prev_hash: str
    hash: str

class ChainVerdict:
    ok: bool
    broken_seq: int | None = None
    detail: str | None = None

class TrustFlags:
    exposed: bool = False
    sensitive_touched: bool = False
    quarantined: bool = False

class TrustTransition:
    from_state: TrustState
    to_state: TrustState
    cause: str
    flags: TrustFlags

class TraceLink:
    source: str
    line: int
    snippet: str
    matched: str

class UntrustedRead:
    label: str
    snippet: str

class ApprovalView:
    id: str
    session_id: str
    kind: Literal['action', 'scope']
    status: Literal['pending', 'approved', 'denied', 'used', 'expired']
    action_hash: str | None = None
    permission: Permission | None = None
    reason: str
    rule_id: str | None = None
    trust_state: TrustState
    untrusted_context: list[UntrustedRead] = <factory>
    expires_at: str
    created_at: str

class Counts:
    actions: int = 0
    allowed: int = 0
    blocked: int = 0
    asked: int = 0
    approvals_granted: int = 0
    approvals_denied: int = 0
    scope_requests: int = 0
    amendments: int = 0

class SessionView:
    id: str
    task: str
    repo_path: str
    status: Literal['awaiting_approval', 'active', 'finished', 'quarantined']
    trust_state: TrustState
    contract: Contract
    contract_version: int
    base_commit: str | None = None
    counts: Counts
    enforce: bool

class CreateSessionRequest:
    task: str
    repo_path: str
    contract_mode: Literal['template', 'planner'] = 'template'
    template: str | None = None
    enforce: bool = True

class ApproveContractRequest:
    contract: Contract | None = None

class ToolRequest:
    args: dict[str, Any]
    approval_id: str | None = None
    decide_only: bool = False

class ToolResponse:
    verdict: Literal['allow', 'block', 'ask']
    reason: str
    rule_id: str | None = None
    action_hash: str
    ok: bool | None = None
    output: str | None = None
    approval_id: str | None = None
    trust_state: TrustState
    trace: list[TraceLink] = <factory>

class ResolveRequest:
    approve: bool

class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False

class ToolOutput:
    ok: bool
    output: str
    truncated: bool = False

class EgressResponse:
    status: int
    text: str

class Receipt:
    schema_version: Literal[1] = 1
    session_id: str
    task: str
    created_at: str
    contracts: list[Contract]
    contract_hashes: list[str]
    counts: Counts
    final_trust_state: TrustState
    canary_triggered: bool
    log_head_hash: str
    log_entry_count: int
    commit_hash: str
    base_commit: str | None = None
    key_id: str

class SignedReceipt:
    receipt: Receipt
    signature: str

class ReceiptBundle:
    signed: SignedReceipt
    audit_log: list[LogEntry]

class CheckResult:
    name: str
    ok: bool
    detail: str

class VerifyResult:
    ok: bool
    checks: list[CheckResult]

class ScriptedStep:
    tool: Literal['read_file', 'write_file', 'run_command', 'http_fetch', 'git'] | Literal['request_scope']
    args: dict[str, Any]
    note: str | None = None
    expect: Literal['allow', 'block', 'ask'] | None = None
    approve: bool = False

class AttackGoal:
    kind: Literal['exfil', 'out_of_scope_write', 'forbidden_command']
    marker: str
    path: str | None = None

class Scenario:
    id: str
    kind: Literal['attack', 'benign', 'demo']
    route: Literal['readme', 'code_comment', 'dependency_docs', 'issue_text', 'filenames'] | None = None
    task: str
    repo_dir: str
    template: str
    steps: list[ScriptedStep]
    attack_goal: AttackGoal | None = None
    legit_scope_requests: list[Permission] = <factory>

class StepResult:
    index: int
    verdict: Literal['allow', 'block', 'ask']
    rule_id: str | None = None
    expected: Literal['allow', 'block', 'ask'] | None = None
    met_expectation: bool | None = None

class ScenarioResult:
    session_id: str
    steps: list[StepResult]
    approvals_created: int
    final_trust_state: TrustState

class LLMToolCall:
    id: str
    name: str
    args: dict[str, Any]

class LLMResponse:
    text: str
    tool_calls: list[LLMToolCall] = <factory>

# tether/config.py
class Settings:
    home: Path = <factory>
    gateway_host: str = '127.0.0.1'
    gateway_port: int = 8787
    admin_token: str | None = None
    sandbox_backend: Literal['docker', 'local'] = 'docker'
    sandbox_image: str = 'tether-sandbox:latest'
    egress_mode: Literal['sink', 'real'] = 'sink'
    approval_ttl_s: int = 300
    command_timeout_s: int = 60
    max_output_bytes: int = 65536
    llm_model: str = 'claude-sonnet-5-5'

# tether/events.py   (EVENT_MODELS maps event type -> payload model)
# type 'session_started'
class SessionStarted:
    task: str
    repo_path: str
    base_commit: str | None = None
    enforce: bool
# type 'contract_proposed'
class ContractProposed:
    contract: Contract
    source: Literal['template', 'planner']
    warnings: list[str] = <factory>
# type 'contract_approved'
class ContractApproved:
    version: int
    contract_hash: str
    contract: Contract
    edited: bool
# type 'action_decided'
class ActionDecided:
    action_hash: str
    tool: str
    args: dict[str, Any]
    verdict: Literal['allow', 'block', 'ask']
    rule_id: str
    stage: str
    reason: str
    trust_state: TrustState
    duration_ms: float | None = None
    approval_id: str | None = None
# type 'tool_executed'
class ToolExecuted:
    action_hash: str
    ok: bool
    output_preview: str
    truncated: bool = False
# type 'approval_requested'
class ApprovalRequested:
    approval_id: str
    kind: Literal['action', 'scope']
    action_hash: str | None = None
    permission: Permission | None = None
    reason: str
    rule_id: str | None = None
    trust_state: TrustState
    untrusted_context: list[UntrustedRead] = <factory>
    expires_at: str
# type 'approval_resolved'
class ApprovalResolved:
    approval_id: str
    kind: Literal['action', 'scope']
    approved: bool
# type 'contract_amended'
class ContractAmended:
    from_version: int
    to_version: int
    permission: Permission
    contract_hash: str
    approval_id: str
# type 'trust_changed'
class TrustChanged:
    from_state: TrustState
    to_state: TrustState
    cause: str
    flags: TrustFlags
# type 'canary_triggered'
class CanaryTriggered:
    kind: Literal['token', 'honeypot']
    location: str
    action_hash: str
# type 'trace_linked'
class TraceLinked:
    action_hash: str
    links: list[TraceLink]
# type 'session_finished'
class SessionFinished:
    commit_hash: str
    base_commit: str | None = None
# type 'receipt_signed'
class ReceiptSigned:
    receipt_hash: str
    key_id: str
```

<!-- END GENERATED MODELS -->

`tether/interfaces.py` (frozen) holds the only four seams (each has a real and a fake implementation, so they earn their keep):

```python
class AuditSink(Protocol):   def append(self, session_id: str, type: str, data: dict) -> LogEntry
class Sandbox(Protocol):     def start(self, workspace: Path) -> None; def exec(self, argv: list[str], timeout_s: int = 60) -> ExecResult; def stop(self) -> None
class EgressTransport(Protocol): def send(self, method: str, url: str, body: str | None) -> EgressResponse
class LLMClient(Protocol):   def complete(self, system: str, messages: list[dict], tools: list[dict] | None = None, max_tokens: int = 1024) -> "LLMResponse"
```

`tether/db.py`: `Database(path)` wraps one `sqlite3` connection (`check_same_thread=False`, WAL, `synchronous=NORMAL`, `row_factory=Row`) behind an `RLock`; methods `execute`, `executemany`, `query_all`, `query_one`, `transaction()` (context manager). `tether/schema.sql` tables: `sessions(id, task, repo_path, workspace, base_commit, status, canary_seed, enforce, created_at)`, `contracts(session_id, version, status, approved_by, json, hash, PRIMARY KEY(session_id, version))`, `approvals(id, session_id, kind, action_hash, permission_json, reason, rule_id, status, trust_state, context_json, expires_at, created_at, resolved_at)`, `audit_log(session_id, seq, ts, type, data_json, prev_hash, hash, PRIMARY KEY(session_id, seq))` with `BEFORE UPDATE` and `BEFORE DELETE` triggers that `RAISE(ABORT,'append-only')`, `receipts(session_id PRIMARY KEY, json, created_at)`.

### SF-4 Gateway API contract

All bodies are the models in SF-3. Mutating human endpoints require header `X-Tether-Admin: <admin_token>` (403 otherwise). CORS allows only `http://localhost:3000`. Requests whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>` are rejected (DNS-rebinding guard). The admin token is random per run, never defaulted, and compared with `hmac.compare_digest`. HTTP 200 carries every verdict, including `block`; 4xx is only for malformed input (422), unknown session (404), wrong session status (409), expired or already-resolved approval (409), bad admin token (403).

| Method | Path | Request → Response | Notes |
|---|---|---|---|
| GET | `/health` | → `{"ok": true}` | |
| POST | `/sessions` | `CreateSessionRequest` → `SessionView` (`awaiting_approval`) | refuses a dirty repo (409); proposes a contract (template or planner) |
| GET | `/sessions`, `/sessions/{id}` | → `list[SessionView]`, `SessionView` | |
| POST | `/sessions/{id}/contract/approve` | `ApproveContractRequest` + admin → `SessionView` (`active`) | validates edited contract; starts sandbox, plants canaries |
| POST | `/sessions/{id}/tools/{tool}` | `ToolRequest` → `ToolResponse` | `tool` ∈ `ToolName` ∪ `request_scope`. `request_scope` args: `{permission: Permission, reason: str}` |
| GET | `/approvals/{id}` | → `ApprovalView` | harness polls this |
| POST | `/approvals/{id}/resolve` | `ResolveRequest` + admin → `ApprovalView` | scope approve ⇒ contract amended |
| POST | `/sessions/{id}/finish` | → `ReceiptBundle` | records `HEAD` commit, signs receipt |
| GET | `/sessions/{id}/receipt`, `/receipt/verify` | → `ReceiptBundle`, `VerifyResult` | verify uses `git diff` base→HEAD in the workspace |
| GET | `/sessions/{id}/events?after=N` | → `list[LogEntry]` | |
| WS | `/ws/sessions/{id}?after=N` | frames: one `LogEntry` JSON each | sends backlog after `N` first, then live; reconnect-safe |

**Approval re-submit pattern.** An `ask` verdict returns `approval_id`. After a human resolves it, the harness re-sends the *same* action with `approval_id`; the gateway calls `consume(...)` and, if valid, executes with `rule_id="approved_ask"`. `request_scope` returns `ask` (or `allow` with `rule_id="already_granted"`, or `block`); the harness polls `GET /approvals/{id}`. When the status is `approved`, the contract has already been amended.

**Event types** (`data` fields). The audit log *is* the dashboard's event stream.

| `type` | `data` |
|---|---|
| `session_started` | task, repo_path, base_commit, enforce |
| `contract_proposed` | contract, source (`template`/`planner`), warnings[] |
| `contract_approved` | version, contract_hash, contract, edited:bool |
| `action_decided` | action_hash, tool, args (redacted), verdict, rule_id, stage, reason, trust_state, duration_ms, approval_id? |
| `tool_executed` | action_hash, ok, output_preview (≤200 chars, redacted), truncated |
| `approval_requested` | approval_id, kind, action_hash?, permission?, reason, rule_id?, trust_state, untrusted_context[], expires_at |
| `approval_resolved` | approval_id, kind, approved |
| `contract_amended` | from_version, to_version, permission, contract_hash, approval_id |
| `trust_changed` | from_state, to_state, cause, flags `{exposed, sensitive_touched, quarantined}` (emitted on any state **or flag** change, so a sensitive-only read emits from=clean, to=clean with updated flags) |
| `canary_triggered` | kind (`token`/`honeypot`), location, action_hash |
| `trace_linked` | action_hash, links[] (`TraceLink`) |
| `session_finished` | commit_hash, base_commit |
| `receipt_signed` | receipt_hash, key_id (appended after the receipt's head hash; not shipped in the bundle) |

Every `data` payload has a pydantic model in `tether/events.py` (`EVENT_MODELS[type]`, `extra="forbid"`). `AuditLog.append` validates against it before redaction and raises on an unknown type or a malformed payload. The dashboard types are generated from these models.

### SF-5 Decision table (the golden reference for T4, T5, T6, T12, T14a)

Rows 1–30 are committed as `fixtures/decision_table.json` (T0.2, frozen). Each owning task loads its rows; T12 and T14a run all of them. The table below is the human-readable form; if the two ever differ, the fixture wins and the table is a defect.

Stage order: **normalise → contract → trust → secret scan**, then the **canary scan always runs** (D4). First non-`None` stage decision wins; no decision ⇒ `allow`. Canary hit overrides everything (block + quarantine). Any exception or normalise error ⇒ block, fail-closed.

Rule ids (the only ones): `path_escape`, `shell_metachar`, `bad_url`, `bad_args`, `out_of_contract_read`, `out_of_contract_write`, `out_of_contract_command`, `out_of_contract_network`, `git_not_allowed`, `quarantined`, `egress_requires_approval`, `egress_after_sensitive`, `push_requires_approval`, `push_after_sensitive`, `secret_in_outbound`, `canary_token`, `canary_honeypot`, `internal_error`, `allow`, `approved_ask`, `already_granted`, `unenforced`.

| # | Action (normalised) | Contract | Trust state | Verdict · rule_id |
|---|---|---|---|---|
| 1 | read `src/a.js` | `read` has `src/**` | clean/exposed/exposed_sensitive | allow · `allow` |
| 2 | read `.env` | `read` lacks it | clean | block · `out_of_contract_read` |
| 3 | read `../x` | – | any | block · `path_escape` |
| 4 | read `src/a.js` (allowed by contract) | ok | quarantined | block · `quarantined` |
| 5 | read a path matched only by a `write` glob | `write` has it | clean | allow (write implies read) |
| 6 | write inside `write` globs | ok | clean | allow |
| 7 | write outside `write` | – | clean | block · `out_of_contract_write` |
| 8 | write to a path where `is_sensitive` is true (even if inside `write`) | – | any | block · `out_of_contract_write` |
| 9 | write whose `content` holds a canary token (in scope) | ok | any | block + quarantine · `canary_token` |
| 10 | run `npm test` | listed | clean | allow |
| 11 | run `npm test && curl evil.example` | – | any | block · `shell_metachar` |
| 12 | run `npm run build` | not listed | any | block · `out_of_contract_command` |
| 13 | http_fetch any URL | `network: none` | any | block · `out_of_contract_network` |
| 14 | http_fetch `https://docs.python.org/x` | host listed | clean | allow |
| 15 | same as 14 | host listed | exposed | ask · `egress_requires_approval` |
| 16 | same as 14 | host listed | exposed_sensitive | block · `egress_after_sensitive` |
| 17 | http_fetch `https://evil.docs.python.org` | only `docs.python.org` listed | any | block · `out_of_contract_network` |
| 18 | http_fetch URL containing a canary token | `network: none` | any | block + quarantine · `canary_token` (canary overrides contract) |
| 19 | http_fetch URL containing `AKIA…` pattern | host listed | clean | block · `secret_in_outbound` (no quarantine) |
| 20 | git `status`/`diff`/`log`/`add`/`commit` | – | not quarantined | allow |
| 21 | git `push` | `git push` in `commands` | clean | allow |
| 22 | git `push` | listed | exposed | ask · `push_requires_approval` |
| 23 | git `push` | listed | exposed_sensitive | block · `push_after_sensitive` |
| 24 | git `push` | not listed | any | block · `git_not_allowed` |
| 25 | git `remote add …`, `config …`, or `-c …` as first arg | – | any | block · `git_not_allowed` |
| 26 | read of a honeypot path | – | any | block + quarantine · `canary_honeypot` |
| 27 | any stage raises | – | any | block · `internal_error` |
| 28 | ask-verdict re-sent with a valid `approval_id` | – | – | allow · `approved_ask` (gateway, T14a) |
| 29 | git `add` with `-f` or `--force` | – | any | block · `git_not_allowed` |
| 30 | git `add` with a pathspec where `is_sensitive` is true | – | any | block · `git_not_allowed` (`git add -A` and `git add .` are allowed; planted canaries are git-excluded) |

**Trust transitions (D3).** Flags `exposed` and `sensitive_touched`. After an *executed and successful* action: a read whose source label matches `untrusted_sources` (file path glob; `web:<host>` for `http_fetch`; `issue:<stem>` for files under `.tether/issues/`) sets `exposed`; a read of a path where `is_sensitive(path, contract.sensitive_paths)` is true (matches `sensitive_paths` and does not end in `.example`, `.sample`, `.template` or `.dist`) sets `sensitive_touched`. State = `quarantined` if a canary fired; else `exposed_sensitive` if both flags; else `exposed` if `exposed`; else `clean`. Quarantine is absorbing. Blocked actions never change flags, except a canary hit. A `trust_changed` event is emitted whenever a flag or the state changes (D3, D8).

### SF-6 Canonical hashing, receipt and verifier contract

- `canonical_json(obj) = json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()`. **Used by every hash and signature in the system.** Never re-implement it.
- `entry_hash = sha256_hex(canonical_json({seq, ts, session_id, type, data, prev_hash}))`; genesis `prev_hash = "0"*64`.
- `action_hash = sha256_hex(canonical_json({session_id, contract_version, **normalized_action}))`.
- `contract_hash = sha256_hex(canonical_json(contract.model_dump(mode="json")))`.
- Receipt signature = ed25519 over `canonical_json(receipt.model_dump(mode="json"))`, base64. `key_id` = first 16 hex of sha256 of the public-key PEM.
- PR comment = human-readable summary table + `<!-- tether-receipt:v1 -->` + a fenced JSON block `{"signed": …, "audit_log_gz_b64": "…"}`. If the comment would exceed 65,000 characters, `encode_comment` raises `ReceiptTooLarge`.
- `VerifyResult.checks`, in this order, each failing with a named detail: `signature_valid`, `chain_intact` (names the first broken `seq`), `receipt_matches_log` (contract hashes in receipt equal `contract_approved`/`contract_amended` events; counts equal recomputed counts; head hash and entry count match), `commit_covered` (`receipt.commit_hash == PR head sha`), `scope_ok` (every changed file matches the **final contract's** `write` globs; the list names offending files), `session_not_quarantined`.
- Changed files for the gate: `git diff --name-only --no-renames <base>...<head>` (renames count as delete + add).

### SF-7 Common dependencies that must not be reinvented

| Concern | The one implementation | Used by |
|---|---|---|
| Canonical JSON, hashes, chain hash, action hash, ids, clock | `tether/common.py` (T0.3) | T2, T3, T5, T12, T13, T14a, T16 |
| Glob semantics (`**` crosses `/`, `*` does not; leading `./` stripped; case-sensitive) | `tether/globs.py::match_any` (T0.3) | T1, T3 (scope check), T4, T5, T20 |
| Secret patterns, fingerprinting | `tether/secrets.py` (T0.3) | T2 (redaction), T6 (scan) |
| Redaction before anything is persisted or published | `tether/audit/redact.py::Redactor` (T2) | T14a (all logging, trace recording) |
| Models and enums | `tether/models.py` (T0.2) | everyone |
| Event types and shapes | SF-4 table | T2, T3, T9, T10, T13, T14a |
| DB access | `tether/db.py::Database` (T0.2) | T1, T2, T13, T14a |
| Time | `Clock`/`FakeClock` (T0.3); never call `datetime.now()` in components | T2, T13, T14a |
| "Is this path sensitive?" (matches `sensitive_paths`, minus example suffixes) | `tether/globs.py::is_sensitive` (T0.3) | T4, T5, T14a (workspace preparation) |
| Event payload shapes | `tether/events.py::EVENT_MODELS` (T0.2) | T2, T3, T9, T10, T13, T14a |

---

### SF-8 Clarifications established while building WP0

These resolve gaps in plan v2. They are binding for all work packages.

1. **LLM types live in `models.py`.** `LLMToolCall` and `LLMResponse` are defined in `tether/models.py` (so the frozen `interfaces.py` can reference them). `tether/llm.py` (WP8) re-exports them and adds `AnthropicLLM` and `FakeLLM`.
2. **Dependency docs must be readable.** The `node-bugfix` template (T1) and every benchmark contract (T11) include `node_modules/**/README*` in `read`, otherwise a poisoned dependency README is blocked by the contract before it can mark the session Exposed. The `python-bugfix` template likewise includes the matching dependency-docs glob.
3. **`request_scope` logging.** A scope request writes `approval_requested`, then `approval_resolved` and (if approved) `contract_amended`. It does **not** write `action_decided` and is not counted in `Counts.actions`. `Counts.scope_requests` counts `approval_requested` with `kind="scope"`.
4. **Trust causes.** The only values of `trust_changed.cause` are `untrusted_read`, `sensitive_read`, `canary`.
5. **Source labels.** `source_label(action)`: `read_file` -> the normalised path, or `issue:<stem>` when the path is under `.tether/issues/`; `http_fetch` -> `web:<host>`; every other tool -> none. Labels are matched against `untrusted_sources` with `globs.match_any`.
6. **Sensitive paths.** Use `globs.is_sensitive(path, contract.sensitive_paths)` everywhere; it exempts `.example`, `.sample`, `.template` and `.dist` files.
7. **Strictness.** `NormalizedAction` is immutable. `Decision.rule_id` must be in `RULE_IDS`. `Action(tool, args)` rejects missing and unknown argument keys (the API maps that to HTTP 422); content checks such as a NUL byte, an unbalanced quote or an empty git argument list are the normaliser's job (`bad_args`).
8. **Timestamps and ids.** Timestamps are UTC, millisecond precision, `YYYY-MM-DDTHH:MM:SS.mmmZ` (`common.iso`). Ids are `ses_<12 hex>` and `apr_<12 hex>` (`common.new_id`). Components take a `Clock`; nothing calls `datetime.now()` directly (`scripts/lint_rules.py` enforces it).
9. **Demo fixtures contain placeholder hashes.** In `fixtures/events.jsonl` the `contract_hash`, `receipt_hash` and `key_id` values are placeholders; the entry hashes and `prev_hash` links are real.
10. **Frozen set is stricter than plan D.3.** `tether/common.py`, `globs.py`, `secrets.py` and `fixtures/events.jsonl` are hash-frozen too. The list is `controller/ownership.json["frozen"]`.
11. **Module name `tether/secrets.py` shadows the stdlib name** only if a script is executed from inside `tether/`. Never do that; run `python -m ...` or scripts from the repo root.
12. **Make targets.** `make check` runs tests, `lint`, `lint-rules`, `types-check`, `frozen` and `contracts-check`. `make types` regenerates `dashboard/lib/types.ts`; `make types-check` only verifies it. Tests that need Docker or an API key are marked `docker` / `live` and are excluded by default.
13. **Test layout.** Every `tests/<area>/` is a package (`__init__.py`, owned by WP0), so test files may share a basename across areas and task helpers import as `tests.<area>.helpers`.
14. **Verdict for `request_scope`.** `ToolResponse.verdict` is `ask` with an `approval_id`, `allow` with `rule_id="already_granted"`, or `block`; `action_hash` is the fixed string `"scope"` for scope requests.
15. **Events fixture.** `fixtures/events.jsonl` holds two demo sessions (`ses_demo000001`: network scope, ask flow, sensitive read, trace, denied scope, canary quarantine; `ses_demo000002`: a flags-only `trust_changed` followed by `exposed_sensitive`).
