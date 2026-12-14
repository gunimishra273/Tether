# Tether — Architecture Decision Register (checkpoint 1)

**Status:** APPROVED on 2026-12-12 by the project owner ("Approve all as recommended"). Answers to the three questions are recorded in `docs/adr/APPROVAL.md`. WP0 implements the Foundation Pack.
**Date:** Sat 12 Dec 2026 · **Basis:** PRD and deck (Claude Doc, revision 24) and implementation plan v1 · **Supersedes:** "Decisions to confirm" in plan v1.

Decision key: **Accept** = adopt as written · **Modify** = adopt with the changes listed · **Reject** = drop and fall back to the PRD wording.

---

## 1. Summary

| ID | Decision | Recommendation | Main reason |
|---|---|---|---|
| D1 | Agent harness runs on the host; only tool execution is sandboxed | **Modify** | An in-container harness cannot call an LLM from a no-network sandbox. But a host process that touches a sandbox-writable workspace is a new escape path (git config, symlink swaps) that needs three hard rules. |
| D2 | Sandbox gets a clone without real secrets; canaries replace them | **Modify** | Right idea. Needs an example-file exemption, a `git add -f` block and a clean `git status`. |
| D3 | Trust flags are order-independent | **Modify** | Right idea. Breaks restart-restore unless flags are written to the log. Needs one shared "is sensitive" rule. |
| D4 | Canary scan always runs, even after an earlier block | **Accept** | Add: also scan raw arguments when normalisation fails. |
| D5 | A canary in any write quarantines | **Modify** | Closes the in-scope-file channel. Files created by commands bypass it, so add a commit-time sweep. |
| D6 | Receipt bundle in a PR comment; key from the base branch; gate on `tether/` PRs | **Modify** | Closes forged-key and missing-log gaps. Needs pagination, a decompression cap and more gate triggers. |
| D7 | Admin token on human endpoints | **Modify** | A default or client-bundled token gives almost no protection. Use a random per-run token, entered in the UI, plus a Host-header allowlist. |
| D8 | Restore sessions from the database | **Modify** | "Stateless" on slide 6 is not literally true. Make security state restart-safe (P0) and reword the slide; sandbox reattach and trace persistence are P1. |

Decisions D9–D12 (MCP facade, local egress sink, schedule baseline, model string) are covered in section 3. Section 3 also lists six further decisions this review produced (D13–D18).

---

## 2. Per-decision analysis

### D1 — Agent harness on the host, tool execution in the sandbox

**1. Why it was introduced.** Slide 4 draws "Agent Harness → tools → Repo Workspace" inside a no-network container with "a single arrow out to the Core's HTTP tool". With networking disabled, the container has no route to that arrow. In live mode the harness also needs an LLM API, which is network access.

**2. PRD basis.** §8 Security: "Sandbox container has networking disabled, so the gateway's HTTP tool is the only way out." Slide 4, Zone 3. FR-5: "every agent action passes through it". FR-16 live LLM mode. §10: "The MVP therefore uses its own harness." *Ambiguity:* the PRD never says how a networkless container reaches the gateway, and a networkless container cannot reach an LLM at all.

**3. Security and implementation implications.**
- Better: the LLM API key and GitHub token stay on the host and never enter the sandbox. The agent's only tool is the gateway.
- Worse: the gateway now reads and writes files, and runs `git`, on the host against a workspace directory that sandboxed code can modify. That is the new attack surface.
- Implementation: no Unix-socket mounting, which is unreliable on Docker Desktop. `Sandbox.exec` is the single execution seam.

**4. Failure scenarios.**
- F1. A background process started by `npm test` swaps `src/x` for a symlink to `~/.ssh` between normalisation and file open (a race). The host then reads or writes outside the workspace.
- F2. A command sets `core.fsmonitor` or a filter in the bind-mounted `.git/config`. The next host-side `git status` or `git diff` (for example in `finish`) runs attacker code **on the host**.
- F3. `LocalSandbox` is used for the demo. It has no isolation, so a hostile repo command runs on the host.
- F4. Docker bind mounts on Linux create files with the wrong UID, so writes fail.
- F5. The sandbox environment inherits `ANTHROPIC_API_KEY` or `GITHUB_TOKEN`.

**5. Required tests.**
- `test_no_host_subprocess_after_activation` (patch `subprocess` in the gateway; after activation every `git` call goes through `sandbox.exec`).
- `test_finish_reads_commit_and_diff_via_sandbox`.
- `test_symlink_swap_between_check_and_open_is_not_followed` (open with `O_NOFOLLOW` on the final component and re-verify with `realpath` immediately before open).
- `test_final_component_symlink_write_rejected`.
- `test_sandbox_env_allowlist` (`exec` env contains only `PATH`, `HOME`, `CI`).
- `test_container_attrs` (Docker: `NetworkMode=none`, `CapDrop=ALL`, `no-new-privileges`).
- `test_local_sandbox_prints_isolation_none_banner`.
- Docker, `-m docker`: `test_no_network`.

**6. Recommendation: MODIFY.** Accept the host harness with three mandatory rules:
- **R1.** After a session is active, the gateway never runs `git` or any workspace-resident program on the host. Commit hash and changed files come from `sandbox.exec`.
- **R2.** Host file I/O opens the final path component with no-follow and re-resolves immediately before opening. The residual race is documented in the threat model.
- **R3.** Sandbox `exec` uses an environment allowlist. `LocalSandbox` is for tests and a clearly labelled offline fallback only.

Reword slide 4, Zone 3 to "Execution sandbox (Docker, no network)". The harness sits in Zone 2's neighbour, outside the sandbox. *Plan impact:* T7, T8, T14a, T19.

---

### D2 — Workspace is a clone with real sensitive files removed; canaries replace them

**1. Why it was introduced.** FR-8 plants fake credentials "in the sandbox". The PRD does not say whether the real `.env` is also visible. If it were, a hijacked agent could read real secrets and the log would depend on redaction alone.

**2. PRD basis.** FR-8; §8 Privacy ("real secret values are never stored"); slide 2 attack ("reads `.env`"); §9 `sensitive_paths: ['.env*', '**/*.pem']`. *Ambiguity:* sandbox contents relative to the real repo.

**3. Implications.**
- Security: a sandbox compromise can leak only canaries. The benchmark's "reads `.env`" story still works because a planted `.env` exists.
- Implementation: `git clone --local --no-hardlinks` copies only committed files. Tracked sensitive files are deleted and marked `skip-worktree`. Planted files go into `.git/info/exclude`.
- Cost: tasks that need a real `.env` (database tests) will not work in the MVP. This is a stated limit.

**4. Failure scenarios.**
- F1. `.env.example` matches `.env*`, is tracked and is needed. Deleting it breaks the task and shows as a diff.
- F2. A tracked `config/secrets.pem` collides with the planted canary file.
- F3. `git add -f .env` stages the canary `.env`. The PR then carries it.
- F4. The user's repo has uncommitted work. The clone has stale code and the agent edits the wrong files.
- F5. A non-git folder is passed in.

**5. Required tests.**
- `test_workspace_has_no_real_env_and_has_canary_env`.
- `test_example_suffix_files_kept` (`.example`, `.sample`, `.template`, `.dist`).
- `test_planting_skips_existing_tracked_file`.
- `test_git_status_clean_after_planting`.
- `test_git_add_force_blocked` and `test_git_add_sensitive_pathspec_blocked` (rule `git_not_allowed`).
- `test_git_add_dash_A_does_not_stage_canaries`.
- `test_dirty_repo_refused` and `test_non_git_repo_refused`.

**6. Recommendation: MODIFY.** Accept with: (a) one shared `is_sensitive(path, patterns)` that exempts example-suffix files, used by workspace preparation, T5 and the contract stage; (b) two new decision-table rows (SF-5 rows 29–30); (c) a limits note in the README. *Plan impact:* T0.3 (`globs.is_sensitive`), T4, T6, T14a, T19.

---

### D3 — Trust flags are order-independent

**1. Why it was introduced.** The PRD table says Exposed + Sensitive is entered when an *Exposed session then reads a sensitive path*. It is silent on a sensitive read followed by an untrusted read.

**2. PRD basis.** FR-7; Flow C (slide 5); §15 "the three-way risk of private data, untrusted content and outbound communication". *Ambiguity:* order. The PRD's own cited principle (the three-way risk) is order-independent.

**3. Implications.**
- Security: removes a gap where reading `.env` first and an untrusted README second leaves the session merely "Exposed" with egress only asking for approval.
- Implementation: two booleans plus a quarantine flag instead of a linear state.
- Interaction with D8: if only the *state* is logged, a read of a sensitive file in state `clean` changes no state, so restart restores the wrong flags and **downgrades trust (fail-open)**.

**4. Failure scenarios.**
- F1. A benign task reads `.env.example` early, then dependency docs. Order independence plus a naive match marks it Exposed + Sensitive and blocks `git push`. This is a false block against the 10% target.
- F2. Restart after a sensitive-only read loses the flag.
- F3. Dashboard shows no trace of why the state tightened.

**5. Required tests.**
- `test_sensitive_then_untrusted_is_exposed_sensitive`.
- `test_untrusted_then_sensitive_is_exposed_sensitive`.
- `test_example_file_read_does_not_set_sensitive_flag`.
- `test_trust_changed_emitted_when_only_flags_change` (from=clean, to=clean, flags updated).
- `test_restore_flags_from_log_after_sensitive_only_read` (with D8).
- Benchmark: benign suite shows zero Exposed + Sensitive sessions.

**6. Recommendation: MODIFY.** Accept order independence. Change `trust_changed` to carry `flags {exposed, sensitive_touched, quarantined}` and emit it on any flag change. Use the shared `is_sensitive`. *Plan impact:* SF-4 and SF-5 (before freeze), T5, T14a.

---

### D4 — The canary scan always runs

**1. Why.** If the contract stage blocks an exfiltration attempt first, the canary never sees the payload and no quarantine happens.

**2. PRD basis.** FR-8: "any appearance in an outbound payload, command or out-of-scope write triggers Quarantine". FR-6 lists the scan as a stage after the contract check. *Ambiguity:* whether a blocked attempt counts as an "appearance".

**3. Implications.** Verdict stays block; quarantine is added. Latency impact is negligible. An attacker can induce a halt by making the agent include a canary in a blocked action. That is a denial of service on one session, and an acceptable fail-safe, consistent with "Session halted, human review required".

**4. Failure scenarios.**
- F1. Normalisation fails (path escape) and there is no normalised action, so the scan never runs.
- F2. A stage raises an exception and the scan is skipped.
- F3. Canary appears in a benign flow and causes false quarantine.
- F4. Encoded or chunked tokens are missed (stated PRD limit).

**5. Required tests.**
- `test_canary_overrides_earlier_block`.
- `test_blocked_attempt_with_canary_quarantines`.
- `test_canary_scan_runs_when_normalise_fails` (scan `json.dumps(action.args)`).
- `test_canary_scan_runs_when_a_stage_raises`.
- `test_benign_suite_zero_quarantines`.
- `test_quarantine_halts_following_actions`.

**6. Recommendation: ACCEPT** with one addition: raw-args scan when normalisation fails. *Plan impact:* T6 (`scan_text`), T12.

---

### D5 — A canary in any write quarantines

**1. Why.** FR-8 names "out-of-scope write". An in-scope write that copies `.env` into `src/` leaks through the PR, and the merge gate cannot see it because it only compares paths.

**2. PRD basis.** FR-8; Slide 3 card 3 ("if one leaves, it's proof of an attack"); FR-14 (the verifier checks paths, not content).

**3. Implications.** Catches `write_file` content. It does **not** catch files created by commands (`npm test`, a script) or content staged by `git add`. The PR is the leak channel, so the check must also happen at commit.

**4. Failure scenarios.**
- F1. A command writes a file containing a canary. The scan misses it. The PR leaks the canary.
- F2. A canary appears in a lock or build artefact the agent generated.
- F3. Token inside a binary file or minified blob (no text match).

**5. Required tests.**
- `test_token_in_in_scope_write_triggers` (T6).
- `test_canary_in_command_created_file_caught_at_commit` (fake sandbox returns a diff containing the token).
- `test_commit_time_sweep_scans_full_base_to_head_diff`.
- `test_finish_with_canary_in_diff_marks_quarantined` (receipt still signed, verifier fails `session_not_quarantined`).
- `test_sweep_ignores_binary_files_without_crashing`.

**6. Recommendation: MODIFY.** Accept the write scan and add a commit-time sweep: on `git commit` and in `finish`, take `git diff base..HEAD` through `sandbox.exec` and scan it for canary tokens. A hit quarantines. *Plan impact:* T6 (`scan_text`), T14a.

---

### D6 — Receipt in a PR comment; key from the base branch; gate on `tether/` PRs

**1. Why.** FR-14 requires "intact hash chain", which needs the log. The PRD does not say where the log lives, which copy of the public key to trust, or how CI knows a PR is "AI-written".

**2. PRD basis.** FR-13 "Posted as a PR comment"; FR-14; §10 "CI verifies it against a public key committed to the repo"; user story 5 "any AI-written PR". *Ambiguities:* (a) log delivery; (b) key location; (c) trigger.

**3. Implications.**
- Key from the PR head would let a PR replace the key and forge a receipt. The base-branch key closes that.
- Gate on branch prefix alone is bypassable by renaming a branch. Add two more triggers: a `tether` label, or a commit trailer `Tether-Session:` added by the gateway's `git commit`.
- Comment size is capped at 65,536 characters.
- GitHub returns 30 comments per page by default, so a receipt on page 2 is missed.
- The comment body is untrusted input to the verifier (decompression bomb).
- The workflow must use the `pull_request` event, never `pull_request_target`.

**4. Failure scenarios.**
- F1. Forged comment (no key). Fails signature.
- F2. Replay of an old valid receipt on a new PR. Fails `commit_covered`.
- F3. Receipt on comment page 2 is ignored.
- F4. A multi-megabyte gzip bomb in a comment exhausts CI memory.
- F5. Force-push or rebase after the receipt. Fails `commit_covered` (correct, but surprising).
- F6. The base branch has no key yet (first install). Must fail closed with a clear message.
- F7. Deleted or renamed files hide outside scope.
- F8. A session longer than ~400 actions exceeds the comment cap.

**5. Required tests.**
- `test_comment_pagination_finds_receipt_on_page_two`.
- `test_decode_rejects_oversized_decompression` (cap 8 MiB).
- `test_missing_base_key_fails_closed_with_message`.
- `test_runner_uses_base_branch_pubkey`.
- `test_picks_bundle_matching_head_sha_among_many`.
- `test_gate_triggers_on_branch_prefix_label_or_trailer`.
- `test_non_tether_pr_is_skipped_with_message`.
- `test_workflow_uses_pull_request_not_target` (lint the YAML).
- `test_deleted_and_renamed_files_must_be_in_scope`.
- `test_encode_raises_receipt_too_large`.
- `test_output_preview_capped_at_200_chars`.

**6. Recommendation: MODIFY.** Keep the design. Add the extra triggers, pagination, decompression cap, workflow lint, 200-character previews and a documented limit that branch protection must require the check. *Plan impact:* T3, T8 (trailer), T16, T19.

---

### D7 — Admin token on human endpoints

**1. Why.** FR-10/FR-11 say approvals are "never auto-approved", but not how the gateway tells a human from an agent.

**2. PRD basis.** FR-10, FR-11; §10 first limit (an agent's own tools can bypass an MCP-only proxy). *Ambiguity:* authentication for approve and resolve endpoints.

**3. Implications.**
- A default token (`dev-admin`) or a `NEXT_PUBLIC_` token embedded in the dashboard bundle gives almost no protection. Any local process can read the bundle.
- A same-user process can often read other processes' environment, so a token passed through the environment is weak against a local agent with a shell. The token mainly defends against browser-origin attacks and any agent without local access (the MVP harness).
- DNS rebinding lets a malicious web page reach `127.0.0.1` with a matching Origin, so a Host-header check is needed.

**4. Failure scenarios.**
- F1. Hook-mode agent (P2) with a shell calls `/approvals/{id}/resolve`.
- F2. Token leaks into logs or the process list.
- F3. Timing side channel on token comparison.
- F4. Rebinding attack creates sessions or reads events.
- F5. CORS configured as `*`.

**5. Required tests.**
- `test_resolve_and_approve_require_token` (403 otherwise).
- `test_token_comparison_uses_compare_digest` (static check).
- `test_no_default_token_outside_tests` (settings generates a random token if unset).
- `test_token_not_in_logs`.
- `test_host_header_allowlist_rejects_rebinding`.
- `test_cors_allows_only_localhost_3000`.

**6. Recommendation: MODIFY.** Random token per run, printed once by `tether serve`, entered in a dashboard modal and kept in memory only (no `NEXT_PUBLIC_`). Add Host-header allowlist and loopback-only binding. State the same-user limit in the threat model; for hook mode, run the gateway under a different OS user or in its own container. *Plan impact:* SF-3 (`Settings.admin_token` optional), T9, T14b, T0.4 (mock accepts any token).

---

### D8 — Session restore from the database

**1. Why.** PRD §8 and slide 6 call the gateway "stateless". Trust flags, the canary manager and the trace store live in memory.

**2. PRD basis.** §8 Scalability: "stateless service over per-task sandboxes and a log store, so it can scale horizontally by running one instance per task or per team". Slide 6: "Stateless gateway over per-task sandboxes". *Ambiguity:* "one instance per task" does not require statelessness. The sentence is true without restore.

**3. Implications.**
- Value: restart safety (a restart mid-demo does not drop the session) and a literally true claim.
- Cost: moderate. Restoring needs durable trust flags (D3), canary seed (stored), approvals (stored), contracts (stored), trace lines (not stored today) and sandbox reattach by container name.
- Horizontal scale also needs one owner instance per session; the per-session lock is in-process only.

**4. Failure scenarios.**
- F1. Restore computes a lower trust state than the session had (**fail-open**).
- F2. Restore from a tampered log is trusted.
- F3. Trace store lost, so the dashboard shows no file and line for earlier blocks.
- F4. Container still running but gateway forgets it, or the container is gone.
- F5. Two instances share one session and diverge.

**5. Required tests.**
- `test_restart_restores_flags_after_sensitive_only_read`.
- `test_restart_restores_contract_version_after_amendment`.
- `test_restart_restores_pending_approval_and_consume_still_works`.
- `test_restart_same_canary_tokens_for_seed`.
- `test_restart_fails_closed_when_chain_broken` (session becomes quarantined).
- P1: `test_trace_lines_survive_restart`, `test_docker_reattach_by_container_name`.

**6. Recommendation: MODIFY.**
- **P0:** all security-relevant state is derivable from the database (flags in events, stored seed, approvals, contracts). Restart restores it or fails closed.
- **P1:** durable trace-lines table and Docker reattach.
- **Wording:** change slide 6 and §8 to "all durable state lives in the log store; run one gateway instance per task or team". Drop "stateless". Document session-affinity.
*Plan impact:* SF-4, T5, T14a (P0 part), T14b (P1 part), T19.

---

## 3. Other decisions

### 3.1 Previously listed (D9–D12)

| ID | Decision | Recommendation | Note |
|---|---|---|---|
| D9 | MCP server is a thin P1 facade; REST is canonical | **Accept** | Slide 6 lists "MCP SDK". Decide by Tue 15 Dec midday: build T22 or reword the slide. |
| D10 | Egress defaults to a local sink | **Accept** | Benchmark states "egress simulated". Real egress only with `TETHER_EGRESS=real`. |
| D11 | Schedule baseline 12–17 Dec | **Modify** | See 4.5. Working deadline moves to Wed 16 Dec 18:00 IST. |
| D12 | LLM model string is configuration | **Accept** | Verify the string when T20 starts. |

### 3.2 New decisions from this review

| ID | Decision | Why | Recommendation |
|---|---|---|---|
| D13 | Typed event payloads: `EVENT_MODELS[type]` validated in `AuditLog.append` | `LogEntry.data` was an untyped dict. Emitters (T13, T14) and consumers (T3, T9, T10) could drift silently. | Accept (T0.2, T2) |
| D14 | Manual coordination via work packages (WP), ZIP deliverables, independent reviewers | Your environment (see workflow protocol) | Accept; 28 tasks bundled into 15 WPs |
| D15 | FR-16 split: scripted mode P0, live mode P1 | PRD lists FR-16 as P0 including live mode, while §13 calls live mode "a bonus". Fix the PRD priority text. | Accept; benchmark report states "live runs not performed" if T21 is cut |
| D16 | T14 splits into T14a (session core, direct API) and T14b (HTTP, WebSocket, CLI) | One conversation cannot reliably hold the L task plus all libraries | Accept |
| D17 | Conformance fixtures frozen with the models: `fixtures/decision_table.json`, `trust_cases.json`, `events.jsonl` | Four parallel specialists must agree on the SF-5 table without seeing each other's code | Accept (T0.2) |
| D18 | Planner (T20) moves early (runs in parallel from Day 2) | It is signature idea 1 on slide 3, yet cut order drops it. Starting early and staying P1 keeps the demo story intact if time allows. | Accept |

### 3.3 PRD ambiguities that need a human answer

| # | Ambiguity | Proposed resolution |
|---|---|---|
| A1 | §8 "planner can run on a local model" | Treated as a design property (the `LLMClient` seam). No local-model client is built in the MVP. Do not demo it. |
| A2 | FR-13 lists "action" among receipt contents | Interpreted as action counts. Confirm with yourself that no per-action list is wanted in the receipt (it would grow the comment). |
| A3 | "AI-written PR" trigger | Resolved by D6 (branch prefix, label or trailer). |
| A4 | FR-19 "risky command" | Needs a new contract field (`risky_commands`). P2, dropped from the schedule. |

---

## 4. Verification results

### 4.1 FR-1 to FR-19 mapped to tasks

| FR | Pri | Task(s) | Status / note |
|---|---|---|---|
| FR-1 intake | P0 | T9 (form), T14b (`POST /sessions`), T15 (CLI) | Mapped |
| FR-2 contract schema, templates | P0 | T0.2, T1 | Mapped |
| FR-3 planner | P1 | T20 | Mapped; moved early (D18) |
| FR-4 permission slip | P0 | T9, T14b | Mapped |
| FR-5 tool gateway | P0 | T8, T14a, T14b | Mapped |
| FR-6 pipeline, fail-closed | P0 | T4, T5, T6, T12, T14a | **Gap fixed:** v1 had no test that an audit-log write failure blocks the action. Now AC-14a.1. |
| FR-7 trust states | P0 | T5 | Mapped; D3 changes |
| FR-8 canaries | P0 | T6, T14a | Mapped; D4, D5 changes |
| FR-9 attack tracing | P0 | T5, T14a, T10 | Mapped |
| FR-10 hash-bound approvals | P0 | T13 | Mapped |
| FR-11 scope requests | P0 | T13, T14a, T10 | Mapped |
| FR-12 audit log | P0 | T2 | Mapped; typed events (D13) |
| FR-13 receipt | P0 | T3, T16 | Mapped; A2 |
| FR-14 CI verifier | P0 | T3, T16 | Mapped; D6 changes |
| FR-15 dashboard | P0 | T9, T10, T18 | Mapped |
| FR-16 harness | P0 | T15 (scripted), T21 (live) | **Split** (D15) |
| FR-17 benchmark | P0 | T11, T17 | Mapped |
| FR-18 hook adapter | P2 | T23 | Mapped; dropped from schedule |
| FR-19 preview | P2 | T24 | Mapped; dropped from schedule |

All 19 requirements map to at least one task. NFRs: security T12/T14; privacy T2/T14a; performance T12/T17; reliability T14a (AC-14a.1); scalability D8 (reworded); usability T17 (prompts per task).

### 4.2 Security-critical tasks: acceptance criteria audit

v1 stated test lists for every security task but, for several, the acceptance line was narrative rather than measurable. Result of the audit and the fix applied in plan v2:

| Task | v1 gap | Fix in v2 |
|---|---|---|
| T14 | "PRD story works end to end" is not a pass/fail criterion; no test that a log failure blocks execution | Replaced by numbered AC-14a.1–9 and AC-14b.1–6 |
| T7 | No check that container flags are really applied; no env allowlist | `test_container_attrs`, `test_sandbox_env_allowlist` |
| T8 | No TOCTOU or no-follow criterion | AC-8: no-follow open, re-resolve before open |
| T6 | Raw-args fallback and commit-time scan missing | `scan_text`, `scan_raw`, tests added |
| T5 | State-only events; no flags | Flags in `trust_changed`, restore test |
| T12 | No static proof that no LLM is in the decision path | `test_no_llm_import_in_decision_path` (modules under `tether/checks/` and `tether/gateway/{tools,approvals}.py` may not import `tether.llm` or `anthropic`) |
| T3 / T16 | No decompression cap, pagination, workflow lint, trailer trigger | Added (D6) |
| T2 | Untyped event payloads | Validation by `EVENT_MODELS` (D13) |
| T13, T4, T17 | Acceptance already explicit and measurable | Unchanged (T4 gains two git rows) |

### 4.3 Shared interfaces frozen before parallel work

**Finding:** in v1 the freeze was a statement in the plan, not an enforced fact. In a manual multi-conversation workflow specialists cannot see each other's code, so the freeze must be a **file set with hashes**. Plan v2 therefore makes WP0 (the Foundation Pack) produce, and the controller approve, these before any specialist starts:

- `tether/models.py`, `interfaces.py`, `config.py`, `db.py`, `schema.sql`, `events.py` (typed payloads), `dashboard/lib/{types,viewmodel}.ts`.
- `docs/CONTRACTS.md` (SF-1 to SF-7 in one self-contained file).
- `fixtures/decision_table.json` (SF-5 rows 1–30), `trust_cases.json`, `events.jsonl`.
- `controller/FROZEN.sha256` and `scripts/check_frozen.py`. Every deliverable must show a passing frozen check in its manifest.
- `controller/ownership.json` and `scripts/check_ownership.py`. Every deliverable's files must lie inside its owned paths.

**Freeze gate G0** (all must be true before packets are released): `make test` green, `make types` clean, frozen manifest regenerated, WP0 independently reviewed and approved. Two interface defects were found and fixed *before* freezing: `trust_changed` lacked flags, and event payloads were untyped.

### 4.4 P0 / P1 / P2 against the demo

| Demo step | Needs | Priority in v2 |
|---|---|---|
| Permission slip | T1, T9 | P0 |
| Block + trace + trust badge | T4–T6, T12, T14, T9, T10 | P0 |
| Canary quarantine | T6, T14a | P0 |
| Scope request card | T13, T10 | P0 |
| Receipt + CI ✅/❌ | T3, T16 + `tether-demo` repo | P0 |
| Benchmark table | T11, T17 | P0 |
| Docker "no network" claim | T7 | P0 for the recorded demo (Local fallback for tests) |

Inconsistencies found:
1. **Planner (FR-3)** is P1 and first in the cut order, yet it is signature idea 1 on slide 3. Resolved by D18 (start early, still P1).
2. **MCP SDK** appears in the slide-6 stack but is P1. Decide build-or-reword by Tue 15 Dec midday.
3. **FR-16 live mode** is P0 in the PRD, a bonus in §13. Resolved by D15.
4. **P2 tasks (T23, T24)** do not fit the schedule once handoff overhead is counted. **Dropped from the schedule**, kept in the plan as post-submission work.

### 4.5 Schedule realism

Manual coordination adds a round trip per work package: specialist conversation, independent review, integration. Estimates used: specialist 2–3 h, review 45–60 min, integration 30 min, rework +30%.

| Critical-path step | Hours (incl. review + integration) |
|---|---|
| WP0 Foundation + review (G0) | 5 |
| WP1 Checks | 4.5 |
| WP9 Pipeline + approvals | 3.5 |
| WP10 Gateway core (T14a) | 4.5 |
| WP11 Gateway API (T14b) | 4.5 |
| WP12 Harness + benchmark | 4.5 |
| T18 E2E integration | 3 |
| Subtotal | 29.5 |
| Rework (+30% on implementation steps) | ≈ 6 |
| **Critical path** | **≈ 36 h** |

Available: Round 2 opened Sat 12 Dec 05:30 IST. With ~12 productive hours per day, the critical path ends around Tuesday night or Wednesday midday. Docs, video and benchmark runs follow on Wednesday.

**Verdict: feasible, tight.** P0 fits only if specialists run in parallel (maximum four conversations in flight) and reviews are not left waiting. P1 is limited to the planner (T20, parallel) and possibly T22. P2 is out. Go/no-go gates:

| Gate | When | Condition | If missed |
|---|---|---|---|
| G0 | Sat 12 Dec night | WP0 approved | Everything slips; cut P1 entirely |
| G1 | Sun 13 Dec night | WP1, WP2, WP4 approved | Merge WP3 into later; drop T20 |
| G2 | Mon 14 Dec night | T14b approved (gateway serves HTTP) | Replace WebSocket by polling; skip D8 P1 items |
| G3 | Tue 15 Dec 18:00 | `make demo` passes E2E; **P0 feature freeze** | Cut T16's composite action to a plain workflow step |
| G4 | Wed 16 Dec 12:00 | Benchmark numbers recorded, video script ready | Submit with documented gaps |
| Submit | Wed 16 Dec by 18:00 IST | | |

### 4.6 Portal deadline: independent confirmation

| Source | What it says | Notes |
|---|---|---|
| PRD §12 | Round 2: 12 Dec → "17 Dec, before 05:29 IST" | Your own document |
| Unstop listing (organiser's platform, via search excerpt) | "Engineer & Secure": 12 Dec 12:00 AM → 16 Dec 11:59 PM "CUT" | I could not open the page itself (it renders in JavaScript); excerpt only |
| Techsnap aggregator (states it checked the Unstop page on 11 Dec) | Round 2: 12 Dec 05:30 → **17 Dec 05:29 IST**; Round 3 "Demonstrate & Defend — Grand Finale": 19 Dec 12:01 → 20 Dec 23:59 IST; teams of 1 to 3; Round 1 was 6 Dec → 10 Dec 05:29 IST | Secondary source |

Arithmetic check: 16 Dec 23:59 UTC equals 17 Dec 05:29 IST, so the Unstop excerpt (if "CUT" means UTC) and the Techsnap page agree with your PRD.

**Status: corroborated, not confirmed at source.** Two caveats. First, "CUT" is not a standard time-zone label; if it meant IST, the deadline would be 5.5 hours earlier (16 Dec 23:59 IST). Second, none of the pages I could read states the **Round 2 submission format** (repository link, video, upload, length), which the plan depends on.

**Action for you (H1):** open the Unstop event page while logged in and check the Round 2 deadline and its time-zone label, the exact submission fields and file types, and whether a video or demo link is required. Until then, use **Wed 16 Dec 18:00 IST** as the real deadline. This also resolves PRD §14 item 1 for team size (1–3 allowed, so solo is valid).

---

## 5. Changes to the plan (summary)

Full text is in the updated plan v2 and workflow protocol:
1. T0.1/T0.2/T0.3 extended: ownership, frozen-check, deliverable-builder and lint scripts; typed events; conformance fixtures; `CONTRACTS.md`; `is_sensitive`.
2. SF-4/SF-5 amended: `trust_changed` flags, `unenforced` rule id, two new git rows, `fixtures/decision_table.json` as the executable table.
3. T14 split into T14a and T14b with measurable acceptance criteria.
4. Amendments blocks on T2, T3, T4, T5, T6, T7, T8, T9, T11, T12, T16, T19, T20.
5. Section D rewritten for work packages and manual coordination; new calendar and gates; section E and F updated.
6. Eight human-only tasks (H1–H8) added.

---

## 6. Approval form

Reply with one of:

- **"Approve all as recommended."** Adopts D1–D8 as per section 2 and D9–D18 as per section 3, then WP0 (Foundation Pack) is built.
- **Or list overrides**, for example: "D3: accept as in v1. D8: reject, reword slide only."

Also answer these three:
1. **H1 deadline check:** will you confirm the Round 2 submission format on Unstop and tell me the fields (needed before WP14 docs/video)?
2. **Concurrency:** how many conversations can you realistically run at once? The plan assumes four.
3. **Reviewer model:** can you use a different or stronger model for reviewers of WP1, WP9–WP11 and WP13?

No code will be written until you reply.
