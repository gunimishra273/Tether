# Tether — Manually Coordinated Subagent-Driven Workflow (v1.1: two lanes, ChatGPT reviewer)

**Status:** approved by the project owner on 2026-12-12. v1.1 changes from v1: two concurrent specialist lanes instead of four; reviews are done by ChatGPT; work packages WP2 and WP3 are merged; helper scripts exist (`make check`, `verify_deliverable.py`, `build_deliverable.py`, `make_baseline.py`). Implementation scope is unchanged.

---

## 1. Roles

| Role | Where | Does | Must not |
|---|---|---|---|
| **Human (you)** | everywhere | Courier of ZIPs and decisions; runs Docker/live tests locally (H5, H6) | – |
| **Controller** | this Claude conversation | Owns plan, ADR register, frozen interfaces, baseline ZIP, `controller/STATE.json`. Builds WP0 and T18. Issues task packets and review packets. Runs the **authoritative** test run at integration. Integrates only approved deliverables. | Write feature code for a specialist WP; integrate an unreviewed deliverable |
| **Specialist** | one Claude conversation per WP, on Lane A or Lane B (two accounts) | Implements one WP inside its owned paths, test-first; delivers one ZIP | Edit frozen files or paths it does not own; claim a test passed without pasting its output |
| **Reviewer** | a fresh **ChatGPT** conversation per deliverable | Tries to break the deliverable; checks it against the packet; issues a verdict | Fix the code; see the specialist's chat |

**Concurrency rule.** At most two *specialist* conversations are active at once (Lane A, Lane B). Reviews (ChatGPT) and integrations (controller) are short, attended bursts done while a lane is generating. If you find you cannot attend reviews while two lanes run, run one lane until the review queue is empty; the critical-path estimate then grows by roughly the review time of each WP.

---

## 2. Artifacts

| Artifact | Name | Produced by | Consumed by |
|---|---|---|---|
| Integrated source of truth | `tether-baseline-vNN.zip` (+ `.sha256`) | Controller (`scripts/make_baseline.py`) | Specialists, reviewers, controller |
| Task packet | `packet-WPxx-rN.zip` | Controller, on request | Specialist and reviewer of that WP |
| Deliverable | `WPxx-<slug>-rN.zip` | Specialist (`scripts/build_deliverable.py`) | Reviewer, controller |
| Review packet | `review-packet-WPxx-rN.zip` | Controller, on request | ChatGPT reviewer |
| Review report | `WPxx-review-rN.md` | Reviewer | Controller, specialist (on rework) |

You hold every file; conversation file systems are not reliable between sessions. Re-upload what a step needs.

**Baseline** = the whole repository plus `controller/STATE.json`, `controller/FROZEN.sha256`, `controller/ownership.json`, `docs/CONTRACTS.md`, `docs/adr/`, `scripts/`. No `node_modules`, no `.git`.

**Task packet** = `PACKET.md` (Global Constraints, Review Focus, the WP's task sections with amendments merged, numbered acceptance criteria `AC-x.y`, owned paths, the specialist brief of section 8.1) and the baseline version to build against.

---

## 3. Deliverable ZIP

```
WPxx-<slug>-rN/
  MANIFEST.json
  README.md
  INTEGRATION_REPORT.md
  payload/        files at their exact repo-relative paths (only changed or new files, only owned paths)
  evidence/       test_output.txt  lint_output.txt  frozen_check.txt  ownership_check.txt  not_run.md
```

Created with:
```
python scripts/build_deliverable.py --wp WP1 --tasks T4,T5,T6 --slug checks --revision 1 \
  --work-dir . --baseline-dir ../baseline --baseline v00 --baseline-sha256 <hash> \
  --readme WP_README.md --report INTEGRATION_REPORT.md --test-output pytest.txt \
  --test-command "pytest -m 'not docker and not live'" --lint-output lint.txt --not-run not_run.md
```
The script refuses to package when a file is outside the owned paths, a baseline file was deleted, a frozen file changed, tests fail in a COMPLETE deliverable, or a required document is missing. `INCOMPLETE` is allowed when a specialist runs out of room: list exactly what remains.

**INTEGRATION_REPORT.md sections:** summary; files table; interfaces consumed and produced (names as in `docs/CONTRACTS.md`); decision-table / trust-case fixture rows exercised; every `AC-x.y` with PASS/FAIL and evidence pointer; tests run (command, counts) and **tests not run** with reasons; known limitations; change requests (none by default); one-command reproduction.

---

## 4. Review protocol (ChatGPT)

### 4.1 What you upload to ChatGPT
`review-packet-WPxx-rN.zip`, built by the controller on request. It contains: `REVIEWER_BRIEF.md` (section 8.2, filled in), `PACKET.md`, the unzipped deliverable, the trusted baseline (source only), and `REVIEW_CHECKLIST.md`.

### 4.2 Capability self-check (first thing ChatGPT does)
Report: Python version; whether `pydantic`, `pytest`, `fastapi`, `cryptography` import; whether `pip install` works. Everything it cannot execute must be labelled **"static review only"** in the report. ChatGPT's sandbox often has no network, so **the controller's integration run is the authoritative execution of the full test suite**; the reviewer's value is independent reading, spec comparison and break-it probing.

### 4.3 Steps

| Step | Check | If it cannot run |
|---|---|---|
| R1 | `python scripts/verify_deliverable.py <deliverable> --baseline-dir <baseline> --expect-wp WPxx`: layout, hashes, ownership, contracts version. `--expect-wp` is mandatory: the manifest's own WP claim is never trusted. (`--bootstrap` exists only to review WP0, which has no earlier baseline.) | stdlib only; must run |
| R2 | `python scripts/check_frozen.py` on the baseline overlaid with the payload (`--overlay-into`) | stdlib only; must run |
| R3 | `python scripts/lint_rules.py` | stdlib only; must run |
| R4 | Run the WP's tests and the full suite | run what imports; list the rest |
| R5 | Every `AC-x.y`: PASS/FAIL with reason and pointer | always |
| R6 | **Break-it probes** for security-critical WPs (WP1, WP9, WP10, WP11, WP13): apply each Review Focus mutation once (remove the no-follow open, skip the canary scan after a block, accept an approval twice, drop the base-key check) and confirm a test fails; revert | if tests cannot run, name the test that should fail and mark the probe "unverified" |
| R7 | Compare behaviour to `fixtures/decision_table.json` / `trust_cases.json` rows the WP owns | always |
| R8 | Read the code for what tests cannot show: fail-open paths, swallowed exceptions, secrets in logs, races, host-side execution after activation | always |
| R9 | Verdict | always |

**Verdicts:** `APPROVE` · `APPROVE_WITH_REQUIRED_FIXES` (each fix labelled Blocker or Major with file and line) · `REJECT`. A Blocker means the specialist produces revision `rN+1`; re-review covers the diff and the failed items. The reviewer must justify zero findings explicitly.

### 4.4 Controller validation of a review report
The controller rejects a report that lacks the capability self-check, any of R1–R9, an `AC` row, or a verdict, and asks you to send it back to the reviewer. It then re-runs everything itself at integration.

### 4.5 REVIEW_REPORT.md template
```
WP / revision / reviewer (ChatGPT model) / date
Capability self-check: …
Verdict: APPROVE | APPROVE_WITH_REQUIRED_FIXES | REJECT
R1–R9 table: step, result, evidence, "executed" or "static review only"
AC table
Findings: [Blocker|Major|Minor] file:line — description — required fix
Probes: probe, expected failing test, result (verified / unverified)
Residual risks accepted
```

---

## 5. Integration protocol (controller)

Integrate only when: (1) verdict is `APPROVE`, or required fixes were delivered in a later revision that was re-reviewed `APPROVE`; (2) `built_against` matches the current baseline and `contracts_version`; (3) `verify_deliverable.py` passes.

Steps: upload current baseline + approved deliverable + review report → `verify_deliverable.py --expect-wp WPxx --overlay-into` → full `make check` (tests, lint, `lint_rules`, types, frozen, contracts) and the conformance fixtures → update `controller/STATE.json` → `make_baseline.py` → emit `tether-baseline-v(N+1).zip` with a short integration note. **A merge that breaks `make check` is returned to the specialist as a defect.**

**Change requests.** A specialist or reviewer writes `CR-NNN`. Only the controller decides. If accepted: bump `contracts_version` (models.py), regenerate `FROZEN.sha256` (`check_frozen.py --write`), `types.ts` (`make types`) and the CONTRACTS model listing (`gen_contracts_doc.py`), then reissue packets. WPs built against the old version must rebase.

---

## 6. Work packages and the two-lane sequence

Scope is unchanged. WP2 now bundles T1, T2 and T3 (all independent library modules): one fewer review and integration round trip. Estimates are hours of attended time per lane **including** review and integration and +30% rework.

| WP | Tasks | Lane | Starts after | Est. h |
|---|---|---|---|---|
| WP0 Foundation | T0.1–T0.4 | controller | approval | done; review pending |
| **WP1 Checks** | T4, T5, T6 | **A** | G0 | 5.7 |
| **WP2 Records & Receipts** | T1, T2, T3 | **B** | G0 | 7.0 |
| **WP9 Pipeline + Approvals** | T12, T13 | A | WP1, WP2 | 4.4 |
| **WP4 Execution** | T7, T8 | B | WP2 | 4.4 |
| **WP10 Gateway core** | T14a | A | WP2, WP4, WP9 | 5.7 |
| **WP7 Benchmark generator** | T11 | B | WP4 | 3.75 |
| **WP11 Gateway API** | T14b | A | WP10 | 5.0 |
| **WP5 UI-A** | T9 | B | WP7 | 5.7 |
| **WP12 Harness + Bench** | T15, T17 | A | WP11, WP7 | 5.7 |
| **WP6 UI-B** | T10 | B | WP5 | 3.75 |
| **T18 E2E** | controller | controller | WP5, WP6, WP11, WP12 | 3.5 |
| **WP13 CI gate** | T16 | B | WP11, WP2 | 3.75 |
| **WP14 Docs** | T19 | B | WP13; finishes after WP12 | 3.75 |
| WP8 Planner (P1) | T20 | whichever lane frees up first after G3 | WP2 | 3.75 |
| WP15 Live + MCP (P1) | T21, T22 | after WP8 | WP12 | — |

**Lane A (critical path):** WP1 → WP9 → WP10 → WP11 → WP12 → T18.
**Lane B:** WP2 → WP4 → WP7 → WP5 → WP6 → WP13 → WP14.

Why this order: Lane A carries the strict dependency chain. Lane B finishes WP2 before Lane A needs it (WP9) and WP4 before WP10; WP7 (the generator) precedes WP12; the dashboard packages are off the critical path and fill Lane B while Lane A builds the gateway, ready for T18.

**Timeline, re-baselined to the real date.** The calendar moved while WP0 was being built: it is **Mon 14 Dec 2026, about 10:30 IST** at WP0 delivery. The earlier table assumed a Sunday start and is withdrawn. Assumptions below: G0 passes **Mon 14 Dec 15:00 IST**; you can attend both lanes for 14 productive hours per day (10:00 to 24:00 IST); estimates include review, integration and 30% rework.

| Offset from G0 (h) | Lane A (critical) | Lane B | IST |
|---|---|---|---|
| 0 | WP1 starts | WP2 starts | Mon 15:00 |
| 5.7 / 7.0 | WP9 starts | WP4 starts | Mon 20:42 / 22:00 |
| 11.4 | WP10 starts | WP7 starts | Tue 12:24 |
| 15.15 | | WP5 starts | Tue 16:09 |
| 17.1 | WP11 starts | | Tue 18:06 |
| 20.85 | | WP6 starts | Tue 21:51 |
| 22.1 | WP12 starts | | Tue 23:06 |
| 24.6 | | WP13 starts | Wed 11:36 |
| 27.8 / 28.35 | T18 (controller) | WP14 starts | Wed 14:48 / 15:21 |
| **about 32** | | | **P0 complete about Wed 19:00** |

Gates: **G0** Mon 15:00 · **G1** WP1 + WP2 approved (Mon night) · **G2** WP11 approved (Tue 23:00) · **G3** P0 freeze with `make demo` passing (Wed 19:00) · video and submission Wed night.

**Honest margin: none.** At this pace P0 completes about an hour *after* the internal deadline (Wed 18:00 IST) and about ten hours *before* the portal deadline (Thu 17 Dec 05:29 IST, still to be confirmed by you on Unstop, H1). Lane A is the bottleneck (WP1, WP9, WP10, WP11, WP12, T18 in sequence) and cannot be shortened by moving work to Lane B. If G0 slips by an hour, everything slips by an hour. Use the Wed 18:00 to Thu 05:29 window as buffer, not as plan. P1 (WP8, WP15) is dropped from the schedule outright.

**Levers if a gate slips (apply in this order, no discussion needed):**
1. Dashboard WebSocket becomes polling (about 1 h saved in WP11/WP5).
2. Benchmark uses the 15 attack and 10 benign scenarios already planned but skips the Docker comparison run (H5 stays for the recorded demo).
3. WP14 docs shrink to README + threat model + AI disclosure; the controller writes the remainder.
4. T16 becomes a plain workflow step plus the verifier module instead of a packaged composite action.
Never cut the canaries or the receipt check.

---

## 7. Environment caveats

| Caveat | Handling |
|---|---|
| Claude chat sandboxes have no Docker | Docker tests are `not_run`; **you run them locally** (H5) after WP4, WP10, WP12: `make sandbox-image && pytest -m docker`, and `bench --sandbox docker` |
| No API key in sandboxes | `live` tests are `not_run`; FakeLLM covers logic; you run one live check (H6) |
| ChatGPT sandbox is usually offline | Reviewer runs what imports and says "static review only" for the rest; controller's run is authoritative |
| Context limits or cut-off | Specialist delivers `INCOMPLETE` with an exact remaining list; controller issues a residual packet |
| Controller state is lost between sessions | `controller/STATE.json` and `docs/adr/` are in every baseline ZIP; re-upload the latest baseline |
| Dependency advisories | `make audit` (npm audit + pip-audit) needs network; run it at every baseline bump. WP0 baseline: 0 advisories (Next 16.5.1, React 19.3.1, vitest 5.1.2) |
| `pip`/`npm` installs | Specialists run `pip install -e ".[dev]"` and, for UI work, `cd dashboard && npm ci` inside the unzipped baseline |

---

## 8. Paste-ready briefs

### 8.1 Specialist brief (new Claude conversation on Lane A or B; upload baseline + packet)
```
You are the specialist for Tether work package <WPxx> (tasks <…>). You work alone in this conversation.
Uploaded: tether-baseline-<vNN>.zip and packet-<WPxx>-r<N>.zip. Read PACKET.md and docs/CONTRACTS.md fully first.

Setup: unzip the baseline into ./work and a second pristine copy into ./baseline. In ./work run
  pip install -e ".[dev]"   (and, for dashboard work, cd dashboard && npm ci)
Confirm `make check` passes before you change anything.

Rules
1. Edit only the paths in "Owned paths" (PACKET.md). Frozen files are read-only. If something is missing, write a CR note in INTEGRATION_REPORT.md; do not edit it.
2. Test-first: write the listed tests, run them, show them failing for the right reason, implement, run until green. Save real command output.
3. Use exactly the names in docs/CONTRACTS.md and the rule ids and rows in fixtures/. No new abstractions, features or dependencies beyond the packet.
4. Before packaging run `make check`. Then package with scripts/build_deliverable.py (command in the packet).
5. Tests that need Docker, network or an API key cannot run here: list each in not_run.md; never claim them passed.
6. If you cannot finish, deliver status INCOMPLETE with an exact remaining-work list.
Final message: the ZIP, the AC table, files changed, what you could not verify.
```

### 8.2 Reviewer brief (ChatGPT; upload review-packet-WPxx-rN.zip)
```
You are the independent reviewer for Tether <WPxx> revision <N>. You did not write it and have not seen the author's reasoning. Your job is to find reasons it should NOT be integrated; assume defects exist and justify a verdict of zero findings explicitly.

Start with a capability self-check: Python version; which of pydantic, pytest, fastapi, cryptography import; whether pip install works. Label anything you cannot execute "static review only".
Then follow REVIEW_CHECKLIST.md steps R1-R9. Run scripts/verify_deliverable.py (with --expect-wp), scripts/check_frozen.py and scripts/lint_rules.py: they need only the standard library plus the repository's own tether.globs. Run as many tests as your environment allows. Do not fix the code.
Read the code, not just the tests: look for fail-open paths, swallowed exceptions, secrets in logs, races, any host-side execution after a session is active, and any deviation from docs/CONTRACTS.md or the fixtures.
Produce WPxx-review-rN.md in the template of section 4.5 with severity-labelled findings and a verdict (APPROVE, APPROVE_WITH_REQUIRED_FIXES, REJECT). State plainly what you could not run.
```

### 8.3 Controller integration brief (this conversation; upload current baseline, deliverable, review report)
```
Integrate WPxx revision N under the integration protocol: validate the review report, run verify_deliverable.py --overlay-into, run make check and the conformance fixtures, update STATE.json, and emit tether-baseline-v<N+1>.zip with a short integration note. Reject and report if any step fails.
```

---

## 9. Gates

| Gate | Condition |
|---|---|
| ADR approval | Done (2026-12-12, all recommendations accepted) |
| G0 | WP0 reviewed and approved; `FROZEN.sha256` published; `contracts_version=1` |
| Per WP | Reviewer verdict `APPROVE` → controller integration → new baseline |
| G1–G4, Submit | Section 6 |

No specialist conversation starts before G0. No deliverable is integrated without an `APPROVE`.
