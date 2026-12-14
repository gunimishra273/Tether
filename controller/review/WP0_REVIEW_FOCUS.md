# WP0 (Foundation Pack): what to attack

WP0 is the most important review in the project: once approved, its frozen files are hashed and every other work package builds on them blind. A defect here is multiplied.

**Verdict meaning for WP0.** `APPROVE` means "safe to freeze". Anything you would not want to be unable to change later is a Blocker.

## 1. Frozen interfaces (tether/models.py, interfaces.py, events.py, config.py, db.py, schema.sql, dashboard/lib/*.ts)
- Compare every model with `docs/CONTRACTS.md` (generated listing) and with the PRD-derived rules in `docs/CONTRACTS.md` SF-3 to SF-8. Are any fields missing that a later package will obviously need (for example for receipts, approvals, restore)? Are any names inconsistent between models, events, the mock gateway and the TypeScript view-model?
- `Action` validation: can an agent smuggle an extra key, a wrong type, or a NUL byte past it? (NUL and quote handling are deliberately left to the normaliser.)
- `Decision.rule_id` is validated against `RULE_IDS`; is the list complete for `fixtures/decision_table.json`?
- Are the event payloads sufficient to rebuild trust state, contract versions and approvals after a restart (decision D8)? Is anything needed for the receipt counts missing?
- `schema.sql`: append-only triggers; is there any path that updates or deletes an audit row? Is `db.py` transaction handling correct under threads? (`tests/test_db.py`)

## 2. Executable spec (fixtures/*.json, fixtures/events.jsonl)
- For all 30 rows of `fixtures/decision_table.json`: is the expected verdict and rule id **correct** under the pipeline order (normalise, contract, trust, secret scan, then the always-on canary scan)? Check especially rows 4, 5, 8, 18, 19, 26, 28, 30. A wrong row misleads four packages at once.
- `trust_cases.json`: is order independence (decision D3) expressed correctly, including the flags-only transition?
- `events.jsonl`: are the hash chains valid, are the payloads realistic, is any real secret present (there must be none)?

## 3. Shared utilities (common.py, globs.py, secrets.py)
- `globs.py`: try to break it. `**` at the start, middle and end; `a**b`; `?`; patterns containing regex metacharacters; leading `./`; trailing `/`; empty strings; Windows separators. Does it ever over-match (a security hole for write scopes) or under-match?
- `secrets.py`: false negatives for common secret shapes; false positives that would block normal work; overlapping matches; catastrophic regex backtracking on large inputs.
- `common.py`: is `canonical_json` truly deterministic for everything the system will hash? (floats, ints vs floats, NaN are rejected; non-ASCII; nested key order.) Is `entry_hash` / `action_hash` binding enough (what is *not* covered by the hash)?

## 4. Controller tooling (scripts/)
- `check_frozen.py`, `check_ownership.py`, `verify_deliverable.py`, `build_deliverable.py`, `make_baseline.py`: can a malicious or careless deliverable get past them? Ideas: zip-slip, symlinks, a manifest that lies about the work package, a payload file that is listed but differs, a frozen file modified together with the manifest, a file outside `payload/`, case-insensitive path tricks, an `.env` or key file smuggled into the payload.
- `lint_rules.py`: what forbidden patterns does it miss (aliasing, `getattr`, `__import__`)? Is the miss acceptable?
- `ownership.json`: any path that two non-WP0 packages own? Any package that must edit something it does not own?

## 5. Mock gateway and dashboard scaffold
- Does `scripts/mock_gateway.py` match SF-4 (routes, status codes, shapes, admin-header behaviour)? Would a dashboard developer be misled by anything?
- `dashboard/`: builds, type-checks, tests. Do the four stub components export what `lib/viewmodel.ts` promises?

## 6. Process and honesty
- Does `INTEGRATION_REPORT.md` state truthfully what was and was not run? Check that the test counts match `evidence/`.
- Did WP0 add anything beyond the plan (scope creep)? List it. The report declares its deviations; check that the list is complete.
