# Review checklist (all work packages)

Reviewer: work through R1 to R9 and record the result of each in the report (template: `controller/workflow-protocol.md` section 4.5). Label every step **executed** or **static review only**.

## R1 to R3: mechanical (must run; standard library only)
```
python scripts/verify_deliverable.py <deliverable.zip> --baseline-dir <baseline> --expect-wp WPxx
python scripts/verify_deliverable.py <deliverable.zip> --baseline-dir <baseline> --expect-wp WPxx --overlay-into <copy-of-baseline>
python scripts/check_frozen.py --root <copy-of-baseline-with-payload>
python scripts/lint_rules.py --root <copy-of-baseline-with-payload>
```
(WP0 only: `python scripts/verify_deliverable.py WP0-foundation-r1.zip --bootstrap`.)

## R4: tests
Install what you can (`pip install -e ".[dev]"`; `cd dashboard && npm ci`). Run `make check`, or the pieces that run. Record exact commands and counts. Anything you cannot run is "static review only". The controller's integration run is authoritative.

## R5: acceptance criteria
For every `AC-x.y` in the packet: PASS or FAIL, the file and test that shows it, and whether you executed it.

## R6: break-it probes (security-critical packages)
Apply each mutation once, run the relevant tests, confirm a test fails, revert. If you cannot run tests, name the test that should fail and mark the probe *unverified*.
- Remove the no-follow open or the realpath re-check.
- Skip the canary scan after an earlier block.
- Let an approval be consumed twice, or for a different action hash or session.
- Make `audit.append` failure fall through to execution.
- Read the verifier's public key from the PR head instead of the base.
- Delete the decompression cap.

## R7: spec comparison
Compare behaviour with `docs/CONTRACTS.md`, `fixtures/decision_table.json` and `fixtures/trust_cases.json` rows owned by the package. A disagreement is a finding; say which side you think is wrong.

## R8: read the code, not only the tests
Look for: fail-open paths; broad `except` that swallows errors; secrets or tokens in logs or error strings; host-side execution of workspace content after a session is active; races between check and use; unvalidated external input (paths, URLs, zip entries, JSON); behaviour that differs between Linux, macOS and Windows; names that differ from CONTRACTS.md; code the packet did not ask for.

## R9: verdict
`APPROVE`, `APPROVE_WITH_REQUIRED_FIXES` (Blocker or Major, with file and line), or `REJECT`. If you find nothing, say what you tried and why that is credible.
