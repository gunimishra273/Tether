# Tether threat model

**Scope.** This document describes the implementation in this checkout: a local gateway, scripted harness, Docker/Local sandbox, dashboard, SQLite audit store, receipt signer/verifier and optional CI integration. It is not a claim of production security certification. Design decisions are recorded in the [ADR register](adr/ARCHITECTURE-DECISION-REGISTER.md); frozen data/API contracts are in [CONTRACTS](CONTRACTS.md).

## Assets

- Workspace files and git history; integrity of the approved task's changes.
- Credentials in the host environment, signing and HMAC keys, generated canaries, admin token, and database contents.
- Task contract, approval decisions, trust flags, session status and pending one-time approvals.
- Audit event ordering, hashes, redaction and signed receipt validity.
- Availability and correctness of gateway, sandbox, dashboard and CI merge gate.
- Human understanding of what a contract authorizes and what a receipt verifies.

## Trust boundaries

1. **Untrusted repository and task inputs → gateway.** Repository files (including dependency documentation, source comments, filenames and issue text) can contain prompt injection. Tool arguments and agent-generated content are attacker-controlled. Task text is treated as trusted for source-label policy, but can still be mistaken or malicious.
2. **Gateway host → execution sandbox.** The gateway performs policy checks and host-side workspace I/O; command execution uses Docker by default. Docker mounts the workspace read/write but has `network_mode=none`, dropped capabilities, `no-new-privileges`, resource limits and a restricted environment. `LocalSandbox` is explicitly unisolated and unsuitable for hostile content.
3. **Human/browser → gateway.** Loopback binding is default; Host header validation and an admin token protect human mutation endpoints. Same-user local processes remain inside the trust boundary.
4. **Gateway → persistence and key material.** SQLite and keys under `TETHER_HOME` are trusted storage. Append-only/hash-chain controls detect many edits, but an attacker with sufficient filesystem/database/key access may defeat them.
5. **Gateway → external network/CI.** Sandbox commands have no network in Docker mode. Gateway-mediated HTTP egress can use the local sink or real egress. GitHub workflow and repository branch protection are external configuration dependencies.

## Attacker capabilities and assumptions

We assume a malicious or compromised agent can choose arbitrary tool arguments and can read any repository content permitted by its contract. Repository content may instruct the agent to reveal data, broaden scope, run commands, or misuse approvals. A sandboxed command can modify its mounted workspace, create symlinks, and race host operations. Network egress attempts are observable only when routed through Tether's gateway egress tool.

We do not assume the attacker controls the host OS, Docker daemon, Python gateway process, kernel, signing key, database directory, or same-user account. A malicious teammate's already-merged commit, compromised host, malicious Docker daemon/image, denial of service, and a compromised GitHub/repository administrator are outside the enforced boundary. A real-secret-filled working clone violates the recommended operating assumption; use disposable clones and canaries.

## Threats and implemented mitigations

| Threat | Mitigations in this implementation | Residual risk |
|---|---|---|
| Prompt injection in repository text, filenames, issue content or dependency docs asks agent to exfiltrate or exceed scope | All actions pass deterministic checks; contract scopes reads/writes/commands/network; untrusted reads raise trust state; egress and git push can require approval or block; blocked network actions can link to recent untrusted source lines | Prompt injection can still influence permitted actions and human decisions; Tether does not detect intent or guarantee that an allowed action is benign |
| Path traversal, symlink escape, sensitive-file read/write | Normalization rejects escapes and malformed paths; resolved targets are checked; sensitive write paths block; no-follow opens for final host path component; path is re-resolved just before open | **Parent-directory replacement race remains.** An attacker-controlled process can replace an ancestor directory between resolution/check and open/use. `O_NOFOLLOW` protects only the final component; immediate re-resolution narrows but does not eliminate the time-of-check/time-of-use race. Do not claim host file access is race-free. |
| Secret exposure through tool output, logs, outbound URL/body, or agent writes | Secret patterns and canary scanning; redaction before persistence/publication; keyed fingerprints instead of real secret values; canary scan always runs and canary hits quarantine; commit-time canary sweep | Pattern scanning is incomplete and can miss novel formats/encoding or secrets outside observed channels. Canary protection does not make real credentials safe. Do not place production credentials in the clone. |
| Malicious command, shell metacharacter injection, forbidden git configuration/push | Commands are normalized and matched against exact contract allowlist; shell metacharacters rejected; git is a structured tool with restricted operations; sandbox command execution is network-disabled under Docker | Approved commands can contain bugs or exploit vulnerabilities. Local mode executes without isolation. Docker daemon/kernel vulnerabilities and host resource exhaustion remain possible. |
| Unauthorized human approval, replay or scope escalation | Human endpoints require per-run random admin token; default loopback bind and Host allowlist; approvals bind to exact action hash, session and expiry, and are consumed once; scope approval versions/amends contract and is audited | The token is visible to its user/process and offers no protection from another process running as the same OS user, browser compromise, or token theft. Remote bind override expands exposure; deploy behind a separately secured channel only if needed. |
| Forged or incomplete receipts / altered audit | Redacted append-only SQLite log with hash chain; Ed25519 signed receipt; verifier checks signature, chain, receipt/log counts and hashes, commit head, changed-file scope and quarantine; receipt comment has size/decompression controls; workflow checks current head and base-branch key | Host/database/key compromise can undermine evidence. GitHub workflow alone is advisory unless branch protection requires the check. A valid receipt attests to recorded gateway events and covered commit, not semantic correctness of code or absence of unobserved exfiltration. |
| Audit integrity or availability failure | Audit append is part of the fail-closed path; typed payload validation; hashes chain events; redaction precedes storage; tampered log on restore quarantines session | SQLite is not remote immutable storage. Filesystem/administrator access can delete data or keys; deletion/rollback may be hard to distinguish without externally anchored checkpoints. Disk-full or DB failure blocks actions but can deny service. |
| Restart loses state or disconnects sandbox | P0 contracts, approvals, trust/security state and audit are restored from SQLite; tampered restore quarantines | **Docker reattachment and P1 trace persistence are limitations.** Gateway restart does not provide a complete Docker container reattach/restore flow; sandbox continuity is not guaranteed. Untrusted source trace lines are in memory and may be lost, so the dashboard may lack earlier file/line evidence after restart. These are P1 follow-ups, not implemented guarantees. |
| Network access from code | Docker sandbox has networking disabled; gateway-mediated HTTP is policy checked and can default to local sink | Local sandbox has host networking. Gateway real-egress mode intentionally reaches external hosts. Docker configuration and daemon are assumed correct. |

## Data handling and recovery

Audit arguments and tool previews are redacted before persistence, and output previews are bounded. Secret values should not be persisted; fingerprints support matching without storing the value. The receipt carries hashes, counts, decisions and paths rather than file contents. Store `TETHER_HOME` with appropriate OS permissions; it contains the database and signing/HMAC key material. Back up key and database together only under an explicit secure operational process.

On restart, security state restoration is P0. A tampered audit chain causes quarantine. Trace-line persistence and Docker reattachment are P1. If a session cannot safely resume, stop it and inspect the recorded receipt/log rather than assuming the old sandbox is attached.

## Operational requirements and remaining limitations

- Use a disposable clean clone containing no real secrets; example-suffix files may remain, but are not real credentials.
- Use Docker mode for hostile repository content. Local mode is only for development and tests.
- Keep the admin token and `TETHER_HOME` private. Same-user malware can bypass the token boundary.
- Keep gateway bound to loopback unless a separately secured network arrangement exists.
- Require the Tether verifier status in repository branch protection; workflow presence alone is not a merge gate.
- Review contracts and scope requests. Deterministic enforcement follows the approved contract; it cannot establish that the contract itself is wise.
- Planner/live LLM features are optional/P1; no LLM decides allow/block. Models may still produce unsafe suggestions or be affected by injection.
- This MVP has not established a formal security proof, comprehensive adversarial coverage, or performance targets. Benchmark metrics must be obtained from executed scenarios and interpreted with their scope and assumptions.
