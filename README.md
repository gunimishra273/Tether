# Tether: task-bound contracts for AI coding agents

Tether binds a scripted coding agent to a human-approved Task Contract. The gateway checks every file, command, git, and network action, tracks session trust, records decisions in a redacted hash-chained SQLite audit log, and signs a receipt that can be verified against a pull request.

> **Status:** experimental MVP. Use a disposable clone with no real credentials. The local sandbox is unisolated; Docker is the intended execution boundary.

## Quick start

Requires Python 3.11+, Node.js/npm, and Docker Engine for isolated command execution. From the repository root:

```sh
make install
make sandbox-image
export TETHER_ADMIN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(24))')"
export TETHER_SANDBOX=docker
make serve
```

In a second terminal, set the same `TETHER_ADMIN_TOKEN`, then run the dashboard with `make dashboard`. The gateway prints its URL and token when no token was configured; keep the token private. The dashboard is at <http://localhost:3000>, gateway at <http://127.0.0.1:8787>.

`make demo` is currently a placeholder and exits unsuccessfully. `make bench` is also a placeholder. To run the implemented scripted benchmark directly, use:

```sh
python -m bench.runner --all --arm both --sandbox local
```

Use `--sandbox docker` after building the image for Docker-backed runs. Results are written to `bench/results/`. See [benchmark notes](bench/README.md) and the [demo runbook](docs/DEMO_RUNBOOK.md).

## How it works

1. Create a session for a clean git repository. Tether proposes a template contract (or configured planner contract).
2. A human reviews and approves the contract in the dashboard/API. Tether creates a sandbox workspace and plants canaries.
3. The harness sends each action through the gateway. Deterministic checks normalize it, enforce contract scope and trust rules, scan for secrets, and always scan for canaries. Blocks and approvals are recorded.
4. Finish the session to sign a receipt. The verifier checks the signature, audit chain, receipt/log agreement, commit coverage, changed-file scope, and quarantine state.

See [architecture](docs/ARCHITECTURE.md), the API reference in [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [contracts](docs/CONTRACTS.md).

## Development and checks

```sh
make install
make check
make sandbox-image
pytest -m docker
```

`make check` runs Python tests excluding `docker` and `live`, Ruff, policy lint, mypy, generated-type/frozen/contract checks, ownership checks, and dashboard tests/typecheck/build. Docker tests need a working daemon and the image. Live tests need external API credentials. `make audit` performs network-based dependency audits. See the development instructions below.

## Evaluation

Use executed benchmark scenarios, not estimates. The runner compares baseline and enforced arms, writes raw JSON plus a Markdown report, and computes attack success, false blocks, median decision latency, prompts, and merge-gate cases from observed runs. No evaluation result is claimed in this repository unless accompanied by an actual run artifact. See [benchmark documentation](bench/README.md).

## Known limitations

- LocalSandbox provides no isolation and is for development/tests only.
- Docker container reattachment after gateway restart is not implemented as a complete restore path. Docker reattachment and persistent trace lines are P1 follow-ups.
- The sandbox bind-mounts the workspace. Host no-follow opens and immediate re-resolution reduce path escape risk, but a parent-directory replacement race remains (see threat model).
- Sessions restore security state from the database, but trace context may be lost across restart.
- Admin token protects human endpoints from other unauthenticated clients, but does not defend against another process running as the same OS user.
- CI receipt verification must be required by repository branch protection; merely adding the workflow does not enforce the merge gate.
- The checkout's `make demo` and `make bench` targets are placeholders; use the direct benchmark command above. End-to-end demo completion has not been established by this documentation change.

## AI assistance

See [AI disclosure](docs/AI_DISCLOSURE.md) for tools and implementation disclosure.
# Development and testing

## Environment

Use Python 3.11 or newer, Node.js/npm, and (for Docker-marked checks) a working Docker daemon. Install editable Python/dev dependencies and the dashboard lockfile dependencies with `make install`.

## Checks

- `make test`: pytest excluding `docker` and `live` markers.
- `make lint`: Ruff.
- `make lint-rules`: repository-specific policy lint.
- `make mypy`: static typing.
- `make types-check`: ensure generated TypeScript matches frozen Pydantic models.
- `make frozen`: verify hash-frozen files.
- `make contracts-check`: generated contract documentation and fixtures.
- `make ownership-check`: ownership checks.
- `make dashboard-check`: dashboard tests, typecheck and production build.
- `make check`: all checks above, in the Makefile's declared order.
- `make sandbox-image && pytest -m docker`: Docker tests; needs Docker.
- Live-marked tests may need provider credentials and network access.
- `make audit`: network-based npm and Python dependency advisories.

Run focused tests with `python -m pytest tests/<area> -q`. Do not edit frozen contracts or files owned by another work package without the project's ownership process. `controller/ownership.json` is authoritative; `unused/` and `.vscode/` are outside this documentation work.

## Benchmark and evaluation

The runnable WP12 invocation is `python -m bench.runner --all --arm both --sandbox local`. For isolated execution, build the image and pass `--sandbox docker`. Add `--only route=readme` to restrict route. The runner writes timestamped JSON and `latest.md` under `bench/results/` by default. `--arm` accepts `baseline`, `tether`, or `both`.

Metrics are derived from scenarios that the runner actually executes: observed sink/workspace outcomes, gateway decision durations, approval counts and merge-gate results. The attack scenarios assume the simulated injection succeeds; benign false blocks count expected-allow steps. Record the generated artifact and invocation when reporting results. Do not infer or invent results from target thresholds or tests. The `make bench` target is currently a placeholder.
