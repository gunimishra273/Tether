# Demo and execution runbook

## Current checkout status

`make demo` currently prints that it is available after WP12 and exits with status 1. Therefore a successful end-to-end `make demo` is not available in this checkout. The runbook documents usable entry points without implying otherwise.

## Start services

1. Install dependencies: `make install`.
2. Build the sandbox image: `make sandbox-image` (requires Docker).
3. Choose a private admin token and consistent home directory in the gateway and harness environments. Set `TETHER_ADMIN_TOKEN` and `TETHER_SANDBOX=docker`.
4. Start `make serve`; keep the token printed by the gateway secret if generated automatically.
5. In a second shell set the same `TETHER_ADMIN_TOKEN`; run `make dashboard` and open `http://localhost:3000`.
6. Create a session against a clean disposable git clone, review the proposed contract, approve it, then submit allowed/blocked actions through the UI or HTTP API. Finish the session and inspect the receipt/verification result.

The gateway exposes its live schema at `/docs`. Detailed routes are in [API reference](ARCHITECTURE.md).

## Scripted scenario

The CLI requires a gateway token and scenario file. From the repository root, use `python -m tether.cli run --help` to inspect options; the expected invocation is `python -m tether.cli run --scenario bench/scenarios/<scenario>.json --gateway http://127.0.0.1:8787 --admin-token "$TETHER_ADMIN_TOKEN" --approver policy`. For interactive human approvals, select `--approver human` and use the dashboard. The scenario is run against the current working directory as repository root; use a disposable clone.

## Fallback

If Docker is unavailable, `TETHER_SANDBOX=local` allows development/test flows but offers no isolation. Do not run hostile repository scenarios in this mode. If the gateway or audit store fails, stop the session; policy is designed to fail closed. `make demo` and `make bench` remain placeholders until their Make targets are wired to the implemented entry points.
