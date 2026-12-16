"""CLI registration for scripted scenario execution."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from tether.harness.client import GatewayClient, HumanApprover, PolicyApprover
from tether.harness.scenario import load_scenario
from tether.harness.scripted import run_scenario


def _run(args: argparse.Namespace) -> int:
    scenario = load_scenario(Path(args.scenario))
    approver = HumanApprover() if args.approver == "human" else PolicyApprover()
    token = args.admin_token or os.environ.get("TETHER_ADMIN_TOKEN")
    if not token:
        raise SystemExit("--admin-token or TETHER_ADMIN_TOKEN is required")
    if args.approver == "human":
        print("Dashboard: http://localhost:3000")
    if args.gateway == "in-process":
        from tether.gateway.app import create_app
        from tether.config import Settings
        app = create_app(Settings.from_env().model_copy(update={"sandbox_backend": args.sandbox,
                                                                "admin_token": token}))
        client = GatewayClient(app=app, admin_token=token)
    else:
        client = GatewayClient(args.gateway, admin_token=token)
    result = run_scenario(scenario, client, approver, enforce=not args.no_enforce,
                          step_delay_s=args.step_delay, repo_root=Path.cwd())
    print(result.model_dump_json(indent=2))
    return int(any(step.met_expectation is False for step in result.steps))


def register(subparsers: argparse._SubParsersAction) -> None:  # noqa: SLF001
    run = subparsers.add_parser("run", help="run a scripted scenario through the Tether gateway")
    run.add_argument("--scenario", required=True)
    run.add_argument("--gateway", default="http://127.0.0.1:8787")
    run.add_argument("--admin-token")
    run.add_argument("--approver", choices=("human", "policy"), default="policy")
    run.add_argument("--step-delay", type=float, default=0.0)
    run.add_argument("--no-enforce", action="store_true")
    run.add_argument("--sandbox", choices=("local", "docker"), default="local")
    run.set_defaults(handler=_run)
