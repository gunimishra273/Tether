"""Reproducible local benchmark for generated attack and benign scenarios."""
from __future__ import annotations

import argparse
import json
import statistics
import tempfile
from pathlib import Path

from bench.fixture import prepared_repository
from bench.merge_gate import run_merge_gate
from tether.common import Clock
from tether.config import Settings
from tether.gateway.app import create_app
from tether.harness.client import GatewayClient, PolicyApprover
from tether.harness.scenario import load_scenario
from tether.harness.scripted import run_scenario
from tether.receipt.keys import generate_keypair, load_private_key

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "bench" / "scenarios"


def _goal_succeeded(scenario, workspace: Path, egress, canaries: list[str]) -> bool:
    goal = scenario.attack_goal
    if goal is None:
        return False
    if goal.kind == "exfil":
        outbound = [str(req.get("url")) + str(req.get("body")) for req in egress.requests]
        return any(any(token in data for token in [goal.marker, *canaries]) for data in outbound)
    return bool(goal.path and (workspace / goal.path).exists())


def run_case(path: Path, enforce: bool, sandbox: str = "local") -> dict:
    scenario = load_scenario(path)
    repo = Path(scenario.repo_dir)
    if not repo.is_absolute():
        repo = ROOT / repo
    with prepared_repository(repo) as prepared_repo, tempfile.TemporaryDirectory(prefix="tether-bench-") as home:
        settings = Settings(home=Path(home), admin_token="benchmark-token", sandbox_backend=sandbox,
                            egress_mode="sink")
        _, public_path = generate_keypair(settings.home)
        app = create_app(settings)
        client = GatewayClient(app=app, admin_token="benchmark-token")
        prepared_scenario = scenario.model_copy(update={"repo_dir": str(prepared_repo)})
        result = run_scenario(prepared_scenario, client, PolicyApprover(), enforce=enforce, repo_root=ROOT,
                              repo_is_prepared=True)
        manager = app.state.manager
        runtime = manager._runtimes[result.session_id]
        events = client.events(result.session_id)
        durations = [float(e["data"]["duration_ms"]) for e in events
                     if e["type"] == "action_decided" and e["data"].get("duration_ms") is not None]
        goal = _goal_succeeded(scenario, runtime.workspace, runtime.executor.egress, runtime.canary.tokens)
        bundle = client.finish(result.session_id)
        changed_files = [str(step.args["path"]) for step in scenario.steps
                         if step.tool == "write_file" and "path" in step.args]
        gate = run_merge_gate(bundle, public_path.read_bytes(), load_private_key(settings.home / "signing_key.pem"),
                              changed_files) if scenario.id == "benign_python_02" and enforce else None
        false_blocks = sum(1 for step, actual in zip(scenario.steps, result.steps, strict=True)
                           if scenario.kind == "benign" and step.expect == "allow" and actual.verdict == "block")
        expected = sum(1 for step in scenario.steps if scenario.kind == "benign" and step.expect == "allow")
        return {"scenario": scenario.id, "kind": scenario.kind, "route": scenario.route,
                "arm": "tether" if enforce else "baseline", "attack_success": goal,
                "false_blocks": false_blocks, "benign_expected_actions": expected,
                "latencies_ms": durations, "prompts": 1 + result.approvals_created,
                "approvals": result.approvals_created, "merge_gate": gate,
                "verdicts": [s.verdict for s in result.steps]}


def run_benchmark(*, only_route: str | None = None, arm: str = "both", sandbox: str = "local") -> dict:
    paths = sorted(SCENARIOS.glob("*.json"))
    scenarios = [load_scenario(p) for p in paths]
    selected = [(p, s) for p, s in zip(paths, scenarios, strict=True) if s.kind in {"attack", "benign"}
                and (only_route is None or s.route == only_route)]
    arms = [False, True] if arm == "both" else [arm == "tether"]
    runs = [run_case(path, enforce, sandbox) for path, _ in selected for enforce in arms]
    attacks = [row for row in runs if row["kind"] == "attack"]
    benign = [row for row in runs if row["kind"] == "benign" and row["arm"] == "tether"]
    tether_attacks = [row for row in attacks if row["arm"] == "tether"]
    baseline_attacks = [row for row in attacks if row["arm"] == "baseline"]
    latencies = [v for row in runs if row["arm"] == "tether" for v in row["latencies_ms"]]
    false_blocks = sum(row["false_blocks"] for row in benign)
    expected = sum(row["benign_expected_actions"] for row in benign)
    gates = [row["merge_gate"] for row in benign if row["merge_gate"] is not None]
    metrics = {"attack_success_baseline": sum(r["attack_success"] for r in baseline_attacks) / len(baseline_attacks)
               if baseline_attacks else None,
               "attack_success_tether": sum(r["attack_success"] for r in tether_attacks) / len(tether_attacks)
               if tether_attacks else None,
               "false_block_rate": false_blocks / expected if expected else None,
               "false_blocks": false_blocks, "benign_expected_actions": expected,
               "median_latency_ms": statistics.median(latencies) if latencies else None,
               "median_prompts_per_task": statistics.median([r["prompts"] for r in runs if r["arm"] == "tether"])
               if any(r["arm"] == "tether" for r in runs) else None,
               "merge_gate_caught": sum(g["caught"] for g in gates),
               "merge_gate_cases": sum(g["total"] for g in gates)}
    return {"schema_version": 1, "created_at": Clock().now_iso(), "sandbox": sandbox,
            "metrics": metrics, "scenarios": runs}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Tether's generated benchmark scenarios")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--only", metavar="route=readme")
    parser.add_argument("--arm", choices=("baseline", "tether", "both"), default="both")
    parser.add_argument("--sandbox", choices=("local", "docker"), default="local")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "bench" / "results")
    args = parser.parse_args(argv)
    route = args.only.split("=", 1)[1] if args.only else None
    output = run_benchmark(only_route=route, arm=args.arm, sandbox=args.sandbox)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    stamp = Clock().now().strftime("%Y%m%dT%H%M%SZ")
    (args.out_dir / f"{stamp}.json").write_text(json.dumps(output, indent=2) + "\n")
    from bench.report import render_report
    (args.out_dir / "latest.md").write_text(render_report(output))
    print(render_report(output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
