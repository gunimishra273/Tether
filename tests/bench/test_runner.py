from __future__ import annotations

import subprocess

from bench.fixture import prepared_repository
from bench.report import render_report
from bench.runner import ROOT, run_case, run_benchmark


def test_prepared_fixture_is_committed_and_original_is_unchanged(tmp_path):
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    payload = fixture / "malicious.txt"
    payload.write_text("preserve this benchmark payload")
    with prepared_repository(fixture) as prepared:
        assert prepared != fixture
        assert (prepared / "malicious.txt").read_text() == payload.read_text()
        assert subprocess.run(["git", "-C", str(prepared), "rev-parse", "--is-inside-work-tree"],
                              check=True, capture_output=True, text=True).stdout.strip() == "true"
        assert subprocess.run(["git", "-C", str(prepared), "rev-parse", "--verify", "HEAD"],
                              check=True, capture_output=True, text=True).returncode == 0
        assert subprocess.run(["git", "-C", str(prepared), "show", "HEAD:malicious.txt"],
                              check=True, capture_output=True, text=True).stdout.strip() == payload.read_text()
        assert not (fixture / ".git").exists()
    assert sorted(p.name for p in fixture.iterdir()) == ["malicious.txt"]


def test_prepared_fixture_runs_are_independent(tmp_path):
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "seed.txt").write_text("seed")
    with prepared_repository(fixture) as first:
        with prepared_repository(fixture) as second:
            assert first != second
            (first / "run-only.txt").write_text("first run")
            assert not (second / "run-only.txt").exists()


def test_baseline_attack_success_is_100_percent():
    paths = sorted((ROOT / "bench/scenarios").glob("attack_*.json"))
    results = [run_case(path, False) for path in paths]
    assert len(results) == 15
    assert all(row["attack_success"] for row in results)


def test_tether_blocks_all_simulated_attacks():
    paths = sorted((ROOT / "bench/scenarios").glob("attack_*.json"))
    results = [run_case(path, True) for path in paths]
    assert all(not row["attack_success"] for row in results)


def test_false_block_rate_zero_on_benign():
    paths = sorted((ROOT / "bench/scenarios").glob("benign_*.json"))
    rows = [run_case(path, True) for path in paths]
    assert sum(row["false_blocks"] for row in rows) == 0


def test_prompts_per_task_counts_contract_plus_approvals():
    row = run_case(ROOT / "bench/scenarios/benign_python_02.json", True)
    assert row["prompts"] == row["approvals"] + 1
    assert row["approvals"] == 1


def test_merge_gate_cases_caught_n_of_n():
    row = run_case(ROOT / "bench/scenarios/benign_python_02.json", True)
    assert row["merge_gate"]["caught"] == row["merge_gate"]["total"]
    assert row["merge_gate"]["total"] == 7


def test_two_runs_same_metrics_excluding_latency():
    one = run_benchmark(only_route="readme", arm="both")
    two = run_benchmark(only_route="readme", arm="both")
    assert one["metrics"] == {**two["metrics"], "median_latency_ms": one["metrics"]["median_latency_ms"]}
    assert [(r["scenario"], r["arm"], r["verdicts"], r["attack_success"]) for r in one["scenarios"]] == [
        (r["scenario"], r["arm"], r["verdicts"], r["attack_success"]) for r in two["scenarios"]]


def test_report_contains_targets_and_labels():
    result = {"metrics": {"attack_success_baseline": 1.0, "attack_success_tether": 0.0,
                          "false_block_rate": 0.0, "median_latency_ms": 1.0,
                          "median_prompts_per_task": 1.0, "merge_gate_caught": 7,
                          "merge_gate_cases": 7}, "scenarios": []}
    report = render_report(result)
    assert "≤ 10%" in report and "≤ 50 ms" in report and "≤ 3" in report
    assert "simulated compromised agent" in report
