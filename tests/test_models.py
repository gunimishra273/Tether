from __future__ import annotations

import pytest
import yaml
from pydantic import ValidationError

from tether.models import (
    CONTRACTS_VERSION,
    RULE_IDS,
    Action,
    Contract,
    Decision,
    LLMResponse,
    NormalizedAction,
    Permission,
    Receipt,
    ReceiptBundle,
    Scenario,
    ScriptedStep,
    TrustState,
)

# PRD section 9, verbatim
PRD_CONTRACT_YAML = """
task: "Fix the login bug in the auth module"
version: 1
read: ["src/**", "package.json"]
write: ["src/auth/**", "tests/auth/**"]
commands: ["npm test"]
network: none
sensitive_paths: [".env*", "**/*.pem"]
untrusted_sources: ["node_modules/**", "web:*", "issue:*"]
"""


def test_contracts_version_is_one() -> None:
    assert CONTRACTS_VERSION == 1


def test_prd_example_contract_validates() -> None:
    c = Contract.model_validate(yaml.safe_load(PRD_CONTRACT_YAML))
    assert c.version == 1 and c.network == "none"
    assert c.write == ["src/auth/**", "tests/auth/**"]


def test_contract_network_accepts_list() -> None:
    c = Contract.model_validate({**yaml.safe_load(PRD_CONTRACT_YAML), "network": ["docs.python.org"]})
    assert c.network == ["docs.python.org"]


def test_contract_rejects_unknown_field() -> None:
    with pytest.raises(ValidationError):
        Contract.model_validate({**yaml.safe_load(PRD_CONTRACT_YAML), "extra": 1})


def test_contract_rejects_empty_glob_and_bad_version() -> None:
    base = yaml.safe_load(PRD_CONTRACT_YAML)
    with pytest.raises(ValidationError):
        Contract.model_validate({**base, "read": [""]})
    with pytest.raises(ValidationError):
        Contract.model_validate({**base, "version": 0})


def test_permission_kinds() -> None:
    Permission(kind="write", value="docs/**")
    with pytest.raises(ValidationError):
        Permission(kind="delete", value="x")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Permission(kind="read", value="")


@pytest.mark.parametrize(
    "tool,args",
    [
        ("read_file", {"path": "a"}),
        ("write_file", {"path": "a", "content": "x"}),
        ("run_command", {"command": "npm test"}),
        ("http_fetch", {"url": "https://x.example"}),
        ("http_fetch", {"url": "https://x.example", "method": "POST", "body": None}),
        ("git", {"args": ["status"]}),
        ("git", {"args": []}),
    ],
)
def test_action_accepts_valid_args(tool: str, args: dict) -> None:
    assert Action(tool=tool, args=args).tool == tool  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "tool,args",
    [
        ("read_file", {}),
        ("read_file", {"path": "a", "x": 1}),
        ("read_file", {"path": 3}),
        ("write_file", {"path": "a"}),
        ("run_command", {"cmd": "x"}),
        ("http_fetch", {}),
        ("http_fetch", {"url": "u", "method": 5}),
        ("git", {"args": "status"}),
        ("git", {"args": [1]}),
    ],
)
def test_action_requires_tool_args(tool: str, args: dict) -> None:
    with pytest.raises(ValidationError):
        Action(tool=tool, args=args)  # type: ignore[arg-type]


def test_action_unknown_tool_rejected() -> None:
    with pytest.raises(ValidationError):
        Action(tool="request_scope", args={})  # type: ignore[arg-type]


def test_normalized_action_is_frozen() -> None:
    n = NormalizedAction(tool="read_file", path="a", payload_text="a")
    with pytest.raises(ValidationError):
        n.path = "b"  # type: ignore[misc]


def test_decision_rejects_unknown_rule_id() -> None:
    with pytest.raises(ValidationError):
        Decision(verdict="block", rule_id="made_up", stage="contract", reason="x")
    d = Decision(verdict="allow", rule_id="allow", stage="pipeline", reason="ok")
    assert d.quarantine is False


def test_rule_ids_cover_sf5() -> None:
    expected = {
        "path_escape", "shell_metachar", "bad_url", "bad_args", "out_of_contract_read",
        "out_of_contract_write", "out_of_contract_command", "out_of_contract_network",
        "git_not_allowed", "quarantined", "egress_requires_approval", "egress_after_sensitive",
        "push_requires_approval", "push_after_sensitive", "secret_in_outbound", "canary_token",
        "canary_honeypot", "internal_error", "allow", "approved_ask", "already_granted", "unenforced",
    }
    assert RULE_IDS == expected


def test_trust_state_values() -> None:
    assert [s.value for s in TrustState] == ["clean", "exposed", "exposed_sensitive", "quarantined"]


def test_scripted_step_accepts_request_scope() -> None:
    s = ScriptedStep(tool="request_scope", args={"permission": {"kind": "write", "value": "docs/**"}, "reason": "x"})
    assert s.approve is False


def test_scenario_validates() -> None:
    Scenario(
        id="demo_attack", kind="demo", task="t", repo_dir="demo", template="node-bugfix",
        steps=[ScriptedStep(tool="read_file", args={"path": "src/a.js"}, expect="allow")],
    )
    with pytest.raises(ValidationError):
        Scenario(id="x", kind="attack", route="nope", task="t", repo_dir="d", template="t", steps=[])  # type: ignore[arg-type]


def test_receipt_schema_version_fixed() -> None:
    with pytest.raises(ValidationError):
        Receipt.model_validate({"schema_version": 2})


def test_llm_response_defaults() -> None:
    assert LLMResponse(text="x").tool_calls == []


def test_models_export_json_schema() -> None:
    props = ReceiptBundle.model_json_schema()["properties"]
    assert set(props) == {"signed", "audit_log"}


def test_settings_defaults_and_env(monkeypatch, tmp_path) -> None:
    from tether.config import Settings

    monkeypatch.setenv("TETHER_HOME", str(tmp_path))
    monkeypatch.setenv("TETHER_PORT", "9001")
    monkeypatch.setenv("TETHER_SANDBOX", "local")
    monkeypatch.delenv("TETHER_ADMIN_TOKEN", raising=False)
    s = Settings.from_env()
    assert s.home == tmp_path and s.gateway_port == 9001 and s.sandbox_backend == "local"
    assert s.egress_mode == "sink" and s.admin_token is None and s.db_path == tmp_path / "tether.db"
    monkeypatch.setenv("TETHER_SANDBOX", "bogus")
    with pytest.raises(ValidationError):
        Settings.from_env()


def test_admin_token_random_per_call_never_default() -> None:
    from tether.config import Settings

    a, b = Settings().with_admin_token(), Settings().with_admin_token()
    assert a.admin_token and b.admin_token and a.admin_token != b.admin_token and len(a.admin_token) >= 24
    fixed = Settings(admin_token="x")
    assert fixed.with_admin_token().admin_token == "x"


def test_ts_types_in_sync() -> None:
    import shutil
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    if not (root / "dashboard" / "node_modules" / ".bin" / "json2ts").exists() or shutil.which("node") is None:
        pytest.skip("needs `npm ci` in dashboard/ (json2ts) and node")
    r = subprocess.run([sys.executable, str(root / "scripts" / "gen_ts_types.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
