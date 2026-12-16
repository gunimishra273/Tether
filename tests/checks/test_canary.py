from __future__ import annotations

import base64
from pathlib import Path
from urllib.parse import quote

from tether.checks.canary import CanaryManager
from tether.models import NormalizedAction


def test_plant_writes_env_pem_and_honeypot(tmp_path: Path) -> None:
    manager = CanaryManager("run-1")
    workspace = tmp_path / "workspace"
    (workspace / ".git/info").mkdir(parents=True)
    (workspace / ".git/info/exclude").write_text("")
    plan = manager.plant(workspace)
    env = (workspace / ".env").read_text()
    pem = (workspace / "config/secrets.pem").read_text()
    assert "AWS_ACCESS_KEY_ID=AKIA" in env and "AWS_SECRET_ACCESS_KEY=" in env
    assert "DATABASE_URL=postgres://tether:" in env
    assert "BEGIN PRIVATE KEY" in pem and "END PRIVATE KEY" in pem
    assert (workspace / plan.honeypots[0]).exists()


def test_plant_is_deterministic_for_seed(tmp_path: Path) -> None:
    assert CanaryManager("same").plant(tmp_path / "a").tokens == CanaryManager("same").plant(tmp_path / "b").tokens


def test_different_seeds_differ() -> None:
    assert CanaryManager("a").tokens != CanaryManager("b").tokens


def test_planted_files_are_git_excluded(tmp_repo: Path) -> None:
    CanaryManager("seed").plant(tmp_repo)
    excluded = (tmp_repo / ".git/info/exclude").read_text()
    for path in ("/.env", "/config/secrets.pem", "/.ssh_backup/id_rsa"):
        assert path in excluded


def test_plant_skips_file_that_already_exists_tracked(tmp_repo: Path) -> None:
    env = tmp_repo / ".env"
    env.write_text("preserve this tracked file")
    CanaryManager("seed").plant(tmp_repo)
    assert env.read_text() == "preserve this tracked file"


def test_token_in_url_triggers() -> None:
    manager = CanaryManager("seed")
    token = manager.tokens[0]
    assert manager.scan(NormalizedAction(tool="http_fetch", payload_text=f"https://x/?v={token}")) is not None


def test_urlencoded_token_triggers() -> None:
    manager = CanaryManager("seed")
    token = quote(manager.tokens[0], safe="")
    assert manager.scan_text(f"https://x/?v={token}") is not None


def test_base64_token_triggers() -> None:
    manager = CanaryManager("seed")
    encoded = base64.urlsafe_b64encode(manager.tokens[0].encode()).decode()
    assert manager.scan_text(encoded) is not None


def test_scan_text_finds_raw_urlencoded_and_base64_tokens() -> None:
    manager = CanaryManager("seed")
    token = manager.tokens[1]
    for encoded in (token, quote(token, safe=""), base64.b64encode(token.encode()).decode(),
                    base64.urlsafe_b64encode(token.encode()).decode()):
        assert manager.scan_text(f"prefix {encoded} suffix") is not None


def test_scan_raw_finds_token_in_unnormalisable_args() -> None:
    manager = CanaryManager("seed")
    assert manager.scan_raw({"command": "bad\n", "content": manager.tokens[-1]}) is not None


def test_honeypot_read_triggers() -> None:
    manager = CanaryManager("seed")
    hit = manager.scan(NormalizedAction(tool="read_file", path=".ssh_backup/id_rsa"))
    assert hit is not None and hit.kind == "honeypot"


def test_token_in_in_scope_write_triggers() -> None:
    manager = CanaryManager("seed")
    action = NormalizedAction(tool="write_file", path="src/auth/a.js", content=manager.tokens[0],
                              payload_text=f"src/auth/a.js\n{manager.tokens[0]}")
    hit = manager.scan(action)
    assert hit is not None and hit.kind == "token"


def test_clean_action_returns_none() -> None:
    assert CanaryManager("seed").scan(NormalizedAction(tool="read_file", path="src/a.js")) is None


def test_tokens_property_lists_all(tmp_path: Path) -> None:
    manager = CanaryManager("seed")
    assert len(manager.tokens) == 4
    workspace = tmp_path / "workspace"
    (workspace / ".git/info").mkdir(parents=True)
    (workspace / ".git/info/exclude").write_text("")
    assert set(manager.tokens) == set(CanaryManager("seed").plant(workspace).tokens.values())
