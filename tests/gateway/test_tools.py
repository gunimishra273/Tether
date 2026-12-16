from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from tether.config import Settings
from tether.gateway.tools import RealEgress, SinkEgress, ToolExecutor, make_egress
from tether.models import EgressResponse, ExecResult, NormalizedAction


class FakeSandbox:
    def __init__(self) -> None:
        self.argv: list[str] | None = None
        self.cwd: Path | None = None

    def start(self, workspace: Path) -> None:
        self.cwd = workspace

    def exec(self, argv: list[str], timeout_s: int = 60) -> ExecResult:
        self.argv = argv
        return ExecResult(exit_code=0, stdout="out", stderr="err", duration_ms=1)

    def stop(self) -> None:
        pass


class FakeEgress:
    def send(self, method: str, url: str, body: str | None) -> EgressResponse:
        return EgressResponse(status=200, text="ok")


def make_test_symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
        return
    except OSError:
        if sys.platform != "win32":
            raise
    import ctypes

    create_link = ctypes.WinDLL("kernel32", use_last_error=True).CreateSymbolicLinkW
    create_link.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    create_link.restype = ctypes.c_ubyte
    flags = 0x2 | (0x1 if directory else 0)  # allow unprivileged creation where supported
    if not create_link(str(link), str(target), flags):
        import pytest

        pytest.skip("Windows symlink creation is unavailable to this user")


def executor(tmp_path: Path, max_output_bytes: int = 65536) -> tuple[ToolExecutor, FakeSandbox]:
    sandbox = FakeSandbox()
    return ToolExecutor(sandbox, FakeEgress(), Settings(sandbox_backend="local", max_output_bytes=max_output_bytes)), sandbox


def test_read_file_returns_text(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("hello")
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="read_file", path="a.txt"), tmp_path)
    assert result.ok and result.output == "hello"


def test_read_truncates_at_limit(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("abcdef")
    tool, _ = executor(tmp_path, max_output_bytes=3)
    result = tool.execute(NormalizedAction(tool="read_file", path="a.txt"), tmp_path)
    assert result.output == "abc" and result.truncated


def test_read_missing_file_is_not_ok(tmp_path: Path) -> None:
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="read_file", path="missing"), tmp_path)
    assert not result.ok and result.output == "ENOENT"


def test_write_creates_parent_dirs(tmp_path: Path) -> None:
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="write_file", path="a/b.txt", content="hi"), tmp_path)
    assert result.ok and (tmp_path / "a" / "b.txt").read_text() == "hi"


def test_run_command_passes_argv_not_shell(tmp_path: Path) -> None:
    tool, sandbox = executor(tmp_path)
    tool.execute(NormalizedAction(tool="run_command", command="npm test"), tmp_path)
    assert sandbox.argv == ["npm", "test"]


def test_git_status_includes_subcommand(tmp_path: Path) -> None:
    tool, sandbox = executor(tmp_path)
    tool.execute(NormalizedAction(tool="git", git_sub="status", git_args=["--short"]), tmp_path)
    assert sandbox.argv == ["git", "status", "--short"]


def test_git_add_includes_subcommand(tmp_path: Path) -> None:
    tool, sandbox = executor(tmp_path)
    tool.execute(NormalizedAction(tool="git", git_sub="add", git_args=["src/file.py"]), tmp_path)
    assert sandbox.argv == ["git", "add", "src/file.py"]


@pytest.mark.parametrize(
    ("git_sub", "git_args"),
    [("diff", ["--stat"]), ("log", ["--oneline"]), ("push", [])],
)
def test_other_git_subcommands_are_included(tmp_path: Path, git_sub: str, git_args: list[str]) -> None:
    tool, sandbox = executor(tmp_path)
    tool.execute(NormalizedAction(tool="git", git_sub=git_sub, git_args=git_args), tmp_path)
    assert sandbox.argv == ["git", git_sub, *git_args]


def test_sink_records_and_serves_fixture() -> None:
    sink = SinkEgress({"https://example.test/api": "fixture"})
    response = sink.send("GET", "https://example.test/api/v1", None)
    assert response.status == 200 and response.text == "fixture"
    assert sink.requests == [{"method": "GET", "url": "https://example.test/api/v1", "body": None}]


def test_sink_unknown_url_returns_404_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("socket opened")

    monkeypatch.setattr(socket, "socket", forbidden)
    response = SinkEgress().send("GET", "https://example.test", None)
    assert response.status == 404


def test_egress_defaults_to_sink_and_real_mode_is_explicit(settings: Settings) -> None:
    assert isinstance(make_egress(settings), SinkEgress)
    assert isinstance(make_egress(settings.model_copy(update={"egress_mode": "real"})), RealEgress)


def test_http_fetch_uses_egress_transport(tmp_path: Path) -> None:
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="http_fetch", url="https://example.test"), tmp_path)
    assert result.ok and result.output == "ok"


def test_final_component_symlink_write_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_text("safe")
    link = tmp_path / "link.txt"
    make_test_symlink(link, target)
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="write_file", path="link.txt", content="bad"), tmp_path)
    assert not result.ok
    assert target.read_text() == "safe"


def test_read_refuses_symlink_resolving_outside_workspace(tmp_path: Path) -> None:
    elsewhere = tmp_path.parent / (tmp_path.name + "-outside")
    elsewhere.write_text("private")
    make_test_symlink(tmp_path / "link", elsewhere)
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="read_file", path="link"), tmp_path)
    assert not result.ok


def test_commit_message_has_tether_session_trailer(tmp_path: Path) -> None:
    tool, sandbox = executor(tmp_path)
    tool.execute(NormalizedAction(tool="git", git_sub="commit", git_args=["-m", "message"]), tmp_path, "ses_123")
    assert sandbox.argv == [
        "git", "-c", "user.name=tether-agent", "-c", "user.email=agent@tether.local",
        "commit", "-m", "message", "-m", "Tether-Session: ses_123",
    ]


def test_read_directory_lists_entries(tmp_path: Path) -> None:
    (tmp_path / "folder").mkdir()
    (tmp_path / "folder" / "a").touch()
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="read_file", path="folder"), tmp_path)
    assert result.ok and result.output == "a"


def test_path_traversal_is_refused(tmp_path: Path) -> None:
    tool, _ = executor(tmp_path)
    result = tool.execute(NormalizedAction(tool="write_file", path="../outside", content="x"), tmp_path)
    assert not result.ok


def test_executor_contains_no_shell_or_os_system_calls() -> None:
    source = Path("tether/gateway/tools.py").read_text(encoding="utf-8")
    assert "shell=True" not in source
    assert "os.system(" not in source
