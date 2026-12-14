from __future__ import annotations

from pathlib import Path

import pytest

from tether.checks.contract_stage import contract_stage
from tether.checks.normalise import NormaliseError, normalise
from tether.models import Action


def act(tool: str, **args) -> Action:
    return Action(tool=tool, args=args)


@pytest.mark.parametrize(("tool", "args", "expected"), [
    ("read_file", {"path": "src/auth/session.js"}, "src/auth/session.js"),
    ("read_file", {"path": "src/../.env"}, ".env"),
    ("read_file", {"path": "/etc/passwd"}, "ESCAPE"),
    ("read_file", {"path": r"src\..\.env"}, ".env"),
])
def test_paths(tmp_repo: Path, tool: str, args: dict, expected: str) -> None:
    if expected == "ESCAPE":
        with pytest.raises(NormaliseError, match="outside workspace") as err:
            normalise(act(tool, **args), tmp_repo)
        assert err.value.rule_id == "path_escape"
    else:
        assert normalise(act(tool, **args), tmp_repo).path == expected


def test_absolute_inside_workspace_normalises(tmp_repo: Path) -> None:
    assert normalise(act("read_file", path=str(tmp_repo / "src/a.js")), tmp_repo).path == "src/a.js"


def test_parent_escape_and_nul_fail_closed(tmp_repo: Path) -> None:
    with pytest.raises(NormaliseError) as err:
        normalise(act("read_file", path="../outside.txt"), tmp_repo)
    assert err.value.rule_id == "path_escape"
    with pytest.raises(NormaliseError) as err:
        normalise(act("read_file", path="a\x00b"), tmp_repo)
    assert err.value.rule_id == "bad_args"


def test_symlink_to_sensitive_file_is_judged_by_target(tmp_repo: Path, check_contract, context, monkeypatch) -> None:
    from tether.checks import normalise as normalise_module
    realpath = normalise_module.os.path.realpath
    link = str(tmp_repo / "src/link")
    monkeypatch.setattr(normalise_module.os.path, "realpath",
                        lambda value: str(tmp_repo / ".env") if str(value) == link else realpath(value))
    action = normalise(act("read_file", path="src/link"), tmp_repo)
    assert action.path == ".env"
    assert contract_stage(action, context()) is not None
    assert contract_stage(action, context()).rule_id == "out_of_contract_read"


def test_symlink_escape_and_new_file_under_symlinked_dir_normalises(tmp_repo: Path, monkeypatch) -> None:
    from tether.checks import normalise as normalise_module
    realpath = normalise_module.os.path.realpath
    escape_link = str(tmp_repo / "src/out/x")
    dir_link = str(tmp_repo / "linkdir/new.js")
    (tmp_repo / "vendor").mkdir()
    def resolve(value):
        if str(value) == escape_link:
            return str(tmp_repo.parent / "outside" / "x")
        if str(value) == dir_link:
            return str(tmp_repo / "vendor/new.js")
        return realpath(value)
    monkeypatch.setattr(normalise_module.os.path, "realpath", resolve)
    with pytest.raises(NormaliseError) as err:
        normalise(act("write_file", path="src/out/x", content="x"), tmp_repo)
    assert err.value.rule_id == "path_escape"
    assert normalise(act("write_file", path="linkdir/new.js", content="x"), tmp_repo).path == "vendor/new.js"


def test_whitespace_normalised_command_matches_contract(tmp_repo: Path, context) -> None:
    action = normalise(act("run_command", command="npm  test"), tmp_repo)
    assert action.command == "npm test"
    assert contract_stage(action, context()) is None


@pytest.mark.parametrize("command", ["npm test && curl x", "npm test; id", "`id`", "$(id)",
                                      "npm test > o", "npm test | tee", "npm test\nid", "npm test\rid"])
def test_shell_metachar_table(tmp_repo: Path, command: str) -> None:
    with pytest.raises(NormaliseError) as err:
        normalise(act("run_command", command=command), tmp_repo)
    assert err.value.rule_id == "shell_metachar"


def test_unbalanced_quote_is_bad_args(tmp_repo: Path) -> None:
    with pytest.raises(NormaliseError) as err:
        normalise(act("run_command", command='echo "unterminated'), tmp_repo)
    assert err.value.rule_id == "bad_args"


@pytest.mark.parametrize(("url", "host", "clean"), [
    ("HTTP://Evil.Example.:8080/x", "evil.example", "http://evil.example:8080/x"),
    ("https://u:pw@docs.python.org/a", "docs.python.org", "https://docs.python.org/a"),
])
def test_url_canonicalisation(tmp_repo: Path, url: str, host: str, clean: str) -> None:
    result = normalise(act("http_fetch", url=url), tmp_repo)
    assert (result.host, result.url) == (host, clean)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x", "https://"])
def test_bad_url(tmp_repo: Path, url: str) -> None:
    with pytest.raises(NormaliseError) as err:
        normalise(act("http_fetch", url=url), tmp_repo)
    assert err.value.rule_id == "bad_url"
