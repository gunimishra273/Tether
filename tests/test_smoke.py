from __future__ import annotations

import importlib
import pkgutil

import tether
from tether import cli


def test_all_subpackages_import() -> None:
    names = [m.name for m in pkgutil.walk_packages(tether.__path__, "tether.")]
    assert "tether.models" in names and "tether.checks" in names
    for name in names:
        importlib.import_module(name)


def test_cli_main_exists_and_help_has_subtitle(capsys) -> None:
    assert callable(cli.main)
    rc = cli.main([])
    out = capsys.readouterr().out
    assert rc == 0
    assert "task-bound contracts for AI coding agents" in out


def test_every_test_area_is_a_package() -> None:
    from pathlib import Path

    tests = Path(__file__).parent
    areas = ["contract", "audit", "receipt", "verify", "checks", "sandbox", "gateway", "harness", "planner", "bench", "e2e", "conformance"]
    assert (tests / "__init__.py").is_file()
    for a in areas:
        assert (tests / a / "__init__.py").is_file(), a
