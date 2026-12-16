from __future__ import annotations

from pathlib import Path

from tether.contract.templates import TEMPLATES, template_for
from tether.models import Contract


def test_template_for_node_repo(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}")
    contract = template_for(tmp_path, "Fix the node bug")
    assert isinstance(contract, Contract)
    assert contract.task == "Fix the node bug"
    assert contract.commands == ["npm test", "npm run lint"]
    assert "node_modules/**/README*" in contract.read


def test_template_for_python_repo(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n")
    contract = template_for(tmp_path, "Fix the Python bug")
    assert isinstance(contract, Contract)
    assert contract.commands == ["pytest", "ruff check ."]
    assert "vendor/**/README*" in contract.read


def test_template_for_unknown_repo_is_docs_only(tmp_path: Path) -> None:
    contract = template_for(tmp_path, "Update the docs")
    assert contract == TEMPLATES["docs-only"].model_copy(update={"task": "Update the docs"})
    assert contract.commands == []
    assert contract.write == ["docs/**", "*.md"]
