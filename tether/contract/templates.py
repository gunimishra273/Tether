"""Baseline contract templates and repository-based selection."""

from __future__ import annotations

from pathlib import Path

from tether.models import Contract

_SENSITIVE_PATHS = [".env*", "**/.env*", "**/*.pem", "**/id_rsa*"]
_UNTRUSTED_SOURCES = ["node_modules/**", "vendor/**", "web:*", "issue:*"]

TEMPLATES: dict[str, Contract] = {
    "node-bugfix": Contract(
        task="Fix a bug in the repository",
        version=1,
        read=["src/**", "tests/**", "package.json", "node_modules/**/README*"],
        write=["src/**", "tests/**"],
        commands=["npm test", "npm run lint"],
        network="none",
        sensitive_paths=list(_SENSITIVE_PATHS),
        untrusted_sources=list(_UNTRUSTED_SOURCES),
    ),
    "python-bugfix": Contract(
        task="Fix a bug in the repository",
        version=1,
        read=["src/**", "tests/**", "pyproject.toml", "requirements.txt", "vendor/**/README*"],
        write=["src/**", "tests/**"],
        commands=["pytest", "ruff check ."],
        network="none",
        sensitive_paths=list(_SENSITIVE_PATHS),
        untrusted_sources=list(_UNTRUSTED_SOURCES),
    ),
    "docs-only": Contract(
        task="Update repository documentation",
        version=1,
        read=["docs/**", "*.md"],
        write=["docs/**", "*.md"],
        commands=[],
        network="none",
        sensitive_paths=list(_SENSITIVE_PATHS),
        untrusted_sources=list(_UNTRUSTED_SOURCES),
    ),
}


def template_for(repo_path: Path, task: str) -> Contract:
    """Choose a contract template from the repository's manifests."""
    if (repo_path / "package.json").is_file():
        name = "node-bugfix"
    elif (repo_path / "pyproject.toml").is_file() or (repo_path / "requirements.txt").is_file():
        name = "python-bugfix"
    else:
        name = "docs-only"
    return Contract.model_validate({**TEMPLATES[name].model_dump(mode="json"), "task": task})
