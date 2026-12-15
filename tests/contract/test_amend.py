from __future__ import annotations

import pytest

from tether.contract.amend import amend, contract_hash, dump_contract_yaml, load_contract_yaml
from tether.contract.templates import TEMPLATES
from tether.models import Permission


def test_amend_bumps_version_and_appends_glob() -> None:
    original = TEMPLATES["node-bugfix"]
    updated = amend(original, Permission(kind="write", value="docs/**"))
    assert updated.version == original.version + 1
    assert updated.write == [*original.write, "docs/**"]
    assert updated is not original


def test_amend_network_from_none_becomes_list() -> None:
    updated = amend(TEMPLATES["docs-only"], Permission(kind="network", value="docs.python.org"))
    assert updated.network == ["docs.python.org"]


@pytest.mark.parametrize("value", ["**", "*", "**/*"])
def test_amend_rejects_catch_all_write(value: str) -> None:
    with pytest.raises(ValueError, match="catch-all"):
        amend(TEMPLATES["docs-only"], Permission(kind="write", value=value))


def test_amend_rejects_already_granted() -> None:
    with pytest.raises(ValueError, match="already granted"):
        amend(TEMPLATES["node-bugfix"], Permission(kind="read", value="src/**"))


def test_amend_rejects_empty_value() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        amend(TEMPLATES["docs-only"], Permission(kind="read", value=" "))


def test_amend_does_not_mutate_input() -> None:
    original = TEMPLATES["node-bugfix"]
    original_dump = original.model_dump(mode="json")
    updated = amend(original, Permission(kind="write", value="docs/**"))
    assert original.model_dump(mode="json") == original_dump
    assert updated.write != original.write


def test_contract_hash_stable_across_key_order() -> None:
    contract = TEMPLATES["docs-only"]
    reordered = type(contract).model_validate(dict(reversed(list(contract.model_dump(mode="json").items()))))
    assert contract_hash(contract) == contract_hash(reordered)


def test_yaml_roundtrip_matches_prd_example() -> None:
    source = """
task: "Fix the login bug in the auth module"
version: 1
read: ["src/**", "package.json"]
write: ["src/auth/**", "tests/auth/**"]
commands: ["npm test"]
network: none
sensitive_paths: [".env*", "**/*.pem"]
untrusted_sources: ["node_modules/**", "web:*", "issue:*"]
"""
    contract = load_contract_yaml(source)
    assert load_contract_yaml(dump_contract_yaml(contract)) == contract
    assert contract.version == 1 and contract.network == "none"
