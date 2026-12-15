"""Contract amendments and canonical contract serialization."""

from __future__ import annotations

import yaml

from tether.common import canonical_json, sha256_hex
from tether.models import Contract, Permission


def amend(contract: Contract, permission: Permission) -> Contract:
    """Return a version-incremented contract containing one additional permission."""
    value = permission.value.strip()
    if not value:
        raise ValueError("permission value must not be empty")
    if permission.kind == "write" and value in {"**", "*", "**/*"}:
        raise ValueError("catch-all write permissions are not allowed")

    updated = contract.model_dump(mode="json")
    field = {
        "read": "read",
        "write": "write",
        "command": "commands",
        "network": "network",
    }[permission.kind]
    current = updated[field]
    if permission.kind == "network" and current == "none":
        current = []
    if value in current:
        raise ValueError(f"{permission.kind} permission is already granted")
    updated[field] = [*current, value]
    updated["version"] = contract.version + 1
    return Contract.model_validate(updated)


def contract_hash(contract: Contract) -> str:
    """Hash a contract using the shared canonical JSON implementation."""
    return sha256_hex(canonical_json(contract.model_dump(mode="json")))


def load_contract_yaml(text: str) -> Contract:
    """Parse and validate a YAML contract."""
    value = yaml.safe_load(text)
    if not isinstance(value, dict):
        raise ValueError("contract YAML must contain a mapping")
    return Contract.model_validate(value)


def dump_contract_yaml(contract: Contract) -> str:
    """Serialize a contract as readable YAML."""
    return yaml.safe_dump(contract.model_dump(mode="json"), sort_keys=False, allow_unicode=True)
