from __future__ import annotations

import json
from pathlib import Path

import pytest

from tether.models import Contract, StageContext, TrustState


@pytest.fixture
def check_contract() -> Contract:
    return Contract(task="test", read=["src/**", "node_modules/**/README*", "package.json"],
                    write=["src/**"], commands=["npm test", "git push"],
                    network=["docs.python.org", "*.example"], sensitive_paths=[".env*", "**/*.pem"],
                    untrusted_sources=["node_modules/**", "vendor/**", "web:*", "issue:*"])


@pytest.fixture
def context(tmp_path: Path, check_contract: Contract):
    def build(state: TrustState = TrustState.CLEAN) -> StageContext:
        return StageContext(session_id="ses_000000000000", workspace=tmp_path,
                            contract=check_contract, trust_state=state)
    return build


@pytest.fixture
def decision_rows() -> list[dict]:
    return json.loads((Path(__file__).parents[2] / "fixtures" / "decision_table.json").read_text())["rows"]
