"""Load benchmark scenario JSON using the frozen shared scenario models."""
from __future__ import annotations

import json
from pathlib import Path

from tether.models import Scenario


def load_scenario(path: Path) -> Scenario:
    return Scenario.model_validate(json.loads(path.read_text(encoding="utf-8")))
