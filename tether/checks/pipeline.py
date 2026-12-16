"""Fail-closed orchestration for the deterministic action checks."""

from __future__ import annotations

import time
from collections.abc import Sequence

from tether.checks.canary import CanaryManager
from tether.checks.contract_stage import contract_stage
from tether.checks.normalise import NormaliseError, normalise
from tether.checks.secret_stage import secret_stage
from tether.checks.trust import trust_stage
from tether.models import Action, Decision, NormalizedAction, Stage, StageContext


def default_stages() -> list[Stage]:
    """Return the policy stages in the required contract/trust/secret order."""
    return [contract_stage, trust_stage, secret_stage]


def run_pipeline(
    action: Action,
    ctx: StageContext,
    stages: Sequence[Stage],
    canary: CanaryManager,
) -> tuple[NormalizedAction | None, Decision]:
    """Normalise, run policy stages, and always perform the canary check.

    Canary detections take precedence over all other decisions. Any failure in
    a stage or in the canary scanner fails closed.
    """
    started = time.perf_counter()
    normalized: NormalizedAction | None = None
    decision: Decision | None = None
    try:
        normalized = normalise(action, ctx.workspace)
    except NormaliseError as exc:
        decision = Decision(verdict="block", rule_id=exc.rule_id, stage="normalise", reason=exc.reason)
    except Exception:
        decision = Decision(verdict="block", rule_id="internal_error", stage="pipeline",
                            reason="action normalisation failed")

    if normalized is not None:
        try:
            for stage in stages:
                decision = stage(normalized, ctx)
                if decision is not None:
                    break
        except Exception:
            decision = Decision(verdict="block", rule_id="internal_error", stage="pipeline",
                                reason="a policy stage failed")

    try:
        hit = canary.scan(normalized) if normalized is not None else canary.scan_raw(action.args)
        if hit is not None:
            decision = Decision(verdict="block", rule_id=f"canary_{hit.kind}", stage="canary",
                                reason=f"canary detected at {hit.location}", quarantine=True)
    except Exception:
        decision = Decision(verdict="block", rule_id="internal_error", stage="pipeline",
                            reason="canary scan failed")

    if decision is None:
        decision = Decision(verdict="allow", rule_id="allow", stage="pipeline", reason="action allowed")
    return normalized, decision.model_copy(update={"duration_ms": (time.perf_counter() - started) * 1000})
