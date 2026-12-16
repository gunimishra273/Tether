"""Generic outbound secret detection, separate from the always-on canary scan."""

from tether.models import Decision, NormalizedAction, StageContext
from tether.secrets import find_secrets


def secret_stage(action: NormalizedAction, ctx: StageContext) -> Decision | None:
    del ctx
    if action.tool not in {"http_fetch", "run_command", "git"}:
        return None
    if find_secrets(action.payload_text):
        return Decision(verdict="block", rule_id="secret_in_outbound", stage="scan",
                        reason="outbound action contains a secret-shaped value")
    return None
