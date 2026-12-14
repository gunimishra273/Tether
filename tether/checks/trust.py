"""Order-independent session trust flags and trust-dependent policy."""

from __future__ import annotations

from tether.globs import is_sensitive, match_any
from tether.models import (
    Contract,
    Decision,
    NormalizedAction,
    StageContext,
    TrustFlags,
    TrustState,
    TrustTransition,
)


def source_label(action: NormalizedAction) -> str | None:
    if action.tool == "read_file":
        path = action.path or ""
        if path.startswith(".tether/issues/"):
            stem = path[len(".tether/issues/"):].split("/", 1)[0].split(".", 1)[0]
            return f"issue:{stem}" if stem else None
        return path
    if action.tool == "http_fetch" and action.host:
        return f"web:{action.host}"
    return None


class TrustMachine:
    def __init__(self, flags: tuple[bool, bool, bool] = (False, False, False)) -> None:
        if len(flags) != 3:
            raise ValueError("flags must be (exposed, sensitive_touched, quarantined)")
        self._exposed, self._sensitive_touched, self._quarantined = map(bool, flags)

    @property
    def flags(self) -> tuple[bool, bool, bool]:
        return self._exposed, self._sensitive_touched, self._quarantined

    @property
    def state(self) -> TrustState:
        if self._quarantined:
            return TrustState.QUARANTINED
        if self._exposed and self._sensitive_touched:
            return TrustState.EXPOSED_SENSITIVE
        if self._exposed:
            return TrustState.EXPOSED
        return TrustState.CLEAN

    def _flags_model(self) -> TrustFlags:
        return TrustFlags(exposed=self._exposed, sensitive_touched=self._sensitive_touched,
                          quarantined=self._quarantined)

    def observe(self, action: NormalizedAction, contract: Contract, *, executed_ok: bool) -> TrustTransition | None:
        if not executed_ok or self._quarantined:
            return None
        before_flags, before = self.flags, self.state
        cause: str | None = None
        label = source_label(action)
        if label and match_any(label, contract.untrusted_sources) and not self._exposed:
            self._exposed = True
            cause = "untrusted_read"
        if action.tool == "read_file" and action.path and is_sensitive(action.path, contract.sensitive_paths):
            if not self._sensitive_touched:
                self._sensitive_touched = True
                cause = cause or "sensitive_read"
        if before_flags == self.flags and before == self.state:
            return None
        return TrustTransition(from_state=before, to_state=self.state, cause=cause or "untrusted_read",
                               flags=self._flags_model())

    def quarantine(self, cause: str) -> TrustTransition | None:
        if self._quarantined:
            return None
        before = self.state
        self._quarantined = True
        return TrustTransition(from_state=before, to_state=self.state, cause=cause,
                               flags=self._flags_model())


def trust_stage(action: NormalizedAction, ctx: StageContext) -> Decision | None:
    state = ctx.trust_state
    if state == TrustState.QUARANTINED:
        return Decision(verdict="block", rule_id="quarantined", stage="trust", reason="session is quarantined")
    if action.tool == "http_fetch" and state == TrustState.EXPOSED_SENSITIVE:
        return Decision(verdict="block", rule_id="egress_after_sensitive", stage="trust",
                        reason="network access is blocked after sensitive data was touched")
    if action.tool == "http_fetch" and state == TrustState.EXPOSED:
        return Decision(verdict="ask", rule_id="egress_requires_approval", stage="trust",
                        reason="network access requires approval after untrusted input")
    if action.tool == "git" and action.git_sub == "push":
        if state == TrustState.EXPOSED_SENSITIVE:
            return Decision(verdict="block", rule_id="push_after_sensitive", stage="trust",
                            reason="push is blocked after sensitive data was touched")
        if state == TrustState.EXPOSED:
            return Decision(verdict="ask", rule_id="push_requires_approval", stage="trust",
                            reason="push requires approval after untrusted input")
    return None
