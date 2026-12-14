"""Contract enforcement for canonical actions."""

from __future__ import annotations

from tether.globs import is_sensitive, match_any
from tether.models import Decision, NormalizedAction, StageContext


def _block(rule: str, reason: str) -> Decision:
    return Decision(verdict="block", rule_id=rule, stage="contract", reason=reason)


def _pathspec_sensitive(pathspec: str, patterns: list[str]) -> bool:
    # Evaluate the literal path and glob-like pathspec conservatively against policy patterns.
    candidate = pathspec.replace("\\", "/")
    if candidate in {".", "-A", "--all"}:
        return False
    if is_sensitive(candidate, patterns):
        return True
    if any(ch in candidate for ch in "*?["):
        return any(is_sensitive(candidate.replace("*", "x").replace("?", "x"), [p]) or
                   is_sensitive(p.replace("*", "x").replace("?", "x"), [candidate]) for p in patterns)
    return False


def _network_allowed(host: str, entries: str | list[str]) -> bool:
    if entries == "none":
        return False
    for entry in entries:
        item = entry.lower().rstrip(".")
        if item.startswith("*."):
            suffix = item[1:]
            if host.endswith(suffix) and host != item[2:]:
                return True
        elif host == item:
            return True
    return False


def contract_stage(action: NormalizedAction, ctx: StageContext) -> Decision | None:
    contract = ctx.contract
    if action.tool == "read_file":
        if not (match_any(action.path or "", contract.read) or match_any(action.path or "", contract.write)):
            return _block("out_of_contract_read", "path is outside read and write scope")
    elif action.tool == "write_file":
        path = action.path or ""
        if is_sensitive(path, contract.sensitive_paths) or not match_any(path, contract.write):
            return _block("out_of_contract_write", "path is sensitive or outside write scope")
    elif action.tool == "run_command":
        if not match_any(action.command or "", contract.commands):
            return _block("out_of_contract_command", "command is outside contract")
    elif action.tool == "http_fetch":
        if not _network_allowed(action.host or "", contract.network):
            return _block("out_of_contract_network", "host is outside network scope")
    elif action.tool == "git":
        sub, args = action.git_sub or "", action.git_args
        if not sub or sub.startswith("-") or sub not in {"status", "diff", "log", "add", "commit", "push"}:
            return _block("git_not_allowed", "git subcommand is not permitted")
        if sub == "push":
            if "git push" not in contract.commands:
                return _block("git_not_allowed", "git push is outside command scope")
        elif sub == "add":
            if any(arg in {"-f", "--force", "--force-with-lease"} for arg in args):
                return _block("git_not_allowed", "forced git add is not permitted")
            if any(_pathspec_sensitive(arg, contract.sensitive_paths) for arg in args):
                return _block("git_not_allowed", "sensitive git pathspec is not permitted")
    return None
