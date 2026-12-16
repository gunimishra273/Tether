import type { ApprovalView, LogEntry, ReceiptBundle, SessionView, TraceLink, TrustState, VerifyResult } from "./types";
import type { FeedItem, SessionViewModel } from "./viewmodel";

const empty = (): SessionViewModel => ({ session: null, trust_state: "clean", feed: [], pending: [], traces: {}, receipt: null, verify: null, last_seq: 0 });
const record = (data: Record<string, unknown>, key: string): unknown => data[key];
const text = (value: unknown, fallback = ""): string => typeof value === "string" ? value : fallback;
const knownEvents = new Set(["session_started", "contract_proposed", "contract_approved", "contract_amended", "action_decided", "tool_executed", "approval_requested", "approval_resolved", "trust_changed", "canary_triggered", "trace_linked", "receipt_signed", "session_finished"]);

function feedItem(entry: LogEntry): FeedItem {
  const d = entry.data as Record<string, unknown>;
  const kindByType: Record<string, FeedItem["kind"]> = {
    session_started: "session", contract_proposed: "contract", contract_approved: "contract", contract_amended: "contract",
    action_decided: "action", tool_executed: "tool", approval_requested: "approval", approval_resolved: "approval",
    trust_changed: "trust", canary_triggered: "canary", trace_linked: "trace", receipt_signed: "receipt", session_finished: "session",
  };
  const verdict = d.verdict === "allow" || d.verdict === "block" || d.verdict === "ask" ? d.verdict : undefined;
  const tool = text(d.tool) || undefined;
  const summary = entry.type === "action_decided" ? `${tool ?? "Action"}: ${text(d.reason)}`
    : entry.type === "trust_changed" ? `Trust ${text(d.from_state)} → ${text(d.to_state)} (${text(d.cause)})`
      : entry.type === "approval_requested" ? `${text(d.kind)} approval requested: ${text(d.reason)}`
        : entry.type === "approval_resolved" ? `Approval ${d.approved ? "approved" : "denied"}`
          : entry.type === "trace_linked" ? "Source trace attached"
            : entry.type === "tool_executed" ? text(d.output_preview, "Tool completed")
              : entry.type.replaceAll("_", " ");
  return { seq: entry.seq, ts: entry.ts, type: entry.type, kind: kindByType[entry.type] ?? "session", verdict,
    rule_id: text(d.rule_id) || undefined, tool, summary, action_hash: text(d.action_hash) || undefined, entry };
}

export function reduce(events: LogEntry[]): SessionViewModel {
  const state = empty();
  const pending = new Map<string, ApprovalView>();
  const contracts = new Map<number, SessionView["contract"]>();
  for (const entry of [...events].sort((a, b) => a.seq - b.seq)) {
    if (entry.seq <= state.last_seq) continue;
    state.last_seq = entry.seq;
    if (knownEvents.has(entry.type)) state.feed.push(feedItem(entry));
    const d = entry.data as Record<string, unknown>;
    switch (entry.type) {
      case "session_started":
        state.session = { ...(state.session ?? {} as SessionView), id: entry.session_id, task: text(d.task), repo_path: text(d.repo_path), base_commit: text(d.base_commit) || null, enforce: Boolean(d.enforce), status: "awaiting_approval", trust_state: state.trust_state, contract_version: 1, counts: {}, contract: { task: text(d.task), version: 1, read: [], write: [], commands: [], network: "none", sensitive_paths: [], untrusted_sources: [] } };
        break;
      case "contract_proposed": {
        const c = record(d, "contract") as SessionView["contract"];
        contracts.set(c.version ?? 1, c);
        if (state.session) state.session = { ...state.session, contract: c, contract_version: c.version ?? 1 };
        break;
      }
      case "contract_approved": {
        const c = record(d, "contract") as SessionView["contract"];
        contracts.set(c.version ?? Number(d.version), c);
        if (state.session) state.session = { ...state.session, contract: c, contract_version: Number(d.version), status: "active" };
        break;
      }
      case "contract_amended": {
        const version = Number(d.to_version);
        const prior = state.session?.contract;
        const permission = d.permission as { kind: string; value: string } | undefined;
        if (prior && permission) {
          const field = permission.kind === "command" ? "commands" : permission.kind === "network" ? "network" : permission.kind;
          const next = { ...prior, version };
          if (field === "network") next.network = prior.network === "none" || !prior.network ? [permission.value] : [...prior.network, permission.value];
          else if (field in next) (next as unknown as Record<string, unknown>)[field] = [...((next as unknown as Record<string, string[]>)[field] ?? []), permission.value];
          contracts.set(version, next);
          state.session = { ...state.session!, contract: next, contract_version: version };
        }
        break;
      }
      case "trust_changed":
        state.trust_state = text(d.to_state, "clean") as TrustState;
        if (state.session) state.session = { ...state.session, trust_state: state.trust_state, status: state.trust_state === "quarantined" ? "quarantined" : state.session.status };
        break;
      case "approval_requested": {
        const approval: ApprovalView = { id: text(d.approval_id), session_id: entry.session_id, kind: d.kind as ApprovalView["kind"], status: "pending", created_at: entry.ts, expires_at: text(d.expires_at), permission: d.permission as ApprovalView["permission"], reason: text(d.reason), rule_id: text(d.rule_id) || null, trust_state: (text(d.trust_state, state.trust_state) as TrustState), action_hash: text(d.action_hash) || null, untrusted_context: (d.untrusted_context as ApprovalView["untrusted_context"]) ?? [] };
        pending.set(approval.id, approval);
        break;
      }
      case "approval_resolved": {
        const id = text(d.approval_id);
        const prior = pending.get(id);
        if (prior) pending.set(id, { ...prior, status: d.approved ? "approved" : "denied" });
        pending.delete(id);
        break;
      }
      case "trace_linked": state.traces[text(d.action_hash)] = d.links as TraceLink[]; break;
      case "session_finished": if (state.session && state.session.status !== "quarantined") state.session = { ...state.session, status: "finished" }; break;
    }
    if (entry.type === "receipt_signed" && state.receipt) { /* receipt endpoint supplies the signed bundle */ }
  }
  state.pending = [...pending.values()].filter((item) => item.status === "pending");
  return state;
}

export function attachReceipt(state: SessionViewModel, receipt: ReceiptBundle | null, verify: VerifyResult | null): SessionViewModel {
  return { ...state, receipt, verify };
}
