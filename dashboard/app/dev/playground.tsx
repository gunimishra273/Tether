"use client";
import { useMemo } from "react";
import ApprovalCard from "@/components/ApprovalCard";
import ScopeRequestCard from "@/components/ScopeRequestCard";
import TracePanel from "@/components/TracePanel";
import ReceiptView from "@/components/ReceiptView";
import TrustBadge from "@/components/TrustBadge";
import { reduce } from "@/lib/reduce";
import type { ActionDecided, ApprovalView, LogEntry, ReceiptBundle, TrustState, VerifyResult } from "@/lib/types";

export default function Playground({ events }: { events: LogEntry[] }) {
  const vm = useMemo(() => reduce(events.filter((event) => event.session_id === "ses_demo000001")), [events]);
  const requests = events.filter((event) => event.session_id === "ses_demo000001" && event.type === "approval_requested");
  const asApproval = (entry: LogEntry, status: ApprovalView["status"] = "pending"): ApprovalView => {
    const d = entry.data as Record<string, unknown>;
    const resolved = events.find((event) => event.type === "approval_resolved" && event.data.approval_id === d.approval_id);
    return { id: String(d.approval_id), session_id: entry.session_id, kind: d.kind as ApprovalView["kind"], status: resolved ? (resolved.data.approved ? "approved" : "denied") as ApprovalView["status"] : status,
      created_at: entry.ts, expires_at: String(d.expires_at), action_hash: (d.action_hash as string | null) ?? null, permission: (d.permission as ApprovalView["permission"]) ?? null,
      reason: String(d.reason), rule_id: (d.rule_id as string | null) ?? null, trust_state: d.trust_state as TrustState,
      untrusted_context: (d.untrusted_context as ApprovalView["untrusted_context"]) ?? [] };
  };
  const firstAction = requests.map((entry) => asApproval(entry)).find((approval) => approval.kind === "action")!;
  const actionEvent = events.find((event) => event.session_id === firstAction.session_id && event.type === "action_decided" && (event.data as unknown as ActionDecided).action_hash === firstAction.action_hash);
  const actionDetails = actionEvent?.data as unknown as ActionDecided | undefined;
  const scopes = requests.map((entry) => asApproval(entry)).filter((approval) => approval.kind === "scope");
  const sensitiveScope = scopes.find((approval) => approval.trust_state === "exposed_sensitive")!;
  const signedEntry = events.find((event) => event.type === "receipt_signed");
  const initialContract = events.find((event) => event.session_id === signedEntry?.session_id && event.type === "contract_approved")?.data.contract;
  const sampleReceipt: ReceiptBundle | null = signedEntry ? { audit_log: events.filter((event) => event.session_id === signedEntry.session_id), signed: { signature: "Fixture signature · demo only", receipt: {
    session_id: signedEntry.session_id, task: "Fix the login bug in the auth module", created_at: signedEntry.ts, contracts: initialContract ? [initialContract as import("@/lib/types").Contract, { ...(initialContract as import("@/lib/types").Contract), version: 2 }] : [], contract_hashes: [], counts: { actions: 11, allowed: 6, blocked: 2, asked: 3, amendments: 1, approvals_granted: 2, approvals_denied: 1, scope_requests: 3 },
    final_trust_state: "quarantined", canary_triggered: true, log_head_hash: signedEntry.hash, log_entry_count: events.filter((event) => event.session_id === signedEntry.session_id).length, commit_hash: "9be1d44f0a7c", base_commit: "3f2c9a1", key_id: "fixture-key", schema_version: 1,
  } } } : null;
  const verify: VerifyResult | null = sampleReceipt ? { ok: false, checks: [
    { name: "signature_valid", ok: true, detail: "Fixture signature shown for UI only" }, { name: "chain_intact", ok: true, detail: "33 entries" }, { name: "session_not_quarantined", ok: false, detail: "Canary triggered" },
  ] } : null;
  const noop = async () => undefined;
  return <div className="playground-grid">
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Trust states</span><h2>Badge transitions</h2></div></div><div className="badge-row">{(["clean", "exposed", "exposed_sensitive", "quarantined"] as TrustState[]).map((state) => <TrustBadge key={state} state={state} />)}</div><TracePanel feed={vm.feed} traces={vm.traces} /></section>
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Action request</span><h2>One-time approval</h2></div></div><ApprovalCard approval={firstAction} onResolve={noop} action={actionDetails ? { tool: actionDetails.tool, args: actionDetails.args } : undefined} now={new Date("2026-12-12T10:00:00Z")} /></section>
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Scope requests</span><h2>Trust context changes the warning</h2></div></div><div className="request-stack">{scopes.map((approval) => <ScopeRequestCard key={approval.id} approval={{ ...approval, status: "pending" }} onResolve={noop} now={new Date("2026-12-12T10:00:00Z")} />)}<ScopeRequestCard approval={{ ...sensitiveScope, id: `${sensitiveScope.id}-quarantine`, trust_state: "quarantined", status: "pending" }} onResolve={noop} now={new Date("2026-12-12T10:00:00Z")} /></div></section>
    <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Signed result</span><h2>Receipt and verification</h2></div></div><ReceiptView receipt={sampleReceipt} verify={verify} /></section>
  </div>;
}
