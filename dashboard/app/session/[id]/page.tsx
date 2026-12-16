"use client";
import { useEffect, useMemo, useState } from "react";
import { useParams } from "next/navigation";
import Shell from "@/components/Shell";
import Feed from "@/components/Feed";
import TrustBadge from "@/components/TrustBadge";
import ContractApproval from "@/components/ContractApproval";
import ApprovalCard from "@/components/ApprovalCard";
import ScopeRequestCard from "@/components/ScopeRequestCard";
import TracePanel from "@/components/TracePanel";
import ReceiptView from "@/components/ReceiptView";
import { api } from "@/lib/api";
import { attachReceipt, reduce } from "@/lib/reduce";
import { useSessionEvents } from "@/lib/ws";
import type { ActionDecided, LogEntry } from "@/lib/types";
import type { SessionViewModel } from "@/lib/viewmodel";

export default function SessionPage() {
  const params = useParams<{ id: string }>(); const id = params.id;
  const { events: entries, loading, error: loadError, refresh } = useSessionEvents(id);
  const [error, setError] = useState(""); const [busy, setBusy] = useState(false);
  const vm = useMemo(() => reduce(entries), [entries]);
  const [receiptState, setReceiptState] = useState<{ receipt: import("@/lib/types").ReceiptBundle | null; verify: import("@/lib/types").VerifyResult | null }>({ receipt: null, verify: null });
  useEffect(() => { if (vm.session?.status === "finished" || vm.session?.status === "quarantined") { api.getReceipt(id).then(async (receipt) => setReceiptState({ receipt, verify: await api.verifyReceipt(id) })).catch(() => undefined); } }, [id, vm.session?.status]);
  const view: SessionViewModel = attachReceipt(vm, receiptState.receipt, receiptState.verify);
  async function approveContract(contract: import("@/lib/types").Contract) { setBusy(true); try { await api.approveContract(id, contract); await refresh(); } finally { setBusy(false); } }
  async function resolve(approvalId: string, approve: boolean) { await api.resolveApproval(approvalId, approve); await refresh(); }
  async function finish() { setBusy(true); try { const receipt = await api.finish(id); setReceiptState({ receipt, verify: await api.verifyReceipt(id) }); await refresh(); } catch (cause) { setError(cause instanceof Error ? cause.message : "Could not finish session"); } finally { setBusy(false); } }
  return <Shell><div className="page-wrap session-page">
    <a className="back-link" href="/">← All sessions</a>
    {loading ? <div className="loading-state"><span className="spinner" />Connecting to gateway…</div> : (loadError || error) && !vm.session ? <div className="panel error-panel"><h2>Could not load session</h2><p>{loadError || error}</p><button className="button button-quiet" onClick={() => { setError(""); void refresh().catch(() => undefined); }}>Try again</button></div> : vm.session && <>
      <section className="session-heading"><div><span className="eyebrow">SESSION · {vm.session.id}</span><h1>{vm.session.task}</h1><p className="subtle">{vm.session.repo_path} <span className="dot-separator">·</span> contract v{vm.session.contract_version}</p></div><div className="session-status"><TrustBadge state={view.trust_state} /><span className="status-pill">{vm.session.status.replaceAll("_", " ")}</span></div></section>
      {vm.session.status === "awaiting_approval" && <ContractApproval contract={vm.session.contract} onApprove={approveContract} busy={busy} />}
      <div className="session-columns"><div className="session-primary">
        <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Live audit stream</span><h2>Session activity</h2></div><span className="live-indicator"><i /> LIVE</span></div><Feed items={view.feed} /></section>
        {!!view.pending.length && <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Human decision required</span><h2>Requests <span className="count-badge">{view.pending.length}</span></h2></div></div><div className="request-stack">{view.pending.map((approval) => {
          if (approval.kind === "scope") return <ScopeRequestCard key={approval.id} approval={approval} onResolve={resolve} />;
          const decision = view.feed.find((item) => item.type === "action_decided" && (item.entry.data as unknown as ActionDecided).action_hash === approval.action_hash);
          const data = decision?.entry.data as unknown as ActionDecided | undefined;
          return <ApprovalCard key={approval.id} approval={approval} onResolve={resolve} action={data ? { tool: data.tool, args: data.args } : undefined} />;
        })}</div></section>}
        <section className="panel"><div className="panel-heading"><div><span className="eyebrow">Source context</span><h2>Trace panel</h2></div></div><TracePanel feed={view.feed} traces={view.traces} /></section>
      </div><aside className="session-aside"><section className="panel receipt-panel"><div className="panel-heading"><div><span className="eyebrow">Session closeout</span><h2>Receipt</h2></div></div><ReceiptView receipt={view.receipt} verify={view.verify} />{vm.session.status === "active" && <button className="button button-quiet full-button" disabled={busy} onClick={finish}>{busy ? "Finishing…" : "Finish session & sign receipt"}</button>}</section>
        <section className="panel contract-summary"><span className="eyebrow">Current contract · v{vm.session.contract_version}</span><h3>Allowed boundaries</h3>{(["read", "write", "commands", "network", "sensitive_paths", "untrusted_sources"] as const).map((key) => <div className="summary-list" key={key}><span>{key.replaceAll("_", " ")}</span><div>{key === "network" ? (!vm.session!.contract.network || vm.session!.contract.network === "none" ? <code>none</code> : vm.session!.contract.network.map((x) => <code key={x}>{x}</code>)) : vm.session!.contract[key].length ? vm.session!.contract[key].map((x) => <code key={x}>{x}</code>) : <span className="subtle">none</span>}</div></div>)}</section>
      </aside></div>
    </>}
  </div></Shell>;
}
