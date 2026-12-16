"use client";
import { useState } from "react";
import type { Contract } from "@/lib/types";

const fields = ["read", "write", "commands", "sensitive_paths", "untrusted_sources"] as const;
type ListField = typeof fields[number];

export default function ContractApproval({ contract, onApprove, busy = false }: { contract: Contract; onApprove(contract: Contract): Promise<void>; busy?: boolean }) {
  const [draft, setDraft] = useState(contract);
  const [network, setNetwork] = useState(!contract.network || contract.network === "none" ? "" : contract.network.join("\n"));
  const [error, setError] = useState("");
  function update(field: ListField, value: string) { setDraft((current) => ({ ...current, [field]: value.split("\n").map((line) => line.trim()).filter(Boolean) })); }
  async function approve() {
    setError("");
    try { await onApprove({ ...draft, network: network.trim() ? network.split("\n").map((line) => line.trim()).filter(Boolean) : "none" }); }
    catch (cause) { setError(cause instanceof Error ? cause.message : "Could not approve contract"); }
  }
  return <section className="panel contract-panel" aria-labelledby="contract-title">
    <div className="panel-heading"><div><span className="eyebrow">Permission slip · v{draft.version ?? 1}</span><h2 id="contract-title">Review the contract</h2></div><span className="status-pill pending-pill">Awaiting approval</span></div>
    <p className="subtle">The gateway will enforce these boundaries for every agent action.</p>
    <label className="field-label">Task<textarea value={draft.task} onChange={(e) => setDraft({ ...draft, task: e.target.value })} rows={2} /></label>
    <div className="contract-grid">{fields.map((field) => <label className="field-label" key={field}>{field.replaceAll("_", " ")}<textarea value={draft[field].join("\n")} onChange={(e) => update(field, e.target.value)} rows={3} placeholder="One pattern per line" /></label>)}
      <label className="field-label">network<textarea value={network} onChange={(e) => setNetwork(e.target.value)} rows={3} placeholder="none, or one host per line" /></label></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    <div className="contract-footer"><span className="subtle">Blank network means <code>none</code>.</span><button className="button button-primary" onClick={approve} disabled={busy}>{busy ? "Approving…" : "Approve contract"}</button></div>
  </section>;
}
