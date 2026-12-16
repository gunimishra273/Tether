import type { ReceiptViewProps } from "@/lib/viewmodel";

export default function ReceiptView({ receipt, verify }: ReceiptViewProps) {
  if (!receipt) return <div className="empty-state compact"><span className="eyebrow">No receipt yet</span><p>Finish the session to sign its audit trail and verify the result.</p></div>;
  const value = receipt.signed.receipt;
  const counts = value.counts;
  return <section className="receipt-view">
    <div className="receipt-banner"><span className="receipt-seal">✓</span><div><span className="eyebrow">Signed session receipt</span><h3>{verify ? (verify.ok ? "Verification passed" : "Verification failed") : "Receipt issued"}</h3></div><span className="status-pill">{value.final_trust_state.replaceAll("_", " ")}</span></div>
    <dl className="receipt-grid"><div><dt>Actions</dt><dd>{counts.actions ?? 0} <small>· {counts.allowed ?? 0} allowed / {counts.blocked ?? 0} blocked</small></dd></div><div><dt>Approvals</dt><dd>{counts.approvals_granted ?? 0} granted <small>/ {counts.approvals_denied ?? 0} denied</small></dd></div><div><dt>Contract versions</dt><dd>{value.contracts.map((c) => `v${c.version ?? 1}`).join(" → ") || "—"}</dd></div><div><dt>Head hash</dt><dd><code>{value.log_head_hash}</code></dd></div><div><dt>Commit</dt><dd><code>{value.commit_hash}</code></dd></div><div><dt>Key id</dt><dd><code>{value.key_id}</code></dd></div></dl>
    {verify && <div className="verify-list"><span className="eyebrow">Receipt checks</span>{verify.checks.map((check) => <div className="verify-row" key={check.name}><span className={check.ok ? "verify-ok" : "verify-fail"}>{check.ok ? "✓" : "×"}</span><code>{check.name}</code><span>{check.detail}</span></div>)}</div>}
    <details className="receipt-log"><summary>Audit log · {value.log_entry_count} entries</summary><p>{receipt.audit_log.length} entries included in the signed bundle.</p><code className="receipt-signature">Signature: {receipt.signed.signature}</code></details>
  </section>;
}
