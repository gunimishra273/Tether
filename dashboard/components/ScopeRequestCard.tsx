"use client";
import { useState } from "react";
import type { ScopeRequestCardProps } from "@/lib/viewmodel";
import TrustBadge from "./TrustBadge";
import { formatCountdown, summarizePermission } from "@/lib/format";

export default function ScopeRequestCard({ approval, onResolve, now = new Date() }: ScopeRequestCardProps) {
  const [busy, setBusy] = useState(false); const [error, setError] = useState("");
  const danger = approval.trust_state === "exposed_sensitive" || approval.trust_state === "quarantined";
  const expired = Date.parse(approval.expires_at) <= now.getTime();
  async function resolve(approve: boolean) { setBusy(true); setError(""); try { await onResolve(approval.id, approve); } catch (cause) { setError(cause instanceof Error ? cause.message : "Could not resolve request"); } finally { setBusy(false); } }
  return <article className="request-card scope-request">
    <div className="request-top"><span className="request-icon">＋</span><div className="request-title"><span className="eyebrow">Contract amendment · v{approval.permission ? "next" : "?"}</span><h3>{approval.permission ? summarizePermission(approval.permission) : "Permission requested"}</h3></div><TrustBadge state={approval.trust_state} /></div>
    {danger ? <div className="risk-banner"><strong>High risk · sensitive content has been read</strong><span>Review the untrusted context before granting additional scope.</span></div> : approval.trust_state === "exposed" ? <div className="risk-note">Untrusted content has entered this session. Check the request context.</div> : null}
    <p>{approval.reason}</p>
    {!!approval.untrusted_context?.length && <div className="context-list"><span className="eyebrow">Recent untrusted context</span>{approval.untrusted_context.slice(-3).map((context, index) => <blockquote key={`${context.label}-${index}`}><strong>{context.label}</strong><span>{context.snippet}</span></blockquote>)}</div>}
    <div className="request-detail"><span>Expires</span><span>{formatCountdown(approval.expires_at, now)}</span></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {approval.status !== "pending" || expired ? <div className="resolved-note">{expired ? "This request has expired." : `Request ${approval.status}.`}</div> : <div className="request-actions"><button className="button button-quiet" disabled={busy} onClick={() => resolve(false)}>Deny</button><button className="button button-primary" disabled={busy} onClick={() => resolve(true)}>{busy ? "Sending…" : "Approve scope change"}</button></div>}
  </article>;
}
