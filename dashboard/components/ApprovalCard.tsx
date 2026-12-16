"use client";
import { useState } from "react";
import type { ApprovalCardProps } from "@/lib/viewmodel";
import TrustBadge from "./TrustBadge";
import { formatCountdown } from "@/lib/format";

interface ActionDetails { tool: string; args: Record<string, unknown> }

export default function ApprovalCard({ approval, onResolve, now = new Date(), action }: ApprovalCardProps & { action?: ActionDetails }) {
  const [busy, setBusy] = useState(false); const [error, setError] = useState("");
  const resolved = approval.status !== "pending" || Date.parse(approval.expires_at) <= now.getTime();
  async function resolve(approve: boolean) { setBusy(true); setError(""); try { await onResolve(approval.id, approve); } catch (cause) { setError(cause instanceof Error ? cause.message : "Could not resolve approval"); } finally { setBusy(false); } }
  return <article className="request-card action-request">
    <div className="request-top"><span className="request-icon">↗</span><div className="request-title"><span className="eyebrow">Action approval</span><h3>{approval.rule_id ?? "Agent action"}</h3></div><TrustBadge state={approval.trust_state} /></div>
    <p>{approval.reason}</p>
    {action ? <div className="approval-action-summary"><span className="eyebrow">Requested action</span><strong>{action.tool}</strong><code>{Object.entries(action.args).map(([key, value]) => `${key}: ${typeof value === "string" ? value : JSON.stringify(value)}`).join(" · ") || "No arguments"}</code></div> : <div className="approval-action-summary"><span className="eyebrow">Requested action</span><strong>Action details unavailable</strong></div>}
    <div className="request-detail"><span>Action hash</span><code>{approval.action_hash ?? "Unavailable"}</code></div>
    <div className="request-detail"><span>Expires</span><span>{formatCountdown(approval.expires_at, now)}</span></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {resolved ? <div className="resolved-note">{approval.status === "pending" ? "This request has expired." : `Request ${approval.status}.`}</div> : <div className="request-actions"><button className="button button-quiet" disabled={busy} onClick={() => resolve(false)}>Deny</button><button className="button button-primary" disabled={busy} onClick={() => resolve(true)}>{busy ? "Sending…" : "Approve once"}</button></div>}
  </article>;
}
