"use client";
import { useEffect, useState } from "react";
import Shell from "@/components/Shell";
import NewTaskForm from "@/components/NewTaskForm";
import TrustBadge from "@/components/TrustBadge";
import { api } from "@/lib/api";
import type { SessionView } from "@/lib/types";

export default function Home() {
  const [sessions, setSessions] = useState<SessionView[]>([]); const [error, setError] = useState("");
  useEffect(() => { api.listSessions().then(setSessions).catch((cause) => setError(cause.message)); }, []);
  return <Shell><div className="page-wrap home-page">
    <div className="home-intro"><div><span className="eyebrow">LOCAL CONTROL PLANE <span className="eyebrow-rule" /></span><h1>Keep every agent<br /><em>inside its task.</em></h1><p>Give coding agents a human-approved contract. Watch each action pass through the gateway.</p></div><div className="intro-stamp"><span>POLICY</span><b>01</b><span>ALWAYS ON</span></div></div>
    <div className="home-grid"><div><NewTaskForm onCreated={(session) => { window.location.assign(`/session/${encodeURIComponent(session.id)}`); }} />
      <section className="recent-section"><div className="section-heading"><div><span className="eyebrow">Your workspace</span><h2>Recent sessions</h2></div><span className="count-badge">{sessions.length}</span></div>
        {error && <div className="inline-error" role="status">Gateway unavailable · {error}</div>}
        {!sessions.length && !error ? <div className="empty-state"><p>No sessions yet. Create one to draft its permission slip.</p></div> : <div className="session-list">{sessions.map((session) => <a href={`/session/${encodeURIComponent(session.id)}`} className="session-row" key={session.id}><div className="session-row-icon">{session.status === "quarantined" ? "!" : "↗"}</div><div className="session-row-main"><strong>{session.task}</strong><span>{session.repo_path} · v{session.contract_version}</span></div><TrustBadge state={session.trust_state} /><span className="session-state">{session.status.replaceAll("_", " ")}</span><span className="row-arrow">→</span></a>)}</div>}
      </section></div><aside className="home-aside"><div className="aside-kicker"><span className="signal-dot" /> THE TETHER LOOP</div><ol className="loop-list"><li><span>01</span><div><b>Define</b><small>Task and repository</small></div></li><li><span>02</span><div><b>Approve</b><small>Review the permission slip</small></div></li><li><span>03</span><div><b>Observe</b><small>Decisions, trust, and trace</small></div></li><li><span>04</span><div><b>Verify</b><small>Signed receipt at closeout</small></div></li></ol><div className="aside-note"><span className="note-mark">↳</span><p>Every action is checked at the gateway. The model never decides what is allowed.</p></div></aside></div>
  </div></Shell>;
}
