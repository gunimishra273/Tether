"use client";
import { useState, type FormEvent } from "react";
import type { ContractMode, SessionView } from "@/lib/types";

export default function NewTaskForm({ onCreated }: { onCreated(session: SessionView): void }) {
  const [task, setTask] = useState(""); const [repoPath, setRepoPath] = useState(""); const [template, setTemplate] = useState("default");
  const [mode, setMode] = useState<ContractMode>("template"); const [busy, setBusy] = useState(false); const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault(); if (!task.trim() || !repoPath.trim()) return;
    setBusy(true); setError("");
    try {
      const { api } = await import("@/lib/api");
      onCreated(await api.createSession({ task: task.trim(), repo_path: repoPath.trim(), template, contract_mode: mode, enforce: true }));
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Could not create session"); }
    finally { setBusy(false); }
  }
  return <form className="panel new-task" onSubmit={submit}>
    <div className="panel-heading"><div><span className="eyebrow">Start a guarded session</span><h2>What should the agent do?</h2></div><span className="step-index">01 <i>/ 02</i></span></div>
    <label className="field-label">Task<textarea value={task} onChange={(e) => setTask(e.target.value)} required rows={3} placeholder="Describe the change in plain language" /></label>
    <div className="form-row"><label className="field-label">Repository path<input value={repoPath} onChange={(e) => setRepoPath(e.target.value)} required placeholder="/workspace/my-project" /></label>
      <label className="field-label">Contract source<select value={mode} onChange={(e) => setMode(e.target.value as ContractMode)}><option value="template">Template</option><option value="planner">Planner</option></select></label>
      <label className="field-label">Template<select value={template} onChange={(e) => setTemplate(e.target.value)}><option value="default">Default</option></select></label></div>
    {error && <p className="form-error" role="alert">{error}</p>}
    <div className="contract-footer"><span className="subtle">No tool access begins until you approve its contract.</span><button className="button button-primary" disabled={busy || !task.trim() || !repoPath.trim()}>{busy ? "Creating…" : "Create permission slip →"}</button></div>
  </form>;
}
