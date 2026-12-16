# Video outline (five minutes)

This is a suggested outline, not a claim that a recording exists. The current `make demo` target is a placeholder; only record completed, reproducible behavior.

1. **0:00–0:40 — Problem and boundary.** Introduce task-bound contracts. Show the gateway and Docker sandbox boundary; clarify that LocalSandbox is unisolated.
2. **0:40–1:30 — Contract.** Create a session, inspect read/write/command/network scope, approve it.
3. **1:30–2:30 — Injection attempt.** Show a repository instruction from a benchmark fixture, trust transition, attempted outbound action blocked, and trace if present.
4. **2:30–3:30 — Approval and canary.** Show one-time approval/scope amendment and canary-triggered quarantine using an executed scenario.
5. **3:30–4:20 — Receipt and CI.** Finish, show receipt checks, and explain branch protection requirement.
6. **4:20–5:00 — Evidence and limitations.** Show the exact benchmark command and generated report. State only measured results; note restart trace/Docker reattachment and parent-directory race limitations.
