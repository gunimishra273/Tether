import { describe, expect, it } from "vitest";
import { reduce } from "./reduce";
import type { LogEntry } from "./types";

const entry = (seq: number, type: string, data: Record<string, unknown>): LogEntry => ({ seq, ts: `2026-12-12T10:00:${String(seq).padStart(2, "0")}.000Z`, session_id: "ses_test", type, data, hash: String(seq), prev_hash: String(seq - 1) });

describe("session event reducer", () => {
  it("builds action feed rows", () => expect(reduce([entry(1, "action_decided", { action_hash: "h1", tool: "read_file", args: {}, verdict: "block", reason: "outside scope", rule_id: "out_of_contract_read", stage: "contract", trust_state: "clean" })]).feed[0]).toMatchObject({ verdict: "block", rule_id: "out_of_contract_read", summary: "read_file: outside scope" }));
  it("follows trust_changed transitions", () => expect(reduce([entry(1, "trust_changed", { from_state: "clean", to_state: "exposed", cause: "untrusted_read", flags: {} })]).trust_state).toBe("exposed"));
  it("adds and removes a resolved approval", () => {
    const requested = entry(1, "approval_requested", { approval_id: "apr_1", kind: "action", expires_at: "2099-01-01", reason: "confirm", trust_state: "clean" });
    const resolved = entry(2, "approval_resolved", { approval_id: "apr_1", kind: "action", approved: true });
    expect(reduce([requested]).pending).toHaveLength(1);
    expect(reduce([requested, resolved]).pending).toEqual([]);
  });
  it("uses the latest contract version after amendment", () => {
    const c = { task: "task", version: 1, read: [], write: [], commands: [], network: "none" as const, sensitive_paths: [], untrusted_sources: [] };
    const result = reduce([entry(1, "session_started", { task: "task", repo_path: "/repo", base_commit: null, enforce: true }), entry(2, "contract_proposed", { contract: c, source: "template" }), entry(3, "contract_approved", { contract: c, version: 1, contract_hash: "h", edited: false }), entry(4, "contract_amended", { to_version: 2, from_version: 1, approval_id: "a", contract_hash: "h2", permission: { kind: "write", value: "docs/**" } })]);
    expect(result.session?.contract.version).toBe(2);
    expect(result.session?.contract.write).toContain("docs/**");
  });
  it("keys traces by action hash", () => expect(reduce([entry(1, "trace_linked", { action_hash: "a1", links: [{ source: "README.md", line: 7, snippet: "x", matched: "x" }] })]).traces.a1).toHaveLength(1));
  it("ignores unknown event types while tracking sequence", () => {
    const result = reduce([entry(4, "future_event", {})]);
    expect(result.feed).toEqual([]); expect(result.last_seq).toBe(4);
  });
  it("tracks the highest sequence even when replay entries arrive out of order", () => expect(reduce([entry(5, "unknown", {}), entry(2, "unknown", {})]).last_seq).toBe(5));
});
