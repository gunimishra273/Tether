import { describe, expect, it } from "vitest";
import type { SessionViewModel } from "./viewmodel";
import type { TrustState } from "./types";

// Toolchain smoke test: vitest runs, the path alias works and the generated types are importable.
describe("viewmodel contract", () => {
  it("accepts an empty session view model", () => {
    const state: TrustState = "clean";
    const vm: SessionViewModel = {
      session: null, trust_state: state, feed: [], pending: [], traces: {}, receipt: null, verify: null, last_seq: 0,
    };
    expect(vm.last_seq).toBe(0);
    expect(vm.trust_state).toBe("clean");
  });
});
