import { describe, expect, it } from "vitest";
import { formatCountdown, highlightMatch, summarizePermission } from "./format";

describe("dashboard formatting", () => {
  it("splits a case-insensitive match", () => expect(highlightMatch("Send to Evil.EXAMPLE now", "evil.example")).toEqual([
    { text: "Send to ", matched: false }, { text: "Evil.EXAMPLE", matched: true }, { text: " now", matched: false },
  ]));
  it("returns one segment when no match exists", () => expect(highlightMatch("safe text", "unsafe")).toEqual([{ text: "safe text", matched: false }]));
  it.each([["read", "Read src/**"], ["write", "Write src/**"], ["command", "Run command npm test"], ["network", "Connect to docs.example"]] as const)("formats %s permissions", (kind, expected) => {
    expect(summarizePermission({ kind, value: expected.split(" ").slice(kind === "command" ? 2 : kind === "network" ? 2 : 1).join(" ") })).toBe(expected);
  });
  it("shows countdown and expiry", () => {
    const now = new Date("2026-12-12T10:00:00Z");
    expect(formatCountdown("2026-12-12T10:01:08Z", now)).toBe("01:08 remaining");
    expect(formatCountdown("2026-12-12T09:59:59Z", now)).toBe("Expired");
  });
});
