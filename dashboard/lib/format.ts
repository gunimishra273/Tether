import type { Permission } from "./types";

export interface Segment { text: string; matched: boolean }

export function highlightMatch(snippet: string, matched: string): Segment[] {
  if (!matched) return [{ text: snippet, matched: false }];
  const start = snippet.toLocaleLowerCase().indexOf(matched.toLocaleLowerCase());
  if (start < 0) return [{ text: snippet, matched: false }];
  const end = start + matched.length;
  return [
    ...(start ? [{ text: snippet.slice(0, start), matched: false }] : []),
    { text: snippet.slice(start, end), matched: true },
    ...(end < snippet.length ? [{ text: snippet.slice(end), matched: false }] : []),
  ];
}

export function summarizePermission(p: Permission): string {
  const labels = { read: "Read", write: "Write", command: "Run command", network: "Connect to" };
  return `${labels[p.kind]} ${p.value}`;
}

export function formatCountdown(expiresAt: string, now: Date): string {
  const seconds = Math.max(0, Math.ceil((Date.parse(expiresAt) - now.getTime()) / 1000));
  if (!Number.isFinite(seconds)) return "Expiry unavailable";
  return seconds === 0 ? "Expired" : `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")} remaining`;
}
