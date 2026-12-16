import type { ApprovalView, Contract, CreateSessionRequest, ReceiptBundle, ResolveRequest, SessionView, VerifyResult } from "./types";

const baseUrl = (process.env.NEXT_PUBLIC_GATEWAY_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
let adminToken: string | undefined;

/** Kept in module memory only. Never persist the gateway admin token. */
export function setAdminToken(token: string): void { adminToken = token || undefined; }
export function hasAdminToken(): boolean { return Boolean(adminToken); }

async function request<T>(path: string, init?: RequestInit, admin = false): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body) headers.set("Content-Type", "application/json");
  if (admin && adminToken) headers.set("X-Tether-Admin", adminToken);
  const response = await fetch(`${baseUrl}${path}`, { ...init, headers, cache: "no-store" });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(detail || `Gateway returned ${response.status}`);
  }
  return response.json() as Promise<T>;
}

export const api = {
  listSessions: () => request<SessionView[]>("/sessions"),
  createSession: (input: CreateSessionRequest) => request<SessionView>("/sessions", { method: "POST", body: JSON.stringify(input) }),
  getSession: (id: string) => request<SessionView>(`/sessions/${encodeURIComponent(id)}`),
  getEvents: (id: string, after = 0) => request<import("./types").LogEntry[]>(`/sessions/${encodeURIComponent(id)}/events?after=${after}`),
  approveContract: (id: string, contract: Contract) => request<SessionView>(`/sessions/${encodeURIComponent(id)}/contract/approve`, { method: "POST", body: JSON.stringify({ contract }) }, true),
  resolveApproval: (id: string, approve: boolean) => request<ApprovalView>(`/approvals/${encodeURIComponent(id)}/resolve`, { method: "POST", body: JSON.stringify({ approve } satisfies ResolveRequest) }, true),
  finish: (id: string) => request<ReceiptBundle>(`/sessions/${encodeURIComponent(id)}/finish`, { method: "POST" }),
  getReceipt: (id: string) => request<ReceiptBundle>(`/sessions/${encodeURIComponent(id)}/receipt`),
  verifyReceipt: (id: string) => request<VerifyResult>(`/sessions/${encodeURIComponent(id)}/receipt/verify`),
};
