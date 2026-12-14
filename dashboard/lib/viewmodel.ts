// View-model contract between the reducer/shell (WP5, task T9) and the components (WP6, task T10).
// FROZEN after WP0. Field names are snake_case, exactly as in the gateway API (no mapping layer).
import type {
  ApprovalView,
  LogEntry,
  ReceiptBundle,
  SessionView,
  TraceLink,
  TrustState,
  VerifyResult,
} from "./types";

export type FeedKind =
  | "session"
  | "contract"
  | "action"
  | "tool"
  | "approval"
  | "trust"
  | "canary"
  | "trace"
  | "receipt";

/** One row of the live feed, derived from one LogEntry. */
export interface FeedItem {
  seq: number;
  ts: string;
  type: string; // the LogEntry.type
  kind: FeedKind;
  verdict?: "allow" | "block" | "ask"; // present for action rows
  rule_id?: string;
  tool?: string;
  summary: string; // one human-readable line
  action_hash?: string;
  entry: LogEntry; // the raw entry, for detail views
}

/** Everything the session page renders, produced by reduce(events). */
export interface SessionViewModel {
  session: SessionView | null;
  trust_state: TrustState;
  feed: FeedItem[];
  pending: ApprovalView[]; // unresolved approvals (action and scope)
  traces: Record<string, TraceLink[]>; // keyed by action_hash
  receipt: ReceiptBundle | null;
  verify: VerifyResult | null;
  last_seq: number;
}

// Props of the four components WP6 implements. WP5 mounts them by these exact paths and props.
export interface ApprovalCardProps {
  approval: ApprovalView; // kind === "action"
  onResolve(id: string, approve: boolean): Promise<void>;
  now?: Date; // injectable for tests
}

export interface ScopeRequestCardProps {
  approval: ApprovalView; // kind === "scope"; approval.untrusted_context holds the last <=3 untrusted reads
  onResolve(id: string, approve: boolean): Promise<void>;
  now?: Date;
}

export interface TracePanelProps {
  feed: FeedItem[];
  traces: Record<string, TraceLink[]>;
}

export interface ReceiptViewProps {
  receipt: ReceiptBundle | null;
  verify: VerifyResult | null;
}
