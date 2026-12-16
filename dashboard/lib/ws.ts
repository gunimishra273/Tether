"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { LogEntry } from "./types";

const httpBase = process.env.NEXT_PUBLIC_GATEWAY_URL ?? "http://127.0.0.1:8787";
export function sessionSocketUrl(id: string, after: number): string {
  const url = new URL(`/ws/sessions/${encodeURIComponent(id)}`, httpBase);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.searchParams.set("after", String(after));
  return url.toString();
}

export function connectSessionEvents(id: string, after: number, onEntry: (entry: LogEntry) => void, onClose?: (event: CloseEvent) => void): () => void {
  const socket = new WebSocket(sessionSocketUrl(id, after));
  socket.onmessage = (message) => {
    try { onEntry(JSON.parse(String(message.data)) as LogEntry); } catch { /* Ignore malformed frames; reconnect will replay from last_seq. */ }
  };
  socket.onclose = (event) => onClose?.(event);
  return () => socket.close();
}

export function useSessionEvents(id: string): { events: LogEntry[]; loading: boolean; error: string; refresh(): Promise<void> } {
  const [events, setEvents] = useState<LogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const lastSeq = useRef(0);

  const append = useCallback((incoming: LogEntry[]) => {
    setEvents((current) => {
      const bySeq = new Map(current.map((entry) => [entry.seq, entry]));
      for (const entry of incoming) bySeq.set(entry.seq, entry);
      const merged = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
      lastSeq.current = merged.reduce((highest, entry) => Math.max(highest, entry.seq), 0);
      return merged;
    });
  }, []);

  const refresh = useCallback(async () => {
    try {
      append(await api.getEvents(id, lastSeq.current));
      setError("");
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : "Could not load session events";
      setError(message);
      throw cause;
    }
  }, [append, id]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    lastSeq.current = 0;
    setEvents([]);
    api.getEvents(id, 0)
      .then((initial) => { if (active) append(initial); })
      .catch((cause: unknown) => { if (active) setError(cause instanceof Error ? cause.message : "Could not load session events"); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [append, id]);

  useEffect(() => {
    if (loading || error) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    let disconnect: (() => void) | undefined;
    const connect = () => {
      if (stopped) return;
      disconnect = connectSessionEvents(id, lastSeq.current, (entry) => append([entry]), (event) => {
        if (stopped || event.code === 4404) return;
        void refresh().catch(() => undefined);
        timer = setTimeout(connect, 1000);
      });
    };
    connect();
    return () => { stopped = true; disconnect?.(); clearTimeout(timer); };
  }, [append, error, id, loading, refresh]);

  return { events, loading, error, refresh };
}
