import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import Shell from "@/components/Shell";
import Playground from "./playground";
import type { LogEntry } from "@/lib/types";

export default async function DevPage() {
  const fixturePath = resolve(process.cwd(), "../fixtures/events.jsonl");
  const lines = (await readFile(fixturePath, "utf8")).split(/\r?\n/).filter(Boolean);
  const events = lines.map((line) => JSON.parse(line) as LogEntry);
  return <Shell active="dev"><div className="page-wrap dev-page"><span className="eyebrow">COMPONENT PLAYGROUND · FIXTURES/EVENTS.JSONL</span><h1>Security states</h1><p className="subtle">Presentation of the trust, approval, trace, and receipt states represented by the gateway fixtures.</p><Playground events={events} /></div></Shell>;
}
