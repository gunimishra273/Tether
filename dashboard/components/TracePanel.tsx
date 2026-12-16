import type { TracePanelProps } from "@/lib/viewmodel";
import { highlightMatch } from "@/lib/format";

export default function TracePanel({ feed, traces }: TracePanelProps) {
  const blocked = feed.filter((item) => item.verdict === "block");
  if (!blocked.length) return <div className="empty-state compact"><p>No blocked actions have source traces.</p></div>;
  return <div className="trace-list">{blocked.map((item) => <article className="trace-item" key={item.seq}><div className="trace-item-head"><span className="verdict verdict-block">BLOCKED</span><span>{item.summary}</span></div>
    {(item.action_hash && traces[item.action_hash]?.length) ? traces[item.action_hash].map((trace, index) => <div className="trace-source" key={`${trace.source}-${trace.line}-${index}`}><div className="trace-location"><code>{trace.source}:{trace.line}</code><code className="matched-token">matched · {trace.matched}</code></div><pre>{highlightMatch(trace.snippet, trace.matched).map((segment, i) => segment.matched ? <mark key={i}>{segment.text}</mark> : <span key={i}>{segment.text}</span>)}</pre></div>) : <p className="subtle trace-missing">No source line was attached to this blocked action.</p>}
  </article>)}</div>;
}
