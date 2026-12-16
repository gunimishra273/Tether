import type { FeedItem } from "@/lib/viewmodel";

export default function Feed({ items }: { items: FeedItem[] }) {
  if (!items.length) return <div className="empty-state"><span className="eyebrow">No activity yet</span><p>Actions and contract decisions will appear here as the session runs.</p></div>;
  return <ol className="feed-list" aria-label="Session activity">
    {[...items].reverse().map((item) => <li className="feed-row" key={`${item.entry.session_id}-${item.seq}`}>
      <span className={`feed-mark mark-${item.verdict ?? item.kind}`} aria-hidden="true" />
      <time className="feed-time" dateTime={item.ts}>{new Date(item.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</time>
      <div className="feed-copy"><div className="feed-heading"><span>{item.summary}</span>{item.verdict && <span className={`verdict verdict-${item.verdict}`}>{item.verdict}</span>}</div>
        <div className="feed-meta">{item.rule_id && <code>{item.rule_id}</code>}<span>#{item.seq}</span></div></div>
    </li>)}</ol>;
}
