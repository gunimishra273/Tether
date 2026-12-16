import type { TrustState } from "@/lib/types";

const labels: Record<TrustState, string> = { clean: "Clean", exposed: "Exposed", exposed_sensitive: "Exposed + sensitive", quarantined: "Quarantined" };
export default function TrustBadge({ state }: { state: TrustState }) {
  return <span className={`trust-badge trust-${state}`} role="status"><span className="trust-dot" aria-hidden="true" />{labels[state]}</span>;
}
