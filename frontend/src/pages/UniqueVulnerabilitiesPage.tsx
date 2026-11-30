import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { VulnerabilityExplorer } from "../components/uvm/VulnerabilityExplorer";
import { getDashboardSummary, getVulnerabilityCounts } from "../api/client";
import { SIGNAL } from "../components/uvm/CisoOverview";

/**
 * Unique vulnerabilities — designs/uvm/vulnerabilities.html, wired to the platform's data.
 *
 * The page is the portfolio framing: four KPIs, the pipeline funnel, then the shared
 * VulnerabilityExplorer with no LOB scope. A LOB workspace mounts that same explorer with
 * `lobName` set, so the estate-wide and per-LOB views cannot drift apart.
 */

export function UniqueVulnerabilitiesPage() {
  const [searchParams] = useSearchParams();
  // Estate-wide counts from the server - one SQL pass, no rows downloaded.
  const countsQuery = useQuery({ queryKey: ["vulnerabilities", "counts", "estate"], queryFn: () => getVulnerabilityCounts({}) });
  const summaryQuery = useQuery({ queryKey: ["dashboard-summary", "portfolio"], queryFn: () => getDashboardSummary() });
  const c = countsQuery.data;
  const critical = summaryQuery.data?.by_priority_bucket?.find((b) => b.key === "critical")?.count;
  const fmt = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString());

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <section className="pb-progress" aria-label="Summary">
        <div className="pb-stat"><span className="num">{fmt(c?.unresolved)}</span><span>open</span></div>
        <div className="pb-stat"><span className="num" style={{ color: SIGNAL.critical }}>{fmt(critical)}</span><span>critical</span></div>
        <div className="pb-stat"><span className="num" style={{ color: SIGNAL.critical }}>{fmt(c?.kev)}</span><span>known exploited</span></div>
        <div className="pb-stat"><span className="num">{fmt(c?.prioritized)}</span><span>prioritised</span></div>
        <div className="pb-stat"><span className="num">{c?.top_score == null ? "—" : Math.round(c.top_score)}</span><span>top score</span></div>
        <div className="pb-stat"><span className="num" style={{ color: c?.unscored ? SIGNAL.high : undefined }}>{fmt(c?.unscored)}</span><span>not scored yet</span></div>
      </section>

      <VulnerabilityExplorer
        initialSearch={searchParams.get("search") ?? undefined}
        initialPriority={searchParams.get("priority") ?? undefined}
      />
    </div>
  );
}
