import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { Icon } from "../components/uvm/Icon";
import { Funnel } from "../components/uvm/Funnel";
import { VulnerabilityExplorer } from "../components/uvm/VulnerabilityExplorer";
import { riskScoreOf } from "../components/lob/LobDetailDrawer";
import {
  DashboardSummary,
  UniqueVulnerability,
  getDashboardSummary,
  listUniqueVulnerabilities,
} from "../api/client";

/**
 * Unique vulnerabilities — designs/uvm/vulnerabilities.html, wired to the platform's data.
 *
 * The page is the portfolio framing: four KPIs, the pipeline funnel, then the shared
 * VulnerabilityExplorer with no LOB scope. A LOB workspace mounts that same explorer with
 * `lobName` set, so the estate-wide and per-LOB views cannot drift apart.
 */

function Kpi({
  value,
  label,
  sub,
  icon,
  badge,
}: {
  value: string;
  label: string;
  sub?: string;
  icon: "scale" | "bell" | "binoc" | "shield";
  badge: string;
}) {
  return (
    <article className="kpi">
      <div className="num">{value}</div>
      <div className="lab">{label}</div>
      {sub && <div className="sub">{sub}</div>}
      <span className={`badge ${badge}`}>
        <Icon name={icon} size={17} strokeWidth={1.7} />
      </span>
    </article>
  );
}

export function UniqueVulnerabilitiesPage() {
  const [searchParams] = useSearchParams();

  const summaryQuery = useQuery({
    queryKey: ["dashboard-summary", "portfolio"],
    queryFn: () => getDashboardSummary(),
  });
  // The KPI strip counts across the whole estate, so it reads the unfiltered list rather
  // than whatever the explorer below is currently narrowed to.
  const allGroupsQuery = useQuery({
    queryKey: ["vulnerabilities", {}],
    queryFn: () => listUniqueVulnerabilities({}, 500, 0),
  });

  const summary = summaryQuery.data as DashboardSummary | undefined;
  const allGroups = useMemo<UniqueVulnerability[]>(
    () => allGroupsQuery.data?.items ?? [],
    [allGroupsQuery.data]
  );

  const risk = riskScoreOf(summary);
  const criticalCount = summary?.by_severity?.find((b) => b.key === "critical")?.count ?? 0;
  const unresolvedCount =
    summary?.by_solution_status
      ?.filter((b) => b.key !== "resolved")
      .reduce((a, b) => a + b.count, 0) ?? 0;
  const scoredCount = summary?.by_priority_bucket?.reduce((a, b) => a + b.count, 0) ?? 0;
  const totalGroups = summary?.total_groups ?? allGroups.length;
  const exploitedCount = allGroups.filter((g) => g.is_kev || g.exploit_sources.length > 0).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <section className="kpis" aria-label="Summary">
        <Kpi
          value={risk == null ? "—" : risk.toFixed(1)}
          label="Overall risk score"
          sub="Severity-weighted across every group"
          icon="scale"
          badge="b-green"
        />
        <Kpi
          value={unresolvedCount.toLocaleString()}
          label="Unresolved vulnerabilities"
          sub={`of ${totalGroups.toLocaleString()} deduplicated`}
          icon="bell"
          badge="b-red"
        />
        <Kpi
          value={criticalCount.toLocaleString()}
          label="Critical findings"
          sub={`${scoredCount.toLocaleString()} scored · ${Math.max(
            totalGroups - scoredCount,
            0
          ).toLocaleString()} unscored`}
          icon="binoc"
          badge="b-pink"
        />
        <Kpi
          value={exploitedCount.toLocaleString()}
          label="With known exploitation"
          sub="CISA KEV or a public exploit feed"
          icon="shield"
          badge="b-emerald"
        />
      </section>

      <Funnel />

      <VulnerabilityExplorer initialSearch={searchParams.get("search") ?? undefined} />
    </div>
  );
}
