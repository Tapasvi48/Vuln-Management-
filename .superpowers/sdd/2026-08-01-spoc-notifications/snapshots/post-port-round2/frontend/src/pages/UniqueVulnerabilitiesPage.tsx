import { useMemo, useState } from "react";
import { CvssPill, Icon, SeverityPill, SourceMark } from "../components/uvm/Icon";
import { Funnel } from "../components/uvm/Funnel";
import { ConsoleDrawer } from "../components/uvm/ConsoleDrawer";
import {
  DEMO_LOB,
  DEMO_PLANS,
  DEMO_VULNERABILITIES,
  type DemoPlan,
  type DemoVulnerability,
} from "../data/demo";

/**
 * Unique Vulnerabilities — a direct port of designs/uvm/vulnerabilities.html.
 *
 * "Unique" is the whole point of the screen: a row is one vulnerability after
 * deduplication, not one scanner finding. The funnel above the table exists to make that
 * collapse visible — a bare list of 5,000 rows gives no hint that 6,500 findings went
 * into it.
 *
 * This currently renders the demo fixture (data/demo.ts), not the API. The previous
 * API-wired implementation is archived beside this file as
 * _archived_UniqueVulnerabilitiesPage.api.tsx.txt — its query params, filter state and
 * reprioritise actions are the reference when the real data is reconnected.
 */

type View = "vulns" | "unified" | "prioritized" | "plans";

const TABS: { key: View; label: string; count: string }[] = [
  { key: "vulns", label: "Vulnerabilities", count: "6.5K" },
  { key: "unified", label: "Unified", count: "5K" },
  { key: "prioritized", label: "Prioritized", count: "2.4K" },
  { key: "plans", label: "Remediation plans", count: "58" },
];

const COLUMNS = [
  "Vulnerability",
  "CVE",
  "Asset",
  "Source",
  "CVSS",
  "Severity",
  "Age",
  "Remediation plan",
];

export function UniqueVulnerabilitiesPage() {
  const [view, setView] = useState<View>("vulns");
  const [query, setQuery] = useState("");
  const [openVuln, setOpenVuln] = useState<DemoVulnerability | null>(null);
  const [openPlan, setOpenPlan] = useState<DemoPlan | null>(null);

  const rows = useMemo(() => {
    const base =
      view === "prioritized"
        ? DEMO_VULNERABILITIES.filter((v) => v.cvss >= 8.1)
        : DEMO_VULNERABILITIES;
    const q = query.trim().toLowerCase();
    if (!q) return base;
    return base.filter((v) =>
      `${v.name}${v.cve}${v.asset}${v.source}${v.severity}`.toLowerCase().includes(q)
    );
  }, [view, query]);

  const showPlans = view === "plans";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <section className="kpis" aria-label="Summary">
        <article className="kpi">
          <div className="num">9.5</div>
          <div className="lab">Overall risk score</div>
          <span className="badge b-green">
            <Icon name="scale" size={17} strokeWidth={1.8} />
          </span>
        </article>
        <article className="kpi">
          <div className="num">5,027</div>
          <div className="lab">Unresolved vulnerabilities</div>
          <span className="badge b-red">
            <Icon name="bell" size={17} strokeWidth={1.7} />
          </span>
        </article>
        <article className="kpi">
          <div className="num">2,195</div>
          <div className="lab">Critical findings</div>
          <div className="sub">1,843 prioritized · 0 without a plan</div>
          <span className="badge b-pink">
            <Icon name="binoc" size={17} strokeWidth={1.7} />
          </span>
        </article>
        <article className="kpi">
          <div className="num">58</div>
          <div className="lab">Active remediation cases</div>
          <span className="badge b-emerald">
            <Icon name="folder" size={17} strokeWidth={1.7} />
          </span>
        </article>
      </section>

      <Funnel />

      <div className="tabs" role="tablist" aria-label="Views">
        {TABS.map((t) => (
          <button
            key={t.key}
            className="tab"
            role="tab"
            aria-selected={view === t.key}
            onClick={() => setView(t.key)}
          >
            {t.label} <span className="n">{t.count}</span>
          </button>
        ))}
      </div>

      <div className="filters">
        <label className="search">
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search"
            aria-label="Search vulnerabilities"
          />
        </label>
        {!showPlans && (
          <button className="sel">
            Source <Icon name="chevD" size={14} strokeWidth={1.9} />
          </button>
        )}
        <button className="sel">
          {showPlans ? "Highest CVSS" : "CVSS"} <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
        <button className="sel">
          Severity <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
        <button className="sel">
          Age <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
      </div>

      {!showPlans && (
        <section className="tablewrap">
          <div className="tscroll">
            <table>
              <thead>
                <tr>
                  {COLUMNS.map((c, i) => (
                    <th key={c}>
                      <button className="sort">
                        {c}
                        {i > 1 && i < 7 ? <Icon name="sortv" size={12} strokeWidth={2} /> : null}
                      </button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="empty">
                      No vulnerabilities match these filters.
                    </td>
                  </tr>
                ) : (
                  rows.map((v) => (
                    <tr
                      key={v.id}
                      className="clickable"
                      tabIndex={0}
                      onClick={() => setOpenVuln(v)}
                      onKeyDown={(e) => e.key === "Enter" && setOpenVuln(v)}
                    >
                      <td>
                        <div className="vname">
                          <span className="vicon">
                            <Icon name="alertc" size={12} strokeWidth={1.9} />
                          </span>
                          <span title={v.name}>{v.name}</span>
                        </div>
                      </td>
                      <td className="muted" style={{ fontSize: 12 }}>
                        {v.cve}
                      </td>
                      <td>
                        <span className="link">{v.asset}</span>
                      </td>
                      <td>
                        <span
                          style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--fg-2)" }}
                        >
                          <SourceMark name={v.source} />
                          {v.source}
                        </span>
                      </td>
                      <td>
                        <CvssPill value={v.cvss} />
                      </td>
                      <td>
                        <SeverityPill value={v.severity} />
                      </td>
                      <td className="muted">{v.age}</td>
                      <td>
                        {v.plan ? (
                          <span className="plan" title={v.plan}>
                            {v.plan}
                          </span>
                        ) : (
                          <span className="dash">—</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          <div className="tfoot">
            <span>
              {rows.length} of {DEMO_VULNERABILITIES.length} unique vulnerabilities in {DEMO_LOB}
            </span>
          </div>
        </section>
      )}

      {showPlans && (
        <section className="rlist">
          {DEMO_PLANS.map((p) => (
            <button key={p.id} className={`rcard${p.hot ? " hot" : ""}`} onClick={() => setOpenPlan(p)}>
              <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                <span className="rcard-ic">
                  <Icon name="clipboard" size={17} strokeWidth={1.7} />
                </span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <h3>{p.title}</h3>
                  <div className="owners">
                    Owned by{" "}
                    {p.teams.map((t) => (
                      <span className="team" key={t}>
                        <Icon name="user" size={12} strokeWidth={1.8} />@{t}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
              <div className="badges">
                <SeverityPill value={p.severity} />
                <span className="tagline t-warn">{p.match}</span>
                <span className="tagline t-ok">
                  <Icon name="check" size={12} strokeWidth={2.2} />
                  Case coverage: {p.coverage}
                </span>
              </div>
              <div className="stats">
                <span className="stat">
                  <b>{p.riskReduction}</b> Risk reduction
                </span>
                <span className="stat">
                  <b>{p.cvesCovered}</b> CVEs covered
                </span>
                <span className="stat">
                  <b>{p.highestCvss}</b> Highest CVSS
                </span>
              </div>
            </button>
          ))}
        </section>
      )}

      <ConsoleDrawer
        open={openVuln !== null}
        onClose={() => setOpenVuln(null)}
        icon={<Icon name="alertc" size={17} strokeWidth={1.7} />}
        title={openVuln?.cve ?? ""}
        chips={
          <>
            <span className="chip c-resource">UnifiedVulnerability</span>
            <span className="chip chip-out">unified_entity</span>
            <span className="srcstack">
              <SourceMark name="Wiz" />
              <SourceMark name="CrowdStrike" />
              <SourceMark name="Tenable.io" />
            </span>
            <span style={{ color: "var(--fg-3)", fontSize: 12 }}>
              Wiz, CrowdStrike, Tenable.io and 1 more
            </span>
          </>
        }
      >
        {openVuln && (
          <>
            <div>
              <span className="pill" style={{ background: "#7f1d1d", color: "#fca5a5" }}>
                {openVuln.kev ? "weaponized" : "no known exploitation"}
              </span>
            </div>
            <div className="risk">
              <span className="cap" style={{ display: "block", marginBottom: 14 }}>
                Risk score
              </span>
              <div className="rrow">
                <span className="muted" style={{ fontSize: 13 }}>CVSS</span>
                <span className="bar">
                  <i style={{ width: `${openVuln.cvss * 10}%` }} />
                </span>
                <b style={{ fontSize: 13 }}>{openVuln.cvss.toFixed(1)}</b>
              </div>
              <div className="rrow">
                <span className="muted" style={{ fontSize: 13 }}>EPSS</span>
                <span className="bar">
                  <i style={{ width: `${openVuln.epss}%` }} />
                </span>
                <b style={{ fontSize: 13 }}>{openVuln.epss}%</b>
              </div>
              <div className="rrow">
                <span className="muted" style={{ fontSize: 13 }}>KEV</span>
                <span />
                <b style={{ color: openVuln.kev ? "#f87171" : "var(--fg-2)", fontSize: 13 }}>
                  {openVuln.kev ? "Yes" : "No"}
                </b>
              </div>
            </div>
            <div className="desc">
              <span className="cap" style={{ display: "block", marginBottom: 8 }}>
                Description
              </span>
              <p>
                {openVuln.name}. Exploitation requires the affected service to be reachable from
                an untrusted network; where the component sits behind an authenticated gateway
                the practical severity is lower, but the finding still counts toward the asset's
                risk score.
              </p>
            </div>
            <div className="tabs" role="tablist">
              <button className="tab" role="tab" aria-selected="true">Assets</button>
              <button className="tab" role="tab" aria-selected="false">Sources</button>
            </div>
            {[openVuln.asset, "prod-ach-batch-01", "prod-online-banking-app-02"].map((a) => (
              <button className="arow" key={a}>
                <span className="ic">
                  <Icon name="server" size={14} strokeWidth={1.7} />
                </span>
                <span className="nm">{a}</span>
                <CvssPill value={7.5} />
                <span className="srcstack">
                  <SourceMark name={openVuln.source} size={15} />
                  <SourceMark name="Tenable.io" size={15} />
                </span>
                <Icon name="chevR" size={15} strokeWidth={1.9} />
              </button>
            ))}
          </>
        )}
      </ConsoleDrawer>

      <ConsoleDrawer
        open={openPlan !== null}
        onClose={() => setOpenPlan(null)}
        icon={<Icon name="clipboard" size={17} strokeWidth={1.7} />}
        title={openPlan?.title ?? ""}
        chips={
          <>
            <span className="chip c-finding">RemediationPlan</span>
            <span className="chip chip-out">remediation_plan</span>
          </>
        }
      >
        {openPlan && (
          <>
            <div className="aipanel">
              <div className="h">
                <Icon name="spark" size={14} strokeWidth={1.8} />
                Remediation summary
              </div>
              <p>{openPlan.summary}</p>
              <div className="fine">
                AI can make mistakes. Your workspace data is not used to train models.
              </div>
            </div>
            <div className="badges">
              <SeverityPill value={openPlan.severity} />
              <span className="tagline t-warn">{openPlan.match}</span>
              <span className="tagline t-ok">Case coverage: {openPlan.coverage}</span>
            </div>
            <div className="bigstats">
              <div className="bigstat">
                <div className="v">{openPlan.riskReduction}</div>
                <div className="k2">Risk reduction</div>
              </div>
              <div className="bigstat">
                <div className="v">{openPlan.cvesCovered}</div>
                <div className="k2">CVEs in KEV</div>
              </div>
              <div className="bigstat">
                <div className="v">{openPlan.highestEpss}</div>
                <div className="k2">Highest EPSS</div>
              </div>
            </div>
            <div className="tabs" role="tablist">
              <button className="tab" role="tab" aria-selected="true">
                Assets <span className="n">{openPlan.assets}</span>
              </button>
              <button className="tab" role="tab" aria-selected="false">
                Cases <span className="n">{openPlan.cases}</span>
              </button>
            </div>
            {["prod-market-data-feed-01", "prod-ach-batch-01", "uat-settlement-01"].map((a) => (
              <button className="arow" key={a}>
                <span className="ic">
                  <Icon name="server" size={14} strokeWidth={1.7} />
                </span>
                <span className="nm">{a}</span>
                <CvssPill value={7.5} />
                <span className="srcstack">
                  <SourceMark name="Wiz" size={15} />
                  <SourceMark name="SentinelOne" size={15} />
                </span>
                <Icon name="chevR" size={15} strokeWidth={1.9} />
              </button>
            ))}
          </>
        )}
      </ConsoleDrawer>
    </div>
  );
}
