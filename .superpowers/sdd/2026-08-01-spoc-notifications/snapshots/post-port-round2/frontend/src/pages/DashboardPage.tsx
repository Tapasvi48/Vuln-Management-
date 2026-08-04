import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Icon, type IconName } from "../components/uvm/Icon";

/**
 * Search / home — a direct port of designs/uvm/search.html.
 *
 * The query bar owns the fold and "what's changed" sits below it, centred, which is the
 * state before a query has been run. Deltas over the window on the left, standing totals
 * on the right.
 *
 * Every breakdown adds up to its own headline (41+79+50+7+73 = 250; 53+12+58 = 123). A
 * summary panel that does not reconcile teaches the reader to distrust the whole screen,
 * so the fixtures are internally consistent even though they are fixtures.
 *
 * The previous API-wired dashboard is archived beside this file as
 * _archived_DashboardPage.api.tsx.txt.
 */

type Stat = { icon: IconName; sq: string; value: string; label: string; breakdown?: string };

const DELTAS: Stat[] = [
  { icon: "alertc", sq: "sq-pink", value: "64", label: "New problems" },
  { icon: "alertc", sq: "sq-pink", value: "63", label: "New problems in critical assets" },
  { icon: "bell", sq: "sq-pink", value: "0", label: "New alerts" },
  { icon: "server", sq: "sq-purple", value: "3", label: "New critical assets" },
];

const TOTALS: Stat[] = [
  { icon: "alertc", sq: "sq-pink", value: "6,483", label: "Total problems" },
  {
    icon: "bell",
    sq: "sq-pink",
    value: "250",
    label: "Total alerts",
    breakdown: "41 critical · 79 high · 50 medium · 7 low · 73 info",
  },
  { icon: "server", sq: "sq-purple", value: "145.2K", label: "Total critical assets" },
  {
    icon: "bolt",
    sq: "sq-teal",
    value: "123",
    label: "Total recent integration jobs",
    breakdown: "53 success · 12 partial · 58 error",
  },
];

function StatRows({ rows }: { rows: Stat[] }) {
  return (
    <>
      {rows.map((s) => (
        <div className="statrow" key={s.label}>
          <span className={`sq ${s.sq}`}>
            <Icon name={s.icon} size={19} strokeWidth={1.9} />
          </span>
          <div>
            <div className="v">{s.value}</div>
            <div className="k2">{s.label}</div>
            {s.breakdown && <div className="brk">{s.breakdown}</div>}
          </div>
        </div>
      ))}
    </>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 60, paddingTop: 28 }}>
      <div className="qbar">
        <button className="qbadge">
          &lt;/&gt; J1QL <span style={{ color: "var(--fg-3)" }}>▾</span>
        </button>
        <input
          className="qinput"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && navigate("/results")}
          placeholder="Enter a query..."
          aria-label="J1QL query"
        />
        <span className="qact">
          <button className="iconbtn" aria-label="Query settings">
            <Icon name="gear" size={17} />
          </button>
        </span>
      </div>

      <section style={{ maxWidth: 1080, margin: "0 auto", width: "100%" }} aria-labelledby="wc">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 14 }}>
          <span className="cap" id="wc">
            What's changed?
          </span>
          <button className="sel" style={{ marginLeft: "auto" }}>
            Last 7 days <Icon name="chevD" size={14} strokeWidth={1.9} />
          </button>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
            gap: 22,
          }}
        >
          <div className="panel" style={{ padding: "18px 22px" }}>
            <StatRows rows={DELTAS} />
          </div>
          <div className="panel" style={{ padding: "18px 22px" }}>
            <StatRows rows={TOTALS} />
          </div>
        </div>
      </section>
    </div>
  );
}
