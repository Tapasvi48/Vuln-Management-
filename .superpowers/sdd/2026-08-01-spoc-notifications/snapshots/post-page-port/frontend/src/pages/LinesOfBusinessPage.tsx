import { useMemo, useState } from "react";
import { CvssPill, Icon, SeverityPill, SourceMark } from "../components/uvm/Icon";
import { ConsoleDrawer } from "../components/uvm/ConsoleDrawer";
import {
  DEMO_LOB,
  DEMO_LOBS,
  DEMO_VULNERABILITIES,
  type DemoLob,
} from "../data/demo";

/**
 * Lines of business — a direct port of designs/uvm/lob.html.
 *
 * A LOB is an ownership boundary, so each card leads with who is accountable and how much
 * is unresolved rather than with a chart. The meter is the one visual, and it draws the
 * platform's real status axis in a fixed order — solution available, not available,
 * resolved — so the eye reads "fixable / stuck / done" the same way on every card.
 *
 * Renders the demo fixture (data/demo.ts). Capital Markets is the worked example and owns
 * the twenty vulnerabilities shown in its drawer. The previous API-wired page is archived
 * beside this file as _archived_LinesOfBusinessPage.api.tsx.txt.
 */

type Tab = "ov" | "vu" | "inv" | "cx";

function Meter({ lob }: { lob: DemoLob }) {
  const total = lob.available + lob.notAvailable + lob.resolved;
  return (
    <>
      <div className="meter">
        <i style={{ width: `${(lob.available / total) * 100}%`, background: "#22c55e" }} />
        <i style={{ width: `${(lob.notAvailable / total) * 100}%`, background: "#e0402a" }} />
        <i style={{ width: `${(lob.resolved / total) * 100}%`, background: "#3f4650" }} />
      </div>
      <div className="legend">
        <span>
          <i className="dot" style={{ background: "#22c55e" }} />
          {lob.available} solution available
        </span>
        <span>
          <i className="dot" style={{ background: "#e0402a" }} />
          {lob.notAvailable} not available
        </span>
        <span>
          <i className="dot" style={{ background: "#3f4650" }} />
          {lob.resolved} resolved
        </span>
      </div>
    </>
  );
}

export function LinesOfBusinessPage() {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<DemoLob | null>(null);
  const [tab, setTab] = useState<Tab>("ov");

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return DEMO_LOBS;
    return DEMO_LOBS.filter((l) => `${l.name}${l.owner}`.toLowerCase().includes(q));
  }, [query]);

  /** Only the worked example has per-vulnerability detail wired up. */
  const vulnsFor = (lob: DemoLob) => (lob.name === DEMO_LOB ? DEMO_VULNERABILITIES : []);

  const open = (lob: DemoLob) => {
    setSelected(lob);
    setTab("ov");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <section className="kpis" aria-label="Portfolio summary">
        <article className="kpi">
          <div className="num">6</div>
          <div className="lab">Lines of business</div>
          <div className="sub">1 with no contact configured</div>
          <span className="badge b-blue">
            <Icon name="nodes" size={17} strokeWidth={1.7} />
          </span>
        </article>
        <article className="kpi">
          <div className="num">5,027</div>
          <div className="lab">Unresolved across all LOBs</div>
          <span className="badge b-red">
            <Icon name="bell" size={17} strokeWidth={1.7} />
          </span>
        </article>
        <article className="kpi">
          <div className="num">9.5</div>
          <div className="lab">Highest LOB risk score</div>
          <div className="sub">Capital Markets</div>
          <span className="badge b-pink">
            <Icon name="scale" size={17} strokeWidth={1.8} />
          </span>
        </article>
        <article className="kpi">
          <div className="num">17</div>
          <div className="lab">Contacts on file</div>
          <div className="sub">11 LOB · 6 OEM</div>
          <span className="badge b-emerald">
            <Icon name="user" size={17} strokeWidth={1.7} />
          </span>
        </article>
      </section>

      <div className="filters">
        <label className="search">
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search lines of business"
            aria-label="Search lines of business"
          />
        </label>
        <button className="sel">
          Sort: risk score <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
        <button className="sel">
          Contacts <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
        <button className="btn btn-primary" style={{ marginLeft: "auto" }}>
          <Icon name="plus" size={15} strokeWidth={2} /> Add line of business
        </button>
      </div>

      <section className="lobgrid">
        {shown.length === 0 ? (
          <div className="empty" style={{ gridColumn: "1/-1" }}>
            No line of business matches that search.
          </div>
        ) : (
          shown.map((l) => (
            <button className="lobcard" key={l.name} onClick={() => open(l)}>
              <div className="lobtop">
                <span
                  className="lobmark"
                  style={{
                    background: `${l.tone}22`,
                    color: l.tone,
                    boxShadow: `inset 0 0 0 1px ${l.tone}44`,
                  }}
                >
                  {l.abbr}
                </span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <h3>{l.name}</h3>
                  <div className="sub">
                    {l.owner} · updated {l.updated}
                  </div>
                </div>
                {l.spocs === 0 ? (
                  <span className="tagline t-warn">No contact</span>
                ) : (
                  <span className="tagline t-off">
                    {l.spocs} contact{l.spocs > 1 ? "s" : ""}
                  </span>
                )}
              </div>

              <div className="lobstats">
                <div className="lobstat">
                  <div className="v">{l.risk}</div>
                  <div className="k2">Risk score</div>
                </div>
                <div className="lobstat">
                  <div className="v">{l.unresolved.toLocaleString()}</div>
                  <div className="k2">Unresolved</div>
                </div>
                <div className="lobstat">
                  <div className="v">{l.assets}</div>
                  <div className="k2">Assets</div>
                </div>
              </div>

              <Meter lob={l} />
            </button>
          ))
        )}
      </section>

      <ConsoleDrawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        icon={selected ? <span style={{ fontWeight: 700, fontSize: 13 }}>{selected.abbr}</span> : null}
        title={selected?.name ?? ""}
        chips={
          selected && (
            <>
              <span className="chip chip-out">{selected.owner}</span>
              {selected.spocs === 0 ? (
                <span className="tagline t-warn">No contact configured</span>
              ) : (
                <span className="tagline t-ok">{selected.spocs} contacts</span>
              )}
              <span className="tagline t-info">
                {selected.oems.length} OEM{selected.oems.length === 1 ? "" : "s"} in scope
              </span>
            </>
          )
        }
      >
        {selected && (
          <>
            <div className="tabs" role="tablist" aria-label="LOB sections">
              {(
                [
                  ["ov", "Overview"],
                  ["vu", `Vulnerabilities`],
                  ["inv", "Inventory"],
                  ["cx", "Contacts"],
                ] as [Tab, string][]
              ).map(([k, label]) => (
                <button
                  key={k}
                  className="tab"
                  role="tab"
                  aria-selected={tab === k}
                  onClick={() => setTab(k)}
                >
                  {label}
                  {k === "vu" && vulnsFor(selected).length > 0 && (
                    <span className="n">{vulnsFor(selected).length}</span>
                  )}
                </button>
              ))}
            </div>

            {tab === "ov" && (
              <>
                <div className="bigstats">
                  <div className="bigstat">
                    <div className="v">{selected.risk}</div>
                    <div className="k2">Risk score</div>
                  </div>
                  <div className="bigstat">
                    <div className="v">{selected.critical.toLocaleString()}</div>
                    <div className="k2">Critical findings</div>
                  </div>
                  <div className="bigstat">
                    <div className="v">{selected.assets}</div>
                    <div className="k2">Assets in inventory</div>
                  </div>
                </div>
                <div className="panel panel-p">
                  <span className="cap" style={{ display: "block", marginBottom: 14 }}>
                    Solution status
                  </span>
                  <Meter lob={selected} />
                </div>
                {selected.spocs === 0 && (
                  <div className="panel panel-p nospoc">
                    <b style={{ fontSize: 13.5 }}>Nobody would receive a digest for this LOB</b>
                    <p className="hint" style={{ marginTop: 6 }}>
                      A notification run addressed to {selected.name} resolves to zero recipients
                      and will be rejected before sending. Add a contact of a To-type to fix it.
                    </p>
                    <button className="btn btn-primary" style={{ marginTop: 12 }}>
                      Add contact
                    </button>
                  </div>
                )}
              </>
            )}

            {tab === "vu" && (
              <section className="tablewrap">
                <div className="tscroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Vulnerability</th>
                        <th>CVE</th>
                        <th>Asset</th>
                        <th>Source</th>
                        <th>CVSS</th>
                        <th>Severity</th>
                        <th>Solution status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {vulnsFor(selected).length === 0 ? (
                        <tr>
                          <td colSpan={7} className="empty">
                            No per-vulnerability detail loaded for {selected.name} yet.
                          </td>
                        </tr>
                      ) : (
                        vulnsFor(selected).map((v) => (
                          <tr className="clickable" key={v.id}>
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
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  gap: 8,
                                  color: "var(--fg-2)",
                                }}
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
                            <td className="muted">{v.solutionStatus.replace(/_/g, " ")}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                <div className="tfoot">
                  <span>
                    {vulnsFor(selected).length} unique vulnerabilities in {selected.name}
                  </span>
                </div>
              </section>
            )}

            {tab === "inv" && (
              <>
                <div className="panel panel-p" style={{ marginBottom: 14 }}>
                  <span className="cap" style={{ display: "block", marginBottom: 10 }}>
                    Latest import
                  </span>
                  <p className="hint">
                    <span className="mono">
                      {selected.abbr.toLowerCase()}-inventory-2026-07.xlsx
                    </span>{" "}
                    · 4,812 rows · 4,780 matched · 32 unmatched · mapped 6 fields
                  </p>
                  <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                    <button className="btn">Upload inventory</button>
                    <button className="btn btn-ghost">View column mapping</button>
                  </div>
                </div>
                <span className="cap" style={{ display: "block", margin: "4px 0 10px" }}>
                  OEMs found in this inventory
                </span>
                {selected.oems.length === 0 ? (
                  <div className="empty">No OEM names found in this LOB's inventory yet.</div>
                ) : (
                  selected.oems.map((o) => (
                    <button className="arow" key={o}>
                      <span className="ic">
                        <Icon name="building" size={14} strokeWidth={1.7} />
                      </span>
                      <span className="nm">{o}</span>
                      <span className="tagline t-ok">In registry</span>
                      <Icon name="chevR" size={15} strokeWidth={1.9} />
                    </button>
                  ))
                )}
              </>
            )}

            {tab === "cx" && (
              <>
                {selected.spocs === 0 ? (
                  <div className="empty">
                    No contacts for {selected.name}. A digest to this LOB would reach nobody.
                  </div>
                ) : (
                  [
                    ["Primary", "Asha Menon", "asha.menon@example.com"],
                    ["Secondary", "Ravi Iyer", "ravi.iyer@example.com"],
                    ["Escalation", "Dev Kapoor", "dev.kapoor@example.com"],
                  ]
                    .slice(0, selected.spocs)
                    .map(([t, n, e]) => (
                      <button className="arow" key={e}>
                        <span className="ic">
                          <Icon name="user" size={14} strokeWidth={1.7} />
                        </span>
                        <span className="nm">
                          {n}
                          <br />
                          <span style={{ color: "var(--fg-3)", fontSize: 12 }}>{e}</span>
                        </span>
                        <span className="chip chip-out">{t}</span>
                        <Icon name="chevR" size={15} strokeWidth={1.9} />
                      </button>
                    ))
                )}
                <button className="btn btn-primary" style={{ marginTop: 12 }}>
                  Add contact
                </button>
              </>
            )}
          </>
        )}
      </ConsoleDrawer>
    </div>
  );
}
