import { useState, type ReactNode } from "react";
import { Icon, SeverityPill, type IconName } from "../components/uvm/Icon";

/**
 * Settings — a direct port of designs/uvm/settings.html.
 *
 * A two-column form, not a dashboard: the section list stays put and only the pane
 * scrolls, so you never lose your place mid-change. Every pane ends with an explicit save;
 * nothing here writes on blur.
 *
 * The copy states consequences rather than describing fields, because the dangerous
 * settings in this product are the ones that look harmless — changing the dedup key
 * rebuilds every group and discards manually-set solution status.
 *
 * Controls are presentational for now. The API-wired settings screens still exist under
 * src/pages (AiSettingsPage, GroupingSettingsPage, ScoringWeightsPage, SopRulesPage,
 * TemplateSettingsPage) and hold the real mutations.
 */

const SECTIONS: { key: string; icon: IconName; label: string; meta?: string }[] = [
  { key: "scoring", icon: "scale", label: "Risk scoring", meta: "8 signals" },
  { key: "sop", icon: "clipboard", label: "SOP rules", meta: "12" },
  { key: "grouping", icon: "nodes", label: "Deduplication", meta: "3 fields" },
  { key: "template", icon: "table", label: "Template fields", meta: "31" },
  { key: "contacts", icon: "user", label: "Contact types", meta: "5" },
  { key: "email", icon: "mail", label: "Email templates", meta: "2" },
  { key: "ai", icon: "spark", label: "AI & model" },
  { key: "feeds", icon: "shield", label: "Exploit feeds", meta: "4 live" },
];

function Weight({ label, value, help }: { label: string; value: number; help?: string }) {
  const [v, setV] = useState(value);
  return (
    <div style={{ padding: "14px 0", borderBottom: "1px solid #1c1e22" }}>
      <div style={{ marginBottom: 9 }}>
        <b style={{ fontWeight: 500, fontSize: 13.5 }}>{label}</b>
      </div>
      <div className="slider">
        <input
          type="range"
          min={0}
          max={100}
          value={v}
          onChange={(e) => setV(Number(e.target.value))}
          aria-label={`${label} weight`}
        />
        <span className="val">{v}</span>
      </div>
      {help && (
        <p className="hint" style={{ marginTop: 8 }}>
          {help}
        </p>
      )}
    </div>
  );
}

function Toggle({ on = false, locked = false }: { on?: boolean; locked?: boolean }) {
  const [v, setV] = useState(on);
  return (
    <button
      className="toggle"
      role="switch"
      aria-checked={v}
      aria-pressed={v}
      disabled={locked}
      onClick={() => !locked && setV((x) => !x)}
      style={locked ? { opacity: 0.55, cursor: "default" } : undefined}
    >
      <i />
    </button>
  );
}

function TogLine({ title, body, right }: { title: string; body: string; right: ReactNode }) {
  return (
    <div className="togline">
      <div className="tx">
        <b>{title}</b>
        <p>{body}</p>
      </div>
      {right}
    </div>
  );
}

function SectionHead({ title, body }: { title: string; body: string }) {
  return (
    <div>
      <div className="sect-title">{title}</div>
      <p className="hint" style={{ marginTop: 6 }}>
        {body}
      </p>
    </div>
  );
}

const SOP_RULES: [number, string, string, string, string][] = [
  [1, "CISA KEV listed", "is_kev = true", "Critical", "612"],
  [2, "Internet-facing and CVSS ≥ 9", "public = true AND cvss ≥ 9", "Critical", "288"],
  [3, "Ransomware-associated CVE", "cve in ransomware_feed", "Critical", "74"],
  [4, "EPSS above 50%", "epss > 0.50", "High", "431"],
  [5, "Domain controller node type", "node_type = domain_controller", "High", "96"],
  [6, "Air-gapped segment", "tag.Segment = airgap", "Low", "1,204"],
];

const TEMPLATE_FIELDS: [string, string, string, string, boolean][] = [
  ["plugin_name", "Plugin Name", "text", "scan", false],
  ["cvss_v3_base_score", "CVSS V3 Base Score", "number", "scan", false],
  ["steps_to_remediate", "Steps to Remediate", "text", "scan", false],
  ["node_type", "Node Type/NE Type", "text", "inventory", true],
  ["hardware_make_oem", "Hardware Make/OEM", "text", "inventory", true],
  ["oem_application", "OEM (Application)", "text", "inventory", true],
  ["msp", "MSP", "text", "inventory", true],
  ["lob", "Line of Business", "text", "workflow", false],
  ["owner", "Owner", "text", "workflow", false],
  ["solution_status", "Solution Status", "select", "workflow", false],
];

const CONTACT_TYPES: [string, string, string, number, boolean][] = [
  ["Primary", "primary", "lob", 6, true],
  ["Secondary", "secondary", "lob", 4, true],
  ["Escalation", "escalation", "lob", 1, true],
  ["Vendor Support", "vendor_support", "oem", 5, true],
  ["Account Manager", "account_manager", "oem", 1, true],
];

const FEEDS: [string, string, boolean, string][] = [
  ["CISA KEV", "Confirmed exploited in the wild. Refreshed every 24 hours.", true, "Live · 24h"],
  ["Exploit-DB", "Public proof-of-concept exists.", true, "Live · 24h"],
  ["Metasploit modules", "A weaponised module ships for this CVE.", true, "Live · 24h"],
  ["EPSS", "Exploitation probability for the next 30 days.", true, "Live · 24h"],
  ["VulnCheck KEV", "Superset of CISA KEV. Needs an API token.", false, "No token"],
  ["GreyNoise", "Live per-CVE exploitation telemetry. Needs an API key.", false, "No token"],
];

export function ConsoleSettingsPage() {
  const [section, setSection] = useState("scoring");

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(0, 250px) minmax(0, 1fr)",
        gap: 16,
        alignItems: "start",
      }}
    >
      <aside className="panel" style={{ padding: 12, position: "sticky", top: 72 }}>
        <span className="cap" style={{ display: "block", padding: "4px 10px 10px" }}>
          Settings
        </span>
        <div className="setnav">
          {SECTIONS.map((s) => (
            <button
              key={s.key}
              className="snav"
              aria-current={section === s.key}
              onClick={() => setSection(s.key)}
            >
              <Icon name={s.icon} size={16} strokeWidth={1.7} />
              <span>{s.label}</span>
              {s.meta && <small>{s.meta}</small>}
            </button>
          ))}
        </div>
      </aside>

      <div style={{ display: "flex", flexDirection: "column", gap: 14, minWidth: 0 }}>
        {section === "scoring" && (
          <>
            <SectionHead
              title="Risk scoring"
              body="Weights feed the deterministic 0–100 score every vulnerability carries. They decide ranking inside a priority bucket; they do not decide the bucket itself — SOP rules and confirmed exploits do that first."
            />
            <div className="panel panel-p">
              <Weight
                label="CVSS v3 base score"
                value={70}
                help="The scanner's own severity. Weighted below exploit evidence on purpose: a 9.8 nobody can reach is not the most urgent thing in the estate."
              />
              <Weight label="EPSS probability" value={85} help="Likelihood of exploitation in the next 30 days." />
              <Weight
                label="Known exploited (KEV)"
                value={100}
                help="Confirmed exploitation in the wild. Held at maximum unless you have a reason."
              />
              <Weight label="Public exploit available" value={80} />
              <Weight label="Asset criticality" value={65} help="Read from the inventory's node type." />
              <Weight label="Internet reachable" value={75} />
              <Weight label="Finding age" value={30} help="Slow-burn pressure so nothing sits untouched forever." />
              <Weight label="Affected host count" value={45} />
            </div>
            <div className="panel panel-p">
              <span className="cap" style={{ display: "block", marginBottom: 12 }}>
                Bucket thresholds
              </span>
              <div className="rowfields">
                {[
                  ["Critical at or above", "80"],
                  ["High at or above", "60"],
                  ["Medium at or above", "35"],
                  ["Prioritise at risk ≥", "0.40"],
                ].map(([l, v]) => (
                  <div className="field" key={l}>
                    <label>{l}</label>
                    <input className="input mono" defaultValue={v} />
                  </div>
                ))}
              </div>
            </div>
            <div className="savebar">
              <p className="hint">
                Changing a weight does not rescore anything on its own. Run a reprioritise pass
                afterwards.
              </p>
              <button className="btn btn-ghost">Reset to defaults</button>
              <button className="btn btn-primary">Save and rescore</button>
            </div>
          </>
        )}

        {section === "sop" && (
          <>
            <SectionHead
              title="SOP rules"
              body="A matching rule sets the priority bucket outright and skips both AI scoring and the weighted model. Order matters — the first match wins."
            />
            <section className="tablewrap">
              <div className="tscroll">
                <table>
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Rule</th>
                      <th>Match on</th>
                      <th>Sets bucket</th>
                      <th>Hits</th>
                      <th>Active</th>
                    </tr>
                  </thead>
                  <tbody>
                    {SOP_RULES.map(([i, n, m, b, h]) => (
                      <tr className="clickable" key={i}>
                        <td className="muted">{i}</td>
                        <td>{n}</td>
                        <td className="mono muted" style={{ fontSize: 12 }}>
                          {m}
                        </td>
                        <td>
                          <SeverityPill value={b} />
                        </td>
                        <td className="muted">{h}</td>
                        <td>
                          <Toggle on />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            <div className="savebar">
              <span className="hint">Rules are evaluated top to bottom.</span>
              <button className="btn btn-primary">Add rule</button>
            </div>
          </>
        )}

        {section === "grouping" && (
          <>
            <SectionHead
              title="Deduplication"
              body="These fields form the identity of a unique vulnerability. Findings that agree on all of them collapse into one row. Changing this set rebuilds every group and discards manually-set solution status — it is not a routine edit."
            />
            <div className="panel panel-p">
              <TogLine
                title="Node type"
                body="From the inventory. A router finding and a server finding stay separate even for the same CVE."
                right={<Toggle on />}
              />
              <TogLine
                title="Vulnerability name"
                body="Required. Cannot be removed from the key."
                right={<Toggle on locked />}
              />
              <TogLine
                title="OEM / vendor"
                body="Parsed from the scan's CPE string, not the inventory's OEM column."
                right={<Toggle on />}
              />
              <TogLine
                title="Software product"
                body="Informational today. Enabling it will split existing groups."
                right={<Toggle />}
              />
              <TogLine
                title="Software version"
                body="Rarely wanted: version churn creates a new group on every patch cycle."
                right={<Toggle />}
              />
            </div>
            <div className="panel panel-p">
              <span className="cap" style={{ display: "block", marginBottom: 10 }}>
                Current key
              </span>
              <p className="mono" style={{ fontSize: 12, color: "#cbd5e1" }}>
                node_type :: vulnerability_name :: oem_vendor{" "}
                <span style={{ color: "var(--fg-3)" }}>+ "::" + lob</span>
              </p>
              <p className="hint" style={{ marginTop: 10 }}>
                Prioritisation is computed once per key and copied to every LOB that shares it, so
                the same vulnerability cannot be ranked two different ways.
              </p>
            </div>
            <div className="savebar">
              <span className="hint">
                6,483 findings currently collapse to 5,012 unique vulnerabilities.
              </span>
              <button className="btn btn-ghost">Preview impact</button>
              <button className="btn btn-primary">Save and rebuild</button>
            </div>
          </>
        )}

        {section === "template" && (
          <>
            <SectionHead
              title="Template fields"
              body="What a vulnerability record carries. Scan fields take their names from the scanner export and cannot be renamed — renaming one silently breaks header matching on the next import."
            />
            <div className="filters">
              <label className="search">
                <Icon name="search" size={16} strokeWidth={1.8} />
                <input type="search" placeholder="Search fields" aria-label="Search fields" />
              </label>
              <button className="sel">
                Source: all <Icon name="chevD" size={14} strokeWidth={1.9} />
              </button>
              <button className="btn btn-primary" style={{ marginLeft: "auto" }}>
                Add field
              </button>
            </div>
            <section className="tablewrap">
              <div className="tscroll">
                <table>
                  <thead>
                    <tr>
                      <th>Field key</th>
                      <th>Label</th>
                      <th>Type</th>
                      <th>Source</th>
                      <th>Renameable</th>
                    </tr>
                  </thead>
                  <tbody>
                    {TEMPLATE_FIELDS.map(([k, l, t, s, r]) => (
                      <tr className="clickable" key={k}>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {k}
                        </td>
                        <td>{l}</td>
                        <td className="muted">{t}</td>
                        <td>
                          <span
                            className={`chip ${
                              s === "scan" ? "c-user" : s === "inventory" ? "c-resource" : "c-net"
                            }`}
                          >
                            {s}
                          </span>
                        </td>
                        <td>
                          {r ? (
                            <span className="tagline t-ok">Yes</span>
                          ) : (
                            <span className="tagline t-off">Fixed</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="tfoot">
                <span>10 of 31 fields</span>
              </div>
            </section>
          </>
        )}

        {section === "contacts" && (
          <>
            <SectionHead
              title="Contact types"
              body="Types are how a template routes mail. A LOB-scoped type can only be attached to a line of business, an OEM-scoped type only to a vendor — which stops a vendor contact from being mailed as if they owned the fix."
            />
            <section className="tablewrap">
              <div className="tscroll">
                <table>
                  <thead>
                    <tr>
                      <th>Label</th>
                      <th>Key</th>
                      <th>Scope</th>
                      <th>In use</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {CONTACT_TYPES.map(([l, k, s, u, sys]) => (
                      <tr key={k}>
                        <td>
                          {l}
                          {sys && (
                            <span className="chip chip-out" style={{ marginLeft: 6 }}>
                              built in
                            </span>
                          )}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {k}
                        </td>
                        <td>
                          <span className={`chip ${s === "lob" ? "c-net" : "c-resource"}`}>
                            {s === "lob" ? "Line of business" : "OEM"}
                          </span>
                        </td>
                        <td className="muted">
                          {u} contact{u === 1 ? "" : "s"}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <button
                            className="iconbtn"
                            aria-label={`Delete ${l}`}
                            disabled={sys}
                            style={sys ? { opacity: 0.35 } : undefined}
                          >
                            <Icon name="trash" size={15} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            <div className="savebar">
              <span className="hint">
                A type cannot be deleted while contacts still reference it.
              </span>
              <button className="btn btn-primary">Add type</button>
            </div>
          </>
        )}

        {section === "email" && (
          <>
            <SectionHead
              title="Email templates"
              body="One digest per recipient set, carrying a table of vulnerabilities. Recipients are expressed as contact types rather than addresses, so changing who gets mail is a directory edit and not a template edit."
            />
            {[
              ["Monthly LOB digest", "lob", "[{{lob}}] {{count}} open vulnerabilities", "Primary, Secondary", "Vendor Support", 9],
              ["OEM exposure roll-up", "oem", "{{oem}} — {{count}} findings across {{date}}", "Vendor Support", "Primary", 7],
            ].map(([n, mode, subj, to, cc, cols]) => (
              <div className="panel panel-p" key={String(n)}>
                <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                  <span
                    className="lobmark"
                    style={{ background: "rgba(236,72,153,.16)", color: "#f472b6" }}
                  >
                    <Icon name="mail" size={16} strokeWidth={1.7} />
                  </span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <b style={{ fontSize: 14 }}>{n}</b>
                      <span className="chip chip-out">default</span>
                      <span className={`chip ${mode === "lob" ? "c-net" : "c-resource"}`}>
                        {mode === "lob" ? "LOB digest" : "OEM digest"}
                      </span>
                    </div>
                    <p className="mono" style={{ fontSize: 12, color: "var(--fg-2)", marginTop: 8 }}>
                      {subj}
                    </p>
                    <div className="legend" style={{ marginTop: 10 }}>
                      <span>
                        <i className="dot" style={{ background: "#22c55e" }} />
                        To: {to}
                      </span>
                      <span>
                        <i className="dot" style={{ background: "#60a5fa" }} />
                        Cc: {cc}
                      </span>
                      <span>
                        <i className="dot" style={{ background: "#a78bfa" }} />
                        {cols} columns
                      </span>
                    </div>
                  </div>
                  <button className="btn btn-ghost">Edit</button>
                </div>
              </div>
            ))}
            <div className="savebar">
              <span className="hint">
                Cc is resolved from the vulnerabilities actually selected, never from the whole
                database.
              </span>
              <button className="btn btn-primary">New template</button>
            </div>
          </>
        )}

        {section === "ai" && (
          <>
            <SectionHead
              title="AI & model"
              body="Scoring calls run against an on-premise model. Nothing in a vulnerability record leaves this network."
            />
            <div className="panel panel-p">
              <div className="rowfields">
                <div className="field">
                  <label>Provider</label>
                  <select className="input">
                    <option>Ollama (on-premise)</option>
                    <option>Disabled</option>
                  </select>
                </div>
                <div className="field">
                  <label>Base URL</label>
                  <input className="input mono" defaultValue="http://host.docker.internal:11434" />
                </div>
                <div className="field">
                  <label>Model tag</label>
                  <input className="input mono" defaultValue="llama3.1:8b" />
                </div>
                <div className="field">
                  <label>Per-call timeout</label>
                  <input className="input mono" defaultValue="180s" />
                </div>
              </div>
              <p className="hint" style={{ marginTop: 14 }}>
                A scoring call takes roughly 96 seconds against the current model. Bulk
                prioritisation at upload is disabled for that reason — it is run explicitly
                instead.
              </p>
            </div>
            <div className="panel panel-p">
              <TogLine
                title="Score on upload"
                body="Off. With a 96-second call, a 5,000-finding import would take days."
                right={<Toggle />}
              />
              <TogLine
                title="Skip AI when a SOP rule matched"
                body="The rule already decided the bucket; asking the model afterwards spends 96 seconds to change nothing."
                right={<Toggle on />}
              />
              <TogLine
                title="Write model rationale to the record"
                body="Stored on the vulnerability as priority_rationale."
                right={<Toggle on />}
              />
            </div>
            <div className="savebar">
              <span className="hint">Backend restart required after changing the provider.</span>
              <button className="btn btn-ghost">Test connection</button>
              <button className="btn btn-primary">Save</button>
            </div>
          </>
        )}

        {section === "feeds" && (
          <>
            <SectionHead
              title="Exploit feeds"
              body="Evidence that something is genuinely being exploited, which outranks CVSS in the scoring model. Keyless feeds are on by default; the two that need a token are off until you supply one."
            />
            <div className="panel panel-p">
              {FEEDS.map(([n, d, on, status]) => (
                <div className="togline" key={n}>
                  <div className="tx">
                    <b>{n}</b>
                    <p>{d}</p>
                  </div>
                  <span
                    className={`tagline ${on ? "t-ok" : "t-off"}`}
                    style={{ alignSelf: "center" }}
                  >
                    {status}
                  </span>
                  <span style={{ alignSelf: "center" }}>
                    <Toggle on={on} />
                  </span>
                </div>
              ))}
            </div>
            <div className="savebar">
              <span className="hint">
                Feed caches refresh on their own TTL; a manual refresh is rarely needed.
              </span>
              <button className="btn btn-ghost">Refresh caches now</button>
              <button className="btn btn-primary">Save</button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
