import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Icon } from "./Icon";
import { BucketPill, Tone } from "./kit";
import { listCves } from "../../api/client";

/** Unique CVEs - one row per CVE ID, most urgent first; open a row to see the
 *  vulnerabilities that carry it and jump to any of them. */
const EXPRT_TONE: Record<string, string> = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" };

export function CveTable({ lob, onOpen }: { lob?: string; onOpen: (groupId: string) => void }) {
  const [search, setSearch] = useState("");
  const [openOnly, setOpenOnly] = useState(true);
  const [expanded, setExpanded] = useState<string | null>(null);
  const query = useQuery({ queryKey: ["cves", lob ?? "", search, openOnly], queryFn: () => listCves({ lob, search, open_only: openOnly }) });
  const rows = query.data?.items ?? [];

  return (
    <section className="tablewrap" style={{ marginTop: 12 }}>
      <div className="tbar">
        <label className="search" style={{ maxWidth: 320 }}>
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search CVE or vulnerability name" aria-label="Search CVEs" />
        </label>
        <label className="row" style={{ gap: 6, fontSize: 13 }}>
          <input type="checkbox" checked={openOnly} onChange={(e) => setOpenOnly(e.target.checked)} /> Open only
        </label>
        <span className="sub right">{query.data ? `${query.data.total} CVE(s)` : ""} · findings without a CVE are not listed here</span>
      </div>
      <div className="tscroll" style={{ maxHeight: "calc(100vh - 300px)" }}>
        <table>
          <thead>
            <tr>
              <th style={{ textAlign: "left" }}>CVE</th>
              <th>Priority</th>
              <th>Vulns</th>
              <th>Open hosts</th>
              <th title="CrowdStrike ExPRT, or the public rating when CrowdStrike does not rate the CVE">Rating</th>
              <th>CVSS</th>
              <th>EPSS</th>
              <th>KEV</th>
              <th style={{ textAlign: "left" }}>Node types</th>
              <th style={{ textAlign: "left" }}>LOBs</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => [
              <tr key={r.cve_id} className="clickable" onClick={() => setExpanded(expanded === r.cve_id ? null : r.cve_id)} style={{ opacity: r.open ? 1 : 0.55 }}>
                <td className="num" style={{ padding: "9px 14px", fontWeight: 600 }}>
                  {expanded === r.cve_id ? "▾ " : "▸ "}{r.cve_id}
                  {r.telecom_campaign && <span title={`Used against telecom operators: ${r.telecom_campaign}`}> <Tone tone="crit">telecom</Tone></span>}
                </td>
                <td style={{ textAlign: "center" }}>{r.open ? <BucketPill bucket={r.priority_bucket} /> : <Tone tone="off">Resolved</Tone>}</td>
                <td className="num" style={{ textAlign: "center" }}>{r.vulnerabilities_open}{r.vulnerabilities !== r.vulnerabilities_open ? <span className="sub">/{r.vulnerabilities}</span> : ""}</td>
                <td className="num" style={{ textAlign: "center" }}>{r.hosts_open}</td>
                <td style={{ textAlign: "center", whiteSpace: "nowrap" }}>
                  {r.rating ? <Tone tone={EXPRT_TONE[r.rating] ?? "off"}>{r.rating[0] + r.rating.slice(1).toLowerCase()}</Tone> : <span className="sub">—</span>}
                  {r.rating && <span className="sub" style={{ marginLeft: 6 }}>{r.rating_source === "crowdstrike" ? "ExPRT" : "public"}</span>}
                </td>
                <td className="num" style={{ textAlign: "center" }}>{r.cvss_v3?.toFixed(1) ?? "—"}</td>
                <td className="num" style={{ textAlign: "center" }}>{r.epss_score != null ? `${(r.epss_score * 100).toFixed(1)}%` : "—"}</td>
                <td style={{ textAlign: "center" }}>{r.is_kev ? <Tone tone="crit">KEV</Tone> : ""}</td>
                <td className="wrapcell">{r.node_types.join(", ")}</td>
                <td className="wrapcell">{r.lobs.join(", ")}</td>
              </tr>,
              expanded === r.cve_id && (
                <tr key={`${r.cve_id}-x`}>
                  <td colSpan={10} style={{ padding: "4px 14px 12px 36px" }}>
                    <div className="stack" style={{ gap: 4 }}>
                      {r.exploit_status && <span className="sub">CrowdStrike exploit status: {r.exploit_status}</span>}
                      {r.items.map((v) => (
                        <button key={v.id} className="row" style={{ gap: 10, padding: "6px 8px", borderRadius: 8, textAlign: "left" }} onClick={() => onOpen(v.id)}>
                          <BucketPill bucket={v.priority_bucket} />
                          <span className="grow" style={{ fontSize: 13 }}>{v.vulnerability_name}</span>
                          <span className="sub">{v.node_type} · {v.lob} · {v.hosts_open} open host(s) · risk {v.risk_score != null ? Math.round(v.risk_score) : "—"}</span>
                          <Icon name="chevR" size={14} />
                        </button>
                      ))}
                    </div>
                  </td>
                </tr>
              ),
            ])}
            {rows.length === 0 && <tr><td colSpan={10} className="empty">{query.isLoading ? "Loading…" : "No CVEs."}</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
