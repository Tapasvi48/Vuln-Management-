import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../uvm/Icon";
import { Toggle, Tone } from "../uvm/kit";
import {
  deleteTelecomIntel,
  getTelecomIntel,
  importTelecomIntel,
  saveTelecomIntel,
  type TelecomIntelEntry,
} from "../../api/client";

/**
 * Telecom intel — the two things the general feeds do not say:
 *   - which CVEs have been used to break into telecom operators (a watchlist the team owns);
 *   - which no-CVE findings are how network elements actually get compromised.
 * Both raise exploit evidence. The pattern list is built in and read-only; the watchlist
 * starts from a seed and is added to by hand or by CSV.
 */
export function TelecomIntelPanel() {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: ["telecom-intel"], queryFn: getTelecomIntel });
  const data = query.data;
  const fileRef = useRef<HTMLInputElement>(null);
  const [cve, setCve] = useState("");
  const [campaign, setCampaign] = useState("");
  const [source, setSource] = useState("");
  const [error, setError] = useState<string | null>(null);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["telecom-intel"] });
  const fail = (e: any) => setError(e?.response?.data?.detail ?? "Request failed");
  const save = useMutation({
    mutationFn: (entry: Partial<TelecomIntelEntry> & { cve_id: string }) => saveTelecomIntel(entry),
    onSuccess: () => {
      setCve("");
      setCampaign("");
      setSource("");
      setError(null);
      refresh();
    },
    onError: fail,
  });
  const remove = useMutation({ mutationFn: deleteTelecomIntel, onSuccess: refresh, onError: fail });
  const upload = useMutation({ mutationFn: importTelecomIntel, onSuccess: () => { setError(null); refresh(); }, onError: fail });

  const entries = data?.entries ?? [];
  const inEstate = entries.filter((e) => e.is_active && e.affected_vulnerabilities > 0).length;

  return (
    <>
      <div className="tablewrap">
        <div className="tbar">
          <span className="h2">CVEs used against telecom operators</span>
          <Tone tone={inEstate ? "crit" : "off"}>{inEstate} in your estate</Tone>
          <button className="btn btn-ghost btn-sm right" onClick={() => fileRef.current?.click()} disabled={upload.isPending}>
            <Icon name="upload" size={14} /> Import CSV
          </button>
          <input
            ref={fileRef}
            type="file"
            accept=".csv,text/csv"
            hidden
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) upload.mutate(file);
              e.target.value = "";
            }}
          />
        </div>
        <div className="tbar" style={{ gap: 8 }}>
          <input className="input input-sm num" style={{ width: 170 }} placeholder="CVE-2025-12345" aria-label="CVE" value={cve} onChange={(e) => setCve(e.target.value)} />
          <input className="input input-sm" style={{ width: 200 }} placeholder="Campaign / actor" aria-label="Campaign" value={campaign} onChange={(e) => setCampaign(e.target.value)} />
          <input className="input input-sm grow" placeholder="Source (advisory, GSMA bulletin, vendor PSIRT…)" aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)} />
          <button className="btn btn-sm" disabled={!cve.trim() || save.isPending} onClick={() => save.mutate({ cve_id: cve, campaign, source })}>
            <Icon name="plus" size={14} /> Add
          </button>
        </div>
        {error && <div className="sub" style={{ padding: "8px 14px", color: "#fca5a5" }}>{error}</div>}
        <div className="tscroll" style={{ maxHeight: 380, minHeight: 0 }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>CVE</th>
                <th style={{ textAlign: "left" }}>Campaign</th>
                <th style={{ textAlign: "left" }}>Source</th>
                <th>In estate</th>
                <th>On</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.cve_id} style={{ opacity: e.is_active ? 1 : 0.5 }} title={e.note ?? undefined}>
                  <td className="num" style={{ padding: "8px 14px" }}>{e.cve_id}</td>
                  <td>{e.campaign ?? "—"}</td>
                  <td className="wrapcell">
                    {e.url ? (
                      <a href={e.url} target="_blank" rel="noopener noreferrer" style={{ textDecoration: "underline" }}>
                        {e.source ?? e.url}
                      </a>
                    ) : (
                      (e.source ?? "—")
                    )}
                    {e.origin === "seed" && <span className="sub"> · built-in</span>}
                  </td>
                  <td style={{ textAlign: "center" }}>
                    {e.affected_vulnerabilities > 0 ? <Tone tone="crit">{e.affected_vulnerabilities}</Tone> : <span className="sub">—</span>}
                  </td>
                  <td style={{ textAlign: "center" }}>
                    <Toggle checked={e.is_active} label={`${e.cve_id} active`} onChange={(next) => save.mutate({ ...e, is_active: next })} />
                  </td>
                  <td style={{ textAlign: "right", paddingRight: 12 }}>
                    {e.origin !== "seed" && (
                      <button aria-label={`Delete ${e.cve_id}`} onClick={() => remove.mutate(e.cve_id)}>
                        <Icon name="trash" size={15} />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {entries.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">{query.isLoading ? "Loading…" : "No entries."}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel panel-p stack">
        <div>
          <span className="h2">Weak-configuration patterns</span>
          <div className="sub">Nessus findings with no CVE — so neither CrowdStrike nor EPSS can rate them — that give an attacker access directly (default passwords, SNMP “public”, telnet, exposed signalling or management). Matched on the finding name; they rank at least Medium.</div>
        </div>
        <div className="grid2">
          {(data?.patterns ?? []).map((p) => (
            <div key={p.id} className="row" title={p.why} style={{ padding: "8px 10px", borderRadius: 8, background: "var(--panel-2)" }}>
              <span className="grow" style={{ fontSize: 13 }}>{p.label}</span>
              {p.affected_vulnerabilities > 0 ? <Tone tone="high">{p.affected_vulnerabilities}</Tone> : <span className="sub">0</span>}
            </div>
          ))}
        </div>
      </div>
    </>
  );
}
