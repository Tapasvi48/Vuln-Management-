import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { SyncIntelButton } from "../uvm/kit";
import {
  getCrowdStrikeStatus,
  getExploitIntelSettings,
  getPublicSsl,
  setPublicSsl,
  updateExploitIntelSettings,
  getScoringCoverage,
  listIntelSources,
  testIntelSource,
  type ExploitTestResult,
  type IntelSourceId,
  type IntelSourceStatus,
} from "../../api/client";

/**
 * The public sources the score uses for CVEs CrowdStrike does not rate - only those, with
 * whether this network can reach them, when they were last refreshed, and a Test button.
 */

// What each scoring source contributes to the public rating.
const USED_FOR: Partial<Record<IntelSourceId, string>> = {
  cisa_kev: "Known exploited",
  vulncheck_kev: "Known exploited",
  greynoise: "Exploited now",
  epss: "Exploit likelihood",
  metasploit: "Weaponized exploit",
  exploitdb: "Weaponized exploit",
  nuclei: "Public PoC",
  github_poc: "Public PoC",
  nvd_poc: "Exploit reference",
};
const ORDER = Object.keys(USED_FOR) as IntelSourceId[];

function hostOf(url?: string | null) {
  try {
    return url ? new URL(url).host : "";
  } catch {
    return "";
  }
}

function ago(iso?: string | null) {
  if (!iso) return "never";
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 60) return `${Math.max(1, mins)} min ago`;
  if (mins < 48 * 60) return `${Math.round(mins / 60)} h ago`;
  return `${Math.round(mins / 1440)} d ago`;
}

export function PublicSourcesPanel() {
  const sourcesQuery = useQuery({ queryKey: ["intel-sources"], queryFn: listIntelSources });
  const coverageQuery = useQuery({ queryKey: ["scoring-coverage"], queryFn: getScoringCoverage });
  const [results, setResults] = useState<Record<string, ExploitTestResult | "running">>({});

  const down = new Set((coverageQuery.data?.public_sources ?? []).filter((s) => !s.reachable).map((s) => s.host));
  const sources = (sourcesQuery.data ?? [])
    .filter((s) => s.id in USED_FOR)
    .sort((a, b) => ORDER.indexOf(a.id) - ORDER.indexOf(b.id));
  const active = sources.filter((s) => s.enabled);
  const needKey = sources.filter((s) => !s.enabled);

  const test = async (id: IntelSourceId) => {
    setResults((r) => ({ ...r, [id]: "running" }));
    try {
      const res = await testIntelSource(id);
      setResults((r) => ({ ...r, [id]: res }));
    } catch {
      setResults((r) => ({ ...r, [id]: { ok: false, detail: "Request failed", count: 0 } }));
    }
  };
  const testAll = () => active.forEach((s) => test(s.id));

  const status = (s: IntelSourceStatus) => {
    const r = results[s.id];
    if (r === "running") return <span className="tone off">Testing…</span>;
    if (r && !r.ok && /CERTIFICATE_VERIFY_FAILED|certificate verify failed/i.test(r.detail))
      return <span className="tone high" title={r.detail}>SSL blocked by proxy</span>;
    if (r) return <span className={`tone ${r.ok ? "low" : "crit"}`} title={r.detail}>{r.ok ? "Working" : "Failed"}</span>;
    if (down.has(hostOf(s.url))) return <span className="tone crit" title="Failed 3 times in a row; skipped for 15 min">Unreachable</span>;
    if (s.last_refreshed_at || s.unique_cves_searched > 0) return <span className="tone low">Working</span>;
    return <span className="tone off">Not used yet</span>;
  };

  return (
    <div className="stack" style={{ gap: 14 }}>
      <div className="pb-panel">
        <div className="row" style={{ marginBottom: 12 }}>
          <h2 className="pb-h grow">Sources used in the score</h2>
          <button className="btn btn-ghost btn-sm" onClick={testAll} disabled={active.length === 0}>Test all</button>
          <SyncIntelButton />
        </div>
        <div className="tscroll" style={{ maxHeight: "none" }}>
          <table className="pb-table">
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>Source</th>
                <th style={{ textAlign: "left" }}>Used for</th>
                <th style={{ textAlign: "left" }}>Status</th>
                <th>Last updated</th>
                <th>CVEs matched</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {active.map((s) => {
                const r = results[s.id];
                return (
                  <tr key={s.id}>
                    <td className="pb-name" title={s.url ?? undefined}>
                      {s.label}
                      <div className="sub" style={{ fontWeight: 400 }}>{hostOf(s.url)}</div>
                    </td>
                    <td>{USED_FOR[s.id]}</td>
                    <td>
                      {status(s)}
                      {r && r !== "running" && !r.ok && (
                        <div className="sub" style={{ maxWidth: 280 }}>
                          {/CERTIFICATE_VERIFY_FAILED|certificate verify failed/i.test(r.detail)
                            ? "A proxy such as Zscaler is re-signing HTTPS. Turn off certificate checks below."
                            : r.detail.slice(0, 120)}
                        </div>
                      )}
                    </td>
                    <td className="num" style={{ textAlign: "center" }}>{ago(s.last_refreshed_at)}</td>
                    <td className="num" style={{ textAlign: "center" }}>
                      {s.hits.toLocaleString()}<span className="sub"> / {s.unique_cves_searched.toLocaleString()}</span>
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <button className="btn btn-ghost btn-sm" onClick={() => test(s.id)} disabled={r === "running"}>Test</button>
                    </td>
                  </tr>
                );
              })}
              {sourcesQuery.isLoading && <tr><td colSpan={6} className="empty">Loading…</td></tr>}
            </tbody>
          </table>
        </div>
        {needKey.length > 0 && (
          <div className="sub" style={{ marginTop: 10 }}>
            Off until an API key is set: {needKey.map((s) => s.label).join(", ")}.
          </div>
        )}
      </div>

      <SyncSummary />
      <SslSwitch />
      <NvdKey />

      <details className="pb-fold">
        <summary>When are they looked up?</summary>
        <div className="stack" style={{ gap: 6, paddingTop: 10, fontSize: 13, color: "var(--fg-2)" }}>
          <span>Every scoring run uses them: after a scan upload, after a CrowdStrike sync, on Rescore and hourly for anything unscored.</span>
          <span>KEV, ExploitDB, Metasploit and Nuclei are whole feeds, downloaded about once a day. EPSS is fetched in batches.</span>
          <span>PoC-in-GitHub and NVD are one request per CVE. They run in the background after scoring, and only the vulnerabilities whose evidence changes are rescored.</span>
          <span>A site that fails 3 times in a row is skipped for 15 minutes and shows as Unreachable. Scoring then uses the last cached data.</span>
        </div>
      </details>
    </div>
  );
}


/** NVD API key: without one NVD allows ~5 requests per 30 s; with one, ~50. Write-only - the
 *  key is never sent back, only a masked hint. */
function NvdKey() {
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: ["exploit-intel-settings"], queryFn: getExploitIntelSettings });
  const [value, setValue] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (clear: boolean) => updateExploitIntelSettings(clear ? { clear_nvd_api_key: true } : { nvd_api_key: value.trim() }),
    onSuccess: (_d, clear) => {
      setValue("");
      setMsg(clear ? "Key removed." : "Key saved.");
      queryClient.invalidateQueries({ queryKey: ["exploit-intel-settings"] });
    },
    onError: () => setMsg("Could not save the key."),
  });
  const status = settings.data?.nvd_key;
  return (
    <div className="pb-panel">
      <div className="row wrap" style={{ gap: 10 }}>
        <h2 className="pb-h grow">NVD API key</h2>
        <span className={`tone ${status?.configured ? "low" : "off"}`}>
          {status?.configured ? `Set · ${status.hint ?? ""}${status.source === "env" ? " (from .env)" : ""}` : "Not set"}
        </span>
      </div>
      <div className="sub" style={{ margin: "6px 0 10px" }}>About 10× faster NVD lookups. Free from nvd.nist.gov.</div>
      <form className="row wrap" style={{ gap: 8 }} onSubmit={(e) => { e.preventDefault(); if (value.trim()) save.mutate(false); }}>
        <input className="input input-sm" type="password" autoComplete="off" placeholder={status?.configured ? "Enter a new key to replace it" : "Paste your NVD API key"}
          value={value} onChange={(e) => { setValue(e.target.value); setMsg(null); }} style={{ flex: "1 1 260px" }} aria-label="NVD API key" />
        <button className="btn btn-primary btn-sm" type="submit" disabled={!value.trim() || save.isPending}>Save</button>
        {status?.configured && status.source === "db" && (
          <button className="btn btn-ghost btn-sm" type="button" onClick={() => save.mutate(true)} disabled={save.isPending}>Remove</button>
        )}
        {msg && <span className="sub">{msg}</span>}
      </form>
    </div>
  );
}


/** How the last intel sync split the CVEs: rated by CrowdStrike vs sent to public sources. */
function SyncSummary() {
  const status = useQuery({ queryKey: ["crowdstrike-status"], queryFn: getCrowdStrikeStatus });
  const coverage = useQuery({ queryKey: ["scoring-coverage"], queryFn: getScoringCoverage });
  const sync = status.data?.sync;
  const c = coverage.data;
  return (
    <section className="pb-progress" aria-label="Last sync">
      <div className="pb-stat"><span className="num">{(sync?.looked_up ?? 0).toLocaleString()}</span><span>CVEs checked last sync</span></div>
      <div className="pb-stat"><span className="num" style={{ color: "#7f9ec6" }}>{(sync?.crowdstrike_rated ?? 0).toLocaleString()}</span><span>rated by CrowdStrike</span></div>
      <div className="pb-stat"><span className="num">{(sync?.sent_to_public ?? 0).toLocaleString()}</span><span>sent to public sources</span></div>
      <div className="pb-stat"><span className="num">{(c?.by_source.crowdstrike ?? 0).toLocaleString()} / {(c?.by_source.public ?? 0).toLocaleString()}</span><span>vulnerabilities scored CrowdStrike / public</span></div>
    </section>
  );
}


/** For TLS-inspecting proxies (Zscaler): skip certificate checks on the public, keyless feeds.
 *  CrowdStrike and other hosts with credentials always verify. */
function SslSwitch() {
  const queryClient = useQueryClient();
  const q = useQuery({ queryKey: ["public-ssl"], queryFn: getPublicSsl });
  const save = useMutation({
    mutationFn: (verify: boolean) => setPublicSsl(verify),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["public-ssl"] }),
  });
  const verify = q.data?.verify ?? true;
  return (
    <div className="pb-panel row" style={{ gap: 14 }}>
      <button role="switch" aria-checked={verify} aria-label="Check SSL certificates for public sources"
        className="toggle" onClick={() => save.mutate(!verify)} disabled={save.isPending || q.isLoading}
        style={{ border: 0, cursor: "pointer", flex: "none" }}>
        <i />
      </button>
      <div className="grow">
        <b style={{ fontSize: 13.5 }}>Check SSL certificates</b>
        <div className="sub">
          {verify
            ? "On. If Zscaler or another proxy blocks the public sources, turn this off."
            : "Off for public sources only. CrowdStrike still checks, as it carries your API secret."}
        </div>
      </div>
    </div>
  );
}
