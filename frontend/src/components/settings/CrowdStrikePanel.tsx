import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../uvm/Icon";
import {
  getCrowdStrikeSettings,
  getCrowdStrikeStatus,
  importCrowdStrikeCsv,
  listCrowdStrikeCves,
  startCrowdStrikeSync,
  testCrowdStrike,
  updateCrowdStrikeSettings,
  type ApiKeyStatus,
  type CrowdStrikeCve,
  type CrowdStrikeSettingsUpdate,
} from "../../api/client";

/**
 * CrowdStrike Falcon — pull its per-CVE vulnerability intelligence into the local database.
 *
 * Four blocks, in the order they are used: connect, sync, see how much of the estate it
 * actually covers, browse what came back. Coverage gets its own block because it is the
 * number that decides how much this integration is doing: Falcon only knows CVEs found on
 * hosts running its sensor, so for a telecom estate a large share of scanned CVEs will have
 * no CrowdStrike row and are scored from the public feeds instead.
 *
 * The client ID and secret are write-only. The server returns a masked tail, never the value.
 */

const CLOUDS = [
  { label: "US-1", url: "https://api.crowdstrike.com" },
  { label: "US-2", url: "https://api.us-2.crowdstrike.com" },
  { label: "EU-1", url: "https://api.eu-1.crowdstrike.com" },
  { label: "US-GOV-1", url: "https://api.laggar.gcw.crowdstrike.com" },
];

const EXPRT_TONE: Record<string, string> = {
  CRITICAL: "#e0402a",
  HIGH: "#f59e0b",
  MEDIUM: "#eab308",
  LOW: "#22c55e",
  UNRATED: "#64748b",
};

function KeyHint({ status, name }: { status: ApiKeyStatus | undefined; name: string }) {
  if (!status?.configured) return <span className="sub">{name} not set.</span>;
  return (
    <span className="sub">
      {name} set, ends <span className="mono">{status.hint}</span>
      {status.source === "env" ? " (from the environment)" : ""}. Leave blank to keep it.
    </span>
  );
}

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div style={{ minWidth: 120 }}>
      <div className="cap">{label}</div>
      <div className="mono" style={{ fontSize: 20, fontWeight: 600, marginTop: 4, color: tone }}>
        {value}
      </div>
    </div>
  );
}

function when(iso: string | null | undefined): string {
  if (!iso) return "never";
  return new Date(iso).toLocaleString();
}

export function CrowdStrikePanel() {
  const queryClient = useQueryClient();
  const settingsQuery = useQuery({ queryKey: ["cs-settings"], queryFn: getCrowdStrikeSettings });
  const statusQuery = useQuery({
    queryKey: ["cs-status"],
    queryFn: getCrowdStrikeStatus,
    // Poll only while a sync is running; otherwise the numbers do not move.
    refetchInterval: (query) => (query.state.data?.sync?.status === "running" ? 3000 : false),
  });
  const settings = settingsQuery.data;
  const status = statusQuery.data;
  const running = status?.sync?.status === "running";

  const [apiBase, setApiBase] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [useIntel, setUseIntel] = useState(true);
  const [actors, setActors] = useState("");
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const [search, setSearch] = useState("");
  const [exprt, setExprt] = useState("");
  const [inScans, setInScans] = useState(false);
  const [openCve, setOpenCve] = useState<string | null>(null);

  useEffect(() => {
    if (!settings) return;
    setApiBase(settings.api_base);
    setUseIntel(settings.use_intel_api);
    setActors(settings.telecom_actors.join(", "));
  }, [settings]);

  // When a sync finishes, the table and the feeds page are both stale.
  const lastStatus = useRef<string | undefined>();
  useEffect(() => {
    const now = status?.sync?.status;
    if (lastStatus.current === "running" && now && now !== "running") {
      queryClient.invalidateQueries({ queryKey: ["cs-cves"] });
    }
    lastStatus.current = now;
  }, [status, queryClient]);

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["cs-settings"] });
    queryClient.invalidateQueries({ queryKey: ["cs-status"] });
    queryClient.invalidateQueries({ queryKey: ["cs-cves"] });
  };

  const saveMutation = useMutation({
    mutationFn: (patch: CrowdStrikeSettingsUpdate) => updateCrowdStrikeSettings(patch),
    onSuccess: () => {
      setClientId("");
      setClientSecret("");
      setMessage({ ok: true, text: "Saved." });
      refresh();
    },
    onError: (e: any) =>
      setMessage({ ok: false, text: e?.response?.data?.detail ?? "Save failed." }),
  });
  const testMutation = useMutation({
    mutationFn: testCrowdStrike,
    onSuccess: (r) => setMessage({ ok: r.ok, text: r.detail }),
  });
  const syncMutation = useMutation({
    mutationFn: (full: boolean) => startCrowdStrikeSync(full),
    onSuccess: () => {
      setMessage(null);
      refresh();
    },
    onError: (e: any) =>
      setMessage({ ok: false, text: e?.response?.data?.detail ?? "Could not start the sync." }),
  });
  const importMutation = useMutation({
    mutationFn: (file: File) => importCrowdStrikeCsv(file),
    onSuccess: (s) => {
      setMessage({ ok: true, text: `Imported ${s.sync?.cves_written ?? 0} CVE(s).` });
      refresh();
    },
    onError: (e: any) =>
      setMessage({ ok: false, text: e?.response?.data?.detail ?? "Import failed." }),
  });

  const cvesQuery = useQuery({
    queryKey: ["cs-cves", search, exprt, inScans],
    queryFn: () =>
      listCrowdStrikeCves({ search, exprt, in_scans_only: inScans, limit: 100 }),
  });

  const save = () =>
    saveMutation.mutate({
      api_base: apiBase.trim(),
      use_intel_api: useIntel,
      telecom_actors: actors
        .split(",")
        .map((a) => a.trim())
        .filter(Boolean),
      ...(clientId.trim() ? { client_id: clientId.trim() } : {}),
      ...(clientSecret.trim() ? { client_secret: clientSecret.trim() } : {}),
    });

  const coverage =
    status && status.scan_cves > 0
      ? Math.round((status.scan_cves_covered / status.scan_cves) * 100)
      : null;

  return (
    <>
      {/* connect */}
      <div className="panel panel-p">
        <div className="sect-title" style={{ fontSize: 14 }}>
          Connection
        </div>
        <p className="sub" style={{ margin: "4px 0 14px" }}>
          API client scopes: <b>Vulnerabilities</b> Read, and optionally <b>Vulnerabilities (Falcon Intelligence)</b> Read.
        </p>
        <div className="rowfields">
          <div className="field">
            <label htmlFor="cs-base">Falcon cloud / API base URL</label>
            <div style={{ display: "flex", gap: 8 }}>
              <select
                className="input"
                style={{ width: 120 }}
                aria-label="Falcon cloud"
                value={CLOUDS.find((c) => c.url === apiBase)?.url ?? ""}
                onChange={(e) => e.target.value && setApiBase(e.target.value)}
              >
                <option value="">Custom</option>
                {CLOUDS.map((c) => (
                  <option key={c.url} value={c.url}>
                    {c.label}
                  </option>
                ))}
              </select>
              <input
                id="cs-base"
                className="input mono"
                value={apiBase}
                onChange={(e) => setApiBase(e.target.value)}
              />
            </div>
          </div>
          <div />
          <div className="field">
            <label htmlFor="cs-id">Client ID</label>
            <input
              id="cs-id"
              className="input mono"
              autoComplete="off"
              value={clientId}
              placeholder={settings?.client_id.configured ? "unchanged" : ""}
              onChange={(e) => setClientId(e.target.value)}
            />
            <KeyHint status={settings?.client_id} name="Client ID" />
          </div>
          <div className="field">
            <label htmlFor="cs-secret">Client secret</label>
            <input
              id="cs-secret"
              className="input mono"
              type="password"
              autoComplete="new-password"
              value={clientSecret}
              placeholder={settings?.client_secret.configured ? "unchanged" : ""}
              onChange={(e) => setClientSecret(e.target.value)}
            />
            <KeyHint status={settings?.client_secret} name="Secret" />
          </div>
        </div>

        <div className="togline" style={{ marginTop: 6 }}>
          <button
            role="switch"
            aria-checked={useIntel}
            aria-label="Use Falcon Intelligence"
            className="toggle"
            onClick={() => setUseIntel((v) => !v)}
            style={{ border: 0, cursor: "pointer" }}
          >
            <i />
          </button>
          <div className="tx">
            <b>Also query Falcon Intelligence</b>
            <p>Rates scan CVEs that are not on Falcon hosts. Needs the Falcon Intelligence licence.</p>
          </div>
        </div>

        <div className="field" style={{ marginTop: 12 }}>
          <label htmlFor="cs-actors">Telecom-targeting adversaries (comma-separated)</label>
          <input
            id="cs-actors"
            className="input"
            value={actors}
            onChange={(e) => setActors(e.target.value)}
          />
          <span className="sub">
            CVEs attributed to these rank at least High.{" "}
            <button
              style={{ textDecoration: "underline" }}
              onClick={() => settings && setActors(settings.default_telecom_actors.join(", "))}
            >
              Restore defaults
            </button>
          </span>
        </div>

        <div style={{ display: "flex", gap: 8, marginTop: 16, alignItems: "center", flexWrap: "wrap" }}>
          <button className="btn btn-primary" disabled={saveMutation.isPending} onClick={save}>
            Save
          </button>
          <button
            className="btn"
            disabled={!status?.configured || testMutation.isPending}
            onClick={() => testMutation.mutate()}
          >
            {testMutation.isPending ? "Testing…" : "Test connection"}
          </button>
          {status?.configured && (
            <button
              className="btn btn-ghost"
              onClick={() => saveMutation.mutate({ clear_credentials: true })}
            >
              Remove credentials
            </button>
          )}
          {message && (
            <span style={{ fontSize: 12.5, color: message.ok ? "#34d399" : "#f87171" }}>
              {message.text}
            </span>
          )}
        </div>
      </div>

      {/* sync */}
      <div className="panel panel-p">
        <div className="sect-title" style={{ fontSize: 14 }}>
          Sync
        </div>
        <p className="sub" style={{ margin: "4px 0 14px" }}>
          Looks up the CVEs in your scans. Sync asks only about CVEs not looked up in the last 24 h (also runs hourly); Full sync asks about all of them again.
        </p>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <button
            className="btn btn-primary"
            disabled={!status?.configured || running || syncMutation.isPending}
            onClick={() => syncMutation.mutate(false)}
            title="Only CVEs not looked up in the last 24 hours"
          >
            {running ? "Syncing…" : "Sync new CVEs"}
          </button>
          <button
            className="btn"
            disabled={!status?.configured || running || syncMutation.isPending}
            onClick={() => syncMutation.mutate(true)}
            title="Look up every CVE in your scans again"
          >
            Full sync
          </button>
          <button
            className="btn btn-ghost"
            disabled={importMutation.isPending || running}
            onClick={() => fileRef.current?.click()}
          >
            <Icon name="upload" size={15} />{" "}
            {importMutation.isPending ? "Importing…" : "Import Spotlight CSV"}
          </button>
          <input
            ref={fileRef}
            type="file"
            accept=".csv,text/csv"
            hidden
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) importMutation.mutate(file);
              e.target.value = "";
            }}
          />
        </div>
        {status?.sync && (
          <div style={{ marginTop: 14, fontSize: 12.5 }} className="muted">
            {status.sync.status === "running" && (
              <>Looking up {(status.sync.looked_up ?? 0).toLocaleString()} / {(status.sync.to_look_up ?? 0).toLocaleString()} CVE(s)…</>
            )}
            {status.sync.status === "complete" && (status.sync.to_look_up ?? 0) > 0 && (
              <>
                {status.sync.mode === "full" ? "Full sync" : "Sync"} finished {when(status.sync.finished_at)} —{" "}
                {(status.sync.looked_up ?? 0).toLocaleString()} CVE(s) looked up, {(status.sync.cves_written ?? 0).toLocaleString()} known to CrowdStrike
                {status.sync.intel_cves ? ` (${status.sync.intel_cves} from Intelligence)` : ""}.
              </>
            )}
            {status.sync.status === "failed" && (
              <span style={{ color: "#f87171" }}>
                Last sync failed {when(status.sync.finished_at)}: {status.sync.error}
              </span>
            )}
            {(status.sync.notes ?? []).map((note) => (
              <div key={note}>{note}</div>
            ))}
          </div>
        )}
      </div>

      {/* coverage */}
      <div className="panel panel-p">
        <div className="sect-title" style={{ fontSize: 14 }}>
          Coverage
        </div>
        <div style={{ display: "flex", gap: 28, flexWrap: "wrap", margin: "14px 0" }}>
          <Stat label="CVEs held" value={(status?.total_cves ?? 0).toLocaleString()} />
          <Stat
            label="Scan CVEs covered"
            value={
              coverage === null
                ? "—"
                : `${status!.scan_cves_covered.toLocaleString()} / ${status!.scan_cves.toLocaleString()}`
            }
            tone={coverage === null ? undefined : coverage >= 60 ? "#34d399" : "#f59e0b"}
          />
          <Stat label="Actively used" value={(status?.actively_used ?? 0).toLocaleString()} tone="#e0402a" />
          <Stat label="Telecom adversary" value={(status?.telecom_actor_cves ?? 0).toLocaleString()} tone="#f472b6" />
          <Stat label="Last synced" value={status?.last_synced_at ? new Date(status.last_synced_at).toLocaleDateString() : "never"} />
        </div>
        {status && status.total_cves > 0 && (
          <div style={{ display: "flex", height: 8, borderRadius: 4, overflow: "hidden", marginBottom: 8 }}>
            {Object.entries(status.by_exprt)
              .filter(([, n]) => n > 0)
              .map(([rating, n]) => (
                <div
                  key={rating}
                  title={`${rating}: ${n.toLocaleString()}`}
                  style={{ width: `${(n / status.total_cves) * 100}%`, background: EXPRT_TONE[rating] }}
                />
              ))}
          </div>
        )}
        <p className="sub">
          {coverage === null
            ? "Upload a scan to see how many of its CVEs CrowdStrike knows."
            : `${coverage}% of your scan CVEs have an ExPRT rating. The rest use EPSS and CVSS.`}
        </p>
      </div>

      {/* browse */}
      <div className="tablewrap">
        <div className="tbar">
          <input
            className="input"
            style={{ maxWidth: 260, height: 32 }}
            placeholder="Search CVE or description"
            aria-label="Search CrowdStrike CVEs"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            className="input"
            style={{ width: 150, height: 32 }}
            aria-label="ExPRT rating"
            value={exprt}
            onChange={(e) => setExprt(e.target.value)}
          >
            <option value="">Any ExPRT rating</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((r) => (
              <option key={r} value={r}>
                {r[0] + r.slice(1).toLowerCase()}
              </option>
            ))}
          </select>
          <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
            <input type="checkbox" checked={inScans} onChange={(e) => setInScans(e.target.checked)} />
            Only CVEs in my scans
          </label>
          <span className="muted" style={{ marginLeft: "auto", fontSize: 12 }}>
            {(cvesQuery.data?.total ?? 0).toLocaleString()} CVE(s)
            {(cvesQuery.data?.total ?? 0) > 100 ? " · showing 100" : ""}
          </span>
        </div>
        <div className="tscroll" style={{ maxHeight: 520, minHeight: 0 }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>CVE</th>
                <th>ExPRT</th>
                <th>Exploit status</th>
                <th>CVSS</th>
                <th>KEV</th>
                <th style={{ textAlign: "left" }}>Adversaries</th>
                <th>Sensor hosts</th>
                <th>In scans</th>
              </tr>
            </thead>
            <tbody>
              {(cvesQuery.data?.items ?? []).map((row: CrowdStrikeCve) => [
                <tr
                  key={row.cve_id}
                  onClick={() => setOpenCve(openCve === row.cve_id ? null : row.cve_id)}
                  style={{ cursor: "pointer" }}
                >
                  <td className="mono" style={{ padding: "8px 14px" }}>
                    {row.cve_id}
                  </td>
                  <td style={{ textAlign: "center" }}>
                    {row.exprt_rating ? (
                      <span className="pill" style={{ color: EXPRT_TONE[row.exprt_rating], boxShadow: `inset 0 0 0 1px ${EXPRT_TONE[row.exprt_rating]}66` }}>
                        {row.exprt_rating[0] + row.exprt_rating.slice(1).toLowerCase()}
                      </span>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </td>
                  <td style={{ textAlign: "center", color: row.exploit_status === 90 ? "#e0402a" : undefined }}>
                    {row.exploit_status_label ?? "—"}
                  </td>
                  <td className="mono" style={{ textAlign: "center" }}>
                    {row.base_score?.toFixed(1) ?? "—"}
                  </td>
                  <td style={{ textAlign: "center" }}>{row.is_cisa_kev ? "Yes" : ""}</td>
                  <td style={{ fontSize: 12.5 }}>
                    {row.actors.map((a) => (
                      <span
                        key={a}
                        style={{
                          marginRight: 8,
                          color: row.telecom_actors.includes(a) ? "#f472b6" : undefined,
                          fontWeight: row.telecom_actors.includes(a) ? 600 : 400,
                        }}
                      >
                        {a}
                      </span>
                    ))}
                  </td>
                  <td className="mono" style={{ textAlign: "center" }}>
                    {row.sensor_host_count || ""}
                  </td>
                  <td style={{ textAlign: "center" }}>{row.in_scans ? "Yes" : ""}</td>
                </tr>,
                openCve === row.cve_id && (
                  <tr key={`${row.cve_id}-detail`}>
                    <td colSpan={8} style={{ padding: "4px 14px 14px" }}>
                      <p className="sub" style={{ maxWidth: "100ch" }}>
                        {row.description || "No description from CrowdStrike."}
                      </p>
                      {row.remediation.length > 0 && (
                        <p className="sub" style={{ marginTop: 6, maxWidth: "100ch" }}>
                          <b>Remediation:</b>{" "}
                          {row.remediation
                            .map((r) => [r.title, r.action].filter(Boolean).join(" — "))
                            .join("; ")}
                        </p>
                      )}
                      {(row.vendor_advisory.length > 0 || row.references.length > 0) && (
                        <div className="stack" style={{ gap: 2, marginTop: 6 }}>
                          <b className="sub">Advisories &amp; references</b>
                          {[...row.vendor_advisory, ...row.references].slice(0, 12).map((u) => (
                            <a key={u} href={u} target="_blank" rel="noopener noreferrer" className="sub" style={{ textDecoration: "underline", wordBreak: "break-all" }}>{u}</a>
                          ))}
                        </div>
                      )}
                      <p className="sub" style={{ marginTop: 6 }}>
                        Source: {row.source} · synced {when(row.synced_at)}
                      </p>
                    </td>
                  </tr>
                ),
              ])}
              {(cvesQuery.data?.items.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={8} style={{ padding: 18 }}>
                    <span className="sub">
                      {status?.total_cves
                        ? "No CVEs match."
                        : "Nothing synced yet. Connect and run a sync, or import a Spotlight CSV."}
                    </span>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
