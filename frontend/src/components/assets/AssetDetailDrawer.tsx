import { Tone } from "../uvm/kit";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ConsoleDrawer } from "../uvm/ConsoleDrawer";
import { Icon } from "../uvm/Icon";
import { AttackSurfaceGraph, lobColor } from "./AttackSurfaceGraph";
import { severityColor } from "../../theme/theme";
import {
  ASSET_CRITICALITY_LEVELS,
  getHost,
  updateHostCriticality,
  type AssetDetail,
  type UniqueVulnerability,
} from "../../api/client";
import { getHostScans } from "../../api/client";

/**
 * Host detail — the console drawer, not a modal dialog.
 *
 * It was an MUI <Dialog>, which fought the screen it opened from: a centred box with its own
 * light-surface chrome sitting on the dark console, a graph squeezed into whatever width was
 * left, and no way to see the table behind it. The rest of the app already answers "show me
 * one entity" with the right-hand drawer (LOB, vulnerability), and this is the same question,
 * so it gets the same answer — and the drawer's width gives the attack-surface graph the room
 * it actually needs.
 */

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const SEVERITY_PILL_CLASS: Record<string, string> = {
  critical: "s-crit",
  high: "s-high",
  medium: "s-med",
  low: "s-low",
  info: "s-info",
};

const TABS = ["Overview", "Attack surface", "Properties", "Scan history"];

/**
 * Per-asset criticality as a segmented control.
 *
 * It was a bare <select>. Two problems that matter here: the levels are an ordered scale and
 * a dropdown hides that ordering behind a click, and the control wrote on change with no
 * visible result, so an analyst could not tell a saved value from a stale one. Laid out in
 * rank order every option is visible and one click away, the current value is filled in its
 * own severity colour, and the save state is stated in words beside it.
 */
function CriticalityEditor({
  hostId,
  value,
}: {
  hostId: string;
  value: string | null;
}) {
  const queryClient = useQueryClient();
  const [local, setLocal] = useState<string | null>(value);

  useEffect(() => setLocal(value), [value]);

  const mutation = useMutation({
    mutationFn: (criticality: string | null) => updateHostCriticality(hostId, criticality),
    onSuccess: (updated) => {
      setLocal(updated.criticality);
      queryClient.invalidateQueries({ queryKey: ["assets"] });
      queryClient.invalidateQueries({ queryKey: ["asset", hostId] });
    },
  });

  const options: { value: string | null; label: string }[] = [
    { value: null, label: "Unset" },
    ...ASSET_CRITICALITY_LEVELS.map((level) => ({ value: level as string, label: level })),
  ];

  return (
    <div className="panel" style={{ padding: 16 }}>
      <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginBottom: 4 }}>
        <span className="cap">Asset criticality</span>
        <span className="muted" style={{ fontSize: 12, marginLeft: "auto" }}>
          {mutation.isPending
            ? "Saving…"
            : mutation.isError
              ? "Could not save"
              : mutation.isSuccess
                ? "Saved"
                : local
                  ? "Set on this asset"
                  : "Not set"}
        </span>
      </div>
      <p className="hint" style={{ marginBottom: 12 }}>
        An analyst's judgement about this specific host. When set, it overrides the node-type
        and inventory weights for every vulnerability on it. Saves immediately.
      </p>
      <div
        role="radiogroup"
        aria-label="Asset criticality"
        style={{ display: "flex", gap: 6, flexWrap: "wrap" }}
      >
        {options.map((opt) => {
          const active = local === opt.value;
          const tone = opt.value ? (severityColor[opt.value] ?? "#94a3b8") : "#94a3b8";
          return (
            <button
              key={opt.label}
              role="radio"
              aria-checked={active}
              disabled={mutation.isPending}
              onClick={() => {
                setLocal(opt.value);
                mutation.mutate(opt.value);
              }}
              style={{
                padding: "6px 13px",
                borderRadius: 999,
                fontSize: 12.5,
                fontWeight: active ? 600 : 500,
                textTransform: "capitalize",
                color: active ? "#0a0b0d" : "var(--fg-2)",
                background: active ? tone : "transparent",
                boxShadow: active ? "none" : `inset 0 0 0 1px var(--line-2)`,
                cursor: mutation.isPending ? "default" : "pointer",
              }}
            >
              {opt.label}
            </button>
          );
        })}
      </div>
      {mutation.isError && (
        <p className="hint" style={{ color: "#f87171", marginTop: 10 }}>
          {(mutation.error as Error).message}
        </p>
      )}
    </div>
  );
}

function severityRank(value: string | null): number {
  const i = SEVERITY_ORDER.indexOf(value ?? "info");
  return i === -1 ? SEVERITY_ORDER.length : i;
}

/** The inventory fields this host carries, as a readable property list. */
function Properties({ host }: { host: AssetDetail }) {
  const rows: [string, string][] = [
    ["FQDN", host.host_fqdn ?? "—"],
    ["IP address", host.host_ip ?? "—"],
    ["NetBIOS name", host.netbios_name ?? "—"],
    ["Line of business", host.lob ?? "—"],
    ["Node type", host.node_type ?? "—"],
    ["Owner", host.owner ?? "—"],
    ["Criticality", host.criticality ?? "not set"],
  ];
  const custom = Object.entries(host.custom_fields ?? {})
    .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
    .map(([k, v]) => [k.replace(/_/g, " "), String(v)] as [string, string])
    .sort((a, b) => a[0].localeCompare(b[0]));

  return (
    <div className="panel" style={{ padding: 0 }}>
      <div className="phead">
        <h2>Properties</h2>
        <span className="muted" style={{ fontSize: 12 }}>
          {custom.length} inventory field{custom.length === 1 ? "" : "s"}
        </span>
      </div>
      <table>
        <tbody>
          {[...rows, ...custom].map(([key, val]) => (
            <tr key={key}>
              <td style={{ width: 220, color: "var(--fg-3)", textTransform: "capitalize" }}>
                {key}
              </td>
              <td style={{ whiteSpace: "normal" }}>{val}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AssetDetailDrawer({
  hostId,
  onClose,
}: {
  hostId: string | null;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const [tab, setTab] = useState(TABS[0]);
  const { data, isLoading } = useQuery({
    queryKey: ["asset", hostId],
    queryFn: () => getHost(hostId as string),
    enabled: hostId !== null,
  });
  const host = (data ?? null) as AssetDetail | null;

  // Every open starts on Overview - a drawer that reopens on whatever tab you left last is
  // the classic way to make the same click do two different things.
  useEffect(() => {
    if (hostId) setTab(TABS[0]);
  }, [hostId]);

  const groups: UniqueVulnerability[] = useMemo(
    () =>
      [...(host?.vulnerability_groups ?? [])].sort(
        (a, b) =>
          severityRank(a.max_severity) - severityRank(b.max_severity) ||
          (b.risk_score ?? 0) - (a.risk_score ?? 0)
      ),
    [host]
  );

  const counts = useMemo(() => {
    const out = new Map<string, number>();
    for (const g of groups) out.set(g.max_severity, (out.get(g.max_severity) ?? 0) + 1);
    return out;
  }, [groups]);

  const title =
    host?.host_fqdn ?? host?.host_ip ?? host?.netbios_name ?? (isLoading ? "Loading…" : "Asset");

  /**
   * Open one of this host's vulnerabilities on the Vulnerabilities screen.
   *
   * That screen deep-links by `?search=`, not by group id, so the jump carries the name. It
   * lands on a filtered list rather than a single row - honest about what the destination
   * can actually do, and still one click from the finding.
   */
  const openVulnerability = (groupId: string) => {
    const group = groups.find((g) => g.id === groupId);
    if (!group) return;
    onClose();
    navigate(`/vulnerabilities?search=${encodeURIComponent(group.vulnerability_name)}`);
  };

  return (
    <ConsoleDrawer
      open={hostId !== null}
      onClose={onClose}
      icon={<Icon name="server" size={17} strokeWidth={1.9} />}
      iconClassName="amark"
      title={title}
      tabs={TABS}
      activeTab={tab}
      onTabChange={setTab}
      chips={
        host && (
          <>
            {host.lob && (
              <span
                className="chip"
                style={{
                  color: lobColor(host.lob),
                  border: `1px solid ${lobColor(host.lob)}`,
                  background: `${lobColor(host.lob)}1a`,
                }}
              >
                {host.lob}
              </span>
            )}
            {host.node_type && <span className="chip chip-out">{host.node_type}</span>}
            {host.owner && <span className="chip chip-out">{host.owner}</span>}
            {host.criticality && (
              <span
                className="chip"
                style={{
                  color: severityColor[host.criticality],
                  border: `1px solid ${severityColor[host.criticality]}`,
                  background: `${severityColor[host.criticality]}1a`,
                }}
              >
                {host.criticality} asset
              </span>
            )}
          </>
        )
      }
    >
      {isLoading && <div className="empty">Loading…</div>}

      {host && tab === "Overview" && (
        <>
          <div className="bigstats">
            <div className="bigstat">
              <div className="v">{groups.length.toLocaleString()}</div>
              <div className="k2">Vulnerability groups on this host</div>
            </div>
            <div className="bigstat">
              <div className="v" style={{ color: severityColor.critical }}>
                {(counts.get("critical") ?? 0).toLocaleString()}
              </div>
              <div className="k2">Critical</div>
            </div>
            <div className="bigstat">
              <div className="v" style={{ color: severityColor.high }}>
                {(counts.get("high") ?? 0).toLocaleString()}
              </div>
              <div className="k2">High</div>
            </div>
          </div>

          <CriticalityEditor hostId={host.id} value={host.criticality} />

          <div className="panel" style={{ padding: 0 }}>
            <div className="phead">
              <h2>Vulnerabilities on this host</h2>
              <span className="muted" style={{ fontSize: 12, marginLeft: "auto" }}>
                Worst first
              </span>
            </div>
            {groups.length === 0 ? (
              <div className="empty">No vulnerability groups are linked to this host yet.</div>
            ) : (
              <div style={{ padding: 12 }}>
                {groups.map((g) => (
                  <button
                    key={g.id}
                    className="arow"
                    onClick={() => openVulnerability(g.id)}
                    title={`Open ${g.vulnerability_name} on the Vulnerabilities screen`}
                  >
                    <span
                      className="ic"
                      style={{
                        background: `${severityColor[g.max_severity] ?? "#64748b"}26`,
                        color: severityColor[g.max_severity] ?? "#94a3b8",
                      }}
                    >
                      <Icon name="alertc" size={14} strokeWidth={1.9} />
                    </span>
                    <span className="nm" title={g.vulnerability_name}>
                      {g.vulnerability_name}
                    </span>
                    {g.is_kev && <span className="tagline t-warn">KEV</span>}
                    {g.priority_bucket && (
                      <span className="chip chip-out">{g.priority_bucket}</span>
                    )}
                    <span
                      className={`pill ${SEVERITY_PILL_CLASS[g.max_severity] ?? "s-info"}`}
                    >
                      {g.max_severity}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {host && tab === "Attack surface" && (
        <>
          <p className="hint">
            Host on the left, the services the scanner found open in the middle, and the
            vulnerabilities on each service on the right. Host-local findings (patch and local
            checks, not a network service) are grouped separately and dimmed — they are not
            network-reachable. Hover to isolate a path; click a vulnerability to open it.
          </p>
          <AttackSurfaceGraph hostId={host.id} onSelectVulnerability={openVulnerability} />
          <CriticalityEditor hostId={host.id} value={host.criticality} />
        </>
      )}

      {host && tab === "Properties" && <Properties host={host} />}
      {host && tab === "Scan history" && <ScanHistory hostId={host.id} />}
    </ConsoleDrawer>
  );
}


/** Every scan that covered this asset: when, credentialed or not, complete, what it found. */
function ScanHistory({ hostId }: { hostId: string }) {
  const query = useQuery({ queryKey: ["host-scans", hostId], queryFn: () => getHostScans(hostId) });
  const rows = query.data ?? [];
  if (query.isLoading) return <p className="sub">Loading…</p>;
  if (rows.length === 0) return <p className="sub">No scan history recorded yet — it starts with the next scan of this asset.</p>;
  return (
    <div className="tablewrap">
      <table>
        <thead>
          <tr>
            <th style={{ textAlign: "left" }}>Scanned</th>
            <th style={{ textAlign: "left" }}>Scan</th>
            <th>Credentialed</th>
            <th>Full result</th>
            <th>Findings</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td className="num" style={{ padding: "8px 14px" }}>{r.scan_ended_at ? new Date(r.scan_ended_at).toLocaleString() : "—"}</td>
              <td className="wrapcell">{r.scan_name ?? "—"}{r.scan_source === "tenable_sc" && <span className="sub"> · Tenable.sc</span>}</td>
              <td style={{ textAlign: "center" }}>
                <Tone tone={r.credentialed ? "low" : r.credentialed === false ? "high" : "off"}>{r.credentialed ? "Yes" : r.credentialed === false ? "No" : "Unknown"}</Tone>
              </td>
              <td style={{ textAlign: "center" }} title="A full result can close findings; a filtered export cannot">{r.complete ? "Yes" : "Partial"}</td>
              <td className="num" style={{ textAlign: "center" }}>{r.finding_count}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
