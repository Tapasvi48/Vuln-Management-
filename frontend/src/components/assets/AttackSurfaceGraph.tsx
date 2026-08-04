import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { PATHS } from "../uvm/Icon";
import { severityColor } from "../../theme/theme";
import {
  getAttackSurface,
  type AttackSurface,
  type AttackSurfaceVuln,
} from "../../api/client";

/**
 * The host -> exposed service -> vulnerability attack surface.
 *
 * The rebuild that mattered: the old graph drew host -> vulnerability directly, a ring of
 * flaws with nothing in between. The exposed SERVICE is the middle layer an analyst actually
 * reasons about - "SSH is open and has regreSSHion", "the Diameter port has an auth bypass" -
 * and every finding already carries the port it was found on (raw_finding.raw_row), so the
 * layer is real data, not a guess. See GET /api/hosts/{id}/attack-surface.
 *
 * Layout is a left-to-right tree rather than a radial burst, because the relationship is
 * hierarchical (host has services, a service has flaws) and a tree reads that hierarchy at a
 * glance where a ring hides it. Vertical space is allocated per service by how many vulns it
 * carries, so nothing overlaps whether a host exposes two services or twenty.
 *
 * The host-LOCAL bucket (scanner port 0 - patch-level and local checks, not network services)
 * is drawn last and dimmed, and labelled as not network-reachable, so "someone can reach
 * this" is never read as "someone already on the box can use this".
 */

const SEVERITY_RANK = ["critical", "high", "medium", "low", "info"];
const UNRATED = "#64748b";

function tone(severity: string | null | undefined): string {
  return severity ? (severityColor[severity] ?? UNRATED) : UNRATED;
}

function worstTone(vulns: AttackSurfaceVuln[]): string {
  const worst = vulns
    .map((v) => SEVERITY_RANK.indexOf(v.max_severity))
    .filter((i) => i >= 0)
    .sort((a, b) => a - b)[0];
  return worst === undefined ? UNRATED : tone(SEVERITY_RANK[worst]);
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

// Layout constants (SVG user units).
const HOST_X = 40;
const SERVICE_X = 300;
const VULN_X = 560;
const VULN_W = 300;
const ROW_H = 34; // one vulnerability row
const SERVICE_GAP = 22; // blank space between two services' blocks
const TOP = 30;

function Glyph({
  icon,
  x,
  y,
  size,
  color,
}: {
  icon: keyof typeof PATHS;
  x: number;
  y: number;
  size: number;
  color: string;
}) {
  // PATHS holds raw SVG markup strings, so the glyph is injected as HTML - a string child of
  // <g> is a text node and draws nothing (the bug that made the previous graph render empty
  // boxes). The markup is a compile-time constant, never user data.
  return (
    <svg
      x={x - size / 2}
      y={y - size / 2}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      dangerouslySetInnerHTML={{ __html: PATHS[icon] }}
    />
  );
}

export function AttackSurfaceGraph({
  hostId,
  onSelectVulnerability,
}: {
  hostId: string;
  onSelectVulnerability?: (groupId: string) => void;
}) {
  const [hovered, setHovered] = useState<string | null>(null);

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["attack-surface", hostId],
    queryFn: () => getAttackSurface(hostId),
    enabled: !!hostId,
  });
  const surface = (data ?? null) as AttackSurface | null;

  // Place every service block and its vulnerability rows. One pass, top to bottom.
  const layout = useMemo(() => {
    if (!surface) return null;
    const services = surface.services;
    let y = TOP;
    const placed = services.map((svc) => {
      const rows = Math.max(1, svc.vulnerabilities.length);
      const blockTop = y;
      const blockHeight = rows * ROW_H;
      const centerY = blockTop + blockHeight / 2;
      const vulns = svc.vulnerabilities.map((v, i) => ({
        v,
        y: blockTop + i * ROW_H + ROW_H / 2,
      }));
      y = blockTop + blockHeight + SERVICE_GAP;
      return { svc, centerY, vulns };
    });
    const height = Math.max(y, TOP + 120);
    return { placed, height, hostY: TOP + (y - TOP - SERVICE_GAP) / 2 };
  }, [surface]);

  if (isLoading) return <div className="graphwrap empty" style={{ minHeight: 200 }}>Loading attack surface…</div>;
  if (isError) return <div className="graphwrap empty" style={{ minHeight: 200 }}>Could not load: {(error as Error).message}</div>;
  if (!surface || !layout || surface.services.length === 0) {
    return (
      <div className="graphwrap empty" style={{ minHeight: 200 }}>
        No scanned services on this host yet.
      </div>
    );
  }

  const { placed, height, hostY } = layout;
  const VIEW_W = VULN_X + VULN_W + 24;
  const hostTone = surface.criticality ? tone(surface.criticality) : "#c4b5fd";
  const dim = (id: string) => hovered !== null && hovered !== id;
  const networkServices = surface.services.filter((s) => !s.is_local).length;
  const localCount = surface.services
    .filter((s) => s.is_local)
    .reduce((n, s) => n + s.vulnerabilities.length, 0);

  return (
    <div className="graphwrap" style={{ minHeight: 260 }}>
      <svg
        className="canvas"
        viewBox={`0 0 ${VIEW_W} ${height}`}
        style={{ maxWidth: VIEW_W, margin: "0 auto" }}
        role="img"
        aria-label={`Attack surface for ${surface.host_name}: ${networkServices} exposed service(s), ${localCount} host-local finding(s).`}
      >
        {/* Edges: host -> service, service -> vuln. Drawn first so nodes paint over them. */}
        <g>
          {placed.map(({ svc, centerY, vulns }, si) => {
            const sTone = svc.is_local ? UNRATED : worstTone(svc.vulnerabilities);
            const sid = `svc-${si}`;
            return (
              <g key={`edges-${si}`} opacity={svc.is_local ? 0.5 : 1}>
                <path
                  className="gedge"
                  d={`M ${HOST_X + 26} ${hostY} C ${(HOST_X + SERVICE_X) / 2} ${hostY}, ${(HOST_X + SERVICE_X) / 2} ${centerY}, ${SERVICE_X - 60} ${centerY}`}
                  fill="none"
                  stroke={hovered === sid ? sTone : undefined}
                  opacity={dim(sid) ? 0.3 : 1}
                />
                {vulns.map(({ v, y }) => (
                  <path
                    key={`e-${v.id}`}
                    className="gedge"
                    d={`M ${SERVICE_X + 60} ${centerY} C ${(SERVICE_X + VULN_X) / 2} ${centerY}, ${(SERVICE_X + VULN_X) / 2} ${y}, ${VULN_X} ${y}`}
                    fill="none"
                    stroke={hovered === v.id ? tone(v.max_severity) : undefined}
                    opacity={dim(v.id) ? 0.3 : 1}
                  />
                ))}
              </g>
            );
          })}
        </g>

        {/* Host node */}
        <g>
          <circle cx={HOST_X + 4} cy={hostY} r={26} fill="#181a1e" stroke={hostTone} strokeWidth={1.6} />
          <Glyph icon="server" x={HOST_X + 4} y={hostY} size={18} color={hostTone} />
          <text className="gnode-label" x={HOST_X + 4} y={hostY + 44} textAnchor="middle">
            {truncate(surface.host_name, 22)}
          </text>
          {surface.node_type && (
            <text className="gnode-label" x={HOST_X + 4} y={hostY + 60} textAnchor="middle" fill="#767c85" fontSize={11}>
              {surface.node_type}
            </text>
          )}
        </g>

        {/* Service column */}
        <g>
          {placed.map(({ svc, centerY }, si) => {
            const sid = `svc-${si}`;
            const sTone = svc.is_local ? UNRATED : worstTone(svc.vulnerabilities);
            return (
              <g
                key={sid}
                className="gnodegroup"
                opacity={dim(sid) ? 0.4 : svc.is_local ? 0.72 : 1}
                onMouseEnter={() => setHovered(sid)}
                onMouseLeave={() => setHovered(null)}
              >
                <rect
                  x={SERVICE_X - 60}
                  y={centerY - 15}
                  width={120}
                  height={30}
                  rx={8}
                  className="nodebox"
                  stroke={svc.is_local ? undefined : sTone}
                  strokeWidth={svc.is_local ? undefined : 1.4}
                  strokeDasharray={svc.is_local ? "3 3" : undefined}
                />
                <Glyph
                  icon={svc.is_local ? "shield" : "net"}
                  x={SERVICE_X - 42}
                  y={centerY}
                  size={14}
                  color={sTone}
                />
                <text
                  x={SERVICE_X - 28}
                  y={centerY - 1}
                  fontSize={11.5}
                  fontWeight={600}
                  fill="#e4e7ea"
                >
                  {truncate(svc.is_local ? "Local" : svc.service, 12)}
                </text>
                {!svc.is_local && (
                  <text x={SERVICE_X - 28} y={centerY + 11} fontSize={9.5} fill="#767c85" className="mono">
                    {svc.port}/{svc.protocol}
                  </text>
                )}
              </g>
            );
          })}
        </g>

        {/* Vulnerability column */}
        <g>
          {placed.map(({ svc, vulns }) =>
            vulns.map(({ v, y }) => {
              const interactive = !!onSelectVulnerability;
              const vt = tone(v.max_severity);
              return (
                <g
                  key={v.id}
                  className="gnodegroup"
                  opacity={dim(v.id) ? 0.4 : svc.is_local ? 0.72 : 1}
                  onMouseEnter={() => setHovered(v.id)}
                  onMouseLeave={() => setHovered(null)}
                  onClick={interactive ? () => onSelectVulnerability?.(v.id) : undefined}
                  role={interactive ? "button" : undefined}
                  tabIndex={interactive ? 0 : undefined}
                  onKeyDown={
                    interactive
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") onSelectVulnerability?.(v.id);
                        }
                      : undefined
                  }
                  style={interactive ? { cursor: "pointer" } : undefined}
                >
                  <title>
                    {`${v.vulnerability_name} · ${v.max_severity}${v.is_kev ? " · KEV" : ""}${v.cve_list[0] ? ` · ${v.cve_list[0]}` : ""}`}
                  </title>
                  <rect
                    x={VULN_X}
                    y={y - 13}
                    width={VULN_W}
                    height={26}
                    rx={7}
                    className="nodebox"
                    stroke={hovered === v.id ? vt : undefined}
                    strokeWidth={hovered === v.id ? 1.5 : undefined}
                  />
                  <rect x={VULN_X} y={y - 13} width={4} height={26} rx={2} fill={vt} />
                  <Glyph icon="alertc" x={VULN_X + 20} y={y} size={13} color={vt} />
                  <text x={VULN_X + 34} y={y + 4} fontSize={11.5} fill="#dfe2e6">
                    {truncate(v.vulnerability_name, 30)}
                  </text>
                  {v.is_kev && (
                    <circle cx={VULN_X + VULN_W - 10} cy={y} r={4} fill={tone("critical")}>
                      <title>Known exploited (CISA KEV)</title>
                    </circle>
                  )}
                </g>
              );
            })
          )}
        </g>
      </svg>

      {/* Legend / honesty note. */}
      <div
        className="legend"
        style={{ position: "absolute", left: 14, top: 12, gap: 12, fontSize: 11.5 }}
      >
        <span>
          <i className="dot" style={{ background: "#5eead4" }} /> {networkServices} exposed service
          {networkServices === 1 ? "" : "s"}
        </span>
        {localCount > 0 && (
          <span>
            <i className="dot" style={{ background: UNRATED }} /> {localCount} host-local
          </span>
        )}
      </div>
    </div>
  );
}

/** Deterministic accent colour for a LOB name — kept exported for the callers that badge LOBs
 *  (AssetsPage, AssetDetailDrawer) so they don't each reinvent the hash. */
export function lobColor(name: string | null | undefined): string {
  if (!name) return "#64748b";
  const palette = ["#5eead4", "#a78bfa", "#f59e0b", "#60a5fa", "#34d399", "#f472b6", "#e2e8f0"];
  let hash = 0;
  for (let i = 0; i < name.length; i++) hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
  return palette[hash % palette.length];
}
