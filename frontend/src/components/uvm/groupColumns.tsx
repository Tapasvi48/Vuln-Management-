import type { ReactNode } from "react";
import { CvssPill, SeverityPill, SourceMark } from "./Icon";
import type { UniqueVulnerability, VulnFieldDefinition } from "../../api/client";
import { SOLUTION_STATUS_OPTIONS } from "../../api/client";
import type { Remediation } from "../../api/client";

/**
 * Columns for the unified (deduplicated) vulnerability table, derived from the template
 * rather than hardcoded — `GET /api/templates/fields` decides what a reader can add.
 *
 * A UNIFIED row is not a finding, and that governs which template fields can honestly
 * appear here:
 *
 *   inventory  all of them. They describe the hosts the row rolls up, and the API returns
 *              every distinct value per field (custom_field_values), so a row spanning
 *              three hardware OEMs says so instead of showing whichever host landed first.
 *   scan       only the fields the group actually aggregates — severity, CVSS, CVE. Port,
 *              protocol, plugin output, CPE and the rest are per-host-per-plugin facts; a
 *              deduplicated row has many of each, so printing one would be a fiction.
 *              Those live on the LOB workspace's Raw tab, one row per finding.
 *   workflow   LOB, owner, solution status.
 *
 * Anything the platform derives (source, priority, risk, KEV, age) is grouped separately
 * so it is clear it came from neither the scanner nor the inventory.
 */

export const GROUP_SCAN = "From scan";
export const GROUP_INVENTORY = "From inventory";
export const GROUP_WORKFLOW = "Platform";
export const GROUP_DERIVED = "Derived";

export const COLUMN_GROUP_ORDER = [
  GROUP_SCAN,
  GROUP_INVENTORY,
  GROUP_WORKFLOW,
  GROUP_DERIVED,
];

export interface GroupColumn {
  key: string;
  header: string;
  group: string;
  render: (g: UniqueVulnerability) => ReactNode;
  /** Identity column — always shown, never offered in the picker. */
  always?: boolean;
  /** Let the cell wrap instead of forcing a nowrap column. */
  wrap?: boolean;
}

const SOLUTION_LABEL: Record<string, string> = Object.fromEntries(
  SOLUTION_STATUS_OPTIONS.map((o) => [o.value, o.label])
);

const PRIORITY_SOURCE_LABEL: Record<string, string> = {
  sop: "SOP rule",
  public_exploit: "public exploit feed",
  ai_reasoning: "AI reasoning",
  heuristic: "heuristic (no AI)",
  unscored: "not scored",
};

function titleCase(s: string | null | undefined): string {
  return s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : "";
}

function dash() {
  return <span className="dash">—</span>;
}

/** Coarse age, matching the mock's "12 d" column. */
export function age(iso: string): string {
  const days = Math.floor((Date.now() - new Date(iso).getTime()) / 86_400_000);
  if (days < 1) return "today";
  if (days < 30) return `${days} d`;
  if (days < 365) return `${Math.floor(days / 30)} mo`;
  return `${Math.floor(days / 365)} y`;
}

/**
 * An inventory value on a unified row. Shows the first value and how many others the row
 * also covers — "Microsoft +2" — with the full list on hover. Collapsing that to one name
 * is the difference between "patch the Microsoft box" and "patch three boxes from three
 * vendors", so the count is not decoration.
 */
export function MultiValue({ values }: { values?: string[] }) {
  if (!values || values.length === 0) return dash();
  const [first, ...rest] = values;
  return (
    <span
      title={values.length > 1 ? values.join(", ") : undefined}
      style={{ display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap" }}
    >
      {first}
      {rest.length > 0 && <span className="tagline t-off">+{rest.length}</span>}
    </span>
  );
}

/** Fix availability at a glance. Ungenerated reads as an em dash, not as "no fix" — the
 *  difference between "we asked and there is no fix" and "we never asked" matters. */
export function RemediationCell({ remediation }: { remediation?: Remediation }) {
  const availability = remediation?.fix_availability;
  if (!availability) return dash();

  const tone =
    availability === "fix_available"
      ? "t-ok"
      : availability === "mitigation_only"
        ? "t-warn"
        : availability === "no_fix_known"
          ? "t-warn"
          : "t-off";
  const label =
    availability === "fix_available"
      ? remediation?.fixed_version
        ? `Fix: ${remediation.fixed_version}`
        : "Fix available"
      : availability === "mitigation_only"
        ? "Mitigation only"
        : availability === "no_fix_known"
          ? "No fix known"
          : "Unknown";

  return (
    <span
      className={`tagline ${tone}`}
      style={{ whiteSpace: "nowrap" }}
      title={
        [remediation?.summary, remediation?.confidence && `confidence: ${remediation.confidence}`]
          .filter(Boolean)
          .join(" · ") || undefined
      }
    >
      {label}
    </span>
  );
}

/** Scanner marks for the row. Several imports can evidence one deduplicated row. */
export function SourceCell({ sources }: { sources: string[] }) {
  if (!sources || sources.length === 0) return dash();
  return (
    <span
      style={{ display: "inline-flex", alignItems: "center", gap: 8, whiteSpace: "nowrap" }}
      title={sources.join(", ")}
    >
      <span className="srcstack">
        {sources.map((s) => (
          <SourceMark key={s} name={s} size={15} />
        ))}
      </span>
      <span style={{ color: "var(--fg-2)" }}>
        {sources[0]}
        {sources.length > 1 && ` +${sources.length - 1}`}
      </span>
    </span>
  );
}

/** field_key -> how a group answers that scan field. Fields absent here are per-finding
 *  and deliberately not offered; see the module comment. */
const SCAN_GROUP_SPEC: Record<string, (g: UniqueVulnerability) => ReactNode> = {
  severity: (g) => <SeverityPill value={titleCase(g.max_severity)} />,
  cvss_v3_base_score: (g) =>
    g.max_cvss_v3 == null ? dash() : <CvssPill value={g.max_cvss_v3} />,
  cvss_v2_base_score: (g) =>
    g.max_cvss_v2 == null ? dash() : <span className="mono">{g.max_cvss_v2.toFixed(1)}</span>,
  cve: (g) =>
    g.cve_list.length === 0 ? (
      dash()
    ) : (
      <span className="mono" title={g.cve_list.join(", ")} style={{ whiteSpace: "nowrap" }}>
        {g.cve_list[0]}
        {g.cve_list.length > 1 && ` +${g.cve_list.length - 1}`}
      </span>
    ),
};

/** Where the threat rating behind the score came from: CrowdStrike (ExPRT) or Public (KEV,
 *  exploits, EPSS, CVSS - for CVEs CrowdStrike does not rate). Nothing else. */
export function ratedBy(g: UniqueVulnerability): "CrowdStrike" | "Public" | "Not scored" {
  if (g.risk_score == null) return "Not scored";
  const p = (g.score_breakdown as { cve_profile?: { rating_source?: string } } | undefined)?.cve_profile;
  return p?.rating_source === "crowdstrike" ? "CrowdStrike" : "Public";
}

export function RatedBy({ g }: { g: UniqueVulnerability }) {
  const v = ratedBy(g);
  return <span className={`tone ${v === "CrowdStrike" ? "info" : "off"}`} style={{ whiteSpace: "nowrap" }}>{v}</span>;
}

export function buildGroupColumns(fields: VulnFieldDefinition[]): GroupColumn[] {
  const columns: GroupColumn[] = [
    {
      key: "vulnerability_name",
      header: "Vulnerability",
      group: GROUP_SCAN,
      always: true,
      wrap: true,
      render: () => null, // rendered by the page: it carries the KEV/no-inv markers
    },
  ];

  for (const field of fields) {
    if (field.source !== "scan") continue;
    const render = SCAN_GROUP_SPEC[field.field_key];
    if (!render) continue;
    columns.push({ key: field.field_key, header: field.label, group: GROUP_SCAN, render });
  }

  for (const field of fields) {
    if (field.source !== "inventory") continue;
    columns.push({
      key: field.field_key,
      header: field.label,
      group: GROUP_INVENTORY,
      render: (g) => <MultiValue values={g.custom_field_values?.[field.field_key]} />,
    });
  }

  for (const field of fields) {
    if (field.source !== "workflow") continue;
    if (field.field_key === "lob") {
      columns.push({
        key: "lob",
        header: field.label,
        group: GROUP_WORKFLOW,
        render: (g) => <span style={{ whiteSpace: "nowrap" }}>{g.lob || "—"}</span>,
      });
    } else if (field.field_key === "owner") {
      // Owner varies across a unified row exactly as OEM does, so it reads from the same
      // distinct-value set rather than from the single group.owner column.
      columns.push({
        key: "owner",
        header: field.label,
        group: GROUP_WORKFLOW,
        render: (g) => (
          <MultiValue values={g.custom_field_values?.owner ?? (g.owner ? [g.owner] : [])} />
        ),
      });
    } else if (field.field_key === "solution_status") {
      columns.push({
        key: "solution_status",
        header: field.label,
        group: GROUP_WORKFLOW,
        render: (g) => (
          <span style={{ whiteSpace: "nowrap" }}>
            {SOLUTION_LABEL[g.solution_status] ?? g.solution_status.replace(/_/g, " ")}
          </span>
        ),
      });
    }
  }

  columns.push(
    {
      key: "sources",
      header: "Source",
      group: GROUP_DERIVED,
      render: (g) => <SourceCell sources={g.sources ?? []} />,
    },
    {
      key: "host_count",
      header: "Hosts",
      group: GROUP_DERIVED,
      render: (g) => <span className="mono">{g.host_count}</span>,
    },
    {
      // The unified view's whole claim is "these N scanner rows are one problem". Without
      // this column the reader has to take the collapse on faith.
      key: "finding_count",
      header: "Unified",
      group: GROUP_DERIVED,
      render: (g) => {
        const findings = g.finding_count ?? 0;
        if (!findings) return dash();
        return (
          <span
            style={{ whiteSpace: "nowrap" }}
            title={`${findings} raw scanner finding${findings === 1 ? "" : "s"} deduplicated into this row`}
          >
            <span className="mono">{findings}</span>{" "}
            <span className="muted">{findings === 1 ? "finding" : "findings"}</span>
          </span>
        );
      },
    },
    {
      key: "priority_bucket",
      header: "Priority",
      group: GROUP_DERIVED,
      render: (g) =>
        g.priority_bucket ? <SeverityPill value={titleCase(g.priority_bucket)} /> : dash(),
    },
    {
      key: "assignee",
      header: "Assignee",
      group: GROUP_DERIVED,
      render: (g) => (g.assignee ? <span style={{ whiteSpace: "nowrap" }}>{g.assignee}</span> : dash()),
    },
    {
      key: "rated_by",
      header: "Rated by",
      group: GROUP_DERIVED,
      render: (g) => <RatedBy g={g} />,
    },
    {
      key: "priority_source",
      header: "Priority source",
      group: GROUP_DERIVED,
      render: (g) => (
        <span style={{ whiteSpace: "nowrap" }}>
          {PRIORITY_SOURCE_LABEL[g.priority_source] ?? g.priority_source.replace(/_/g, " ")}
        </span>
      ),
    },
    {
      key: "risk_score",
      header: "Risk score",
      group: GROUP_DERIVED,
      render: (g) =>
        g.risk_score == null ? dash() : <span className="mono">{Math.round(g.risk_score)}</span>,
    },
    {
      key: "epss_score",
      header: "EPSS",
      group: GROUP_DERIVED,
      render: (g) =>
        g.epss_score == null ? (
          dash()
        ) : (
          <span className="mono">{(g.epss_score * 100).toFixed(1)}%</span>
        ),
    },
    {
      key: "is_kev",
      header: "KEV",
      group: GROUP_DERIVED,
      render: (g) => (g.is_kev ? <span className="tagline t-warn">KEV</span> : dash()),
    },
    {
      key: "oem_vendor",
      header: "Software vendor (CPE)",
      group: GROUP_DERIVED,
      render: (g) => <span style={{ whiteSpace: "nowrap" }}>{g.oem_vendor || "—"}</span>,
    },
    {
      key: "software_product",
      header: "Software product (CPE)",
      group: GROUP_DERIVED,
      render: (g) => <span style={{ whiteSpace: "nowrap" }}>{g.software_product || "—"}</span>,
    },
    {
      key: "cve_count",
      header: "CVEs",
      group: GROUP_DERIVED,
      render: (g) => <span className="mono">{g.cve_list.length}</span>,
    },
    {
      key: "age",
      header: "Age",
      group: GROUP_DERIVED,
      render: (g) => <span style={{ whiteSpace: "nowrap" }}>{age(g.first_seen_at)}</span>,
    }
  );

  return columns;
}

/** What a reader sees before touching the picker: identity, where it came from, who owns
 *  it, and what to do about it. Everything else is one click away. */
export const DEFAULT_VISIBLE_COLUMNS = [
  // Name first and widest; one CVE column is noise for a plugin that lists twenty CVEs -
  // the CVEs are in the detail view and the CVEs tab, and "CVE" stays in the column picker.
  "vulnerability_name",
  "severity",
  "priority_bucket",
  "rated_by",
  "node_type",
  "host_count",
  "lob",
  "cvss_v3_base_score",
  "solution_status",
  "assignee",
];
