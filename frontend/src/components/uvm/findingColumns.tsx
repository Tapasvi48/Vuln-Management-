import type { ReactNode } from "react";
import { CvssPill, SeverityPill } from "./Icon";
import type { Finding, VulnFieldDefinition } from "../../api/client";
import {
  GROUP_DERIVED,
  GROUP_INVENTORY,
  GROUP_SCAN,
  GROUP_WORKFLOW,
  type GroupColumn,
} from "./groupColumns";

/**
 * Columns for the RAW findings table — one row per host per plugin, exactly as the scanner
 * exported it.
 *
 * This is the counterpart to groupColumns.tsx and the reason both tables live in one
 * section: raw and unified answer different questions about the same ingest, and a reader
 * comparing them should not have to change page. Here every scan template field is a real
 * single value (there is exactly one port, one plugin output, one CPE per row), so unlike
 * the unified table the whole scan template is offered.
 */

export type FindingColumn = Omit<GroupColumn, "render"> & {
  render: (f: Finding) => ReactNode;
};

function titleCase(s: string | null | undefined): string {
  return s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : "";
}

function dash() {
  return <span className="dash">—</span>;
}

function text(v: unknown): ReactNode {
  if (v == null || v === "") return dash();
  return <span style={{ whiteSpace: "nowrap" }}>{String(v)}</span>;
}

const ELLIPSIS = {
  display: "inline-block",
  maxWidth: 320,
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
  verticalAlign: "bottom",
} as const;

/** Long free text — clamped to one line with the full value on hover, so a 2KB plugin
 *  output cannot turn one row into a page. */
function longText(v: unknown): ReactNode {
  if (v == null || v === "") return dash();
  const s = String(v);
  return (
    <span title={s} style={ELLIPSIS}>
      {s}
    </span>
  );
}

function num(v: number | null): ReactNode {
  return v == null ? dash() : <span className="mono">{v}</span>;
}

/** field_key -> how to read and render that scan field off a Finding. The scan template's
 *  keys are fixed (the API rejects renaming them), so this mapping stays correct. */
const SCAN_SPEC: Record<string, (f: Finding) => ReactNode> = {
  plugin_name: (f) => longText(f.plugin_name ?? f.vulnerability_name),
  severity: (f) =>
    f.severity_overridden ? (
      <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
        <SeverityPill value={titleCase(f.normalized_severity)} />
        <span
          className="muted"
          title={`Original scanner severity: ${titleCase(f.original_normalized_severity)}`}
          style={{ textDecoration: "line-through", fontSize: 12 }}
        >
          {titleCase(f.original_normalized_severity)}
        </span>
      </span>
    ) : (
      <SeverityPill value={titleCase(f.normalized_severity)} />
    ),
  ip_address: (f) => text(f.host_ip),
  protocol: (f) => text(f.protocol),
  port: (f) => text(f.port),
  exploit: (f) =>
    f.exploit_available == null ? (
      dash()
    ) : f.exploit_available ? (
      <span className="tagline t-warn">yes</span>
    ) : (
      <span className="tagline t-off">no</span>
    ),
  plugin_output: (f) => longText(f.plugin_output),
  description: (f) => longText(f.description),
  steps_to_remediate: (f) => longText(f.solution),
  vulnerability_priority_rating: (f) => num(f.vpr_score),
  cvss_v2_base_score: (f) => num(f.cvss_v2_score),
  cvss_v3_base_score: (f) =>
    f.cvss_v3_score == null ? dash() : <CvssPill value={f.cvss_v3_score} />,
  cvss_v2_temporal_score: (f) => num(f.cvss_v2_temporal_score),
  cvss_v3_temporal_score: (f) => num(f.cvss_v3_temporal_score),
  cvss_v2_vector: (f) => longText(f.cvss_v2_vector),
  cvss_v3_vector: (f) => longText(f.cvss_v3_vector),
  cpe: (f) => longText(f.cpe),
  // .mono to match the unified table's CVE column — the two tabs show the same field and
  // reading it in two different typefaces looks like two different columns.
  cve: (f) => {
    const value = f.cve_list.length ? f.cve_list.join(", ") : f.primary_cve;
    if (!value) return dash();
    return (
      <span className="mono" title={value} style={ELLIPSIS}>
        {value}
      </span>
    );
  },
  exploit_ease: (f) => text(f.exploit_ease),
};

export function buildFindingColumns(fields: VulnFieldDefinition[]): FindingColumn[] {
  const columns: FindingColumn[] = [
    {
      key: "vulnerability_name",
      header: "Vulnerability",
      group: GROUP_SCAN,
      always: true,
      render: () => null, // the page renders this cell; it carries the row's markers
    },
  ];

  for (const field of fields) {
    if (field.source !== "scan") continue;
    // plugin_name IS the vulnerability name column above; offering it twice reads as a bug.
    if (field.field_key === "plugin_name") continue;
    const render = SCAN_SPEC[field.field_key];
    if (!render) continue; // template gained a scan field the API does not expose yet
    columns.push({ key: field.field_key, header: field.label, group: GROUP_SCAN, render });
  }

  for (const field of fields) {
    if (field.source !== "inventory") continue;
    if (field.field_key === "node_type") {
      columns.push({
        key: "node_type",
        header: field.label,
        group: GROUP_INVENTORY,
        render: (f) => text(f.node_type),
      });
    } else {
      // A finding has no inventory identity of its own — the host it hit does.
      const key = field.field_key;
      columns.push({
        key,
        header: field.label,
        group: GROUP_INVENTORY,
        render: (f) => text(f.host_custom_fields?.[key]),
      });
    }
  }

  for (const field of fields) {
    if (field.source !== "workflow") continue;
    if (field.field_key === "owner") {
      columns.push({
        key: "owner",
        header: field.label,
        group: GROUP_WORKFLOW,
        render: (f) => text(f.owner),
      });
    } else if (field.field_key === "lob") {
      columns.push({
        key: "lob",
        header: field.label,
        group: GROUP_WORKFLOW,
        render: (f) => text(f.lob),
      });
    }
    // solution_status lives on the group, not on a raw finding.
  }

  columns.push(
    { key: "host_fqdn", header: "Host FQDN", group: GROUP_DERIVED, render: (f) => text(f.host_fqdn) },
    {
      key: "oem_vendor",
      header: "Software vendor (CPE)",
      group: GROUP_DERIVED,
      render: (f) => text(f.oem_vendor),
    },
    {
      key: "software_product",
      header: "Software product (CPE)",
      group: GROUP_DERIVED,
      render: (f) => text(f.software_product),
    },
    {
      key: "software_version",
      header: "Software version (CPE)",
      group: GROUP_DERIVED,
      render: (f) => text(f.software_version),
    },
    { key: "mac_address", header: "MAC address", group: GROUP_DERIVED, render: (f) => text(f.mac_address) },
    { key: "plugin_id", header: "Plugin ID", group: GROUP_DERIVED, render: (f) => text(f.plugin_id) },
    {
      key: "sop",
      header: "SOP",
      group: GROUP_DERIVED,
      render: (f) =>
        f.severity_overridden && f.sop_rule_name ? (
          <span
            className="tagline t-warn"
            title={`SOP rule set the severity to ${titleCase(f.normalized_severity)} (the scanner said ${titleCase(f.original_normalized_severity)})`}
          >
            SOP · {f.sop_rule_name}
          </span>
        ) : (
          dash()
        ),
    },
  );

  return columns;
}

export const RAW_DEFAULT_VISIBLE = [
  "vulnerability_name",
  "severity",
  "sop",
  "ip_address",
  "host_fqdn",
  "port",
  "protocol",
  "cve",
  "cvss_v3_base_score",
  "exploit",
  "node_type",
  "hardware_make_oem",
  "lob",
];
