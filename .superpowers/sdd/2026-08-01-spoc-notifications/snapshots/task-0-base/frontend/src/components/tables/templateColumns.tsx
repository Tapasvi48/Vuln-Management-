/**
 * Columns derived from the vulnerability template, not hardcoded per page.
 *
 * `GET /api/templates/fields` is the single source of truth for which columns the Raw,
 * Deduplicated, Prioritized and Inventory views offer, and `source` decides where each one
 * belongs:
 *   scan       the scanner export's 19 default visible columns. This set is FIXED - the API
 *              rejects renaming them - so mapping each field_key to a Finding property here
 *              is safe and stays correct.
 *   inventory  remapped on every inventory upload and extensible from Template Settings.
 *              Resolved generically out of the row's custom_fields, so a field added by an
 *              admin shows up as a column with no code change. node_type is the exception:
 *              the inventory match promotes it to a real column.
 *   workflow   set inside the platform (LOB, owner, status, solution status).
 *
 * Two different OEM facts exist and are never merged: `oem_vendor` is the SOFTWARE vendor
 * regex-parsed out of the scan's CPE string (openbsd, ntp, jquery), so it is labelled
 * "Software Vendor (CPE)". "Hardware Make/OEM" and "OEM (Application)" are inventory facts
 * (Ciena, Infinera, TNMS) and keep their template labels.
 */
import type { AssetSummary, Finding, VulnFieldDefinition, VulnerabilityGroup } from "../../api/client";
import type { PanelColumn } from "./DataTablePanel";
import {
  BoolCell,
  LongTextCell,
  PriorityCell,
  SeverityCell,
  SeverityCountsCell,
  SolutionStatusCell,
  TextCell,
} from "./cells";

export const GROUP_SCAN = "From scan";
export const GROUP_INVENTORY = "From inventory";
export const GROUP_WORKFLOW = "Platform";
export const GROUP_DERIVED = "Derived";

const longText = (): Partial<PanelColumn> => ({
  longText: true,
  sortable: false,
  renderCell: (p) => <LongTextCell value={p.value} />,
});

const plain = (): Partial<PanelColumn> => ({ renderCell: (p) => <TextCell value={p.value} /> });

const numeric = (): Partial<PanelColumn> => ({ type: "number", align: "right", headerAlign: "right" });

/** field_key -> how to read and render that scan field off a Finding. */
const SCAN_FINDING_SPEC: Record<
  string,
  { get: (f: Finding) => unknown } & Partial<PanelColumn>
> = {
  plugin_name: {
    get: (f) => f.plugin_name ?? f.vulnerability_name,
    flex: 2,
    minWidth: 240,
    ...longText(),
  },
  severity: {
    get: (f) => f.normalized_severity,
    width: 110,
    renderCell: (p) => <SeverityCell value={p.value} />,
  },
  ip_address: { get: (f) => f.host_ip, width: 130, ...plain() },
  protocol: { get: (f) => f.protocol, width: 100, ...plain() },
  port: { get: (f) => f.port, width: 80, ...plain() },
  exploit: {
    get: (f) => f.exploit_available,
    width: 100,
    renderCell: (p) => <BoolCell value={p.value} />,
  },
  plugin_output: { get: (f) => f.plugin_output, width: 240, ...longText() },
  description: { get: (f) => f.description, width: 260, ...longText() },
  steps_to_remediate: { get: (f) => f.solution, width: 260, ...longText() },
  vulnerability_priority_rating: { get: (f) => f.vpr_score, width: 110, ...numeric() },
  cvss_v2_base_score: { get: (f) => f.cvss_v2_score, width: 120, ...numeric() },
  cvss_v3_base_score: { get: (f) => f.cvss_v3_score, width: 120, ...numeric() },
  cvss_v2_temporal_score: { get: (f) => f.cvss_v2_temporal_score, width: 130, ...numeric() },
  cvss_v3_temporal_score: { get: (f) => f.cvss_v3_temporal_score, width: 130, ...numeric() },
  cvss_v2_vector: { get: (f) => f.cvss_v2_vector, width: 190, ...longText() },
  cvss_v3_vector: { get: (f) => f.cvss_v3_vector, width: 190, ...longText() },
  cpe: { get: (f) => f.cpe, width: 200, ...longText() },
  cve: {
    get: (f) => (f.cve_list?.length ? f.cve_list.join(", ") : f.primary_cve),
    width: 180,
    ...longText(),
  },
  exploit_ease: { get: (f) => f.exploit_ease, width: 150, ...plain() },
};

/** The scan template fields that fit on a first screen without scrolling sideways forever. */
export const RAW_DEFAULT_VISIBLE = [
  "plugin_name",
  "severity",
  "ip_address",
  "host_fqdn",
  "port",
  "protocol",
  "exploit",
  "cve",
  "cvss_v3_base_score",
  "vulnerability_priority_rating",
  "node_type",
  "hardware_make_oem",
];

function customFieldColumn<R extends { custom_fields: Record<string, unknown> }>(
  field: VulnFieldDefinition
): PanelColumn {
  return {
    field: field.field_key,
    headerName: field.label,
    group: GROUP_INVENTORY,
    width: 160,
    valueGetter: (_v, row: R) => (row.custom_fields?.[field.field_key] as string) ?? null,
    renderCell: (p) => <TextCell value={p.value} />,
  };
}

// ---------------------------------------------------------------------------
// Raw findings
// ---------------------------------------------------------------------------

export function buildFindingColumns(fields: VulnFieldDefinition[]): PanelColumn[] {
  const columns: PanelColumn[] = [];

  for (const field of fields) {
    if (field.source === "scan") {
      const spec = SCAN_FINDING_SPEC[field.field_key];
      if (!spec) continue; // template gained a scan field the API does not expose yet
      const { get, ...rest } = spec;
      columns.push({
        field: field.field_key,
        headerName: field.label,
        group: GROUP_SCAN,
        valueGetter: (_v, row: Finding) => get(row),
        ...rest,
      });
    } else if (field.source === "inventory") {
      if (field.field_key === "node_type") {
        columns.push({
          field: "node_type",
          headerName: field.label,
          group: GROUP_INVENTORY,
          width: 150,
          renderCell: (p) => <TextCell value={p.value} />,
        });
      } else {
        // A finding carries the host's inventory values under `host_custom_fields` (a
        // finding has no inventory identity of its own - the host it hit does).
        const key = field.field_key;
        columns.push({
          field: key,
          headerName: field.label,
          group: GROUP_INVENTORY,
          width: 160,
          valueGetter: (_v, row: Finding) => (row.host_custom_fields?.[key] as string) ?? null,
          renderCell: (p) => <TextCell value={p.value} />,
        });
      }
    } else if (field.source === "workflow") {
      if (field.field_key === "owner") {
        columns.push({
          field: "owner",
          headerName: field.label,
          group: GROUP_WORKFLOW,
          width: 160,
          renderCell: (p) => <TextCell value={p.value} />,
        });
      } else if (field.field_key === "lob") {
        columns.push({
          field: "lob",
          headerName: field.label,
          group: GROUP_WORKFLOW,
          width: 150,
          renderCell: (p) => <TextCell value={p.value} />,
        });
      }
      // status / solution_status live on the group, not on a raw finding.
    }
  }

  // Facts the scan template does not name but that identify the row or the software.
  columns.push(
    {
      field: "host_fqdn",
      headerName: "Host FQDN",
      group: GROUP_DERIVED,
      width: 190,
      ...plain(),
    },
    {
      field: "oem_vendor",
      headerName: "Software Vendor (CPE)",
      group: GROUP_DERIVED,
      width: 170,
      ...plain(),
    },
    {
      field: "software_product",
      headerName: "Software Product (CPE)",
      group: GROUP_DERIVED,
      width: 170,
      ...plain(),
    },
    {
      field: "software_version",
      headerName: "Software Version (CPE)",
      group: GROUP_DERIVED,
      width: 150,
      ...plain(),
    },
    { field: "mac_address", headerName: "MAC Address", group: GROUP_DERIVED, width: 150, ...plain() },
    { field: "plugin_id", headerName: "Plugin ID", group: GROUP_DERIVED, width: 100, ...plain() }
  );

  return columns;
}

// ---------------------------------------------------------------------------
// Deduplicated / prioritized groups
// ---------------------------------------------------------------------------

/** Group-level identity + scoring output; the inventory columns are appended from the
 *  template. `withScoring` adds the prioritization result columns. */
export function buildGroupColumns(
  fields: VulnFieldDefinition[],
  withScoring: boolean
): PanelColumn[] {
  const columns: PanelColumn[] = [
    {
      field: "vulnerability_name",
      headerName: "Vulnerability",
      group: GROUP_SCAN,
      flex: 2,
      minWidth: 240,
      ...longText(),
    },
    {
      field: "max_severity",
      headerName: "Max Severity",
      group: GROUP_SCAN,
      width: 120,
      renderCell: (p) => <SeverityCell value={p.value} />,
    },
    { field: "max_cvss_v3", headerName: "Max CVSS V3", group: GROUP_SCAN, width: 120, ...numeric() },
    { field: "max_cvss_v2", headerName: "Max CVSS V2", group: GROUP_SCAN, width: 120, ...numeric() },
    {
      field: "cve_list",
      headerName: "CVE",
      group: GROUP_SCAN,
      width: 180,
      valueGetter: (_v, row: VulnerabilityGroup) => row.cve_list?.join(", ") ?? "",
      ...longText(),
    },
    {
      field: "cve_count",
      headerName: "CVEs",
      group: GROUP_DERIVED,
      width: 80,
      valueGetter: (_v, row: VulnerabilityGroup) => row.cve_list?.length ?? 0,
      ...numeric(),
    },
    { field: "host_count", headerName: "Hosts", group: GROUP_DERIVED, width: 90, ...numeric() },
    {
      field: "oem_vendor",
      headerName: "Software Vendor (CPE)",
      group: GROUP_DERIVED,
      width: 170,
      ...plain(),
    },
    {
      field: "software_product",
      headerName: "Software Product (CPE)",
      group: GROUP_DERIVED,
      width: 170,
      ...plain(),
    },
    {
      field: "software_version",
      headerName: "Software Version (CPE)",
      group: GROUP_DERIVED,
      width: 150,
      ...plain(),
    },
    { field: "dedup_key", headerName: "Dedup Key", group: GROUP_DERIVED, width: 260, ...longText() },
  ];

  for (const field of fields) {
    if (field.source !== "inventory") continue;
    if (field.field_key === "node_type") {
      columns.push({
        field: "node_type",
        headerName: field.label,
        group: GROUP_INVENTORY,
        width: 150,
        ...plain(),
      });
    } else {
      columns.push(customFieldColumn<VulnerabilityGroup>(field));
    }
  }

  for (const field of fields) {
    if (field.source !== "workflow") continue;
    if (field.field_key === "owner") {
      columns.push({
        field: "owner",
        headerName: field.label,
        group: GROUP_WORKFLOW,
        width: 170,
        ...plain(),
      });
    } else if (field.field_key === "lob") {
      columns.push({
        field: "lob",
        headerName: field.label,
        group: GROUP_WORKFLOW,
        width: 150,
        ...plain(),
      });
    } else if (field.field_key === "status") {
      columns.push({
        field: "status",
        headerName: field.label,
        group: GROUP_WORKFLOW,
        width: 140,
        valueGetter: (_v, row: VulnerabilityGroup) => row.status?.replace(/_/g, " "),
        ...plain(),
      });
    } else if (field.field_key === "solution_status") {
      columns.push({
        field: "solution_status",
        headerName: field.label,
        group: GROUP_WORKFLOW,
        width: 170,
        renderCell: (p) => <SolutionStatusCell value={p.value} />,
      });
    }
  }

  if (withScoring) {
    columns.push(
      {
        field: "priority_bucket",
        headerName: "Priority",
        group: GROUP_DERIVED,
        width: 120,
        renderCell: (p) => <PriorityCell value={p.value} />,
      },
      { field: "priority_source", headerName: "Priority Source", group: GROUP_DERIVED, width: 130, ...plain() },
      { field: "risk_score", headerName: "Risk Score", group: GROUP_DERIVED, width: 110, ...numeric() },
      { field: "ai_risk_score", headerName: "AI Risk Score", group: GROUP_DERIVED, width: 120, ...numeric() },
      { field: "epss_score", headerName: "EPSS", group: GROUP_DERIVED, width: 100, ...numeric() },
      {
        field: "is_kev",
        headerName: "KEV",
        group: GROUP_DERIVED,
        width: 90,
        renderCell: (p) => <BoolCell value={p.value} />,
      },
      {
        field: "tags",
        headerName: "Exploitation / signals",
        group: GROUP_DERIVED,
        width: 240,
        valueGetter: (_v, row: VulnerabilityGroup) =>
          [...(row.not_in_inventory ? ["not in inventory"] : []), ...(row.tags ?? [])].join(", "),
        ...longText(),
      },
      {
        field: "priority_rationale",
        headerName: "Rationale",
        group: GROUP_DERIVED,
        width: 260,
        ...longText(),
      }
    );
  }

  return columns;
}

export const DEDUP_DEFAULT_VISIBLE = [
  "vulnerability_name",
  "max_severity",
  "node_type",
  "hardware_make_oem",
  "oem_application",
  "host_count",
  "cve_count",
  "max_cvss_v3",
  "domain_owner",
];

export const PRIORITIZED_DEFAULT_VISIBLE = [
  "vulnerability_name",
  "priority_bucket",
  "priority_source",
  "max_severity",
  "node_type",
  "hardware_make_oem",
  "host_count",
  "tags",
  "owner",
  "solution_status",
];

// ---------------------------------------------------------------------------
// Inventory (hosts)
// ---------------------------------------------------------------------------

export function buildHostColumns(fields: VulnFieldDefinition[]): PanelColumn[] {
  const columns: PanelColumn[] = [
    { field: "host_ip", headerName: "Host IP", group: GROUP_DERIVED, width: 140, ...plain() },
    { field: "host_fqdn", headerName: "Host FQDN", group: GROUP_DERIVED, width: 200, ...plain() },
    { field: "netbios_name", headerName: "NetBIOS", group: GROUP_DERIVED, width: 150, ...plain() },
  ];

  for (const field of fields) {
    if (field.source !== "inventory") continue;
    if (field.field_key === "node_type") {
      columns.push({
        field: "node_type",
        headerName: field.label,
        group: GROUP_INVENTORY,
        width: 150,
        ...plain(),
      });
    } else {
      columns.push(customFieldColumn<AssetSummary>(field));
    }
  }

  for (const field of fields) {
    if (field.source !== "workflow") continue;
    if (field.field_key === "owner") {
      columns.push({ field: "owner", headerName: field.label, group: GROUP_WORKFLOW, width: 170, ...plain() });
    } else if (field.field_key === "lob") {
      columns.push({ field: "lob", headerName: field.label, group: GROUP_WORKFLOW, width: 150, ...plain() });
    }
  }

  columns.push({
    field: "severity_counts",
    headerName: "Vulnerabilities",
    group: GROUP_DERIVED,
    width: 230,
    sortable: false,
    renderCell: (p) => <SeverityCountsCell value={p.value} />,
  });

  return columns;
}

export const INVENTORY_DEFAULT_VISIBLE = [
  "host_ip",
  "node_name",
  "node_type",
  "hardware_make_oem",
  "oem_application",
  "domain_name",
  "domain_owner",
  "circle",
  "msp",
  "severity_counts",
];
