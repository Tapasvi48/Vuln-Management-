import { Crit, Pager } from "../components/uvm/kit";
import { ColumnFilterButton, ColumnFilterChips, type ColumnFilterState } from "../components/uvm/ColumnFilter";

const HOST_FILTERABLE = new Set(["host", "host_ip", "host_fqdn", "netbios_name", "lob", "node_type", "owner", "criticality",
  "operating_system", "scanner_uuid", "last_credentialed", "last_scanned_at", "scan_count"]);
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Icon } from "../components/uvm/Icon";
import { ColumnPicker, type PickerColumn } from "../components/uvm/ColumnPicker";
import { useTableLayout } from "../components/uvm/useTableLayout";
import { AssetDetailDrawer } from "../components/assets/AssetDetailDrawer";
import { lobColor } from "../components/assets/AttackSurfaceGraph";
import { severityColor } from "../theme/theme";
import {
  ASSET_CRITICALITY_LEVELS,
  getNodeCriticalityValues,
  getHostFacets,
  listHosts,
  listLobs,
  type AssetSummary,
  type AssetFilters,
  type CriticalityField,
  type LineOfBusiness,
  type NodeCriticalityValues,
} from "../api/client";

/**
 * All assets — a direct port of designs/uvm/assets.html, wired to the inventory.
 *
 * Every row is a real host from the inventory table (one per classified host), not the
 * JupiterOne-style mock entities. Hosts arrive with a LOB attached, so each row carries a
 * LOB badge, and every row is clickable: it opens the host detail, which shows the
 * vulnerabilities affecting that host plus its attack-surface graph.
 */

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

/** console.css abbreviates two of the pill classes (.s-crit/.s-med); without this the
 *  critical and medium pills fall through to an unstyled `.pill` beside styled siblings. */
const SEVERITY_PILL_CLASS: Record<string, string> = {
  critical: "s-crit",
  high: "s-high",
  medium: "s-med",
  low: "s-low",
  info: "s-info",
};

function SeverityPills({ counts }: { counts: { key: string; count: number }[] }) {
  if (!counts || counts.length === 0) return <span className="dash">—</span>;
  return (
    <>
      {[...counts]
        .sort((a, b) => SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key))
        .map((c) => (
          <span
            key={c.key}
            className={`pill ${SEVERITY_PILL_CLASS[c.key] ?? "s-info"}`}
            style={{ marginRight: 6 }}
          >
            {c.key} {c.count}
          </span>
        ))}
    </>
  );
}

function LobBadge({ name }: { name: string | null }) {
  if (!name) return <span className="dash">—</span>;
  return (
    <span
      className="chip"
      style={{
        color: lobColor(name),
        borderColor: lobColor(name),
        border: "1px solid",
        background: `${lobColor(name)}1a`,
      }}
      title={`Belongs to LOB: ${name}`}
    >
      {name}
    </span>
  );
}

function hostDisplayName(h: AssetSummary): string {
  return h.host_fqdn ?? h.host_ip ?? h.netbios_name ?? h.id.slice(0, 8);
}

function hostSecondary(h: AssetSummary): string {
  const parts = [h.host_ip, h.host_fqdn].filter(Boolean);
  return parts.join(" · ");
}

function queryText(filters: AssetFilters): string {
  const parts: string[] = [];
  if (filters.lob) parts.push(`lob="${filters.lob}"`);
  if (filters.node_type) parts.push(`node_type="${filters.node_type}"`);
  if (filters.owner) parts.push(`owner="${filters.owner}"`);
  if (filters.criticality) parts.push(`criticality="${filters.criticality}"`);
  if (filters.scanned) parts.push(filters.scanned === "yes" ? "scanned" : "never scanned");
  if (filters.search) parts.push(`contains "${filters.search}"`);
  return parts.length ? `FIND Host WHERE ${parts.join(" AND ")}` : "FIND *";
}

export function AssetsPage() {
  const [filters, setFilters] = useState<AssetFilters>({});
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);

  // Server-side: the server filters (incl. column filters), ranks and pages; one page here.
  const [colFilters, setColFilters] = useState<ColumnFilterState>({});
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(100);
  const cf = Object.keys(colFilters).length ? JSON.stringify(colFilters) : undefined;
  useEffect(() => setPage(0), [filters, cf]);
  const hostsQuery = useQuery({
    queryKey: ["assets", filters, cf, page, pageSize],
    queryFn: () => listHosts({ ...filters, cf }, pageSize, page * pageSize),
    placeholderData: (prev) => prev,
  });
  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const lobs: LineOfBusiness[] = lobsQuery.data ?? [];

  const hosts: AssetSummary[] = hostsQuery.data?.items ?? [];
  const total = hostsQuery.data?.total ?? 0;
  const pager = { page, pageSize, total, onPage: setPage, onPageSize: setPageSize };

  /**
   * Filter vocabularies, and the inventory fields available as extra columns.
   *
   * Sourced from the node-criticality values endpoint, which enumerates every value across
   * ALL hosts. Deriving them from `hosts` (as this page used to) only ever saw the loaded
   * page, so the Node type list was short and the Criticality list was usually empty —
   * almost no host has a criticality set, so there was nothing to build options from and the
   * dropdown looked broken.
   */
  const valuesQuery = useQuery({
    queryKey: ["node-criticality-values"],
    queryFn: getNodeCriticalityValues,
  });
  const fields: CriticalityField[] =
    ((valuesQuery.data ?? null) as NodeCriticalityValues | null)?.fields ?? [];

  const valuesFor = (fieldKey: string): string[] =>
    fields.find((f) => f.field_key === fieldKey)?.values.map((v) => v.value) ?? [];

  // Everything except node_type is a custom_fields key on the host — those become the
  // optional columns (MSP, Hardware Make/OEM, Domain Name, ...).
  const inventoryFields = fields.filter((f) => f.field_key !== "node_type");

  // Owner has no host-scoped values endpoint, so it still comes from the loaded page. Called
  // out because it is the one filter here that can under-report on a large estate.
  const ownerOptions = useMemo(
    () =>
      Array.from(
        new Set(hosts.map((h) => h.owner).filter((v): v is string => Boolean(v)))
      ).sort(),
    [hosts]
  );

  const setFilter = (key: keyof AssetFilters, value: string) =>
    setFilters((f) => ({ ...f, [key]: value || undefined }));

  /**
   * The table's columns. Identity first, then classification, then the inventory fields the
   * upload actually brought in — the last group is data-driven, so a newly mapped inventory
   * column becomes available here without a code change.
   */
  const columns: (PickerColumn & { render: (h: AssetSummary) => ReactNode })[] = useMemo(() => {
    const text = (value: string | null | undefined) =>
      value ? <span>{value}</span> : <span className="dash">—</span>;

    return [
      {
        key: "host",
        header: "Host",
        group: "Identity",
        always: true,
        render: (h) => (
          <div className="cellname">
            <span
              className="tico"
              style={{
                color: h.criticality ? (severityColor[h.criticality] ?? "#64748b") : "#94a3b8",
              }}
            >
              <Icon name="server" size={15} strokeWidth={1.9} />
            </span>
            <span>
              <span className="t">{hostDisplayName(h)}</span>
              <span
                style={{ display: "block", color: "var(--fg-3)", fontSize: 12, marginTop: 2 }}
              >
                {hostSecondary(h) || "—"}
              </span>
            </span>
          </div>
        ),
      },
      { key: "host_ip", header: "IP address", group: "Identity", render: (h) => text(h.host_ip) },
      { key: "host_fqdn", header: "FQDN", group: "Identity", render: (h) => text(h.host_fqdn) },
      {
        key: "netbios_name",
        header: "NetBIOS name",
        group: "Identity",
        render: (h) => text(h.netbios_name),
      },
      {
        key: "lob",
        header: "LOB",
        group: "Classification",
        render: (h) => <LobBadge name={h.lob} />,
      },
      {
        key: "node_type",
        header: "Node type",
        group: "Classification",
        render: (h) =>
          h.node_type ? (
            <span className="chip chip-out">{h.node_type}</span>
          ) : (
            <span className="dash">—</span>
          ),
      },
      { key: "owner", header: "Owner", group: "Classification", render: (h) => text(h.owner) },
      {
        key: "criticality",
        header: "Criticality",
        group: "Classification",
        render: (h) =>
          h.criticality ? (
            <span
              className="chip chip-out"
              style={{
                color: severityColor[h.criticality],
                borderColor: severityColor[h.criticality],
              }}
            >
              {h.criticality}
            </span>
          ) : (
            <span className="dash">—</span>
          ),
      },
      ...inventoryFields.map((f) => ({
        key: `cf.${f.field_key}`,
        header: f.label,
        group: "From inventory",
        render: (h: AssetSummary) => {
          const value = (h.custom_fields ?? {})[f.field_key];
          return value === null || value === undefined || String(value).trim() === "" ? (
            <span className="dash">—</span>
          ) : (
            <span>{String(value)}</span>
          );
        },
      })),
      {
        key: "node_criticality",
        header: "Node criticality",
        group: "Classification",
        render: (h) =>
          h.node_criticality != null ? (
            <span title={h.node_criticality_reason ?? ""}>
              <Crit value={h.node_criticality} />
            </span>
          ) : (
            <span className="dash">—</span>
          ),
      },
      {
        key: "last_scanned_at",
        header: "Last scanned",
        group: "Scanning",
        render: (h) => {
          if (!h.last_scanned_at) return <span className="dash">Never</span>;
          const days = Math.floor((Date.now() - new Date(h.last_scanned_at).getTime()) / 86400000);
          return (
            <span title={new Date(h.last_scanned_at).toLocaleString()} style={{ color: days > 30 ? "#fbbf24" : undefined }}>
              {days <= 0 ? "Today" : `${days}d ago`}
            </span>
          );
        },
      },
      {
        key: "last_credentialed",
        header: "Credentialed",
        group: "Scanning",
        render: (h) =>
          h.last_credentialed == null ? (
            <span className="dash">—</span>
          ) : h.last_credentialed ? (
            <span style={{ color: "#4ade80" }}>Yes</span>
          ) : (
            <span style={{ color: "#fbbf24" }}>No</span>
          ),
      },
      { key: "scan_count", header: "Scans", group: "Scanning", render: (h) => <span className="num">{h.scan_count ?? 0}</span> },
      { key: "operating_system", header: "OS", group: "Scanning", render: (h) => text(h.operating_system) },
      { key: "scanner_uuid", header: "Scanner host ID", group: "Scanning", render: (h) => text(h.scanner_uuid) },
      {
        key: "vulnerabilities",
        header: "Vulnerabilities",
        group: "Findings",
        render: (h) => <SeverityPills counts={h.severity_counts} />,
      },
    ];
  }, [inventoryFields]);

  const allKeys = useMemo(() => columns.map((c) => c.key), [columns]);
  const defaultVisible = useMemo(() => {
    const on = ["host", "lob", "node_type", "node_criticality", "last_scanned_at", "last_credentialed", "vulnerabilities"];
    return Object.fromEntries(columns.map((c) => [c.key, on.includes(c.key)]));
  }, [columns]);

  const layout = useTableLayout("assets", allKeys, defaultVisible);
  const visibleColumns = layout.orderedKeys
    .map((key) => columns.find((c) => c.key === key))
    .filter((c): c is (typeof columns)[number] => Boolean(c) && layout.visibility[c!.key]);

  const activeChips = Object.entries(filters).filter(
    ([, v]) => v !== undefined && v !== ""
  ) as [keyof AssetFilters, string][];

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(0, 280px) minmax(0, 1fr)",
        gap: 16,
        alignItems: "start",
      }}
    >
      <aside className="panel" style={{ padding: 14, position: "sticky", top: 72 }}>
        <span className="cap" style={{ display: "block", marginBottom: 12 }}>
          Lines of business
        </span>
        <label className="search" style={{ width: "100%", marginBottom: 10 }}>
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input type="search" placeholder="Search" aria-label="Search lines of business" />
        </label>
        <div className="tree">
          <button
            className="trow"
            aria-current={!filters.lob}
            onClick={() => setFilters((f) => ({ ...f, lob: undefined }))}
          >
            <span className="cb" aria-hidden="true" />
            <span className="tico ti-slate">
              <Icon name="nodes" size={13} strokeWidth={1.9} />
            </span>
            <span>All LOBs</span>
          </button>
          {(lobs ?? []).map((lob) => (
            <button
              className="trow"
              key={lob.id}
              aria-current={filters.lob === lob.name}
              onClick={() => setFilter("lob", lob.name)}
            >
              <span className="cb" aria-hidden="true" />
              <span
                className="tico"
                style={{ color: lobColor(lob.name), background: `${lobColor(lob.name)}1a` }}
              >
                <Icon name="building" size={13} strokeWidth={1.9} />
              </span>
              <span>{lob.name}</span>
            </button>
          ))}
        </div>
        <p className="hint" style={{ marginTop: 12 }}>
          Assets come from inventories and scans. Inventory rows no scan has reported yet are listed as never scanned.
        </p>
      </aside>

      <div style={{ display: "flex", flexDirection: "column", gap: 14, minWidth: 0 }}>
        <section className="tablewrap">
          <div className="filters" style={{ padding: "10px 12px", borderBottom: "1px solid var(--line)" }}>
            <label className="search">
              <Icon name="search" size={16} strokeWidth={1.8} />
              <input
                type="search"
                value={filters.search ?? ""}
                onChange={(e) => setFilter("search", e.target.value)}
                placeholder="Search IP, FQDN, NetBIOS"
                aria-label="Search hosts"
              />
            </label>
            <select
              className="sel"
              value={filters.node_type ?? ""}
              onChange={(e) => setFilter("node_type", e.target.value)}
              aria-label="Filter by node type"
            >
              <option value="">All node types</option>
              {valuesFor("node_type").map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
            <select
              className="sel"
              value={filters.owner ?? ""}
              onChange={(e) => setFilter("owner", e.target.value)}
              aria-label="Filter by owner"
            >
              <option value="">All owners</option>
              {ownerOptions.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
            {/* The canonical scale, not the values that happen to be in use: criticality is
                a fixed vocabulary, and offering only what is already assigned makes the
                filter useless on an estate where nearly nothing is classified yet. */}
            <select
              className="sel"
              value={filters.criticality ?? ""}
              onChange={(e) => setFilter("criticality", e.target.value)}
              aria-label="Filter by criticality"
            >
              <option value="">All criticalities</option>
              {ASSET_CRITICALITY_LEVELS.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
            <select
              className="sel"
              value={filters.scanned ?? ""}
              onChange={(e) => setFilter("scanned", e.target.value)}
              aria-label="Filter by scan status"
            >
              <option value="">Scanned or not</option>
              <option value="yes">Scanned</option>
              <option value="no">Never scanned (inventory only)</option>
            </select>
            <span style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 10 }}>
              {activeChips.length > 0 && (
                <button className="link" onClick={() => setFilters({})}>
                  Clear filters
                </button>
              )}
              <ColumnPicker
                columns={columns}
                orderedKeys={layout.orderedKeys}
                visibility={layout.visibility}
                onToggle={layout.toggle}
                onMove={layout.move}
                onReset={layout.reset}
                isCustomized={layout.isCustomized}
                groupOrder={["Identity", "Classification", "From inventory", "Findings"]}
              />
            </span>
          </div>

          <div className="qbar" style={{ padding: "10px 16px" }}>
            <span className="qcode">
              <span className="k">{queryText(filters).split(" ")[0]}</span>{" "}
              <span className="lit">{queryText(filters).slice(5)}</span>
            </span>
            <span className="muted" style={{ marginLeft: "auto", fontSize: 12 }}>
              {hostsQuery.isFetching ? "loading…" : `${total.toLocaleString()} host${total === 1 ? "" : "s"}`}
            </span>
          </div>

          <ColumnFilterChips filters={colFilters} labels={Object.fromEntries(columns.map((c) => [c.key, c.header]))} onChange={setColFilters} />
          <div className="tscroll">
            <table>
              <thead>
                <tr>
                  {visibleColumns.map((c) => (
                    <th key={c.key} style={{ whiteSpace: "nowrap" }}>
                      {c.header}
                      {(HOST_FILTERABLE.has(c.key) || c.key.startsWith("cf.")) && (
                        <ColumnFilterButton columnKey={c.key} label={c.header}
                          loadOptions={() => getHostFacets(c.key, { ...filters, cf })}
                          filters={colFilters} onChange={setColFilters} />
                      )}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hostsQuery.isError ? (
                  <tr>
                    <td colSpan={visibleColumns.length} className="empty">
                      Failed to load assets: {(hostsQuery.error as Error).message}
                    </td>
                  </tr>
                ) : hosts.length === 0 ? (
                  <tr>
                    <td colSpan={visibleColumns.length} className="empty">
                      {hostsQuery.isLoading
                        ? "Loading\u2026"
                        : activeChips.length
                          ? "No assets match these filters."
                          : "No assets yet. Upload an inventory or a scan for a LOB."}
                    </td>
                  </tr>
                ) : (
                  hosts.map((h) => (
                    <tr className="clickable" key={h.id} onClick={() => setSelectedHostId(h.id)}>
                      {visibleColumns.map((c) => (
                        <td key={c.key}>{c.render(h)}</td>
                      ))}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          <div className="tfoot">
            <Pager {...pager} label={cf ? "assets (filtered)" : "assets"} />
          </div>
        </section>
      </div>

      <AssetDetailDrawer hostId={selectedHostId} onClose={() => setSelectedHostId(null)} />
    </div>
  );
}
