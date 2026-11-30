import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { BucketPill, Tone, Pager } from "../components/uvm/kit";
import { Icon } from "../components/uvm/Icon";
import { ConsoleDrawer } from "../components/uvm/ConsoleDrawer";
import { STATE_LABEL, STATE_TONE, TrackingPanel, dueText } from "../components/uvm/DrawerPanels";
import { SOLUTION_STATUS_OPTIONS, listDeadlines, type DeadlineRow, type DeadlineState } from "../api/client";

const STATUS_LABEL: Record<string, string> = Object.fromEntries(SOLUTION_STATUS_OPTIONS.map((o) => [o.value, o.label]));

/**
 * Remediation deadlines — every vulnerability against its due date, most urgent first.
 * The tabs are the questions asked of this list: what is late, what is about to be, what is
 * stuck with a vendor, what has an exception.
 */

type Filter = "" | DeadlineState | "status:solution_available" | "status:solution_not_available" | "status:no_remark";
const TABS: { key: Filter; label: string }[] = [
  { key: "", label: "All open" },
  { key: "overdue", label: "Overdue" },
  { key: "due_soon", label: "Due soon" },
  { key: "status:solution_available", label: "Rollout pending" },
  { key: "status:solution_not_available", label: "No solution" },
  { key: "status:no_remark", label: "No remark" },
  { key: "exception", label: "Exceptions" },
  { key: "resolved", label: "Closed" },
];

export function DeadlinesPage() {
  const [filter, setFilter] = useState<Filter>("");
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<DeadlineRow | null>(null);
  const [priority, setPriority] = useState("");
  const [lob, setLob] = useState("");
  const [nodeType, setNodeType] = useState("");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(100);
  useEffect(() => setPage(0), [filter, search, priority, lob, nodeType]);
  // Filtered and paged on the server.
  const query = useQuery({
    queryKey: ["deadlines", filter, search, priority, lob, nodeType, page, pageSize],
    queryFn: () =>
      listDeadlines({
        state: filter.startsWith("status:") ? "" : filter,
        status: filter.startsWith("status:") ? filter.slice(7) : "",
        search, priority: priority || undefined, lob: lob || undefined, node_type: nodeType || undefined,
        limit: pageSize, offset: page * pageSize,
      }),
    placeholderData: (prev) => prev,
  });
  const data = query.data;
  const counts = data?.counts;
  const count = (key: Filter): number | undefined => {
    if (!counts) return undefined;
    if (key.startsWith("status:")) return data!.status_counts[key.slice(7)] ?? 0;
    if (key === "") return counts.overdue + counts.due_soon + counts.on_track + counts.exception + counts.unscored;
    return counts[key as DeadlineState];
  };
  const lobs = data?.lobs ?? [];
  const nodeTypes = data?.node_types ?? [];
  const pageRows = (data?.items ?? []).filter((r) => filter !== "" || r.state !== "resolved");
  const pager = { page, pageSize, total: data?.total ?? 0, onPage: setPage, onPageSize: setPageSize };

  const c = counts;
  const stat = (n: number | undefined, label: string, color?: string, key?: Filter) => (
    <button type="button" className="pb-stat" onClick={() => key !== undefined && setFilter(key)}
      style={{ background: "none", border: 0, borderRight: "1px solid var(--line)", textAlign: "left", cursor: key !== undefined ? "pointer" : "default" }}>
      <span className="num" style={{ color: n ? color : undefined }}>{(n ?? 0).toLocaleString()}</span><span>{label}</span>
    </button>
  );
  return (
    <div className="stack">
      <section className="pb-progress" aria-label="Deadline summary">
        {stat(c?.overdue, "overdue", "#e5644e", "overdue" as Filter)}
        {stat(c?.due_soon, "due soon", "#dfa13a", "due_soon" as Filter)}
        {stat(c?.on_track, "on track", "#5fae86", "on_track" as Filter)}
        {stat(c?.exception, "under an exception", "#7f9ec6", "exception" as Filter)}
        {stat(c?.unscored, "not scored")}
      </section>
      <div className="tablewrap">
        <div className="tbar" style={{ flexWrap: "wrap" }}>
          <div className="seg">
            {TABS.map((t) => (
              <button key={t.key} aria-pressed={filter === t.key} onClick={() => setFilter(t.key)}>
                {t.label}
                {count(t.key) != null && <span className="num" style={{ marginLeft: 6, opacity: 0.75 }}>{count(t.key)}</span>}
              </button>
            ))}
          </div>
          <select className="sel right" value={priority} onChange={(e) => setPriority(e.target.value)} aria-label="Filter by priority">
            <option value="">All priorities</option>
            {["critical", "high", "medium", "low", "unscored"].map((b) => <option key={b} value={b}>{b[0].toUpperCase() + b.slice(1)}</option>)}
          </select>
          <select className="sel" value={lob} onChange={(e) => setLob(e.target.value)} aria-label="Filter by LOB">
            <option value="">All LOBs</option>
            {lobs.map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
          <select className="sel" value={nodeType} onChange={(e) => setNodeType(e.target.value)} aria-label="Filter by node type">
            <option value="">All node types</option>
            {nodeTypes.map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
          <input className="input input-sm" style={{ maxWidth: 240 }} placeholder="Search name, node type or CVE" aria-label="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <div className="tscroll" style={{ maxHeight: "calc(100vh - 210px)" }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>Vulnerability</th>
                <th>Priority</th>
                <th style={{ textAlign: "left" }}>Node type</th>
                <th style={{ textAlign: "left" }}>LOB</th>
                <th>Hosts</th>
                <th>Deadline</th>
                <th>Due</th>
                <th style={{ textAlign: "left" }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {pageRows.map((r) => (
                <tr key={r.group_id} onClick={() => setOpen(r)} style={{ cursor: "pointer" }}>
                  <td className="wrapcell" style={{ padding: "9px 14px", fontWeight: 500, maxWidth: 380 }}>
                    {r.vulnerability_name}
                    {r.cve_list.length > 0 && <div className="sub num">{r.cve_list.slice(0, 2).join(", ")}{r.cve_list.length > 2 ? ` +${r.cve_list.length - 2}` : ""}</div>}
                  </td>
                  <td style={{ textAlign: "center" }}><BucketPill bucket={r.priority_bucket} /></td>
                  <td>{r.node_type}</td>
                  <td>{r.lob}</td>
                  <td className="num" style={{ textAlign: "center" }}>{r.host_count}</td>
                  <td style={{ textAlign: "center" }}>
                    <Tone tone={STATE_TONE[r.state]}>{STATE_LABEL[r.state]}{dueText(r) ? ` · ${dueText(r)}` : ""}</Tone>
                  </td>
                  <td className="num" style={{ textAlign: "center" }}>{r.due_at && r.state !== "resolved" ? new Date(r.due_at).toLocaleDateString() : "—"}</td>
                  <td>
                    {r.solution_status === "solution_not_available" && r.vendor_name
                      ? `No solution · ${r.vendor_name}${r.next_followup_at ? ` · next ${new Date(r.next_followup_at).toLocaleDateString()}` : ""}`
                      : r.exception_ref
                        ? `Exception ${r.exception_ref}`
                        : (STATUS_LABEL[r.solution_status] ?? r.solution_status)}
                  </td>
                </tr>
              ))}
              {pageRows.length === 0 && (
                <tr>
                  <td colSpan={8} className="empty">{query.isLoading ? "Loading…" : "Nothing here."}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="tfoot"><Pager {...pager} label="vulnerabilities" /></div>
      </div>

      <ConsoleDrawer open={open !== null} onClose={() => setOpen(null)} icon={<Icon name="clock" size={18} />} title={open?.vulnerability_name ?? ""}>
        {open && <TrackingPanel groupId={open.group_id} />}
      </ConsoleDrawer>
    </div>
  );
}
