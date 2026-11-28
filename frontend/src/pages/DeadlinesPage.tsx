import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { BucketPill, Tone } from "../components/uvm/kit";
import { Icon } from "../components/uvm/Icon";
import { ConsoleDrawer } from "../components/uvm/ConsoleDrawer";
import { STATE_LABEL, STATE_TONE, TrackingPanel, dueText } from "../components/uvm/DrawerPanels";
import { listDeadlines, type DeadlineRow, type DeadlineState } from "../api/client";

/**
 * Remediation deadlines — every vulnerability against its due date, most urgent first.
 * The tabs are the questions asked of this list: what is late, what is about to be, what is
 * stuck with a vendor, what has an exception.
 */

type Filter = "" | DeadlineState | "vendor";
const TABS: { key: Filter; label: string }[] = [
  { key: "", label: "All open" },
  { key: "overdue", label: "Overdue" },
  { key: "due_soon", label: "Due soon" },
  { key: "vendor", label: "Awaiting vendor" },
  { key: "exception", label: "Exceptions" },
  { key: "resolved", label: "Closed" },
];

export function DeadlinesPage() {
  const [filter, setFilter] = useState<Filter>("");
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<DeadlineRow | null>(null);
  const query = useQuery({
    queryKey: ["deadlines", filter, search],
    queryFn: () =>
      listDeadlines({
        state: filter === "vendor" ? "" : filter,
        awaiting_vendor: filter === "vendor",
        search,
        limit: 500,
      }),
  });
  const data = query.data;
  const counts = data?.counts;
  const count = (key: Filter): number | undefined => {
    if (!counts) return undefined;
    if (key === "vendor") return data!.awaiting_vendor;
    if (key === "") return counts.overdue + counts.due_soon + counts.on_track + counts.exception + counts.unscored;
    return counts[key];
  };
  const rows = (data?.items ?? []).filter((r) => filter !== "" || r.state !== "resolved");

  return (
    <div className="stack">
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
          <input className="input input-sm right" style={{ maxWidth: 260 }} placeholder="Search name, node type or CVE" aria-label="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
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
              {rows.map((r) => (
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
                    {r.solution_status === "awaiting_vendor"
                      ? `Awaiting ${r.vendor_name ?? "vendor"}${r.next_followup_at ? ` · next ${new Date(r.next_followup_at).toLocaleDateString()}` : ""}`
                      : r.exception_ref
                        ? `Exception ${r.exception_ref}`
                        : r.solution_status.replace(/_/g, " ")}
                  </td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={8} className="empty">{query.isLoading ? "Loading…" : "Nothing here."}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConsoleDrawer open={open !== null} onClose={() => setOpen(null)} icon={<Icon name="clock" size={18} />} title={open?.vulnerability_name ?? ""}>
        {open && <TrackingPanel groupId={open.group_id} />}
      </ConsoleDrawer>
    </div>
  );
}
