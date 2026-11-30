import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { ConsoleDrawer } from "../components/uvm/ConsoleDrawer";
import { Icon } from "../components/uvm/Icon";
import { Pager } from "../components/uvm/kit";
import { SIGNAL } from "../components/uvm/CisoOverview";
import { getTicket, listTickets, updateTicket, type TicketStatus, type TicketSummary } from "../api/client";

/**
 * Remediation tickets: raise from vulnerabilities, work them (in progress, waiting on vendor),
 * resolve, and let the next rescan verify - or reopen - them.
 */

const STEPS: [TicketStatus, string][] = [
  ["open", "Open"], ["in_progress", "In progress"], ["waiting_vendor", "Waiting on vendor"], ["resolved", "Resolved"], ["verified", "Verified"],
];
const STATUS_TONE: Record<TicketStatus, string> = {
  open: "info", in_progress: "high", waiting_vendor: "pink", resolved: "low", verified: "low",
};
const TABS: [string, string][] = [
  ["active", "Active"], ["open", "Open"], ["in_progress", "In progress"], ["waiting_vendor", "Waiting on vendor"],
  ["resolved", "Resolved"], ["verified", "Verified"], ["", "All"],
];
const PRIORITY_COLOR: Record<string, string> = { critical: SIGNAL.critical, high: SIGNAL.high, medium: SIGNAL.medium, low: SIGNAL.low };

const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : "—");
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "");

function PriorityDot({ p }: { p: string | null }) {
  if (!p) return <span className="dash">—</span>;
  return <span className="row" style={{ gap: 6 }}><i className="dot" style={{ background: PRIORITY_COLOR[p] ?? SIGNAL.muted }} />{p[0].toUpperCase() + p.slice(1)}</span>;
}

/** The next moves from a status - the only buttons the panel shows. */
const NEXT: Record<TicketStatus, [TicketStatus, string][]> = {
  open: [["in_progress", "Start work"], ["waiting_vendor", "Waiting on vendor"], ["resolved", "Mark resolved"]],
  in_progress: [["waiting_vendor", "Waiting on vendor"], ["resolved", "Mark resolved"]],
  waiting_vendor: [["in_progress", "Vendor fix received"], ["resolved", "Mark resolved"]],
  resolved: [["in_progress", "Reopen"]],
  verified: [["in_progress", "Reopen"]],
};

function TicketPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const queryClient = useQueryClient();
  const q = useQuery({ queryKey: ["ticket", id], queryFn: () => getTicket(id) });
  const t = q.data;
  const [comment, setComment] = useState("");
  const [assignee, setAssignee] = useState("");
  const [due, setDue] = useState("");
  useEffect(() => { setAssignee(t?.assignee ?? ""); setDue(t?.due_date ?? ""); }, [t?.assignee, t?.due_date]);
  const update = useMutation({
    mutationFn: (patch: Parameters<typeof updateTicket>[1]) => updateTicket(id, patch),
    onSuccess: (d) => {
      queryClient.setQueryData(["ticket", id], d);
      queryClient.invalidateQueries({ queryKey: ["tickets"] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      setComment("");
    },
  });
  const stepIndex = t ? STEPS.findIndex(([s]) => s === t.status) : 0;
  return (
    <ConsoleDrawer open onClose={onClose} icon={<Icon name="clock" size={17} />} title={t ? `${t.ref} · ${t.title}` : "Loading…"}
      chips={t && (
        <>
          <span className={`tone ${STATUS_TONE[t.status]}`}>{t.status_label}</span>
          <PriorityDot p={t.priority} />
          {t.overdue && <span className="tone crit">Overdue</span>}
          {t.external_ref && <span className="chip chip-out">{t.external_ref}</span>}
        </>
      )}>
      {t && (
        <div className="stack" style={{ gap: 14 }}>
          <ol className="tk-steps" aria-label="Progress">
            {STEPS.map(([s, label], i) => (
              <li key={s} className={i < stepIndex ? "done" : i === stepIndex ? "now" : ""}>{label}</li>
            ))}
          </ol>

          <div className="row wrap" style={{ gap: 8 }}>
            {NEXT[t.status].map(([s, label]) => (
              <button key={s} className={`btn btn-sm ${s === "resolved" ? "btn-primary" : ""}`} disabled={update.isPending}
                onClick={() => update.mutate({ status: s, comment: comment || undefined })}>{label}</button>
            ))}
            <span className="sub right">{t.status === "resolved" ? "The next rescan verifies it." : t.verified_at ? `Verified ${day(t.verified_at)}` : ""}</span>
          </div>

          <div className="tk-facts">
            <div><span>Open vulnerabilities</span><b>{t.vulnerabilities_open} / {t.vulnerabilities}</b></div>
            <div><span>Open hosts</span><b>{t.hosts_open}</b></div>
            <div><span>Created</span><b>{day(t.created_at)}</b></div>
            <div><span>LOB</span><b>{t.lob ?? "Several"}</b></div>
          </div>

          <form className="grid2" onSubmit={(e) => { e.preventDefault(); update.mutate({ assignee: assignee.trim() || null, due_date: due || null }); }}>
            <div className="field"><label htmlFor="tk-a">Assignee</label>
              <input id="tk-a" className="input input-sm" value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Person or team" /></div>
            <div className="field"><label htmlFor="tk-d">Due date</label>
              <div className="row" style={{ gap: 6 }}>
                <input id="tk-d" className="input input-sm grow" type="date" value={due} onChange={(e) => setDue(e.target.value)} />
                <button className="btn btn-sm" type="submit" disabled={update.isPending || (assignee === (t.assignee ?? "") && due === (t.due_date ?? ""))}>Save</button>
              </div></div>
          </form>

          <section>
            <h3 className="tk-h">Vulnerabilities</h3>
            <ul className="tk-vulns">
              {t.vulnerability_items.map((v) => (
                <li key={v.id} className={v.solution_status === "resolved" ? "closed" : ""}>
                  <i className="dot" style={{ background: PRIORITY_COLOR[v.priority_bucket ?? ""] ?? SIGNAL.muted }} />
                  <Link to={`/vulnerabilities?search=${encodeURIComponent(v.vulnerability_name)}`} className="grow">{v.vulnerability_name}</Link>
                  <span className="sub">{v.node_type}</span>
                  <span className={`tone ${v.solution_status === "resolved" ? "low" : "off"}`}>
                    {v.solution_status === "resolved" ? "Closed" : `${v.open_hosts} open`}
                  </span>
                </li>
              ))}
            </ul>
          </section>

          <section>
            <h3 className="tk-h">Activity</h3>
            <form className="row" style={{ gap: 8, marginBottom: 10 }} onSubmit={(e) => { e.preventDefault(); if (comment.trim()) update.mutate({ comment }); }}>
              <input className="input input-sm grow" placeholder="Add a comment" value={comment} onChange={(e) => setComment(e.target.value)} aria-label="Comment" />
              <button className="btn btn-sm" type="submit" disabled={!comment.trim() || update.isPending}>Comment</button>
            </form>
            <ol className="tk-timeline">
              {t.events.map((e, i) => (
                <li key={i} className={`k-${e.kind}`}>
                  <span className="tk-t-d">{e.detail}</span>
                  <span className="tk-t-m">{e.actor === "system" ? "Automatic" : e.actor} · {when(e.at)}</span>
                </li>
              ))}
            </ol>
          </section>
        </div>
      )}
    </ConsoleDrawer>
  );
}

export function TicketsPage() {
  const [params, setParams] = useSearchParams();
  const [status, setStatus] = useState("active");
  const [search, setSearch] = useState("");
  const [assignee, setAssignee] = useState("");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(50);
  useEffect(() => setPage(0), [status, search, assignee]);
  const openId = params.get("open");
  const q = useQuery({
    queryKey: ["tickets", status, search, assignee, page, pageSize],
    queryFn: () => listTickets({ status, search: search || undefined, assignee: assignee || undefined, limit: pageSize, offset: page * pageSize }),
    placeholderData: (prev) => prev,
  });
  const d = q.data;
  const rows: TicketSummary[] = d?.items ?? [];
  const overdue = rows.filter((r) => r.overdue).length;

  return (
    <div className="stack" style={{ gap: 14 }}>
      <section className="pb-progress" aria-label="Summary">
        <div className="pb-stat"><span className="num">{(d?.counts.active ?? 0).toLocaleString()}</span><span>active</span></div>
        <div className="pb-stat"><span className="num" style={{ color: d?.counts.waiting_vendor ? SIGNAL.high : undefined }}>{(d?.counts.waiting_vendor ?? 0).toLocaleString()}</span><span>waiting on vendor</span></div>
        <div className="pb-stat"><span className="num">{(d?.counts.resolved ?? 0).toLocaleString()}</span><span>awaiting rescan</span></div>
        <div className="pb-stat"><span className="num" style={{ color: SIGNAL.low }}>{(d?.counts.verified ?? 0).toLocaleString()}</span><span>verified</span></div>
        <div className="pb-stat"><span className="num" style={{ color: overdue ? SIGNAL.critical : undefined }}>{overdue}</span><span>overdue on this page</span></div>
      </section>

      <section className="tablewrap">
        <div className="tbar" style={{ flexWrap: "wrap" }}>
          <div className="seg">
            {TABS.map(([k, l]) => (
              <button key={k || "all"} aria-pressed={status === k} onClick={() => setStatus(k)}>
                {l}{d && <span className="num" style={{ marginLeft: 6, opacity: 0.7 }}>{k ? d.counts[k] ?? 0 : Object.entries(d.counts).filter(([x]) => x !== "active").reduce((n, [, v]) => n + v, 0)}</span>}
              </button>
            ))}
          </div>
          <select className="sel right" value={assignee} onChange={(e) => setAssignee(e.target.value)} aria-label="Assignee">
            <option value="">Anyone</option>
            {(d?.assignees ?? []).map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <input className="input input-sm" style={{ width: 220 }} placeholder="Search ref, title, assignee" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search tickets" />
        </div>
        <div className="tscroll" style={{ maxHeight: "calc(100vh - 260px)" }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>Ticket</th><th style={{ textAlign: "left" }}>Priority</th><th>Vulnerabilities</th>
                <th>Open hosts</th><th style={{ textAlign: "left" }}>Assignee</th><th>Due</th><th style={{ textAlign: "left" }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((t) => (
                <tr key={t.id} className="clickable" tabIndex={0} onClick={() => setParams({ open: t.id })}
                  onKeyDown={(e) => e.key === "Enter" && setParams({ open: t.id })}>
                  <td style={{ padding: "10px 14px", maxWidth: 420 }}>
                    <span className="sub" style={{ marginRight: 8 }}>{t.ref}</span><b style={{ fontWeight: 550 }}>{t.title}</b>
                  </td>
                  <td><PriorityDot p={t.priority} /></td>
                  <td className="num" style={{ textAlign: "center" }}>{t.vulnerabilities_open}<span className="sub"> / {t.vulnerabilities}</span></td>
                  <td className="num" style={{ textAlign: "center" }}>{t.hosts_open}</td>
                  <td>{t.assignee ?? <span className="dash">Unassigned</span>}</td>
                  <td className="num" style={{ textAlign: "center", color: t.overdue ? SIGNAL.critical : undefined }}>{day(t.due_date)}</td>
                  <td><span className={`tone ${STATUS_TONE[t.status]}`}>{t.status_label}</span></td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr><td colSpan={7} className="empty">
                  {q.isLoading ? "Loading…" : (
                    <span className="stack" style={{ alignItems: "center", gap: 8, padding: "16px 0" }}>
                      <span>No tickets here.</span>
                      <Link className="btn btn-sm" to="/vulnerabilities">Raise one from Vulnerabilities</Link>
                    </span>
                  )}
                </td></tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="tfoot"><Pager page={page} pageSize={pageSize} total={d?.total ?? 0} onPage={setPage} onPageSize={setPageSize} label="tickets" /></div>
      </section>

      {openId && <TicketPanel id={openId} onClose={() => setParams({})} />}
    </div>
  );
}
