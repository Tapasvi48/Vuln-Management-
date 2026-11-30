import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { portalTicket, portalTickets, portalUpdateTicket, portalUpdateVulnerability, SOLUTION_STATUS_OPTIONS } from "../api/client";
import { useAuth } from "../auth/AuthGate";
import { SIGNAL } from "../components/uvm/CisoOverview";

/**
 * OEM / MSP portal: only the tickets assigned to the partner's organization. A partner moves
 * them along (in progress, waiting on vendor, resolved), comments, and sets the solution status
 * of each vulnerability. Closing is the rescan's job, so they never mark a finding fixed here.
 */

const STATUS_TONE: Record<string, string> = { open: "info", in_progress: "high", waiting_vendor: "pink", resolved: "low", verified: "low" };
const PRIORITY_COLOR: Record<string, string> = { critical: SIGNAL.critical, high: SIGNAL.high, medium: SIGNAL.medium, low: SIGNAL.low };
const TABS: [string, string][] = [["", "All"], ["open", "Open"], ["in_progress", "In progress"], ["waiting_vendor", "Waiting on vendor"], ["resolved", "Resolved"], ["verified", "Verified"]];
const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : "—");

function PortalTicket({ id, onBack }: { id: string; onBack: () => void }) {
  const queryClient = useQueryClient();
  const q = useQuery({ queryKey: ["portal-ticket", id], queryFn: () => portalTicket(id) });
  const [comment, setComment] = useState("");
  const done = () => { queryClient.invalidateQueries({ queryKey: ["portal-ticket", id] }); queryClient.invalidateQueries({ queryKey: ["portal-tickets"] }); setComment(""); };
  const upd = useMutation({ mutationFn: (p: { status?: string; comment?: string }) => portalUpdateTicket(id, p), onSuccess: done });
  const vuln = useMutation({ mutationFn: (p: { id: string; s: string }) => portalUpdateVulnerability(p.id, p.s), onSuccess: done });
  const t = q.data;
  if (!t) return <div className="sub">Loading…</div>;
  const actions: [string, string][] = t.status === "verified" ? [] : [["in_progress", "Working on it"], ["waiting_vendor", "Waiting on our side"], ["resolved", "Fixed - ready for rescan"]];
  return (
    <div className="stack" style={{ gap: 16 }}>
      <button className="link" style={{ alignSelf: "flex-start" }} onClick={onBack}>← All tickets</button>
      <div className="db-card">
        <div className="row wrap" style={{ gap: 10 }}>
          <span className="sub">{t.ref}</span>
          <h2 style={{ margin: 0, fontSize: 18, flex: 1 }}>{t.title}</h2>
          <span className={`tone ${STATUS_TONE[t.status]}`}>{t.status_label}</span>
        </div>
        <div className="tk-facts" style={{ marginTop: 14 }}>
          <div><span>Due</span><b style={{ color: t.overdue ? SIGNAL.critical : undefined }}>{day(t.due_date)}</b></div>
          <div><span>Vulnerabilities open</span><b>{t.vulnerabilities_open} / {t.vulnerabilities}</b></div>
          <div><span>Hosts open</span><b>{t.hosts_open}</b></div>
          <div><span>Priority</span><b>{t.priority ? t.priority[0].toUpperCase() + t.priority.slice(1) : "—"}</b></div>
        </div>
        {t.notes && <p className="sub" style={{ marginTop: 12 }}>{t.notes}</p>}
        {actions.length > 0 && (
          <div className="row wrap" style={{ gap: 8, marginTop: 14 }}>
            {actions.filter(([s]) => s !== t.status).map(([s, label]) => (
              <button key={s} className={`btn btn-sm ${s === "resolved" ? "btn-primary" : ""}`} disabled={upd.isPending}
                onClick={() => upd.mutate({ status: s, comment: comment || undefined })}>{label}</button>
            ))}
            <span className="sub right">{t.status === "resolved" ? "The next rescan confirms the fix." : ""}</span>
          </div>
        )}
      </div>

      <div className="db-card">
        <h3 className="tk-h">Vulnerabilities and affected hosts</h3>
        <ul className="pt-vulns">
          {t.vulnerability_items.map((v) => (
            <li key={v.id}>
              <div className="row wrap" style={{ gap: 10 }}>
                <i className="dot" style={{ background: PRIORITY_COLOR[v.priority_bucket ?? ""] ?? SIGNAL.muted }} />
                <b className="grow" style={{ fontWeight: 550 }}>{v.vulnerability_name}</b>
                {v.solution_status === "resolved" ? <span className="tone low">Closed by rescan</span> : (
                  <select className="sel" value={v.solution_status} aria-label={`Status of ${v.vulnerability_name}`}
                    onChange={(e) => vuln.mutate({ id: v.id, s: e.target.value })}>
                    {SOLUTION_STATUS_OPTIONS.filter((o) => o.value !== "resolved").map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                  </select>
                )}
              </div>
              <div className="sub" style={{ marginTop: 6 }}>
                {v.node_type} · {v.cves.slice(0, 6).join(", ")}{v.cves.length > 6 ? ` +${v.cves.length - 6}` : ""}
              </div>
              {v.hosts.length > 0 && <div className="pt-hosts">{v.hosts.slice(0, 40).map((h) => <span key={h}>{h}</span>)}{v.hosts.length > 40 && <span>+{v.hosts.length - 40} more</span>}</div>}
            </li>
          ))}
        </ul>
      </div>

      <div className="db-card">
        <h3 className="tk-h">Updates</h3>
        <form className="row" style={{ gap: 8, marginBottom: 12 }} onSubmit={(e) => { e.preventDefault(); if (comment.trim()) upd.mutate({ comment }); }}>
          <input className="input input-sm grow" placeholder="Add an update for the security team" value={comment} onChange={(e) => setComment(e.target.value)} aria-label="Update" />
          <button className="btn btn-sm" type="submit" disabled={!comment.trim() || upd.isPending}>Post</button>
        </form>
        <ol className="tk-timeline">
          {t.events.map((e, i) => (
            <li key={i} className={`k-${e.kind}`}>
              <span className="tk-t-d">{e.detail}</span>
              <span className="tk-t-m">{e.actor === "system" ? "Automatic" : e.actor} · {e.at ? new Date(e.at).toLocaleString() : ""}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

export function PortalApp() {
  const { user, signOut } = useAuth();
  const [status, setStatus] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["portal-tickets", status], queryFn: () => portalTickets(status) });
  const d = q.data;
  const active = (d?.counts.open ?? 0) + (d?.counts.in_progress ?? 0) + (d?.counts.waiting_vendor ?? 0);
  return (
    <div className="pt">
      <header className="pt-top">
        <b>{d?.organization ?? user?.organization} · Remediation portal</b>
        <span className="sub right">{user?.name} · {user?.role_label}</span>
        <button className="btn btn-ghost btn-sm" onClick={signOut}>Sign out</button>
      </header>
      <main className="pt-main">
        {open ? <PortalTicket id={open} onBack={() => setOpen(null)} /> : (
          <div className="stack" style={{ gap: 14 }}>
            <section className="pb-progress">
              <div className="pb-stat"><span className="num">{active}</span><span>open with you</span></div>
              <div className="pb-stat"><span className="num">{d?.counts.waiting_vendor ?? 0}</span><span>waiting on your side</span></div>
              <div className="pb-stat"><span className="num">{d?.counts.resolved ?? 0}</span><span>awaiting rescan</span></div>
              <div className="pb-stat"><span className="num" style={{ color: SIGNAL.low }}>{d?.counts.verified ?? 0}</span><span>verified fixed</span></div>
            </section>
            <section className="tablewrap">
              <div className="tbar"><div className="seg">{TABS.map(([k, l]) => <button key={k || "all"} aria-pressed={status === k} onClick={() => setStatus(k)}>{l}</button>)}</div></div>
              <div className="tscroll" style={{ maxHeight: "none" }}>
                <table>
                  <thead><tr><th style={{ textAlign: "left" }}>Ticket</th><th>Vulnerabilities</th><th>Hosts</th><th>Due</th><th style={{ textAlign: "left" }}>Status</th></tr></thead>
                  <tbody>
                    {(d?.items ?? []).map((t) => (
                      <tr key={t.id} className="clickable" tabIndex={0} onClick={() => setOpen(t.id)} onKeyDown={(e) => e.key === "Enter" && setOpen(t.id)}>
                        <td style={{ padding: "10px 14px" }}><span className="sub" style={{ marginRight: 8 }}>{t.ref}</span><b style={{ fontWeight: 550 }}>{t.title}</b></td>
                        <td className="num" style={{ textAlign: "center" }}>{t.vulnerabilities_open} / {t.vulnerabilities}</td>
                        <td className="num" style={{ textAlign: "center" }}>{t.hosts_open}</td>
                        <td className="num" style={{ textAlign: "center", color: t.overdue ? SIGNAL.critical : undefined }}>{day(t.due_date)}</td>
                        <td><span className={`tone ${STATUS_TONE[t.status]}`}>{t.status_label}</span></td>
                      </tr>
                    ))}
                    {(d?.items ?? []).length === 0 && <tr><td colSpan={5} className="empty">{q.isLoading ? "Loading…" : "No tickets assigned to your organization."}</td></tr>}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
