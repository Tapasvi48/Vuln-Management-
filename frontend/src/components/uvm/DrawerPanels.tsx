import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Tone } from "./kit";
import {
  SOLUTION_STATUS_OPTIONS,
  getTracking,
  removeException,
  setException,
  updateTracking,
  type DeadlineState,
  type ScoreBreakdown,
  type TrackingDetail,
} from "../../api/client";

/** Panels added to the vulnerability drawer: what the CVE rating is made of, and the
 *  remediation tracking (deadline, status, vendor follow-up, exception, history). */

export const STATE_LABEL: Record<DeadlineState, string> = {
  overdue: "Overdue",
  due_soon: "Due soon",
  on_track: "On track",
  exception: "Exception",
  resolved: "Resolved",
  unscored: "No deadline",
};
export const STATE_TONE: Record<DeadlineState, string> = {
  overdue: "crit",
  due_soon: "high",
  on_track: "low",
  exception: "info",
  resolved: "off",
  unscored: "off",
};

export function dueText(t: { state: DeadlineState; days_left: number | null }): string {
  if (t.state === "resolved" || t.days_left == null) return "";
  const d = Math.round(Math.abs(t.days_left));
  return t.days_left < 0 ? `${d}d late` : `${d}d left`;
}

const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : "—");
const dateInput = (iso: string | null) => (iso ? iso.slice(0, 10) : "");

const EXPRT_TONE: Record<string, string> = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" };
/** Vector values that make a CVE easier to exploit — highlighted so they stand out. */
const EASY: Record<string, string[]> = { AV: ["N"], AC: ["L"], PR: ["N"], UI: ["N"] };

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div style={{ minWidth: 96 }}>
      <div className="cap" style={{ fontSize: 10 }}>{label}</div>
      <div style={{ marginTop: 4, fontSize: 13.5, fontWeight: 600 }}>{children}</div>
    </div>
  );
}

export function CveProfilePanel({ breakdown }: { breakdown: ScoreBreakdown }) {
  const p = breakdown.cve_profile;
  const intel = breakdown.telecom_intel;
  const controls = breakdown.compensating_controls ?? [];
  const cs = breakdown.crowdstrike;
  if (!p) return null;
  const usedExprt = p.source === "exprt";

  return (
    <div className="panel panel-p stack">
      <div className="row">
        <span className="cap grow">CVE profile</span>
        <span className="sub">CVE risk uses {usedExprt ? "CrowdStrike ExPRT" : "EPSS + CVSS (no ExPRT)"}</span>
      </div>
      <div className="row wrap" style={{ gap: 22, alignItems: "flex-start" }}>
        <Fact label="ExPRT">
          {p.exprt_rating ? (
            <Tone tone={EXPRT_TONE[p.exprt_rating] ?? "off"}>{p.exprt_rating[0] + p.exprt_rating.slice(1).toLowerCase()}</Tone>
          ) : (
            <span className="sub">not rated</span>
          )}
        </Fact>
        <Fact label="Exploit status">{p.exploit_status_label ?? <span className="sub">—</span>}</Fact>
        <Fact label="CVSS">
          <span className="num" style={{ opacity: usedExprt ? 0.65 : 1 }}>{p.cvss_v3?.toFixed(1) ?? "—"}</span>
        </Fact>
        <Fact label="EPSS">
          <span className="num" style={{ opacity: usedExprt ? 0.65 : 1 }}>
            {p.epss_score == null ? "—" : `${(p.epss_score * 100).toFixed(1)}%`}
          </span>
        </Fact>
      </div>
      {p.vector_summary && (
        <div>
          <div style={{ fontSize: 13.5, fontWeight: 500, marginBottom: 8 }}>{p.vector_summary}</div>
          <div className="row wrap" style={{ gap: 6 }}>
            {p.vector_metrics.map((m) => (
              <span key={m.key} className={`tone ${EASY[m.key]?.includes(m.code) ? "crit" : "off"}`} title={m.label} style={{ fontWeight: 500 }}>
                {m.label}: {m.value}
              </span>
            ))}
          </div>
        </div>
      )}
      {(intel?.campaign.length || intel?.weaknesses.length || cs?.telecom_actors.length) ? (
        <div className="stack" style={{ gap: 6 }}>
          <span className="cap">Telecom intel</span>
          {intel?.campaign.map((c) => (
            <div key={c.cve_id} className="sub" style={{ color: "var(--fg)" }}>
              <Tone tone="crit">{c.cve_id}</Tone> used by {c.campaign ?? "a telecom-targeting group"}
              {c.source ? ` · ${c.source}` : ""}
            </div>
          ))}
          {cs?.telecom_actors.length ? (
            <div className="sub" style={{ color: "var(--fg)" }}>
              <Tone tone="pink">CrowdStrike</Tone> attributed to {cs.telecom_actors.join(", ")}
            </div>
          ) : null}
          {intel?.weaknesses.map((w) => (
            <div key={w.id} className="sub" style={{ color: "var(--fg)" }}>
              <Tone tone="high">{w.label}</Tone> {w.why}
            </div>
          ))}
        </div>
      ) : null}
      {controls.length > 0 && (
        <div className="stack" style={{ gap: 6 }}>
          <span className="cap">Compensating controls</span>
          {controls.map((c) => (
            <div key={c.id} className="row">
              <span className="grow" style={{ fontSize: 13 }}>{c.name}</span>
              <Tone tone="low">−{c.reduction_pct}%</Tone>
            </div>
          ))}
          <span className="sub">
            Score {Math.round(breakdown.base_score ?? 0)} → {Math.round(breakdown.score ?? 0)}
          </span>
        </div>
      )}
    </div>
  );
}

export function TrackingPanel({ groupId }: { groupId: string }) {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: ["tracking", groupId], queryFn: () => getTracking(groupId) });
  const t = query.data;
  const [vendor, setVendor] = useState("");
  const [caseRef, setCaseRef] = useState("");
  const [followup, setFollowup] = useState("");
  const [note, setNote] = useState("");
  const [excOpen, setExcOpen] = useState(false);
  const [exc, setExc] = useState({ reference: "", approver: "", reason: "", expires: "" });
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!t) return;
    setVendor(t.vendor_name ?? "");
    setCaseRef(t.vendor_case_ref ?? "");
    setFollowup(dateInput(t.next_followup_at));
  }, [t]);

  const done = (data: TrackingDetail) => {
    queryClient.setQueryData(["tracking", groupId], data);
    setError(null);
    for (const key of ["vulnerabilities", "vulnerability-group", "deadlines", "ciso", "dashboard-summary"])
      queryClient.invalidateQueries({ queryKey: [key] });
  };
  const fail = (e: any) => setError(e?.response?.data?.detail ?? "Request failed");
  const update = useMutation({ mutationFn: (patch: Parameters<typeof updateTracking>[1]) => updateTracking(groupId, patch), onSuccess: done, onError: fail });
  const saveExc = useMutation({
    mutationFn: () => setException(groupId, { reference: exc.reference, approver: exc.approver, reason: exc.reason, expires_at: exc.expires ? new Date(exc.expires).toISOString() : null }),
    onSuccess: (d) => { done(d); setExcOpen(false); },
    onError: fail,
  });
  const dropExc = useMutation({ mutationFn: () => removeException(groupId), onSuccess: done, onError: fail });

  if (!t) return <div className="panel panel-p sub">{query.isError ? "Could not load tracking." : "Loading…"}</div>;
  const vendorDirty = vendor !== (t.vendor_name ?? "") || caseRef !== (t.vendor_case_ref ?? "") || followup !== dateInput(t.next_followup_at);

  return (
    <div className="panel panel-p stack">
      <div className="row wrap">
        <span className="cap grow">Remediation</span>
        <Tone tone={STATE_TONE[t.state]}>{STATE_LABEL[t.state]}{dueText(t) ? ` · ${dueText(t)}` : ""}</Tone>
      </div>
      <div className="row wrap" style={{ gap: 22 }}>
        <Fact label="Due">{t.state === "resolved" ? "—" : day(t.due_at)}</Fact>
        <Fact label="Allowed">{t.sla_days != null ? `${t.sla_days} days` : "—"}</Fact>
        <Fact label="Open for">{Math.round(t.age_days)} days</Fact>
        {t.resolved_at && <Fact label="Closed">{day(t.resolved_at)}{t.closed_reason === "not_seen_in_scan" ? " · auto" : ""}</Fact>}
      </div>

      <div className="field">
        <label htmlFor="trk-status">Status</label>
        <select id="trk-status" className="input" value={t.solution_status} disabled={update.isPending} onChange={(e) => update.mutate({ solution_status: e.target.value })}>
          {SOLUTION_STATUS_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
      </div>

      {t.solution_status === "solution_not_available" && (
        <div className="stack" style={{ gap: 10, padding: 12, borderRadius: 10, background: "var(--panel-2)" }}>
          <div className="grid3">
            <div className="field">
              <label htmlFor="trk-vendor">Vendor</label>
              <input id="trk-vendor" className="input input-sm" value={vendor} placeholder="Ericsson" onChange={(e) => setVendor(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="trk-case">Case reference</label>
              <input id="trk-case" className="input input-sm" value={caseRef} onChange={(e) => setCaseRef(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="trk-next">Next follow-up</label>
              <input id="trk-next" className="input input-sm" type="date" value={followup} onChange={(e) => setFollowup(e.target.value)} />
            </div>
          </div>
          <div className="row">
            <span className="sub grow">
              {t.followup_count > 0 ? `${t.followup_count} follow-up(s), last ${day(t.last_followup_at)}` : "Name the vendor to start automatic follow-ups."}
            </span>
            <button className="btn btn-sm" disabled={!vendorDirty || update.isPending} onClick={() => update.mutate({ vendor_name: vendor, vendor_case_ref: caseRef, next_followup_at: followup ? new Date(followup).toISOString() : null })}>
              Save
            </button>
          </div>
        </div>
      )}

      {t.exception_ref ? (
        <div className="row" style={{ padding: 12, borderRadius: 10, background: "var(--panel-2)" }}>
          <div className="grow">
            <div style={{ fontSize: 13, fontWeight: 600 }}>Exception {t.exception_ref}</div>
            <div className="sub">
              {t.exception_approver ? `Approved by ${t.exception_approver} · ` : ""}
              {t.exception_expires_at ? `until ${day(t.exception_expires_at)}` : "no expiry"}
              {t.exception_reason ? ` · ${t.exception_reason}` : ""}
            </div>
          </div>
          <button className="btn btn-danger btn-sm" disabled={dropExc.isPending} onClick={() => dropExc.mutate()}>Withdraw</button>
        </div>
      ) : excOpen ? (
        <div className="stack" style={{ gap: 10, padding: 12, borderRadius: 10, background: "var(--panel-2)" }}>
          <div className="grid3">
            <div className="field">
              <label htmlFor="exc-ref">Exception (SOD) reference</label>
              <input id="exc-ref" className="input input-sm" value={exc.reference} onChange={(e) => setExc({ ...exc, reference: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="exc-appr">Approved by</label>
              <input id="exc-appr" className="input input-sm" value={exc.approver} onChange={(e) => setExc({ ...exc, approver: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="exc-exp">Expires</label>
              <input id="exc-exp" className="input input-sm" type="date" value={exc.expires} onChange={(e) => setExc({ ...exc, expires: e.target.value })} />
            </div>
          </div>
          <input className="input input-sm" placeholder="Reason" aria-label="Exception reason" value={exc.reason} onChange={(e) => setExc({ ...exc, reason: e.target.value })} />
          <div className="row">
            <span className="grow" />
            <button className="btn btn-ghost btn-sm" onClick={() => setExcOpen(false)}>Cancel</button>
            <button className="btn btn-sm" disabled={!exc.reference.trim() || saveExc.isPending} onClick={() => saveExc.mutate()}>Record exception</button>
          </div>
        </div>
      ) : (
        t.state !== "resolved" && (
          <div>
            <button className="btn btn-ghost btn-sm" onClick={() => setExcOpen(true)}>Record exception (SOD)</button>
          </div>
        )
      )}

      <div className="row">
        <input className="input input-sm grow" placeholder="Add a note" aria-label="Note" value={note} onChange={(e) => setNote(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && note.trim()) { update.mutate({ note }); setNote(""); } }} />
        <button className="btn btn-sm" disabled={!note.trim() || update.isPending} onClick={() => { update.mutate({ note }); setNote(""); }}>Add</button>
      </div>
      {error && <span className="sub" style={{ color: "#fca5a5" }}>{error}</span>}

      {t.events.length > 0 && (
        <div>
          <span className="cap" style={{ display: "block", marginBottom: 6 }}>History</span>
          <div className="stack" style={{ gap: 8, maxHeight: 220, overflow: "auto" }}>
            {t.events.map((e) => (
              <div key={e.id} className="row" style={{ alignItems: "flex-start" }}>
                <span className="sub num" style={{ width: 86, flex: "none" }}>{new Date(e.created_at).toLocaleDateString()}</span>
                <span style={{ fontSize: 13, whiteSpace: "normal" }}>
                  {e.detail}
                  {e.actor === "system" && <span className="sub"> · automatic</span>}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
