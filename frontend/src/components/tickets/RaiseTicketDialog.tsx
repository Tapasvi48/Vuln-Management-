import { useState } from "react";
import { createPortal } from "react-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { createTicket } from "../../api/client";

/** Raise a remediation ticket for one or more vulnerabilities. Due date defaults (server side)
 *  to the SLA of the worst priority on it. */
export function RaiseTicketDialog({ ids, defaultTitle, onClose }: { ids: string[]; defaultTitle?: string; onClose: (created?: boolean) => void }) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [title, setTitle] = useState(defaultTitle ?? "");
  const [assignee, setAssignee] = useState("");
  const [due, setDue] = useState("");
  const [ext, setExt] = useState("");
  const [notes, setNotes] = useState("");
  const create = useMutation({
    mutationFn: () => createTicket({ vulnerability_ids: ids, title, assignee: assignee || undefined, due_date: due || undefined,
      external_ref: ext || undefined, notes: notes || undefined }),
    onSuccess: (t) => {
      queryClient.invalidateQueries({ queryKey: ["tickets"] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      onClose(true);
      navigate(`/tickets?open=${t.id}`);
    },
  });
  return createPortal(
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <form className="modal" role="dialog" aria-modal="true" aria-labelledby="raise-title"
        onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <h2 id="raise-title" className="modal-h">Raise ticket</h2>
        <p className="sub" style={{ marginTop: -6 }}>{ids.length} vulnerabilit{ids.length === 1 ? "y" : "ies"} on this ticket.</p>
        <div className="field"><label htmlFor="t-title">Title</label>
          <input id="t-title" className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Patch OpenSSH on core routers" autoFocus /></div>
        <div className="grid2">
          <div className="field"><label htmlFor="t-assignee">Assignee</label>
            <input id="t-assignee" className="input" value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Person or team" /></div>
          <div className="field"><label htmlFor="t-due">Due date</label>
            <input id="t-due" className="input" type="date" value={due} onChange={(e) => setDue(e.target.value)} />
            <span className="sub" style={{ fontSize: 12 }}>Empty = deadline of the worst priority</span></div>
        </div>
        <div className="field"><label htmlFor="t-ext">External reference</label>
          <input id="t-ext" className="input" value={ext} onChange={(e) => setExt(e.target.value)} placeholder="Jira / ServiceNow / vendor case (optional)" /></div>
        <div className="field"><label htmlFor="t-notes">Notes</label>
          <textarea id="t-notes" className="input" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} /></div>
        {create.isError && <div className="sub" style={{ color: "#e5644e" }}>Could not raise the ticket.</div>}
        <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
          <button type="button" className="btn btn-ghost" onClick={() => onClose()}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={create.isPending}>{create.isPending ? "Raising…" : "Raise ticket"}</button>
        </div>
      </form>
    </div>,
    document.body
  );
}
