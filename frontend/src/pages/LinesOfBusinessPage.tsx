import { useMemo, useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Menu,
  MenuItem,
  Stack,
  TextField,
} from "@mui/material";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon, IconName } from "../components/uvm/Icon";
import { LobDetailDrawer, contactOwners, riskScoreOf } from "../components/lob/LobDetailDrawer";
import { ACCENT } from "../theme/stitch";
import {
  DashboardSummary,
  LineOfBusiness,
  createLob,
  deleteLob,
  getDashboardSummary,
  listHosts,
  listLobs,
  updateLob,
} from "../api/client";

/**
 * Lines of business — a port of designs/uvm/lob.html onto the real API.
 *
 * A LOB is an ownership boundary, so the card leads with who is accountable and how much
 * is unresolved, and the solution-status meter is the one visual: it answers "is this
 * getting better" faster than three numbers can. The mock's own classes (.kpi, .filters,
 * .lobcard, .meter) come from styles/console.css, so nothing here re-implements the
 * design in sx.
 *
 * The topbar already renders the page title, which is why there is no PageHeader here —
 * same as the other ported console screens.
 */

/** Card mark accents — the design assigns each LOB a hue; cycle through the console accents. */
const LOB_TONES = [ACCENT.pink, ACCENT.amber, ACCENT.blue, ACCENT.purple, ACCENT.green, ACCENT.teal];

/** Two-letter mark, ignoring separators so "Cloud / Infrastructure" reads CI, not "C/". */
function initials(name: string): string {
  const words = name
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
  if (words.length === 0) return "?";
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
  return (words[0][0] + words[1][0]).toUpperCase();
}

/** Count of a LOB's groups that are NOT yet resolved — the "unresolved" figure. Falls back to
 *  the raw finding total when the platform has no solution-status breakdown. */
function unresolvedGroups(summary: DashboardSummary | undefined): number {
  const notResolved = summary?.by_solution_status
    ?.filter((b) => b.key !== "resolved")
    .reduce((a, b) => a + b.count, 0);
  return notResolved ?? summary?.total_raw_findings ?? 0;
}

/** Distinct named owners on a LOB — the platform's only owner-level field, so it stands in
 *  for a real contacts list (there is no dedicated contacts table). Placeholder buckets
 *  like "Unassigned" are filtered out by contactOwners, so "No contact" means it. */
function ownerCount(summary: DashboardSummary | undefined): number {
  return contactOwners(summary).length;
}

const SOLUTION_META: { key: string; label: string; color: string }[] = [
  { key: "solution_available", label: "solution available", color: "#22c55e" },
  { key: "solution_not_available", label: "not available", color: "#e0402a" },
  { key: "resolved", label: "resolved", color: "#3f4650" },
];

/** The design's single meter + legend: fixable / stuck / done, left to right on every card. */
function StatusMeter({ summary }: { summary?: DashboardSummary }) {
  const counts = SOLUTION_META.map((m) => ({
    ...m,
    count: summary?.by_solution_status?.find((b) => b.key === m.key)?.count ?? 0,
  }));
  const total = counts.reduce((s, c) => s + c.count, 0);

  return (
    <>
      <div className="meter">
        {counts.map((c) => (
          <i key={c.key} style={{ width: total ? `${(c.count / total) * 100}%` : 0, background: c.color }} />
        ))}
      </div>
      <div className="legend">
        {counts.map((c) => (
          <span key={c.key}>
            <i className="dot" style={{ background: c.color }} />
            {c.count.toLocaleString()} {c.label}
          </span>
        ))}
      </div>
    </>
  );
}

function Kpi({
  value,
  label,
  sub,
  icon,
  badge,
}: {
  value: string;
  label: string;
  sub?: string;
  icon: IconName;
  badge: string;
}) {
  return (
    <article className="kpi">
      <div className="num">{value}</div>
      <div className="lab">{label}</div>
      {sub && <div className="sub">{sub}</div>}
      <span className={`badge ${badge}`}>
        <Icon name={icon} size={17} strokeWidth={1.7} />
      </span>
    </article>
  );
}

function DeleteLobDialog({ lob, onClose }: { lob: LineOfBusiness | null; onClose: () => void }) {
  const queryClient = useQueryClient();

  const deleteMutation = useMutation({
    mutationFn: () => deleteLob(lob!.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["lobs"] });
      onClose();
    },
  });

  const handleClose = () => {
    deleteMutation.reset();
    onClose();
  };

  return (
    <Dialog open={lob !== null} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Delete "{lob?.name}"?</DialogTitle>
      <DialogContent>
        <DialogContentText sx={{ mb: 2 }}>
          This permanently deletes every scan, finding, inventory import, and vulnerability
          group under this LOB. This cannot be undone.
        </DialogContentText>
        {deleteMutation.isError && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {(deleteMutation.error as Error).message}
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={deleteMutation.isPending}>
          Cancel
        </Button>
        <Button
          color="error"
          variant="contained"
          disabled={deleteMutation.isPending}
          onClick={() => deleteMutation.mutate()}
        >
          Delete
        </Button>
      </DialogActions>
    </Dialog>
  );
}

function AddLobDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");

  const createMutation = useMutation({
    mutationFn: () => createLob({ name, description: description || null }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["lobs"] });
      setName("");
      setDescription("");
      onClose();
    },
  });

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>Add line of business</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={2.5} sx={{ mt: 0.5 }}>
          <TextField
            label="Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            fullWidth
            autoFocus
          />
          <TextField
            label="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            fullWidth
            multiline
            minRows={2}
            helperText="Optional. Shown on the LOB card and used to scope this workspace's scans and inventory."
          />
          {createMutation.isError && (
            <Alert severity="error">{(createMutation.error as Error).message}</Alert>
          )}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={!name.trim() || createMutation.isPending}
          onClick={() => createMutation.mutate()}
        >
          Create
        </Button>
      </DialogActions>
    </Dialog>
  );
}

type ContactFilter = "all" | "with" | "without";

const CONTACT_LABEL: Record<ContactFilter, string> = {
  all: "Contacts",
  with: "Contacts: with",
  without: "Contacts: none",
};

export function LinesOfBusinessPage() {
  const queryClient = useQueryClient();
  const [addOpen, setAddOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<LineOfBusiness | null>(null);
  const [selectedLob, setSelectedLob] = useState<LineOfBusiness | null>(null);
  const [query, setQuery] = useState("");
  const [sortAnchor, setSortAnchor] = useState<HTMLElement | null>(null);
  const [sortDir, setSortDir] = useState<"desc" | "asc">("desc");
  const [contactAnchor, setContactAnchor] = useState<HTMLElement | null>(null);
  const [contactFilter, setContactFilter] = useState<ContactFilter>("all");

  const lobsQuery = useQuery({
    queryKey: ["lobs", "all"],
    queryFn: () => listLobs(true),
  });

  const toggleActiveMutation = useMutation({
    mutationFn: (lob: LineOfBusiness) => updateLob(lob.id, { is_active: !lob.is_active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["lobs"] }),
  });

  const lobs = useMemo<LineOfBusiness[]>(() => lobsQuery.data ?? [], [lobsQuery.data]);

  // Per-LOB portfolio summary drives each card's risk / unresolved figures.
  const lobSummaryResults = useQueries({
    queries: lobs.map((lob) => ({
      queryKey: ["dashboard-summary", lob.name],
      queryFn: () => getDashboardSummary(lob.name),
      enabled: Boolean(lob.name),
    })),
  });

  // Per-LOB host count = "Assets" on the card.
  const lobHostResults = useQueries({
    queries: lobs.map((lob) => ({
      queryKey: ["lob-host-count", lob.name],
      queryFn: () => listHosts({ lob: lob.name }, 1, 0),
      enabled: Boolean(lob.name),
    })),
  });

  const summaryByLob = useMemo(() => {
    const map = new Map<string, DashboardSummary>();
    lobs.forEach((lob, i) => {
      const data = lobSummaryResults[i]?.data as DashboardSummary | undefined;
      if (data) map.set(lob.name, data);
    });
    return map;
  }, [lobs, lobSummaryResults]);

  const hostByLob = useMemo(() => {
    const map = new Map<string, number | null>();
    lobs.forEach((lob, i) => {
      const data = lobHostResults[i]?.data as { total: number } | undefined;
      map.set(lob.name, data ? data.total : null);
    });
    return map;
  }, [lobs, lobHostResults]);

  const filteredLobs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return lobs.filter((l) => {
      if (q && !(l.name + " " + (l.description ?? "")).toLowerCase().includes(q)) return false;
      if (contactFilter === "all") return true;
      const has = ownerCount(summaryByLob.get(l.name)) > 0;
      return contactFilter === "with" ? has : !has;
    });
  }, [lobs, query, contactFilter, summaryByLob]);

  // Sorted by risk score (direction toggles via the Sort button), unresolved count as a
  // tie-break, then name — so the order is always a real reading of risk, never empty.
  const sortedLobs = useMemo(() => {
    const list = [...filteredLobs];
    // (rb - ra) is already highest-first, so "desc" is the identity direction.
    const direction = sortDir === "desc" ? 1 : -1;
    list.sort((a, b) => {
      const ra = riskScoreOf(summaryByLob.get(a.name));
      const rb = riskScoreOf(summaryByLob.get(b.name));
      if ((ra ?? -1) !== (rb ?? -1)) return direction * ((rb ?? -1) - (ra ?? -1));
      const ua = unresolvedGroups(summaryByLob.get(a.name));
      const ub = unresolvedGroups(summaryByLob.get(b.name));
      if (ua !== ub) return ub - ua;
      return a.name.localeCompare(b.name);
    });
    return list;
  }, [filteredLobs, summaryByLob, sortDir]);

  const portfolioUnresolved = lobs.reduce(
    (sum, lob) => sum + unresolvedGroups(summaryByLob.get(lob.name)),
    0
  );

  let highestRisk: { v: number | null; name: string } = { v: null, name: "" };
  lobs.forEach((lob) => {
    const r = riskScoreOf(summaryByLob.get(lob.name));
    if (r != null && (highestRisk.v == null || r > highestRisk.v)) {
      highestRisk = { v: r, name: lob.name };
    }
  });

  /** Portfolio-level summary — gives a *distinct* owner breakdown so the "Contacts on file"
   *  KPI doesn't double-count owners that appear on more than one LOB. The platform has no
   *  dedicated contacts table, so distinct `by_owner` buckets are our best proxy for a
   *  real contact list. */
  const portfolioSummaryQuery = useQuery({
    queryKey: ["dashboard-summary", "portfolio"],
    queryFn: () => getDashboardSummary(),
  });

  const portfolioContacts = contactOwners(
    portfolioSummaryQuery.data as DashboardSummary | undefined
  ).length;
  const lobsWithContacts = lobs.filter((lob) => ownerCount(summaryByLob.get(lob.name)) > 0).length;
  const lobsWithoutContacts = lobs.length - lobsWithContacts;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {/* ---- portfolio totals ---- */}
      <section className="kpis" aria-label="Portfolio summary">
        <Kpi
          value={lobsQuery.isLoading ? "—" : String(lobs.length)}
          label="Lines of business"
          sub={
            lobs.length === 0
              ? undefined
              : `${lobsWithoutContacts} with no contact configured`
          }
          icon="nodes"
          badge="b-blue"
        />
        <Kpi
          value={portfolioUnresolved.toLocaleString()}
          label="Unresolved across all LOBs"
          icon="bell"
          badge="b-red"
        />
        <Kpi
          value={highestRisk.v == null ? "—" : highestRisk.v.toFixed(1)}
          label="Highest LOB risk score"
          sub={highestRisk.name || undefined}
          icon="scale"
          badge="b-pink"
        />
        <Kpi
          value={portfolioContacts.toLocaleString()}
          label="Contacts on file"
          sub={`${lobsWithContacts} LOB${lobsWithContacts === 1 ? "" : "s"} with contacts`}
          icon="user"
          badge="b-emerald"
        />
      </section>

      {/* ---- controls ---- */}
      <div className="filters">
        <label className="search">
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search lines of business"
            aria-label="Search lines of business"
          />
        </label>
        <button className="sel" onClick={(e) => setSortAnchor(e.currentTarget)}>
          Sort: risk score <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
        <Menu
          open={Boolean(sortAnchor)}
          anchorEl={sortAnchor}
          onClose={() => setSortAnchor(null)}
          anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
          transformOrigin={{ vertical: "top", horizontal: "left" }}
        >
          <MenuItem
            selected={sortDir === "desc"}
            onClick={() => {
              setSortDir("desc");
              setSortAnchor(null);
            }}
          >
            Highest risk first
          </MenuItem>
          <MenuItem
            selected={sortDir === "asc"}
            onClick={() => {
              setSortDir("asc");
              setSortAnchor(null);
            }}
          >
            Lowest risk first
          </MenuItem>
        </Menu>

        <button className="sel" onClick={(e) => setContactAnchor(e.currentTarget)}>
          {CONTACT_LABEL[contactFilter]} <Icon name="chevD" size={14} strokeWidth={1.9} />
        </button>
        <Menu
          open={Boolean(contactAnchor)}
          anchorEl={contactAnchor}
          onClose={() => setContactAnchor(null)}
          anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
          transformOrigin={{ vertical: "top", horizontal: "left" }}
        >
          {(["all", "with", "without"] as ContactFilter[]).map((f) => (
            <MenuItem
              key={f}
              selected={contactFilter === f}
              onClick={() => {
                setContactFilter(f);
                setContactAnchor(null);
              }}
            >
              {f === "all" ? "Any" : f === "with" ? "With a contact" : "No contact configured"}
            </MenuItem>
          ))}
        </Menu>

        <button
          className="btn btn-primary"
          style={{ marginLeft: "auto" }}
          onClick={() => setAddOpen(true)}
        >
          <Icon name="plus" size={15} strokeWidth={2} /> Add line of business
        </button>
      </div>

      {/* ---- cards ---- */}
      <section className="lobgrid">
        {lobsQuery.isLoading ? (
          <div className="empty" style={{ gridColumn: "1/-1" }}>
            Loading lines of business…
          </div>
        ) : sortedLobs.length === 0 ? (
          <div className="empty" style={{ gridColumn: "1/-1" }}>
            {lobs.length === 0
              ? "No lines of business yet — use “Add line of business” to create the first one."
              : "No line of business matches that search."}
          </div>
        ) : (
          sortedLobs.map((lob, index) => {
            const summary = summaryByLob.get(lob.name);
            const tone = LOB_TONES[index % LOB_TONES.length];
            const risk = riskScoreOf(summary);
            const contacts = ownerCount(summary);
            const assets = hostByLob.get(lob.name);
            return (
              <button
                key={lob.id}
                className="lobcard"
                aria-label={`Open ${lob.name}`}
                onClick={() => setSelectedLob(lob)}
              >
                <div className="lobtop">
                  <span
                    className="lobmark"
                    style={{
                      background: `${tone}22`,
                      color: tone,
                      boxShadow: `inset 0 0 0 1px ${tone}44`,
                    }}
                  >
                    {initials(lob.name)}
                  </span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <h3>{lob.name}</h3>
                    {/* Clamped so a long description can't push the meter out of line with
                        the other cards in the row. */}
                    <div
                      className="sub"
                      style={{
                        display: "-webkit-box",
                        WebkitLineClamp: 2,
                        WebkitBoxOrient: "vertical",
                        overflow: "hidden",
                      }}
                    >
                      {lob.description || (lob.is_active ? "No description" : "Inactive")}
                    </div>
                  </div>
                  <span className={`tagline ${contacts === 0 ? "t-warn" : "t-off"}`}>
                    {contacts === 0 ? "No contact" : `${contacts} contact${contacts > 1 ? "s" : ""}`}
                  </span>
                </div>

                {/* marginTop:auto keeps the stats + meter pinned to the bottom so every card
                    in a row lines up regardless of how far the description wraps. */}
                <div className="lobstats" style={{ marginTop: "auto" }}>
                  {[
                    { v: risk == null ? "—" : risk.toFixed(1), k: "Risk score" },
                    { v: unresolvedGroups(summary).toLocaleString(), k: "Unresolved" },
                    { v: assets == null ? "—" : assets.toLocaleString(), k: "Assets" },
                  ].map((s) => (
                    <div key={s.k} className="lobstat">
                      <div className="v">{s.v}</div>
                      <div className="k2">{s.k}</div>
                    </div>
                  ))}
                </div>

                <StatusMeter summary={summary} />
              </button>
            );
          })
        )}
      </section>

      <DeleteLobDialog lob={deleteTarget} onClose={() => setDeleteTarget(null)} />
      <AddLobDialog open={addOpen} onClose={() => setAddOpen(false)} />
      <LobDetailDrawer
        lob={selectedLob}
        onClose={() => setSelectedLob(null)}
        onToggleActive={(lob) => toggleActiveMutation.mutate(lob)}
        onDelete={(lob) => {
          setSelectedLob(null);
          setDeleteTarget(lob);
        }}
      />
    </div>
  );
}
