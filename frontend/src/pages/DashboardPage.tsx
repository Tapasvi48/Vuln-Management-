import { useQuery } from "@tanstack/react-query";
import { CisoOverview } from "../components/uvm/CisoOverview";
import { RescoreButton, SyncIntelButton } from "../components/uvm/kit";
import { listLobs } from "../api/client";
import { useState } from "react";

/**
 * Dashboard — the estate for a CISO: what is open, what is late, what was fixed, and where
 * (by LOB, OEM, node type, MSP or any inventory field). Scope to one LOB with the selector.
 */
export function DashboardPage() {
  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const [lob, setLob] = useState("");

  return (
    <div className="stack" style={{ paddingTop: 4, gap: 14 }}>
      <div className="row wrap" style={{ gap: 10 }}>
        <h1 style={{ fontSize: 20, fontWeight: 650, letterSpacing: "-0.015em", margin: 0 }} className="grow">
          {lob || "All lines of business"}
        </h1>
        <select className="sel" style={{ width: 220 }} aria-label="Line of business" value={lob} onChange={(e) => setLob(e.target.value)}>
          <option value="">All lines of business</option>
          {(lobsQuery.data ?? []).map((l) => <option key={l.id} value={l.name}>{l.name}</option>)}
        </select>
        <SyncIntelButton />
        <RescoreButton />
      </div>
      <CisoOverview lob={lob || undefined} />
    </div>
  );
}
