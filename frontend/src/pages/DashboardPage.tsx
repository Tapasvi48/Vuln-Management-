import { useQuery } from "@tanstack/react-query";
import { CisoOverview } from "../components/uvm/CisoOverview";
import { RescoreButton } from "../components/uvm/kit";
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
    <div className="stack" style={{ paddingTop: 8, gap: 16 }}>
      <div className="row wrap">
        <div className="grow">
          <div className="sect-title" style={{ fontSize: 18 }}>Vulnerability posture</div>
          <div className="sub" style={{ marginTop: 4 }}>{lob ? `Line of business: ${lob}` : "All lines of business"}</div>
        </div>
        <select className="input" style={{ width: 240 }} aria-label="Line of business" value={lob} onChange={(e) => setLob(e.target.value)}>
          <option value="">All lines of business</option>
          {(lobsQuery.data ?? []).map((l) => <option key={l.id} value={l.name}>{l.name}</option>)}
        </select>
        <RescoreButton />
      </div>
      <CisoOverview lob={lob || undefined} />
    </div>
  );
}
