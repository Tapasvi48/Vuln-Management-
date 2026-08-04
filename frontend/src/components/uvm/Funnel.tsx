import { useState } from "react";
import { Icon } from "./Icon";
import { DEMO_FUNNEL } from "../../data/demo";

/**
 * TEMPORARY PLACEHOLDER — the pipeline funnel from designs/uvm/vulnerabilities.html with
 * the mock's own fixtures, kept until the real diagram is built.
 *
 * Both the header counts and the Sankey geometry are hard-coded to DEMO_FUNNEL. They are
 * deliberately NOT wired to /api/dashboard/summary: a real header above a fixed drawing
 * would read as one coherent chart while the two halves disagreed, which is worse than a
 * panel that is uniformly a mock. The "sample" tag in the header is what keeps this
 * distinguishable from the real KPIs above it — drop that line when the wiring lands.
 */

const G1_ID = "ufG1";
const G2_ID = "ufG2";

export function Funnel() {
  const [open, setOpen] = useState(true);

  return (
    <section className="panel" aria-label="Findings funnel">
      <div className="funnel-head">
        <b>{DEMO_FUNNEL.raw}</b> raw findings <span className="sep">›</span>
        <b>{DEMO_FUNNEL.deduplicated}</b> deduplicated <span className="sep">›</span>
        <b>{DEMO_FUNNEL.prioritized}</b> prioritized (risk ≥ 0.40) <span className="sep">›</span>
        <b>{DEMO_FUNNEL.plans}</b> remediation plans
        <span className="tagline t-off" title="Placeholder figures — not this platform's data">
          sample
        </span>
        <button
          className="chev"
          aria-label={open ? "Collapse funnel" : "Expand funnel"}
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          style={{ transform: open ? undefined : "rotate(-90deg)" }}
        >
          <Icon name="chevD" size={17} strokeWidth={1.8} />
        </button>
      </div>

      {open && (
        <div className="funnel-body">
          <svg viewBox="0 0 1240 300" role="img" aria-label="Sample Sankey: 6.5K findings from five scanners collapse to 5K unified, then 2.4K prioritized">
            <defs>
              <linearGradient id={G1_ID} gradientUnits="userSpaceOnUse" x1="28" y1="0" x2="1010" y2="0">
                <stop offset="0" stopColor="#34d399" stopOpacity=".46" />
                <stop offset=".30" stopColor="#2c7f96" stopOpacity=".34" />
                <stop offset=".45" stopColor="#3f5f9e" stopOpacity=".32" />
                <stop offset=".72" stopColor="#7b3f80" stopOpacity=".30" />
                <stop offset="1" stopColor="#ec4899" stopOpacity=".34" />
              </linearGradient>
              <linearGradient id={G2_ID} gradientUnits="userSpaceOnUse" x1="28" y1="0" x2="1010" y2="0">
                <stop offset="0" stopColor="#34d399" stopOpacity=".34" />
                <stop offset=".30" stopColor="#2c7f96" stopOpacity=".26" />
                <stop offset=".45" stopColor="#3f5f9e" stopOpacity=".24" />
                <stop offset=".72" stopColor="#7b3f80" stopOpacity=".22" />
                <stop offset="1" stopColor="#ec4899" stopOpacity=".26" />
              </linearGradient>
            </defs>
            <path d="M28 8 C 420 8 400 96 552 96 L552 150 C 400 150 420 88 28 88 Z" fill={`url(#${G1_ID})`} />
            <path d="M28 104 C 420 104 400 152 552 152 L552 162 C 400 162 420 116 28 116 Z" fill={`url(#${G2_ID})`} />
            <path d="M28 128 C 420 128 400 164 552 164 L552 186 C 400 186 420 152 28 152 Z" fill={`url(#${G2_ID})`} />
            <path d="M28 168 C 420 168 400 188 552 188 L552 244 C 400 244 420 232 28 232 Z" fill={`url(#${G1_ID})`} />
            <path d="M28 248 C 420 248 400 246 552 246 L552 290 C 400 290 420 292 28 292 Z" fill={`url(#${G1_ID})`} />
            <path d="M562 96 C 800 96 780 150 1004 150 L1004 236 C 780 236 800 290 562 290 Z" fill={`url(#${G1_ID})`} opacity=".9" />
            <rect x="20" y="8"   width="8" height="80" rx="3" fill="#34d399" />
            <rect x="20" y="104" width="8" height="12" rx="3" fill="#34d399" />
            <rect x="20" y="128" width="8" height="24" rx="3" fill="#34d399" />
            <rect x="20" y="168" width="8" height="64" rx="3" fill="#34d399" />
            <rect x="20" y="248" width="8" height="44" rx="3" fill="#34d399" />
            <rect x="548" y="96" width="10" height="194" rx="4" fill="#60a5fa" />
            <rect x="1000" y="150" width="10" height="86" rx="4" fill="#ec4899" />
            <text x="42" y="52" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>2.6K CrowdStrike</text>
            <text x="42" y="114" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>200 Qualys</text>
            <text x="42" y="144" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>462 SentinelOne</text>
            <text x="42" y="204" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>1.8K Tenable.io</text>
            <text x="42" y="274" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>1.4K Wiz</text>
            <text x="568" y="196" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>5K Unified</text>
            <text x="1020" y="196" fill="#dfe2e6" style={{ font: "500 12px/1 -apple-system,'Segoe UI',system-ui,sans-serif" }}>2.4K Prioritized</text>
          </svg>
        </div>
      )}
    </section>
  );
}
