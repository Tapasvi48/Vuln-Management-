import { useState } from "react";
import { Icon } from "./Icon";
import { DEMO_FUNNEL } from "../../data/demo";

/**
 * The scanner-to-plan Sankey, ported path-for-path from designs/uvm/vulnerabilities.html.
 *
 * The gradients use userSpaceOnUse across the full diagram width so every ribbon samples
 * ONE continuous ramp — green at the scanners, blue at unified, pink at prioritized.
 * Object-bounding-box units would give each path its own green-to-pink ramp, which turns
 * the left ribbons pink and the right flow green.
 */
export function Funnel() {
  const [open, setOpen] = useState(true);

  return (
    <section className="panel" aria-label="Findings funnel">
      <div className="funnel-head">
        <b>{DEMO_FUNNEL.raw}</b> raw findings <span className="sep">›</span>
        <b>{DEMO_FUNNEL.deduplicated}</b> deduplicated <span className="sep">›</span>
        <b>{DEMO_FUNNEL.prioritized}</b> prioritized (risk ≥ 0.40) <span className="sep">›</span>
        <b>{DEMO_FUNNEL.plans}</b> remediation plans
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
          <svg
            viewBox="0 0 1240 300"
            role="img"
            aria-label="Sankey: 6.5K findings from five scanners collapse to 5K unified, then 2.4K prioritized"
          >
            <defs>
              <linearGradient id="uvmG1" gradientUnits="userSpaceOnUse" x1="28" y1="0" x2="1010" y2="0">
                <stop offset="0" stopColor="#34d399" stopOpacity=".46" />
                <stop offset=".30" stopColor="#2c7f96" stopOpacity=".34" />
                <stop offset=".45" stopColor="#3f5f9e" stopOpacity=".32" />
                <stop offset=".72" stopColor="#7b3f80" stopOpacity=".30" />
                <stop offset="1" stopColor="#ec4899" stopOpacity=".34" />
              </linearGradient>
              <linearGradient id="uvmG2" gradientUnits="userSpaceOnUse" x1="28" y1="0" x2="1010" y2="0">
                <stop offset="0" stopColor="#34d399" stopOpacity=".34" />
                <stop offset=".30" stopColor="#2c7f96" stopOpacity=".26" />
                <stop offset=".45" stopColor="#3f5f9e" stopOpacity=".24" />
                <stop offset=".72" stopColor="#7b3f80" stopOpacity=".22" />
                <stop offset="1" stopColor="#ec4899" stopOpacity=".26" />
              </linearGradient>
            </defs>

            <path d="M28 8 C 420 8 400 96 552 96 L552 150 C 400 150 420 88 28 88 Z" fill="url(#uvmG1)" />
            <path d="M28 104 C 420 104 400 152 552 152 L552 162 C 400 162 420 116 28 116 Z" fill="url(#uvmG2)" />
            <path d="M28 128 C 420 128 400 164 552 164 L552 186 C 400 186 420 152 28 152 Z" fill="url(#uvmG2)" />
            <path d="M28 168 C 420 168 400 188 552 188 L552 244 C 400 244 420 232 28 232 Z" fill="url(#uvmG1)" />
            <path d="M28 248 C 420 248 400 246 552 246 L552 290 C 400 290 420 292 28 292 Z" fill="url(#uvmG1)" />
            <path
              d="M562 96 C 800 96 780 150 1004 150 L1004 236 C 780 236 800 290 562 290 Z"
              fill="url(#uvmG1)"
              opacity=".9"
            />

            {DEMO_FUNNEL.sources.map((s) => (
              <rect key={s.label} x="20" y={s.y} width="8" height={s.h} rx="3" fill="#34d399" />
            ))}
            <rect x="548" y="96" width="10" height="194" rx="4" fill="#60a5fa" />
            <rect x="1000" y="150" width="10" height="86" rx="4" fill="#ec4899" />

            <text className="fl" x="42" y="52">2.6K CrowdStrike</text>
            <text className="fl" x="42" y="114">200 Qualys</text>
            <text className="fl" x="42" y="144">462 SentinelOne</text>
            <text className="fl" x="42" y="204">1.8K Tenable.io</text>
            <text className="fl" x="42" y="274">1.4K Wiz</text>
            <text className="fl" x="568" y="196">5K Unified</text>
            <text className="fl" x="1020" y="196">2.4K Prioritized</text>
          </svg>
        </div>
      )}
    </section>
  );
}
