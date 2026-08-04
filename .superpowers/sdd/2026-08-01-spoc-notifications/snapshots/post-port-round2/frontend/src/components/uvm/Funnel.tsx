import { useState } from "react";
import { ResponsiveContainer, Sankey, Tooltip } from "recharts";
import { Icon } from "./Icon";
import { DEMO_FUNNEL } from "../../data/demo";

/**
 * The raw-findings → deduplicated → prioritized flow, from designs/uvm/vulnerabilities.html.
 *
 * Drawn by recharts' Sankey rather than the mock's hand-authored paths. The mock's ribbons
 * were eyeballed; this lays them out from the real numbers, so the narrowing you see IS
 * the deduplication rate rather than a drawing of it. It also gets hover for free, which
 * matters on the thin lanes — Qualys is 200 findings and its band is a few pixels tall.
 *
 * Colour still comes from the mock: green at the scanners, blue at unified, pink at
 * prioritized, with the links tinted from their source node.
 */

const NODE_COLORS = ["#34d399", "#34d399", "#34d399", "#34d399", "#34d399", "#60a5fa", "#ec4899"];

/**
 * Node labels are stated, not derived from the node's own flow total.
 *
 * A Sankey conserves flow: the Unified node's inflow is the sum of its links, 6,462 — the
 * RAW finding count. But the deduplicated count is 5K, and the gap between those two
 * numbers is the deduplication itself, which a flow diagram has no way to draw. Deriving
 * the label would print "6.5K Unified", which is wrong and contradicts the breadcrumb
 * directly above it.
 */
const NODE_LABELS = [
  "2.6K CrowdStrike",
  "200 Qualys",
  "462 SentinelOne",
  "1.8K Tenable.io",
  "1.4K Wiz",
  "5K Unified",
  "2.4K Prioritized",
];

/** Sums to 6,462 ≈ the 6.5K raw findings; unified emits only 2.4K onward, and that gap is
 *  the dedup-plus-prioritisation drop the panel exists to show. */
const DATA = {
  nodes: [
    { name: "CrowdStrike" },
    { name: "Qualys" },
    { name: "SentinelOne" },
    { name: "Tenable.io" },
    { name: "Wiz" },
    { name: "Unified" },
    { name: "Prioritized" },
  ],
  links: [
    { source: 0, target: 5, value: 2600 },
    { source: 1, target: 5, value: 200 },
    { source: 2, target: 5, value: 462 },
    { source: 3, target: 5, value: 1800 },
    { source: 4, target: 5, value: 1400 },
    { source: 5, target: 6, value: 2400 },
  ],
};

type NodeProps = {
  x: number;
  y: number;
  width: number;
  height: number;
  index: number;
  payload: { name: string; value: number };
  containerWidth: number;
};

function SankeyNode({ x, y, width, height, index, payload, containerWidth }: NodeProps) {
  const isLast = x + width + 6 > containerWidth;
  const color = NODE_COLORS[index] ?? "#34d399";
  const labelX = isLast ? x - 8 : x + width + 8;
  return (
    <g>
      <rect x={x} y={y} width={width} height={height} rx={3} fill={color} />
      <text
        x={labelX}
        y={y + height / 2}
        textAnchor={isLast ? "end" : "start"}
        dominantBaseline="middle"
        fill="#dfe2e6"
        fontSize={11.5}
        fontWeight={500}
      >
        {NODE_LABELS[index] ?? payload.name}
      </text>
    </g>
  );
}

type LinkProps = {
  sourceX: number;
  targetX: number;
  sourceY: number;
  targetY: number;
  sourceControlX: number;
  targetControlX: number;
  linkWidth: number;
  payload: { source: { name: string }; target: { name: string } };
  index: number;
};

/**
 * Hook-free on purpose. Recharts invokes node/link renderers as plain functions rather
 * than mounting them as components, so a useState in here is an illegal hook call and
 * crashes the chart — which, with no boundary above it, blanked the whole app. Hover is
 * done in CSS (.uvm-sankey-link) instead.
 */
function SankeyLink(props: LinkProps) {
  const { sourceX, targetX, sourceY, targetY, sourceControlX, targetControlX, linkWidth, index } =
    props;
  return (
    <path
      className="uvm-sankey-link"
      d={`M${sourceX},${sourceY}C${sourceControlX},${sourceY} ${targetControlX},${targetY} ${targetX},${targetY}`}
      stroke={`url(#uvmLink${index})`}
      strokeWidth={linkWidth}
      fill="none"
    />
  );
}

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
        <div className="funnel-body" style={{ height: 300 }}>
          <ResponsiveContainer width="100%" height="100%">
            <Sankey
              data={DATA}
              nodeWidth={10}
              nodePadding={22}
              margin={{ top: 14, right: 130, bottom: 14, left: 20 }}
              // eslint-disable-next-line @typescript-eslint/no-explicit-any
              node={SankeyNode as any}
              // eslint-disable-next-line @typescript-eslint/no-explicit-any
              link={SankeyLink as any}
            >
              <defs>
                {DATA.links.map((l, i) => {
                  const from = NODE_COLORS[l.source] ?? "#34d399";
                  const to = NODE_COLORS[l.target] ?? "#60a5fa";
                  return (
                    <linearGradient id={`uvmLink${i}`} key={i} x1="0" x2="1" y1="0" y2="0">
                      <stop offset="0" stopColor={from} />
                      <stop offset="1" stopColor={to} />
                    </linearGradient>
                  );
                })}
              </defs>
              <Tooltip
                contentStyle={{
                  background: "#181a1e",
                  border: "1px solid #2e3238",
                  borderRadius: 10,
                  fontSize: 12.5,
                }}
                labelStyle={{ color: "#f2f3f5" }}
                itemStyle={{ color: "#a4a9b0" }}
                formatter={(v: number) => [`${v.toLocaleString()} findings`, ""]}
              />
            </Sankey>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
