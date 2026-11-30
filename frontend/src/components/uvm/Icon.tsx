import type { CSSProperties } from "react";

/**
 * The console icon set, ported from designs/uvm/shell.js.
 *
 * Authored paths rather than an icon library so the app matches the mocks exactly: one
 * stroke weight, one corner treatment, one optical size. MUI's icons are used in the
 * shell, but inside a console page every glyph comes from here so nothing drifts.
 */

export const PATHS = {
  home: '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.8V20h14V9.8"/>',
  grid: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/>',
  compass: '<circle cx="12" cy="12" r="8.5"/><path d="M15.2 8.8l-2 4.4-4.4 2 2-4.4z"/>',
  bell: '<path d="M18 8.5a6 6 0 1 0-12 0c0 5-2 6.5-2 6.5h16s-2-1.5-2-6.5"/><path d="M10.3 18.5a2 2 0 0 0 3.4 0"/>',
  sliders:
    '<path d="M6 3v6M6 15v6M12 3v10M12 19v2M18 3v3M18 12v9"/><circle cx="6" cy="12" r="2.1"/><circle cx="12" cy="16" r="2.1"/><circle cx="18" cy="9" r="2.1"/>',
  alertc: '<circle cx="12" cy="12" r="8.5"/><path d="M12 8v4.6M12 16h.01"/>',
  bolt: '<path d="M13.5 2.5 5 13.5h5l-1.5 8 8.5-11h-5z"/>',
  nodes:
    '<circle cx="6.5" cy="6.5" r="2.6"/><circle cx="6.5" cy="17.5" r="2.6"/><circle cx="17.5" cy="12" r="2.6"/><path d="M9 7.6c3.4.6 4.6 2 5.9 3.6M9 16.4c3.4-.6 4.6-2 5.9-3.6"/>',
  case: '<rect x="3.2" y="7" width="17.6" height="13" rx="2"/><path d="M9 7V5.4A1.4 1.4 0 0 1 10.4 4h3.2A1.4 1.4 0 0 1 15 5.4V7"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  spark: '<path d="M12 3l1.7 5.1L19 9.8l-4.2 3.2.6 5.3-4.4-2.6-4.4 2.6.6-5.3L3 9.8l5.3-1.7z"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="M15.4 15.4 20 20"/>',
  chevD: '<path d="M6 9.5l6 6 6-6"/>',
  chevR: '<path d="M9.5 6l6 6-6 6"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  sortv: '<path d="M8 10 12 6l4 4M8 14l4 4 4-4"/>',
  table: '<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M3.5 9.5h17M9 9.5V19.5"/>',
  kebab:
    '<circle cx="12" cy="5.5" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="12" cy="18.5" r="1.4"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M15 6.5V5.5A1.5 1.5 0 0 0 13.5 4H5.5A1.5 1.5 0 0 0 4 5.5v8A1.5 1.5 0 0 0 5.5 15h1"/>',
  pencil: '<path d="M4 20h4l10.5-10.5a2.1 2.1 0 0 0-3-3L5 17z"/>',
  plus: '<path d="M12 5.5v13M5.5 12h13"/>',
  check: '<path d="M4.5 12.5l5 5 10-11"/>',
  chip: '<rect x="7" y="7" width="10" height="10" rx="1.6"/><path d="M10 3.5v3.5M14 3.5v3.5M10 17v3.5M14 17v3.5M3.5 10H7M3.5 14H7M17 10h3.5M17 14h3.5"/>',
  server:
    '<rect x="3" y="5" width="18" height="6" rx="1.6"/><rect x="3" y="13" width="18" height="6" rx="1.6"/><path d="M6.5 8h.01M6.5 16h.01"/><path d="M10 8h5M10 16h5"/>',
  net: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.4 2.6 14.1 0 17M12 3.5c-2.6 2.4-2.6 14.1 0 17"/>',
  key: '<circle cx="8" cy="12" r="3.6"/><path d="M11.6 12H21M18 12v3M15 12v2.4"/>',
  clipboard:
    '<rect x="4.5" y="3.5" width="15" height="17" rx="2"/><path d="M9 3.5h6v3H9z"/><path d="M8.6 12.4l2.3 2.3 4.5-4.5"/>',
  user: '<circle cx="12" cy="8" r="3.4"/><path d="M5.5 20c0-3.3 2.9-5.6 6.5-5.6s6.5 2.3 6.5 5.6"/>',
  folder:
    '<path d="M3.2 7.4A1.9 1.9 0 0 1 5.1 5.5h4l2 2.4h7.8a1.9 1.9 0 0 1 1.9 1.9v7.3a1.9 1.9 0 0 1-1.9 1.9H5.1a1.9 1.9 0 0 1-1.9-1.9z"/>',
  mail: '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3.6 6.6 12 13l8.4-6.4"/>',
  building:
    '<rect x="4" y="3.5" width="16" height="17" rx="2"/><path d="M8 7.5h2M14 7.5h2M8 11.5h2M14 11.5h2M10 20.5v-4h4v4"/>',
  shield: '<path d="M12 3.2l7.2 2.6v5.4c0 4.4-3 7.6-7.2 9.6-4.2-2-7.2-5.2-7.2-9.6V5.8z"/>',
  scale: '<path d="M9 3.5 7.5 20.5M16.5 3.5 15 20.5M3.5 9h17M3 15h17"/>',
  binoc:
    '<circle cx="6.5" cy="15" r="3.6"/><circle cx="17.5" cy="15" r="3.6"/><path d="M6.5 11.4V6.2A1.7 1.7 0 0 1 8.2 4.5h1M17.5 11.4V6.2a1.7 1.7 0 0 0-1.7-1.7h-1M10.1 15h3.8"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  filter: '<path d="M4 5h16l-6.5 7.5V19l-3 1.5v-8L4 5z"/>',
  ext: '<path d="M14 4h6v6M20 4l-8.5 8.5"/><path d="M18 14v5.5A1.5 1.5 0 0 1 16.5 21h-11A1.5 1.5 0 0 1 4 19.5v-11A1.5 1.5 0 0 1 5.5 7H11"/>',
  upload:
    '<path d="M12 16V4.5M7.5 9 12 4.5 16.5 9"/><path d="M4.5 15v3.5A1.5 1.5 0 0 0 6 20h12a1.5 1.5 0 0 0 1.5-1.5V15"/>',
  trash:
    '<path d="M4.5 7h15M9.5 7V4.8A1.3 1.3 0 0 1 10.8 3.5h2.4A1.3 1.3 0 0 1 14.5 4.8V7"/><path d="M6.5 7l.9 12.2A1.5 1.5 0 0 0 8.9 20.5h6.2a1.5 1.5 0 0 0 1.5-1.3L17.5 7"/>',
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({
  name,
  size = 18,
  strokeWidth = 1.6,
  style,
}: {
  name: IconName;
  size?: number;
  strokeWidth?: number;
  /** For the odd caller that needs to rotate a glyph (chevron used as an arrow). */
  style?: CSSProperties;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={style}
      dangerouslySetInnerHTML={{ __html: PATHS[name] }}
    />
  );
}

/**
 * Scanner marks. Each vendor keeps its own hue so a source is identifiable at 15px
 * without a label, which is what makes the deduplication story legible in a dense table.
 */
const VENDORS: Record<string, { c: string; d: string }> = {
  CrowdStrike: {
    c: "#e34a3a",
    d: "M3 15.5c2.6 2.6 6.3 3.4 9.8 3.4-1.6-1-2.6-2-3.4-3.2 1.9 1 4.2 1.5 6.6 1.5-2-1.1-3.4-2.4-4.4-4 1.9.9 4 1.3 6.2 1.3C13.6 12.4 9.7 9 7 4.6c-.5 3.4-2 6.6-4 10.9",
  },
  SentinelOne: { c: "#8b5cf6", d: "M6 3.5v11c0 3 2.7 6 6 6s6-3 6-6v-11M9.4 3.5v10.8M14.6 3.5v10.8" },
  "Tenable.io": {
    c: "#7dd3fc",
    d: "M12 3.6a8.4 8.4 0 1 0 0 16.8 8.4 8.4 0 0 0 0-16.8m0 3.6a4.8 4.8 0 1 1 0 9.6 4.8 4.8 0 0 1 0-9.6",
  },
  Wiz: { c: "#60a5fa", d: "M3 7.5h4.4l2.2 6 2.2-6h4.4M12.6 16.5H21" },
  Qualys: {
    c: "#ef4444",
    d: "M12 3.6c-3 0-5.4 2.4-5.4 5.4 0 4 5.4 11.4 5.4 11.4s5.4-7.4 5.4-11.4c0-3-2.4-5.4-5.4-5.4m0 3a2.4 2.4 0 1 1 0 4.8 2.4 2.4 0 0 1 0-4.8",
  },
  AWS: { c: "#f59e0b", d: "M4 14.4c2.6 1.5 5.3 2.2 8 2.2s5.4-.7 8-2.2M6.5 10.5l1.6-4.8 1.6 4.8M8.1 9h3.2M14 5.7v4.8h2.6" },
};

/** A neutral mark for a scanner with no brand glyph — better than borrowing another
 *  vendor's, which is what an unqualified fallback to Wiz used to do. */
const GENERIC_VENDOR = {
  c: "#94a3b8",
  d: "M12 3.5 20 7.5v5c0 4-3.2 6.9-8 8.5-4.8-1.6-8-4.5-8-8.5v-5z",
};

/** Matches on the vendor prefix so product variants land on the right brand:
 *  "Tenable Nessus" and "Tenable.sc" both resolve to the Tenable mark. */
function vendorFor(name: string) {
  if (VENDORS[name]) return VENDORS[name];
  const key = Object.keys(VENDORS).find((k) => {
    const brand = k.split(".")[0].toLowerCase();
    return name.toLowerCase().startsWith(brand);
  });
  return key ? VENDORS[key] : GENERIC_VENDOR;
}

export function SourceMark({ name, size = 16 }: { name: string; size?: number }) {
  const v = vendorFor(name);
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={v.c}
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={v.d} />
    </svg>
  );
}

/** CVSS pill class by value, matching the mock's thresholds. */
export function cvssClass(v: number): string {
  return v >= 9 ? "c-crit" : v >= 7 ? "c-high" : v >= 4 ? "c-med" : "c-low";
}

export function SeverityPill({ value }: { value: string }) {
  if (value === "Critical") {
    return (
      <span className="pill s-crit">
        <Icon name="alertc" size={11} strokeWidth={2.3} />
        Critical
      </span>
    );
  }
  const cls =
    { High: "s-high", Medium: "s-med", Low: "s-low", Info: "s-info" }[value] ?? "s-info";
  return <span className={`pill ${cls}`}>{value}</span>;
}

export function CvssPill({ value }: { value: number }) {
  return <span className={`pill cvss ${cvssClass(value)}`}>{value.toFixed(1)}</span>;
}
