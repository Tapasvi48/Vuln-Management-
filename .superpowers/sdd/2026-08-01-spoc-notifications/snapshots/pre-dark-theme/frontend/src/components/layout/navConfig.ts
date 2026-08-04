/**
 * Single source of truth for navigation.
 *
 * Two levels, deliberately: the top bar carries only the operational pages someone uses
 * daily, and everything administrative lives behind one "Settings" entry.
 *
 * Settings is four sections, not eight pages. Each section owns a couple of closely related
 * screens as sub-tabs, so the rail stays scannable and nobody has to remember whether
 * "Grouping" lives near "Template Fields" (it does - both are the data model).
 */

export type NavItem = {
  label: string;
  path: string;
  /** Longer help text, shown on the settings landing page. */
  description?: string;
};

/** Operational pages. These are the only entries in the top bar. */
export const PRIMARY_NAV: NavItem[] = [
  { label: "Dashboard", path: "/" },
  { label: "Lines of Business", path: "/lobs" },
  { label: "Unique Vulnerabilities", path: "/vulnerabilities" },
];

export const SETTINGS_ROOT = "/settings";

export type SettingsSection = NavItem & { tabs: NavItem[] };

export const SETTINGS_NAV: SettingsSection[] = [
  {
    label: "AI & Feeds",
    path: "/settings/ai",
    description: "Where scoring requests go, and which exploit intel they can draw on.",
    tabs: [
      { label: "Model", path: "/settings/ai" },
      { label: "Exploit feeds", path: "/settings/ai/feeds" },
    ],
  },
  {
    label: "Data Model",
    path: "/settings/data",
    description: "The fields an inventory import can map, and what makes a group distinct.",
    tabs: [
      { label: "Template fields", path: "/settings/data" },
      { label: "Grouping", path: "/settings/data/grouping" },
    ],
  },
  {
    label: "Scoring",
    path: "/settings/scoring",
    description: "Signal weights and thresholds, plus the SOP rules that override them.",
    tabs: [
      { label: "Weights", path: "/settings/scoring" },
      { label: "SOP rules", path: "/settings/scoring/sop-rules" },
    ],
  },
  {
    label: "Testing",
    path: "/settings/test",
    description: "Run a batch through the real pipeline and read the ranking it produced.",
    tabs: [
      { label: "Run a batch", path: "/settings/test" },
      { label: "Results", path: "/settings/test/results" },
    ],
  },
];

/** Every settings screen, flattened - used for "is this path a settings path" checks. */
export const SETTINGS_NAV_ITEMS: NavItem[] = SETTINGS_NAV.flatMap((section) => section.tabs);

/**
 * Which top-level nav entry a pathname belongs to, or `false` when none does.
 *
 * `false` (not `undefined`) is what MUI Tabs wants for "nothing selected" - returning a
 * value that is not one of the Tab values is what triggers the console warning, so every
 * nested route has to resolve to its parent here: /lobs/:id -> /lobs,
 * /settings/anything -> /settings.
 */
export function primaryNavValue(pathname: string): string | false {
  if (pathname === "/") return "/";
  if (pathname === SETTINGS_ROOT || pathname.startsWith(`${SETTINGS_ROOT}/`)) {
    return SETTINGS_ROOT;
  }
  const match = PRIMARY_NAV.find(
    (item) =>
      item.path !== "/" &&
      (pathname === item.path || pathname.startsWith(`${item.path}/`))
  );
  return match ? match.path : false;
}

/** The settings section a pathname sits in, so the rail highlights one entry per page. */
export function settingsSection(pathname: string): SettingsSection | undefined {
  return SETTINGS_NAV.find(
    (section) => pathname === section.path || pathname.startsWith(`${section.path}/`)
  );
}

/** The deepest sub-tab matching the pathname, so /settings/test/results selects "Results". */
export function settingsTabValue(pathname: string): string | undefined {
  const section = settingsSection(pathname);
  if (!section) return undefined;
  const matches = section.tabs.filter(
    (tab) => pathname === tab.path || pathname.startsWith(`${tab.path}/`)
  );
  if (matches.length === 0) return section.tabs[0]?.path;
  return matches.reduce((best, tab) => (tab.path.length > best.path.length ? tab : best)).path;
}
