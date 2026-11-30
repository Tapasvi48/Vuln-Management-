import { ScoringProgress } from "./ScoringProgress";
import { useState } from "react";
import {
  Box,
  Divider,
  InputAdornment,
  Menu,
  MenuItem,
  OutlinedInput,
  Tooltip,
  Typography,
} from "@mui/material";
import SearchIcon from "@mui/icons-material/Search";
import { useAuth } from "../../auth/AuthGate";
import ConfirmationNumberOutlinedIcon from "@mui/icons-material/ConfirmationNumberOutlined";
import HomeOutlinedIcon from "@mui/icons-material/HomeOutlined";
import AccountTreeOutlinedIcon from "@mui/icons-material/AccountTreeOutlined";
import ErrorOutlineIcon from "@mui/icons-material/ErrorOutline";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import EventAvailableOutlinedIcon from "@mui/icons-material/EventAvailableOutlined";
import GppMaybeOutlinedIcon from "@mui/icons-material/GppMaybeOutlined";
import SettingsOutlinedIcon from "@mui/icons-material/SettingsOutlined";
import ContactMailOutlinedIcon from "@mui/icons-material/ContactMailOutlined";
import MailOutlineIcon from "@mui/icons-material/MailOutline";
import RuleOutlinedIcon from "@mui/icons-material/RuleOutlined";
import MergeTypeOutlinedIcon from "@mui/icons-material/MergeTypeOutlined";
import TableChartOutlinedIcon from "@mui/icons-material/TableChartOutlined";
import LabelOutlinedIcon from "@mui/icons-material/LabelOutlined";
import { Link as RouterLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { COLOR, RADIUS, SPACE } from "../../theme/stitch";
import { SETTINGS_ROOT } from "./navConfig";
import { NotificationCenter } from "./NotificationCenter";
import { RouteErrorBoundary } from "./RouteErrorBoundary";

const RAIL_W = 56;

/**
 * The console shell: a 56px icon rail down the left, a 56px top bar, and the routed page
 * filling the rest.
 *
 * The rail replaced a horizontal text nav. On a screen whose job is a wide data table,
 * horizontal chrome costs the rows a whole band of vertical space, and the icon rail buys
 * it back while still holding more destinations than the text bar could fit.
 *
 * Every entry carries a tooltip and an aria-label, because an icon-only nav that does not
 * say what it is is a puzzle, not an interface.
 */

type RailItem = { label: string; path: string; Icon: typeof HomeOutlinedIcon };

const RAIL: RailItem[] = [
  { label: "Dashboard", path: "/", Icon: HomeOutlinedIcon },
  { label: "Lines of business", path: "/lobs", Icon: AccountTreeOutlinedIcon },
  { label: "Unique vulnerabilities", path: "/vulnerabilities", Icon: ErrorOutlineIcon },
  { label: "Tickets", path: "/tickets", Icon: ConfirmationNumberOutlinedIcon },
  { label: "Remediation deadlines", path: "/remediation", Icon: EventAvailableOutlinedIcon },
  { label: "Exceptions (SOD)", path: "/exceptions", Icon: GppMaybeOutlinedIcon },
  { label: "Assets", path: "/assets", Icon: DnsOutlinedIcon },
  { label: "Contacts", path: "/contacts", Icon: ContactMailOutlinedIcon },
  { label: "Email templates", path: "/email-templates", Icon: MailOutlineIcon },
  { label: "SOP rules", path: "/sop-rules", Icon: RuleOutlinedIcon },
  { label: "Unified", path: "/unified", Icon: MergeTypeOutlinedIcon },
  { label: "Template fields", path: "/template-fields", Icon: TableChartOutlinedIcon },
  { label: "Contact types", path: "/contact-types", Icon: LabelOutlinedIcon },
];

/** Longest matching path wins, so /lobs/:id highlights "Lines of business" and "/" only
 *  highlights on an exact match rather than on every route. */
function isActive(pathname: string, path: string): boolean {
  if (path === "/") return pathname === "/";
  return pathname === path || pathname.startsWith(`${path}/`);
}

function RailLink({ item, active }: { item: RailItem; active: boolean }) {
  const { Icon } = item;
  return (
    <Tooltip title={item.label} placement="right">
      <Box
        component={RouterLink}
        to={item.path}
        aria-label={item.label}
        aria-current={active ? "page" : undefined}
        sx={{
          width: 38,
          height: 38,
          borderRadius: `${RADIUS.base}px`,
          display: "grid",
          placeItems: "center",
          color: active ? "text.primary" : COLOR.onSurfaceVariant,
          bgcolor: active ? COLOR.surfaceContainer : "transparent",
          boxShadow: active ? `inset 0 0 0 1px ${COLOR.surfaceContainerHighest}` : "none",
          transition: "color 150ms ease, background-color 150ms ease",
          "&:hover": { color: "text.primary", bgcolor: COLOR.surfaceContainerLow },
        }}
      >
        <Icon sx={{ fontSize: 19 }} />
      </Box>
    </Tooltip>
  );
}

export function AppShell() {
  const { user, signOut } = useAuth();
  const initials = user ? user.name.split(/\s+/).map((w) => w[0]).slice(0, 2).join("").toUpperCase() : "?";
  const location = useLocation();
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [menuAnchor, setMenuAnchor] = useState<null | { el: HTMLElement; kind: string }>(null);

  const settingsActive = isActive(location.pathname, SETTINGS_ROOT);
  const current = RAIL.find((item) => isActive(location.pathname, item.path));
  const EXTRA_TITLES: Record<string, string> = { "/users": "Users and access", "/tickets": "Tickets" };
  const title = settingsActive ? "Settings" : (current?.label ?? EXTRA_TITLES[location.pathname] ?? "");

  const submitSearch = (event: React.FormEvent) => {
    event.preventDefault();
    const term = search.trim();
    if (term) navigate(`/vulnerabilities?search=${encodeURIComponent(term)}`);
  };

  return (
    <Box sx={{ display: "flex", minHeight: "100vh" }}>
      {/* ---------- icon rail ---------- */}
      <Box
        component="nav"
        aria-label="Primary"
        sx={{
          width: RAIL_W,
          flex: "none",
          bgcolor: COLOR.surfaceDim,
          borderRight: `1px solid ${COLOR.outlineVariant}`,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          gap: 0.5,
          py: 1.75,
          position: "sticky",
          top: 0,
          height: "100vh",
          zIndex: (t) => t.zIndex.appBar + 1,
        }}
      >
        <Box component={RouterLink} to="/" aria-label="Home" sx={{ mb: 1.75, display: "flex" }}>
          <svg width="26" height="26" viewBox="0 0 26 26" fill="none" aria-hidden="true">
            <circle cx="13" cy="13" r="11.25" stroke={COLOR.primary} strokeWidth="1.5" />
            <path
              d="M5.5 15.5c3.6 0 5.2-2.4 7.5-2.4s3.9 2.4 7.5 2.4"
              stroke={COLOR.primary}
              strokeWidth="1.5"
              strokeLinecap="round"
            />
            <circle cx="13" cy="9" r="1.9" fill={COLOR.primary} />
          </svg>
        </Box>

        {RAIL.map((item) => (
          <RailLink key={item.path} item={item} active={isActive(location.pathname, item.path)} />
        ))}

        <Box sx={{ flex: 1 }} />

        <RailLink
          item={{ label: "Settings", path: SETTINGS_ROOT, Icon: SettingsOutlinedIcon }}
          active={settingsActive}
        />
        {/* Owns its own drawer and badge — see NotificationCenter. It replaced a bell that
            opened a menu hardcoded to "No notifications". */}
        <NotificationCenter />
        <Tooltip title={user ? `${user.name} · ${user.role_label}` : "Account"} placement="right">
          <Box
            component="button"
            onClick={(e: React.MouseEvent<HTMLElement>) =>
              setMenuAnchor({ el: e.currentTarget, kind: "account" })
            }
            aria-label="Account"
            sx={{
              mt: 0.75,
              width: 30,
              height: 30,
              borderRadius: "50%",
              border: 0,
              cursor: "pointer",
              display: "grid",
              placeItems: "center",
              fontSize: 11,
              fontWeight: 600,
              color: COLOR.onSurfaceVariant,
              bgcolor: COLOR.surfaceContainerHigh,
              boxShadow: `inset 0 0 0 1px ${COLOR.outline}`,
            }}
          >
            {initials}
          </Box>
        </Tooltip>
      </Box>

      {/* ---------- main column ---------- */}
      <Box sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
        <Box
          component="header"
          sx={{
            position: "sticky",
            top: 0,
            zIndex: (t) => t.zIndex.appBar,
            height: 56,
            flexShrink: 0,
            display: "flex",
            alignItems: "center",
            gap: 1.5,
            px: `${SPACE.edge}px`,
            bgcolor: "rgba(10,11,13,0.86)",
            backdropFilter: "blur(10px)",
            borderBottom: `1px solid ${COLOR.outlineVariant}`,
          }}
        >
          <Typography sx={{ fontSize: 15, fontWeight: 600, letterSpacing: "-0.01em" }}>
            {title}
          </Typography>

          <Box sx={{ flex: 1, display: "flex", justifyContent: "center", minWidth: 0, px: 2 }}>
            <ScoringProgress />
          </Box>

          <Box component="form" onSubmit={submitSearch} sx={{ display: { xs: "none", sm: "block" } }}>
            <OutlinedInput
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search vulnerabilities…"
              inputProps={{ "aria-label": "Search vulnerabilities" }}
              startAdornment={
                <InputAdornment position="start">
                  <SearchIcon sx={{ fontSize: 16, color: "text.secondary" }} />
                </InputAdornment>
              }
              sx={{ width: 250, height: 38, bgcolor: COLOR.surfaceContainerLowest }}
            />
          </Box>

          <Menu
            open={menuAnchor !== null}
            anchorEl={menuAnchor?.el ?? null}
            onClose={() => setMenuAnchor(null)}
            anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
            transformOrigin={{ vertical: "top", horizontal: "right" }}
          >
            {menuAnchor?.kind === "account" && [
              <MenuItem key="who" disabled>
                {user ? `${user.name} · ${user.role_label}` : "Sign-in not set up"}
              </MenuItem>,
              <Divider key="d" />,
              ...(user?.role === "admin" ? [
                <MenuItem key="users" onClick={() => { setMenuAnchor(null); navigate("/users"); }}>Users and access</MenuItem>,
              ] : []),
              <MenuItem
                key="settings"
                onClick={() => {
                  setMenuAnchor(null);
                  navigate(SETTINGS_ROOT);
                }}
              >
                Settings
              </MenuItem>,
              ...(user ? [<MenuItem key="out" onClick={() => { setMenuAnchor(null); signOut(); }}>Sign out</MenuItem>] : []),
            ]}
          </Menu>
        </Box>

        <Box
          component="main"
          sx={{
            flex: 1,
            minHeight: 0,
            width: "100%",
            px: `${SPACE.edge}px`,
            py: `${SPACE.lg}px`,
          }}
        >
          {/* Page-scoped so a crash inside one screen cannot take the rail and top bar
              with it, which is exactly what happened once already. */}
          <RouteErrorBoundary key={location.pathname}>
            <Outlet />
          </RouteErrorBoundary>
        </Box>
      </Box>
    </Box>
  );
}
