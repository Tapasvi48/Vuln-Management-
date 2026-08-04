import { useState } from "react";
import {
  Box,
  Divider,
  IconButton,
  InputAdornment,
  Menu,
  MenuItem,
  OutlinedInput,
  Stack,
  Tooltip,
  Typography,
} from "@mui/material";
import SearchIcon from "@mui/icons-material/Search";
import NotificationsNoneIcon from "@mui/icons-material/NotificationsNone";
import HelpOutlineIcon from "@mui/icons-material/HelpOutline";
import AccountCircleIcon from "@mui/icons-material/AccountCircle";
import { Link as RouterLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { COLOR, SPACE } from "../../theme/stitch";
import { PRIMARY_NAV, SETTINGS_ROOT, primaryNavValue } from "./navConfig";

const NAV = [...PRIMARY_NAV, { label: "Settings", path: SETTINGS_ROOT }];

/**
 * The 48px top bar from every reference screen: wordmark, full-height nav whose active
 * entry is marked by a 2px rule under it, then search and the three utility icons.
 *
 * Assets / Raw Findings / Upload Scan are deliberately absent - assets and raw findings are
 * reached through a LOB's workspace tabs, and scans are uploaded there too. Their routes
 * still exist in App.tsx for deep links. See navConfig.ts.
 */
export function AppShell() {
  const location = useLocation();
  const navigate = useNavigate();
  const current = primaryNavValue(location.pathname);
  const [search, setSearch] = useState("");
  const [menuAnchor, setMenuAnchor] = useState<null | { el: HTMLElement; kind: string }>(null);

  const submitSearch = (event: React.FormEvent) => {
    event.preventDefault();
    const term = search.trim();
    if (term) navigate(`/vulnerabilities?search=${encodeURIComponent(term)}`);
  };

  return (
    <Box sx={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <Box
        component="header"
        sx={{
          position: "sticky",
          top: 0,
          zIndex: (t) => t.zIndex.appBar,
          height: 48,
          flexShrink: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          px: `${SPACE.edge}px`,
          bgcolor: "background.paper",
          borderBottom: `1px solid ${COLOR.outlineVariant}`,
        }}
      >
        <Stack direction="row" alignItems="stretch" sx={{ height: "100%", minWidth: 0 }}>
          <Stack justifyContent="center" sx={{ mr: 4 }}>
            <Typography
              component={RouterLink}
              to="/"
              variant="h2"
              sx={{
                fontWeight: 700,
                letterSpacing: "-0.02em",
                color: "text.primary",
                textDecoration: "none",
                whiteSpace: "nowrap",
              }}
            >
              TELECOMSEC
            </Typography>
          </Stack>
          <Stack
            component="nav"
            aria-label="Primary"
            direction="row"
            sx={{ height: "100%", display: { xs: "none", md: "flex" } }}
          >
            {NAV.map((item) => {
              const active = current === item.path;
              return (
                <Box
                  key={item.path}
                  component={RouterLink}
                  to={item.path}
                  aria-current={active ? "page" : undefined}
                  sx={{
                    display: "flex",
                    alignItems: "center",
                    px: 2,
                    height: "100%",
                    fontSize: 14,
                    lineHeight: "20px",
                    textDecoration: "none",
                    whiteSpace: "nowrap",
                    color: active ? "text.primary" : "text.secondary",
                    fontWeight: active ? 700 : 400,
                    // The active rule is drawn on a transparent border on every item, so
                    // switching tabs never shifts the row by a pixel.
                    borderBottom: "2px solid",
                    borderColor: active ? COLOR.primary : "transparent",
                    transition: "color 150ms ease, background-color 150ms ease",
                    "&:hover": {
                      color: "text.primary",
                      bgcolor: active ? "transparent" : COLOR.surfaceContainerLow,
                    },
                  }}
                >
                  {item.label}
                </Box>
              );
            })}
          </Stack>
        </Stack>

        <Stack direction="row" alignItems="center" spacing={1}>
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
              sx={{ width: 256, height: 28, bgcolor: COLOR.surfaceContainerLow }}
            />
          </Box>
          <Tooltip title="Notifications">
            <IconButton
              aria-label="Notifications"
              onClick={(e) => setMenuAnchor({ el: e.currentTarget, kind: "alerts" })}
            >
              <NotificationsNoneIcon sx={{ fontSize: 20 }} />
            </IconButton>
          </Tooltip>
          <Tooltip title="Help">
            <IconButton
              aria-label="Help"
              onClick={(e) => setMenuAnchor({ el: e.currentTarget, kind: "help" })}
            >
              <HelpOutlineIcon sx={{ fontSize: 20 }} />
            </IconButton>
          </Tooltip>
          <Tooltip title="Account">
            <IconButton
              aria-label="Account"
              onClick={(e) => setMenuAnchor({ el: e.currentTarget, kind: "account" })}
            >
              <AccountCircleIcon sx={{ fontSize: 22 }} />
            </IconButton>
          </Tooltip>
          <Menu
            open={menuAnchor !== null}
            anchorEl={menuAnchor?.el ?? null}
            onClose={() => setMenuAnchor(null)}
            anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
            transformOrigin={{ vertical: "top", horizontal: "right" }}
          >
            {menuAnchor?.kind === "alerts" && (
              // An empty state, not a fake badge: nothing in the platform raises alerts yet.
              <MenuItem disabled>No notifications</MenuItem>
            )}
            {menuAnchor?.kind === "help" && [
              <MenuItem key="upload" onClick={() => { setMenuAnchor(null); navigate("/upload"); }}>
                Upload a scan
              </MenuItem>,
              <MenuItem key="lobs" onClick={() => { setMenuAnchor(null); navigate("/lobs"); }}>
                Lines of business
              </MenuItem>,
              <Divider key="d" />,
              <MenuItem key="settings" onClick={() => { setMenuAnchor(null); navigate(SETTINGS_ROOT); }}>
                Platform settings
              </MenuItem>,
            ]}
            {menuAnchor?.kind === "account" && [
              <MenuItem key="who" disabled>
                Signed in locally
              </MenuItem>,
              <MenuItem key="settings" onClick={() => { setMenuAnchor(null); navigate(SETTINGS_ROOT); }}>
                Settings
              </MenuItem>,
            ]}
          </Menu>
        </Stack>
      </Box>

      <Box
        component="main"
        sx={{
          flex: 1,
          minHeight: 0,
          width: "100%",
          maxWidth: 1440,
          mx: "auto",
          px: `${SPACE.edge}px`,
          py: `${SPACE.xl}px`,
        }}
      >
        <Outlet />
      </Box>
    </Box>
  );
}
