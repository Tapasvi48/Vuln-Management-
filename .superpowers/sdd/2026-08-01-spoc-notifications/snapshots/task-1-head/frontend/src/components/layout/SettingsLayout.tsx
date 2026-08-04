import { Box, List, ListItemButton, ListItemText, Paper, Stack, Tab, Tabs } from "@mui/material";
import { Link as RouterLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { SETTINGS_NAV, settingsSection, settingsTabValue } from "./navConfig";

/**
 * Left rail for /settings/*: four sections, flat, no group headings. Each section's own
 * screens are sub-tabs above the content, so the rail never grows past four rows however
 * many settings screens exist.
 */
export function SettingsLayout() {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const section = settingsSection(pathname);
  const tab = settingsTabValue(pathname);

  return (
    <Stack direction={{ xs: "column", md: "row" }} spacing={3} alignItems="flex-start">
      <Paper
        variant="outlined"
        component="nav"
        aria-label="Settings"
        sx={{
          width: { xs: "100%", md: 192 },
          flexShrink: 0,
          // 48px top bar + the 24px page gutter above it.
          position: { md: "sticky" },
          top: { md: 72 },
          py: 0.5,
        }}
      >
        <List dense disablePadding>
          {SETTINGS_NAV.map((item) => (
            <ListItemButton
              key={item.path}
              component={RouterLink}
              to={item.path}
              selected={section?.path === item.path}
              aria-current={section?.path === item.path ? "page" : undefined}
              sx={{
                mx: 0.5,
                minHeight: 30,
                borderRadius: "4px",
                // Selected is a tonal block plus weight, not a colour - the rail has no
                // business competing with the settings it points at.
                "&.Mui-selected, &.Mui-selected:hover": { bgcolor: "action.selected" },
              }}
            >
              <ListItemText
                primary={item.label}
                primaryTypographyProps={{
                  variant: "body2",
                  fontWeight: section?.path === item.path ? 600 : 400,
                }}
              />
            </ListItemButton>
          ))}
        </List>
      </Paper>

      <Box sx={{ flexGrow: 1, minWidth: 0, width: "100%" }}>
        {section && section.tabs.length > 1 && (
          <Tabs
            value={tab ?? section.tabs[0].path}
            onChange={(_event, value) => navigate(value)}
            aria-label={`${section.label} sections`}
            sx={{ mb: 3, borderBottom: 1, borderColor: "divider" }}
          >
            {section.tabs.map((item) => (
              <Tab key={item.path} value={item.path} label={item.label} />
            ))}
          </Tabs>
        )}
        <Outlet />
      </Box>
    </Stack>
  );
}
