import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { ThemeProvider, CssBaseline } from "@mui/material";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { App } from "./App";
import { theme } from "./theme/theme";
// Component styles copied verbatim from the approved mocks in designs/uvm/.
// Imported after the theme so its class rules win over MUI's base styles.
import "./styles/console.css";

const queryClient = new QueryClient();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      {/* theme.ts defines both colour schemes and selects one from prefers-color-scheme;
          enableColorScheme makes native controls and scrollbars follow it too. */}
      <ThemeProvider theme={theme}>
        <CssBaseline enableColorScheme />
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </ThemeProvider>
    </QueryClientProvider>
  </StrictMode>
);
