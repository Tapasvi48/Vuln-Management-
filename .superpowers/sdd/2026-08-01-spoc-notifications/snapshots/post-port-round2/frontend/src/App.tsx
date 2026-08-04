import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { SettingsLayout } from "./components/layout/SettingsLayout";
import { AssetsPage } from "./pages/AssetsPage";
import { QueryResultsPage } from "./pages/QueryResultsPage";
import { ConsoleSettingsPage } from "./pages/ConsoleSettingsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingsPage } from "./pages/FindingsPage";
import { SopRulesPage } from "./pages/SopRulesPage";
import { TemplateSettingsPage } from "./pages/TemplateSettingsPage";
import { UploadScanPage } from "./pages/UploadScanPage";
import { UniqueVulnerabilitiesPage } from "./pages/UniqueVulnerabilitiesPage";
import { LinesOfBusinessPage } from "./pages/LinesOfBusinessPage";
import { LobWorkspacePage } from "./pages/LobWorkspacePage";
import { AiSettingsPage } from "./pages/AiSettingsPage";
import { GroupingSettingsPage } from "./pages/GroupingSettingsPage";
import { ExploitabilitySettingsPage } from "./pages/ExploitabilitySettingsPage";
import { PrioritizationTestPage } from "./pages/PrioritizationTestPage";
import { ScoringWeightsPage } from "./pages/ScoringWeightsPage";
import { RankedResultsPage } from "./pages/RankedResultsPage";

/**
 * Settings is four sections (AI & Feeds / Data Model / Scoring / Testing), each with its
 * own sub-tabs, instead of eight sibling pages. Every URL the old layout had still resolves:
 * the paths below redirect to wherever that screen now lives, so bookmarks and the links
 * inside the settings pages keep working.
 */
export function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/lobs" element={<LinesOfBusinessPage />} />
        <Route path="/lobs/:lobId" element={<LobWorkspacePage />} />
        <Route path="/vulnerabilities" element={<UniqueVulnerabilitiesPage />} />
        <Route path="/assets" element={<AssetsPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/upload" element={<UploadScanPage />} />

        <Route path="/results" element={<QueryResultsPage />} />

        {/* /settings is now the single console settings screen ported from
            designs/uvm/settings.html. The API-wired screens below stay routed under
            /settings/* so their real mutations remain reachable while the console panes
            are still presentational. */}
        <Route path="/settings" element={<ConsoleSettingsPage />} />

        <Route path="/settings/legacy" element={<SettingsLayout />}>
          <Route index element={<Navigate to="/settings/legacy/ai" replace />} />

          <Route path="ai" element={<AiSettingsPage />} />
          <Route path="ai/feeds" element={<ExploitabilitySettingsPage />} />

          <Route path="data" element={<TemplateSettingsPage />} />
          <Route path="data/grouping" element={<GroupingSettingsPage />} />

          <Route path="scoring" element={<ScoringWeightsPage />} />
          <Route path="scoring/sop-rules" element={<SopRulesPage />} />

          <Route path="test" element={<PrioritizationTestPage />} />
          <Route path="test/results" element={<RankedResultsPage />} />

          {/* Old URLs, kept working. */}
          <Route path="template" element={<Navigate to="/settings/data" replace />} />
          <Route path="grouping" element={<Navigate to="/settings/data/grouping" replace />} />
          <Route path="scoring-weights" element={<Navigate to="/settings/scoring" replace />} />
          <Route
            path="sop-rules"
            element={<Navigate to="/settings/scoring/sop-rules" replace />}
          />
          <Route path="exploitability" element={<Navigate to="/settings/ai/feeds" replace />} />
          <Route
            path="prioritization-test"
            element={<Navigate to="/settings/test" replace />}
          />
          <Route
            path="prioritization-test/results"
            element={<Navigate to="/settings/test/results" replace />}
          />
        </Route>
      </Route>
    </Routes>
  );
}
