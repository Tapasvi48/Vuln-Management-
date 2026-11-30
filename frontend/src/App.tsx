import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { SettingsLayout } from "./components/layout/SettingsLayout";
import { AssetsPage } from "./pages/AssetsPage";
import { QueryResultsPage } from "./pages/QueryResultsPage";
import { ConsoleSettingsPage } from "./pages/ConsoleSettingsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { SopRulesPage } from "./pages/SopRulesPage";
import { DeadlinesPage } from "./pages/DeadlinesPage";
import { TicketsPage } from "./pages/TicketsPage";
import { UsersPage } from "./pages/UsersPage";
import { ExceptionsPage } from "./pages/ExceptionsPage";
import { UnifiedPage } from "./pages/UnifiedPage";
import { TemplateSettingsPage } from "./pages/TemplateSettingsPage";
import { ContactTypesPage } from "./pages/ContactTypesPage";
import { UniqueVulnerabilitiesPage } from "./pages/UniqueVulnerabilitiesPage";
import { LinesOfBusinessPage } from "./pages/LinesOfBusinessPage";
import { LobWorkspacePage } from "./pages/LobWorkspacePage";
import { ExploitabilitySettingsPage } from "./pages/ExploitabilitySettingsPage";
import { NodeCriticalityPage } from "./pages/NodeCriticalityPage";
import { ContactsPage } from "./pages/ContactsPage";
import { EmailTemplatesPage } from "./pages/EmailTemplatesPage";

/**
 * Settings is the presentational console (scoring / AI & feeds). The data-model and
 * rule screens - SOP rules, Unified (dedup), Template fields, Contact types - live as
 * top-level rail pages. Old /settings/legacy/* URLs still resolve and redirect there.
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
        <Route path="/contacts" element={<ContactsPage />} />
        <Route path="/email-templates" element={<EmailTemplatesPage />} />
        <Route path="/sandbox/*" element={<Navigate to="/" replace />} />
        <Route path="/remediation" element={<DeadlinesPage />} />
        <Route path="/tickets" element={<TicketsPage />} />
        <Route path="/users" element={<UsersPage />} />
        <Route path="/exceptions" element={<ExceptionsPage />} />
        <Route path="/sop-rules" element={<SopRulesPage />} />
        <Route path="/unified" element={<UnifiedPage />} />
        <Route path="/template-fields" element={<TemplateSettingsPage />} />
        <Route path="/contact-types" element={<ContactTypesPage />} />
        {/* /findings and /upload were removed from navigation; upload now lives only inside
            the LOB workspace. Old bookmarks redirect to the Lines of Business page. */}
        <Route path="/findings" element={<Navigate to="/lobs" replace />} />
        <Route path="/upload" element={<Navigate to="/lobs" replace />} />

        <Route path="/results" element={<QueryResultsPage />} />

        {/* /settings is the presentational console (scoring / AI & feeds). The API-wired
            screens below are now top-level rail pages; their old /settings/legacy/* URLs
            redirect so bookmarks and internal links keep working. */}
        <Route path="/settings" element={<ConsoleSettingsPage />} />

        <Route path="/settings/legacy" element={<SettingsLayout />}>
          <Route index element={<Navigate to="/settings" replace />} />

          {/* The AI model and AI test-run screens belonged to the old AI-scored method;
              scoring no longer calls a model, so they redirect to Settings. */}
          <Route path="ai" element={<Navigate to="/settings" replace />} />
          <Route path="ai/feeds" element={<ExploitabilitySettingsPage />} />

          <Route path="scoring" element={<Navigate to="/settings" replace />} />
          <Route path="scoring/node-criticality" element={<NodeCriticalityPage />} />

          <Route path="test/*" element={<Navigate to="/settings" replace />} />

          {/* Old URLs, kept working. */}
          <Route path="data" element={<Navigate to="/template-fields" replace />} />
          <Route path="data/grouping" element={<Navigate to="/unified" replace />} />
          <Route path="scoring/sop-rules" element={<Navigate to="/sop-rules" replace />} />
          <Route path="template" element={<Navigate to="/template-fields" replace />} />
          <Route path="grouping" element={<Navigate to="/unified" replace />} />
          <Route path="scoring-weights" element={<Navigate to="/settings/legacy/scoring" replace />} />
          <Route
            path="sop-rules"
            element={<Navigate to="/sop-rules" replace />}
          />
          <Route path="exploitability" element={<Navigate to="/settings/legacy/ai/feeds" replace />} />
          <Route
            path="prioritization-test"
            element={<Navigate to="/settings/legacy/test" replace />}
          />
          <Route
            path="prioritization-test/results"
            element={<Navigate to="/settings/legacy/test/results" replace />}
          />
        </Route>
      </Route>
    </Routes>
  );
}
