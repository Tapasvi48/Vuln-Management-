import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Chip,
  FormControl,
  InputLabel,
  Link,
  MenuItem,
  Select,
  Stack,
  TextField,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import { SaveRow, SettingsPanel } from "../components/settings/SettingsPanel";
import {
  AiTestResult,
  getAiSettings,
  listAiModels,
  testAiConnection,
  updateAiSettings,
} from "../api/client";

// This page is deliberately only about the model provider. Grouping moved to
// /settings/grouping; prioritization tiers and node-type criticality moved to
// /settings/scoring-weights, where the rest of the scoring inputs live.

// ---------------------------------------------------------------------------
// Panel: Ollama connection
// ---------------------------------------------------------------------------

const PROVIDERS = [{ value: "ollama", label: "Ollama (on-prem)" }];

function OllamaConnectionPanel() {
  const queryClient = useQueryClient();
  const [provider, setProvider] = useState("ollama");
  const [baseUrl, setBaseUrl] = useState("");
  const [testResult, setTestResult] = useState<AiTestResult | null>(null);

  const settingsQuery = useQuery({ queryKey: ["ai-settings"], queryFn: getAiSettings });

  useEffect(() => {
    if (settingsQuery.data) {
      setProvider(settingsQuery.data.ai_provider || "ollama");
      setBaseUrl(settingsQuery.data.ollama_base_url);
    }
  }, [settingsQuery.data]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      await updateAiSettings({ ai_provider: provider, ollama_base_url: baseUrl });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["ai-settings"] });
      queryClient.invalidateQueries({ queryKey: ["ai-models"] });
    },
  });

  const testMutation = useMutation({
    mutationFn: testAiConnection,
    onSuccess: (result) => {
      setTestResult(result);
      queryClient.invalidateQueries({ queryKey: ["ai-models"] });
    },
  });

  // Auto-check connectivity on load so Ollama being down is visible without a manual click.
  useEffect(() => {
    testMutation.mutate();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const lastError = settingsQuery.data?.last_error;

  return (
    <SettingsPanel
      title="Ollama Connection"
      description="Where prioritization sends its scoring requests. Point this at your on-prem Ollama instance, save, then test the connection."
      actions={
        <SaveRow
          mutation={saveMutation}
          successMessage="Connection settings saved."
          extra={
            <Button
              variant="outlined"
              disabled={testMutation.isPending}
              onClick={() => testMutation.mutate()}
            >
              {testMutation.isPending ? "Testing…" : "Test connection"}
            </Button>
          }
        />
      }
    >
      <Stack spacing={3}>
        <FormControl fullWidth>
          <InputLabel id="ai-provider-label">Provider</InputLabel>
          <Select
            labelId="ai-provider-label"
            label="Provider"
            value={provider}
            onChange={(e) => setProvider(e.target.value)}
          >
            {PROVIDERS.map((p) => (
              <MenuItem key={p.value} value={p.value}>
                {p.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>

        <TextField
          label="Ollama base URL"
          value={baseUrl}
          onChange={(e) => setBaseUrl(e.target.value)}
          fullWidth
          error={baseUrl.trim() !== "" && !/^https?:\/\//i.test(baseUrl.trim())}
          helperText={
            baseUrl.trim() !== "" && !/^https?:\/\//i.test(baseUrl.trim())
              ? "Must start with http:// or https://"
              : "e.g. http://host.docker.internal:11434 or a server IP"
          }
        />

        {testResult && (
          <Alert severity={testResult.ok ? "success" : "error"}>
            {testResult.detail}
            {testResult.ok && ` (${testResult.model_count} model(s) available)`}
          </Alert>
        )}
        {testMutation.isError && (
          <Alert severity="error">{(testMutation.error as Error).message}</Alert>
        )}

        {lastError && (
          <Alert severity="warning">
            Last Ollama scoring failure (
            {new Date(settingsQuery.data!.last_error_at!).toLocaleString()}): {lastError}
            <br />
            Groups scored while this was happening fell back to the deterministic /
            public-exploit tiers instead of AI reasoning — fix the connection and re-run
            prioritization if needed.
          </Alert>
        )}
      </Stack>
    </SettingsPanel>
  );
}

// ---------------------------------------------------------------------------
// Panel: model selection
// ---------------------------------------------------------------------------

function ModelSelectionPanel() {
  const queryClient = useQueryClient();
  const [model, setModel] = useState("");

  const settingsQuery = useQuery({ queryKey: ["ai-settings"], queryFn: getAiSettings });
  const modelsQuery = useQuery({ queryKey: ["ai-models"], queryFn: listAiModels, retry: false });

  useEffect(() => {
    if (settingsQuery.data) setModel(settingsQuery.data.ai_model);
  }, [settingsQuery.data]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      await updateAiSettings({ ai_model: model });
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["ai-settings"] }),
  });

  const models = modelsQuery.data ?? [];
  // Keep the configured model selectable even when the server list can't be fetched -
  // otherwise a momentarily-unreachable Ollama makes the page look like nothing is set.
  const modelOptions = model && !models.includes(model) ? [model, ...models] : models;
  const modelMissing = Boolean(model) && models.length > 0 && !models.includes(model);

  return (
    <SettingsPanel
      title="Model Selection"
      description="Which installed Ollama model scores vulnerabilities. The list is read live from the connected server; save the connection first if it is empty."
      actions={
        <SaveRow
          mutation={saveMutation}
          successMessage="Model saved."
          disabled={!model}
          extra={
            <Button
              variant="outlined"
              disabled={modelsQuery.isFetching}
              onClick={() => modelsQuery.refetch()}
            >
              {modelsQuery.isFetching ? "Refreshing…" : "Refresh list"}
            </Button>
          }
        />
      }
    >
      <Stack spacing={2}>
        <FormControl fullWidth>
          <InputLabel id="ai-model-label">Model</InputLabel>
          <Select
            labelId="ai-model-label"
            label="Model"
            value={model}
            onChange={(e) => setModel(e.target.value)}
          >
            {modelOptions.length === 0 && (
              <MenuItem value="" disabled>
                No models found — check the connection
              </MenuItem>
            )}
            {modelOptions.map((m) => (
              <MenuItem key={m} value={m}>
                {m}
              </MenuItem>
            ))}
          </Select>
        </FormControl>

        {modelsQuery.isError && (
          <Alert severity="warning">
            Could not list models from the configured server. Save the base URL in the Ollama
            Connection panel, then use “Test connection”.
          </Alert>
        )}
        {modelMissing && (
          <Alert severity="warning">
            “{model}” is saved but is not installed on the connected server — scoring will
            fail until you pull it or pick another model.
          </Alert>
        )}
      </Stack>
    </SettingsPanel>
  );
}

// ---------------------------------------------------------------------------

export function AiSettingsPage() {
  return (
    <Stack spacing={3} sx={{ maxWidth: 820 }}>
      <PageHeader
        title="AI Settings"
        meta={<Chip size="small" label="on-prem" />}
        description={
          <>
            The model provider and nothing else — each panel saves on its own. Which tiers
            run and how their signals are weighted live on{" "}
            <Link component={RouterLink} to="/settings/scoring-weights">
              Scoring Weights
            </Link>
            ; exploit-feed credentials live on{" "}
            <Link component={RouterLink} to="/settings/exploitability">
              Exploitability
            </Link>
            .
          </>
        }
      />

      <OllamaConnectionPanel />
      <ModelSelectionPanel />
    </Stack>
  );
}
