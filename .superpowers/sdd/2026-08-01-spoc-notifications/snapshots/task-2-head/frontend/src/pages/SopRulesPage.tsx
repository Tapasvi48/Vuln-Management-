import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  IconButton,
  LinearProgress,
  MenuItem,
  Paper,
  Select,
  Stack,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";
import DeleteIcon from "@mui/icons-material/Delete";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import {
  SopRule,
  createSopRule,
  deleteSopRule,
  listSopRules,
  updateSopRule,
} from "../api/client";

const MATCH_TYPES = ["cve", "plugin_id", "vulnerability_name_contains", "cpe_product"];
const BUCKETS = ["critical", "high", "medium", "low"];

function RuleRow({ rule }: { rule: SopRule }) {
  const queryClient = useQueryClient();

  const updateMutation = useMutation({
    mutationFn: (patch: Partial<SopRule>) => updateSopRule(rule.id, patch),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["sop-rules"] }),
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteSopRule(rule.id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["sop-rules"] }),
  });

  return (
    <TableRow hover>
      <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
        {rule.priority}
      </TableCell>
      <TableCell>{rule.name}</TableCell>
      <TableCell>{rule.match_type}</TableCell>
      <TableCell>{rule.match_value}</TableCell>
      <TableCell>{rule.priority_bucket}</TableCell>
      <TableCell align="center">
        <Switch
          checked={rule.is_active}
          size="small"
          inputProps={{ "aria-label": `Rule ${rule.name} active` }}
          onChange={(e) => updateMutation.mutate({ is_active: e.target.checked })}
        />
      </TableCell>
      <TableCell align="right">
        <IconButton
          size="small"
          aria-label={`Delete rule ${rule.name}`}
          onClick={() => deleteMutation.mutate()}
        >
          <DeleteIcon fontSize="small" />
        </IconButton>
      </TableCell>
    </TableRow>
  );
}

function AddRuleForm() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [matchType, setMatchType] = useState("vulnerability_name_contains");
  const [matchValue, setMatchValue] = useState("");
  const [priorityBucket, setPriorityBucket] = useState("high");
  const [priority, setPriority] = useState(100);
  const [error, setError] = useState<string | null>(null);

  const createMutation = useMutation({
    mutationFn: () =>
      createSopRule({
        name,
        match_type: matchType,
        match_value: matchValue,
        priority_bucket: priorityBucket,
        priority,
        rationale: null,
        is_active: true,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["sop-rules"] });
      setName("");
      setMatchValue("");
      setError(null);
    },
    onError: (e: unknown) => {
      const message =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Failed to create rule";
      setError(message);
    },
  });

  return (
    <Box sx={{ mt: 3 }}>
      <Typography variant="h3" component="h3" sx={{ mb: 1.5 }}>
        Add SOP Rule
      </Typography>
      {error && (
        <Alert severity="error" sx={{ mb: 1.5 }}>
          {error}
        </Alert>
      )}
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField
          size="small"
          label="Name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Select
          size="small"
          value={matchType}
          onChange={(e) => setMatchType(e.target.value)}
          inputProps={{ "aria-label": "Match type" }}
        >
          {MATCH_TYPES.map((t) => (
            <MenuItem key={t} value={t}>
              {t}
            </MenuItem>
          ))}
        </Select>
        <TextField
          size="small"
          label="Match value"
          value={matchValue}
          onChange={(e) => setMatchValue(e.target.value)}
        />
        <Select
          size="small"
          value={priorityBucket}
          onChange={(e) => setPriorityBucket(e.target.value)}
          inputProps={{ "aria-label": "Priority bucket" }}
        >
          {BUCKETS.map((b) => (
            <MenuItem key={b} value={b}>
              {b}
            </MenuItem>
          ))}
        </Select>
        <TextField
          size="small"
          type="number"
          label="Order"
          value={priority}
          sx={{ width: 90 }}
          onChange={(e) => setPriority(Number(e.target.value))}
        />
        <Button
          variant="contained"
          disabled={!name || !matchValue || createMutation.isPending}
          onClick={() => createMutation.mutate()}
        >
          Add Rule
        </Button>
      </Stack>
    </Box>
  );
}

export function SopRulesPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["sop-rules"],
    queryFn: listSopRules,
  });

  return (
    <Stack spacing={3}>
      <PageHeader
        title="SOP Rules"
        description="Rules are evaluated in order (lowest number first). The first active match sets the priority bucket directly and the vulnerability is never sent to AI scoring."
      />
      {isError && (
        <Alert severity="error">Failed to load SOP rules: {(error as Error).message}</Alert>
      )}
      <Paper variant="outlined" sx={{ p: 3 }}>
        {isLoading && <LinearProgress aria-label="Loading SOP rules" sx={{ mb: 2 }} />}
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell align="right" sx={{ width: 80 }}>
                Order
              </TableCell>
              <TableCell>Name</TableCell>
              <TableCell>Match Type</TableCell>
              <TableCell>Match Value</TableCell>
              <TableCell>Bucket</TableCell>
              <TableCell align="center">Active</TableCell>
              <TableCell align="right">Delete</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {!isLoading && (data?.length ?? 0) === 0 && (
              <TableRow>
                <TableCell colSpan={7} sx={{ py: 5, textAlign: "center" }}>
                  <Typography variant="body2" color="text.secondary">
                    No SOP rules yet — add one below and it applies on the next
                    prioritization run.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {!isLoading && data?.map((rule) => <RuleRow key={rule.id} rule={rule} />)}
          </TableBody>
        </Table>
        <AddRuleForm />
      </Paper>
    </Stack>
  );
}
