import { useMemo, useState } from "react";
import {
  Box,
  Chip,
  FormControl,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { getDashboardBreakdown, listTemplateFields } from "../../api/client";
import { SOLUTION_STATUS_COLOR } from "../../theme/chartPalette";
import { badgeInk } from "../../theme/stitch";

// Fields that are workflow state rather than something to group vulnerabilities by.
const NON_GROUPABLE = new Set(["status", "solution_status", "lob"]);

const STATUS_DIMENSIONS = [
  { value: "solution_status", label: "Solution status" },
  { value: "priority_bucket", label: "Priority" },
  { value: "max_severity", label: "Severity" },
];

const statusColor = (dimension: string, key: string): string =>
  dimension === "solution_status" ? SOLUTION_STATUS_COLOR[key] ?? "#5c6470" : "#5c6470";

export function LobBreakdown({ lobName }: { lobName: string }) {
  const [groupBy, setGroupBy] = useState("owner");
  const [statusDimension, setStatusDimension] = useState("solution_status");

  const templateFieldsQuery = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });

  const groupByOptions = useMemo(() => {
    const builtins = [
      { value: "owner", label: "Owner (Person)" },
      { value: "oem_vendor", label: "OEM" },
      { value: "node_type", label: "Node Type" },
    ];
    const custom = (templateFieldsQuery.data ?? [])
      .filter((f) => !f.is_system && !NON_GROUPABLE.has(f.field_key))
      .map((f) => ({ value: f.field_key, label: f.label }));
    return [...builtins, ...custom];
  }, [templateFieldsQuery.data]);

  const breakdownQuery = useQuery({
    queryKey: ["breakdown", lobName, groupBy, statusDimension],
    queryFn: () =>
      getDashboardBreakdown({
        group_by: groupBy,
        lob: lobName,
        status_dimension: statusDimension,
      }),
  });

  const rows = breakdownQuery.data?.rows ?? [];

  return (
    <Box>
      <Stack direction={{ xs: "column", sm: "row" }} spacing={2} sx={{ mb: 3 }}>
        <FormControl size="small" sx={{ minWidth: 220 }}>
          <InputLabel>Group by</InputLabel>
          <Select
            label="Group by"
            value={groupBy}
            onChange={(e) => setGroupBy(e.target.value)}
          >
            {groupByOptions.map((opt) => (
              <MenuItem key={opt.value} value={opt.value}>
                {opt.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 220 }}>
          <InputLabel>Status shown</InputLabel>
          <Select
            label="Status shown"
            value={statusDimension}
            onChange={(e) => setStatusDimension(e.target.value)}
          >
            {STATUS_DIMENSIONS.map((opt) => (
              <MenuItem key={opt.value} value={opt.value}>
                {opt.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
      </Stack>

      {rows.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No vulnerabilities to break down yet for this LOB.
        </Typography>
      ) : (
        <Paper variant="outlined">
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{breakdownQuery.data?.group_by ?? groupBy}</TableCell>
                <TableCell align="right">Total</TableCell>
                <TableCell>Breakdown</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((row) => (
                <TableRow key={row.key}>
                  <TableCell>{row.key}</TableCell>
                  <TableCell align="right">{row.total}</TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                      {row.statuses.map((s) => (
                        <Chip
                          key={s.key}
                          label={`${s.key.replace(/_/g, " ")}: ${s.count}`}
                          size="small"
                          sx={{
                            bgcolor: statusColor(statusDimension, s.key),
                            color: badgeInk(statusColor(statusDimension, s.key)),
                          }}
                        />
                      ))}
                    </Stack>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}
    </Box>
  );
}
