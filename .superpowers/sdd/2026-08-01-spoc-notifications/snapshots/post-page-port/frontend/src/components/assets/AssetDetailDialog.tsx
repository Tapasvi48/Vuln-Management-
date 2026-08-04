import { Chip, Dialog, DialogContent, DialogTitle, Stack, Typography } from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { getHost } from "../../api/client";
import { PriorityBadge, SeverityBadge } from "../ui/Badges";

export function AssetDetailDialog({
  hostId,
  onClose,
}: {
  hostId: string | null;
  onClose: () => void;
}) {
  const { data: host, isLoading } = useQuery({
    queryKey: ["asset", hostId],
    queryFn: () => getHost(hostId as string),
    enabled: hostId !== null,
  });

  return (
    <Dialog open={hostId !== null} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{host?.host_fqdn ?? host?.host_ip ?? host?.netbios_name ?? "Asset"}</DialogTitle>
      <DialogContent>
        {isLoading && <Typography variant="body2">Loading...</Typography>}
        {host && (
          <Stack spacing={2} sx={{ mt: 1 }}>
            <Stack direction="row" spacing={1} flexWrap="wrap">
              {host.node_type && <Chip label={host.node_type} size="small" />}
              {host.lob && <Chip label={host.lob} size="small" variant="outlined" />}
              {host.owner && <Chip label={host.owner} size="small" variant="outlined" />}
            </Stack>

            <Typography variant="body2" color="text.secondary">
              {host.vulnerability_groups.length} vulnerabilit
              {host.vulnerability_groups.length === 1 ? "y" : "ies"} affecting this host
            </Typography>

            <Stack spacing={1}>
              {host.vulnerability_groups.map((g) => (
                <Stack
                  key={g.id}
                  direction="row"
                  spacing={1}
                  alignItems="center"
                  sx={{ p: 1, border: "1px solid", borderColor: "divider", borderRadius: 1 }}
                >
                  <SeverityBadge value={g.max_severity} />
                  {g.priority_bucket && <PriorityBadge value={g.priority_bucket} />}
                  <Typography variant="body2" sx={{ flexGrow: 1 }}>
                    {g.vulnerability_name}
                  </Typography>
                </Stack>
              ))}
            </Stack>
          </Stack>
        )}
      </DialogContent>
    </Dialog>
  );
}
