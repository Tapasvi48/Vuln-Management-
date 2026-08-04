import { ReactNode } from "react";
import { Icon } from "../uvm/Icon";
import { ConsoleDrawer } from "../uvm/ConsoleDrawer";
import { badgeInk } from "../../theme/stitch";

/** One upload event: a scan or inventory file as it was actually uploaded. The workspace
 *  table collapses a filename to its latest upload, so this is where the rest of the trail
 *  (every re-upload, each with its own timestamp and status) is readable. */
export interface UploadEvent {
  id: string;
  filename: string;
  uploadedAt: string;
  status: string;
  statusColor: string;
  detail: string;
  error?: string | null;
}

/** A drawer that lists a LOB's full upload history, newest first. Shared by the Scan and
 *  Inventory tabs so both trails behave identically. Optional per-row actions let the
 *  history be the single place where an import can be mapped or deleted. */
export function UploadHistoryDrawer({
  open,
  onClose,
  title,
  events,
  empty,
  icon = <Icon name="upload" size={17} strokeWidth={1.7} />,
  onDelete,
  onMapColumns,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  events: UploadEvent[];
  empty: string;
  icon?: ReactNode;
  onDelete?: (id: string, filename: string) => void;
  onMapColumns?: (id: string) => void;
}) {
  const sorted = [...events].sort(
    (a, b) => new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime()
  );

  return (
    <ConsoleDrawer
      open={open}
      onClose={onClose}
      icon={icon}
      title={title}
      tabs={["History"]}
      activeTab="History"
      chips={
        <span className="tagline t-off">
          {sorted.length} upload{sorted.length === 1 ? "" : "s"}
        </span>
      }
    >
      {sorted.length === 0 ? (
        <div className="empty">{empty}</div>
      ) : (
        sorted.map((e) => (
          <div className="arow" key={e.id} style={{ alignItems: "flex-start" }}>
            <span className="ic">
              <Icon name="clipboard" size={14} strokeWidth={1.7} />
            </span>
            <span className="nm" style={{ whiteSpace: "normal" }}>
              <span className="mono" style={{ fontSize: 13 }}>
                {e.filename}
              </span>
              <br />
              <span style={{ color: "var(--fg-3)", fontSize: 12 }}>
                {new Date(e.uploadedAt).toLocaleString()} · {e.detail}
                {e.error ? (
                  <>
                    {" "}
                    · <span style={{ color: "var(--red)" }}>{e.error}</span>
                  </>
                ) : null}
              </span>
            </span>
            <span
              className="chip"
              style={{ background: e.statusColor, color: badgeInk(e.statusColor) }}
            >
              {e.status.replace(/_/g, " ")}
            </span>
            {onMapColumns && e.status === "awaiting_mapping" && (
              <button
                className="link"
                style={{ fontSize: 12, whiteSpace: "nowrap" }}
                onClick={() => onMapColumns(e.id)}
              >
                Map columns
              </button>
            )}
            {onDelete && (
              <button
                className="iconbtn"
                aria-label={`Delete ${e.filename}`}
                onClick={() => onDelete(e.id, e.filename)}
              >
                <Icon name="trash" size={14} strokeWidth={1.8} />
              </button>
            )}
          </div>
        ))
      )}
    </ConsoleDrawer>
  );
}
