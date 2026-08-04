import { useState } from "react";
import { Checkbox, Divider, IconButton, ListSubheader, Menu, MenuItem, Tooltip } from "@mui/material";
import { Icon } from "./Icon";

export interface PickerColumn {
  key: string;
  header: string;
  group: string;
  always?: boolean;
}

/**
 * The `.sel` "Columns" control: which columns are shown, and in what order.
 *
 * Two lists rather than one. Order is only meaningful for the columns actually on screen,
 * so the shown set is presented as a reorderable list at the top, and everything else stays
 * grouped by provenance (From scan / From inventory / Platform / Derived) underneath —
 * which is how a reader looks for a column they cannot currently see.
 */
export function ColumnPicker({
  columns,
  orderedKeys,
  visibility,
  onToggle,
  onMove,
  onReset,
  isCustomized,
  groupOrder,
}: {
  columns: PickerColumn[];
  orderedKeys: string[];
  visibility: Record<string, boolean>;
  onToggle: (key: string) => void;
  onMove: (key: string, direction: -1 | 1) => void;
  onReset: () => void;
  isCustomized: boolean;
  groupOrder: string[];
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);

  const byKey = new Map(columns.map((c) => [c.key, c]));
  const shown = orderedKeys.filter((k) => byKey.has(k) && visibility[k]);

  const hiddenByGroup = groupOrder
    .map(
      (g) =>
        [
          g,
          orderedKeys
            .map((k) => byKey.get(k))
            .filter((c): c is PickerColumn => Boolean(c) && c!.group === g && !visibility[c!.key]),
        ] as const
    )
    .filter(([, cols]) => cols.length > 0);

  return (
    <>
      <button className="sel" onClick={(e) => setAnchor(e.currentTarget)}>
        <Icon name="table" size={14} strokeWidth={1.8} />
        Columns
        <span className="tagline t-off">{shown.length}</span>
      </button>
      <Menu
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "right" }}
        slotProps={{ paper: { sx: { maxHeight: 520, minWidth: 320 } } }}
      >
        <ListSubheader
          sx={{ fontSize: 11, letterSpacing: "0.08em", textTransform: "uppercase" }}
        >
          Shown · drag order with the arrows
        </ListSubheader>
        {shown.map((key, index) => {
          const col = byKey.get(key)!;
          return (
            <MenuItem
              key={key}
              dense
              disableRipple
              sx={{ pr: 1 }}
              onClick={() => !col.always && onToggle(key)}
            >
              <Checkbox
                size="small"
                checked
                disabled={col.always}
                sx={{ mr: 1, p: 0.5 }}
                tabIndex={-1}
              />
              <span style={{ flex: 1, minWidth: 0 }}>{col.header}</span>
              <Tooltip title="Move left">
                <span>
                  <IconButton
                    size="small"
                    disabled={index === 0}
                    aria-label={`Move ${col.header} left`}
                    onClick={(e) => {
                      e.stopPropagation();
                      onMove(key, -1);
                    }}
                  >
                    <Icon name="chevD" size={13} strokeWidth={2} style={{ transform: "rotate(90deg)" }} />
                  </IconButton>
                </span>
              </Tooltip>
              <Tooltip title="Move right">
                <span>
                  <IconButton
                    size="small"
                    disabled={index === shown.length - 1}
                    aria-label={`Move ${col.header} right`}
                    onClick={(e) => {
                      e.stopPropagation();
                      onMove(key, 1);
                    }}
                  >
                    <Icon name="chevD" size={13} strokeWidth={2} style={{ transform: "rotate(-90deg)" }} />
                  </IconButton>
                </span>
              </Tooltip>
            </MenuItem>
          );
        })}

        {hiddenByGroup.map(([group, cols]) => [
          <ListSubheader
            key={`h-${group}`}
            sx={{ fontSize: 11, letterSpacing: "0.08em", textTransform: "uppercase" }}
          >
            {group}
          </ListSubheader>,
          ...cols.map((c) => (
            <MenuItem key={c.key} dense onClick={() => onToggle(c.key)}>
              <Checkbox size="small" checked={false} sx={{ mr: 1, p: 0.5 }} tabIndex={-1} />
              {c.header}
            </MenuItem>
          )),
        ])}

        <Divider />
        <MenuItem
          dense
          disabled={!isCustomized}
          onClick={() => {
            onReset();
            setAnchor(null);
          }}
        >
          Reset columns and order
        </MenuItem>
      </Menu>
    </>
  );
}
