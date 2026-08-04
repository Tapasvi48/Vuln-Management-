import { useEffect, useRef, type ReactNode } from "react";
import { Icon } from "./Icon";

/**
 * The right-hand detail drawer, ported from the mocks.
 *
 * Closes on Escape and on scrim click, restores focus to whatever opened it, and moves
 * focus into the panel on open — an overlay you cannot dismiss from the keyboard is the
 * most common way a drawer like this traps someone.
 */
export function ConsoleDrawer({
  open,
  onClose,
  icon,
  iconClassName = "rcard-ic",
  title,
  chips,
  actions,
  tabs = ["Overview", "Graph", "Properties", "Tags", "Metadata", "Raw data"],
  activeTab,
  onTabChange,
  children,
}: {
  open: boolean;
  onClose: () => void;
  icon: ReactNode;
  /** The mark's own class. LOB drawers pass "lobmark" so the header mark matches the card. */
  iconClassName?: string;
  title: string;
  chips?: ReactNode;
  /** Extra header controls, rendered left of the close button. */
  actions?: ReactNode;
  /**
   * The header tab strip. Defaults to the entity-detail set the graph screens use, but a
   * LOB drawer carries Overview / Vulnerabilities / Inventory / Contacts instead — the
   * mocks put those tabs in the header, not in the body, so they belong here.
   */
  tabs?: string[];
  activeTab?: string;
  onTabChange?: (tab: string) => void;
  children: ReactNode;
}) {
  const panelRef = useRef<HTMLElement | null>(null);
  const restoreRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (open) {
      restoreRef.current = document.activeElement as HTMLElement;
      panelRef.current?.focus();
    } else {
      restoreRef.current?.focus();
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <>
      <div className={`scrim${open ? " on" : ""}`} onClick={onClose} />
      <aside
        ref={panelRef}
        className={`drawer${open ? " on" : ""}`}
        role="dialog"
        aria-modal="true"
        aria-hidden={!open}
        aria-label={title}
        tabIndex={-1}
      >
        <div className="dhead">
          <div className="dtitle">
            <span className={iconClassName}>{icon}</span>
            <h2>{title}</h2>
            {actions}
            <button className="dclose" onClick={onClose} aria-label="Close">
              <Icon name="x" size={18} strokeWidth={1.9} />
            </button>
          </div>
          {chips && <div className="dchips">{chips}</div>}
          <div className="dtabs" role="tablist" aria-label="Detail sections" style={{ marginTop: 16 }}>
            {tabs.map((t, i) => (
              <button
                key={t}
                className="dtab"
                role="tab"
                aria-selected={activeTab ? activeTab === t : i === 0}
                onClick={() => onTabChange?.(t)}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
        <div className="dbody">{open && children}</div>
      </aside>
    </>
  );
}
