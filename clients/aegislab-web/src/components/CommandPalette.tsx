import { useEffect, useState } from "react";
import { Search } from "lucide-react";
import type { ScreenId } from "../types";

export interface PaletteCommand {
  id: string;
  label: string;
  category: string;
  screen?: ScreenId;
  run: () => void;
}

export function CommandPalette({
  open,
  onClose,
  commands,
}: {
  open: boolean;
  onClose: () => void;
  commands: PaletteCommand[];
}) {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (open) setQuery("");
  }, [open]);

  if (!open) return null;

  const filtered = commands.filter(
    (c) =>
      c.label.toLowerCase().includes(query.toLowerCase()) ||
      c.category.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="search-box" style={{ maxWidth: "100%", marginBottom: 12 }}>
          <Search size={15} />
          <input
            autoFocus
            placeholder="Jump to screen, finding, CVE, or action..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div style={{ maxHeight: 320, overflowY: "auto", display: "flex", flexDirection: "column", gap: 6 }}>
          {filtered.map((cmd) => (
            <button
              key={cmd.id}
              className="nav-btn"
              style={{ justifyContent: "space-between" }}
              onClick={() => {
                cmd.run();
                onClose();
              }}
            >
              <span>{cmd.label}</span>
              <span className="pill pill-info">{cmd.category}</span>
            </button>
          ))}
          {filtered.length === 0 && (
            <div style={{ padding: 12, color: "var(--text-muted)", fontSize: 13 }}>
              No matching commands.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
