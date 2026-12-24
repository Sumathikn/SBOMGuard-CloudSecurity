import React, { useState } from "react";
import {
  Plus,
  X,
  FilePlus2,
  ShieldAlert,
  GitCompare,
  Wrench,
  Search,
  Cloud,
} from "lucide-react";

interface FloatingActionMenuProps {
  visible: boolean;
  onNavigate: (view: string) => void;
  onOpenCommandPalette: () => void;
}

export const FloatingActionMenu: React.FC<FloatingActionMenuProps> = ({
  visible,
  onNavigate,
  onOpenCommandPalette,
}) => {
  const [open, setOpen] = useState(false);

  if (!visible) return null;

  const actions = [
    {
      label: "Command Palette (Ctrl/⌘ + K)",
      icon: Search,
      color: "text-accent-primary",
      onClick: () => {
        setOpen(false);
        onOpenCommandPalette();
      },
    },
    {
      label: "Generate SBOM",
      icon: FilePlus2,
      color: "text-accent-primary",
      onClick: () => {
        setOpen(false);
        onNavigate("generate");
      },
    },
    {
      label: "Vulnerability Scan",
      icon: ShieldAlert,
      color: "text-severity-critical",
      onClick: () => {
        setOpen(false);
        onNavigate("scan");
      },
    },
    {
      label: "Diff & Version Drift",
      icon: GitCompare,
      color: "text-accent-secondary",
      onClick: () => {
        setOpen(false);
        onNavigate("diff");
      },
    },
    {
      label: "Remediation Center",
      icon: Wrench,
      color: "text-accent-primary",
      onClick: () => {
        setOpen(false);
        onNavigate("remediation");
      },
    },
    {
      label: "Cloud Security & Gate",
      icon: Cloud,
      color: "text-accent-primary",
      onClick: () => {
        setOpen(false);
        onNavigate("cloud");
      },
    },
  ];

  return (
    <div className="fixed bottom-6 right-6 z-40 flex flex-col items-end gap-3">
      {open && (
        <div className="flex flex-col items-end gap-2.5 view-enter">
          {actions.map((action) => {
            const Icon = action.icon;
            return (
              <button
                key={action.label}
                type="button"
                onClick={action.onClick}
                className="flex items-center gap-3 px-4 py-2.5 rounded-xl bg-app-card border border-line text-ink-primary text-sm font-semibold shadow-panel hover:border-accent-primary hover:bg-app-elevated transition-all cursor-pointer"
              >
                <span>{action.label}</span>
                <Icon className={`w-4 h-4 ${action.color}`} />
              </button>
            );
          })}
        </div>
      )}

      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="w-14 h-14 rounded-2xl btn-gradient shadow-panel flex items-center justify-center transition-all duration-200 hover:scale-105 cursor-pointer"
        title={open ? "Close Quick Actions" : "Quick Actions"}
        aria-label={open ? "Close Quick Actions" : "Quick Actions"}
      >
        {open ? <X className="w-6 h-6 stroke-[2.5]" /> : <Plus className="w-6 h-6 stroke-[2.5]" />}
      </button>
    </div>
  );
};
