import React, { useState, useEffect, useRef } from "react";
import {
  Search,
  LayoutDashboard,
  FilePlus2,
  Boxes,
  ShieldAlert,
  GitCompare,
  Eye,
  Wrench,
  Sun,
  Moon,
  RefreshCw,
  FileCheck2,
  CornerDownLeft,
  X,
  Cloud,
} from "lucide-react";
import { SBOM } from "../types";

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  sboms: SBOM[];
  darkMode: boolean;
  onToggleTheme: () => void;
  onRefresh: () => void;
  onNavigate: (view: string) => void;
  onSelectSbomForScan: (sbomId: string) => void;
}

interface PaletteItem {
  id: string;
  title: string;
  subtitle: string;
  group: "Modules" | "Actions" | "SBOM Repository";
  icon: React.ReactNode;
  action: () => void;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  sboms,
  darkMode,
  onToggleTheme,
  onRefresh,
  onNavigate,
  onSelectSbomForScan,
}) => {
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (isOpen) {
      setQuery("");
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 40);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const items: PaletteItem[] = [
    {
      id: "nav-dashboard",
      title: "Dashboard",
      subtitle: "Supply chain security analytics & KPIs",
      group: "Modules",
      icon: <LayoutDashboard className="w-4 h-4 text-accent-primary" />,
      action: () => {
        onNavigate("dashboard");
        onClose();
      },
    },
    {
      id: "nav-generate",
      title: "Generate SBOM",
      subtitle: "Ingest .txt, .json, or .xml manifests into CycloneDX / SPDX / SWID",
      group: "Modules",
      icon: <FilePlus2 className="w-4 h-4 text-accent-primary" />,
      action: () => {
        onNavigate("generate");
        onClose();
      },
    },
    {
      id: "nav-repository",
      title: "Repository",
      subtitle: "Browse cataloged SBOM artifacts & quality scores",
      group: "Modules",
      icon: <Boxes className="w-4 h-4 text-accent-secondary" />,
      action: () => {
        onNavigate("sboms");
        onClose();
      },
    },
    {
      id: "nav-scan",
      title: "Vulnerability Scan",
      subtitle: "Batch OSV correlation, CISA KEV & EPSS audit",
      group: "Modules",
      icon: <ShieldAlert className="w-4 h-4 text-severity-critical" />,
      action: () => {
        onNavigate("scan");
        onClose();
      },
    },
    {
      id: "nav-diff",
      title: "Diff & Version Drift",
      subtitle: "Compare releases & SemVer breaking risks",
      group: "Modules",
      icon: <GitCompare className="w-4 h-4 text-accent-primary" />,
      action: () => {
        onNavigate("diff");
        onClose();
      },
    },
    {
      id: "nav-insights",
      title: "Security Insights",
      subtitle: "Aggregated risk posture & CISA KEV radar",
      group: "Modules",
      icon: <Eye className="w-4 h-4 text-accent-secondary" />,
      action: () => {
        onNavigate("insights");
        onClose();
      },
    },
    {
      id: "nav-remediation",
      title: "Remediation Center",
      subtitle: "Automated safe version upgrades & git diff patches",
      group: "Modules",
      icon: <Wrench className="w-4 h-4 text-accent-primary" />,
      action: () => {
        onNavigate("remediation");
        onClose();
      },
    },
    {
      id: "nav-cloud",
      title: "Cloud Security & Gate",
      subtitle: "Trivy container scanning, Checkov IaC audit & PASS/FAIL gate",
      group: "Modules",
      icon: <Cloud className="w-4 h-4 text-accent-secondary" />,
      action: () => {
        onNavigate("cloud");
        onClose();
      },
    },
    {
      id: "act-theme",
      title: darkMode ? "Switch to Light Theme" : "Switch to Dark Teal Theme",
      subtitle: "Toggle light/dark visual color theme",
      group: "Actions",
      icon: darkMode ? (
        <Sun className="w-4 h-4 text-severity-medium" />
      ) : (
        <Moon className="w-4 h-4 text-accent-primary" />
      ),
      action: () => {
        onToggleTheme();
        onClose();
      },
    },
    {
      id: "act-refresh",
      title: "Refresh Security Telemetry",
      subtitle: "Sync latest SBOMs, scans, and metrics",
      group: "Actions",
      icon: <RefreshCw className="w-4 h-4 text-severity-success" />,
      action: () => {
        onRefresh();
        onClose();
      },
    },
    ...sboms.slice(0, 12).map((s) => ({
      id: `sbom-${s.id}`,
      title: s.name,
      subtitle: `Scan ${s.component_count} components (${s.format.toUpperCase()})`,
      group: "SBOM Repository" as const,
      icon: <FileCheck2 className="w-4 h-4 text-accent-primary" />,
      action: () => {
        onSelectSbomForScan(s.id);
        onClose();
      },
    })),
  ];

  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter(
        (item) =>
          item.title.toLowerCase().includes(q) ||
          item.subtitle.toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q)
      )
    : items;

  const safeIndex = Math.min(selectedIndex, Math.max(filtered.length - 1, 0));

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setSelectedIndex((prev) => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSelectedIndex((prev) => (filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0));
    } else if (e.key === "Enter" && filtered[safeIndex]) {
      e.preventDefault();
      filtered[safeIndex].action();
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4 bg-black/55 backdrop-blur-sm view-enter"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl rounded-2xl bg-app-card border border-line shadow-panel overflow-hidden"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="flex items-center gap-3 px-5 py-4 border-b border-line bg-app-header">
          <Search className="w-5 h-5 text-accent-primary shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder="Jump to module, run action, or search SBOMs..."
            className="flex-1 bg-transparent text-base text-ink-primary placeholder:text-ink-muted focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-ink-secondary hover:text-ink-primary hover:bg-app-elevated transition cursor-pointer"
            aria-label="Close Command Palette"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[55vh] overflow-y-auto p-3 space-y-1.5">
          {filtered.length > 0 ? (
            filtered.map((item, idx) => {
              const isSelected = idx === safeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={item.action}
                  className={`w-full flex items-center justify-between gap-3 px-4 py-3 rounded-xl text-left transition cursor-pointer ${
                    isSelected
                      ? "bg-[var(--accent-tint)] border border-[var(--accent-border)] text-ink-primary"
                      : "border border-transparent hover:bg-app-elevated/60 text-ink-secondary"
                  }`}
                >
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div className="w-9 h-9 rounded-lg bg-app-main border border-line flex items-center justify-center shrink-0">
                      {item.icon}
                    </div>
                    <div className="min-w-0">
                      <div className="text-[15px] font-semibold truncate text-ink-primary">{item.title}</div>
                      <div className="text-xs text-ink-secondary truncate">{item.subtitle}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-xs font-medium px-2.5 py-0.5 rounded-md bg-app-elevated text-ink-secondary border border-line">
                      {item.group}
                    </span>
                    {isSelected && <CornerDownLeft className="w-4 h-4 text-accent-primary" />}
                  </div>
                </button>
              );
            })
          ) : (
            <div className="py-10 text-center text-sm text-ink-secondary">
              No matching modules, actions, or SBOMs found for &ldquo;{query}&rdquo;.
            </div>
          )}
        </div>

        <div className="px-5 py-3 border-t border-line bg-app-table-header flex items-center justify-between text-xs text-ink-secondary">
          <div className="flex items-center gap-4">
            <span className="flex items-center gap-1.5">
              <kbd className="px-2 py-0.5 rounded bg-app-card border border-line font-mono text-ink-primary">↑↓</kbd>
              Navigate
            </span>
            <span className="flex items-center gap-1.5">
              <kbd className="px-2 py-0.5 rounded bg-app-card border border-line font-mono text-ink-primary">↵</kbd>
              Select
            </span>
            <span className="flex items-center gap-1.5">
              <kbd className="px-2 py-0.5 rounded bg-app-card border border-line font-mono text-ink-primary">Esc</kbd>
              Close
            </span>
          </div>
          <span className="hidden sm:flex items-center gap-1.5 font-mono">
            <kbd className="px-2 py-0.5 rounded bg-app-card border border-line text-ink-primary">Ctrl+K</kbd>
            <span>/</span>
            <kbd className="px-2 py-0.5 rounded bg-app-card border border-line text-ink-primary">⌘K</kbd>
            <span>or</span>
            <kbd className="px-2 py-0.5 rounded bg-app-card border border-line text-ink-primary">/</kbd>
          </span>
        </div>
      </div>
    </div>
  );
};
