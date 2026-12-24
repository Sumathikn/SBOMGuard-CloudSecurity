import React from "react";
import {
  LayoutDashboard,
  FilePlus2,
  Boxes,
  ShieldAlert,
  GitCompare,
  Wrench,
  Eye,
  ChevronRight,
  ChevronLeft,
  X,
  Cloud,
} from "lucide-react";

interface SidebarProps {
  activeView: string;
  setActiveView: (view: string) => void;
  isExpanded: boolean;
  onToggleExpand: () => void;
  mobileOpen: boolean;
  setMobileOpen: (open: boolean) => void;
}

interface NavItem {
  id: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeView,
  setActiveView,
  isExpanded,
  onToggleExpand,
  mobileOpen,
  setMobileOpen,
}) => {
  const desktopExpanded = isExpanded;

  const navItems: NavItem[] = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "generate", label: "Generate SBOM", icon: FilePlus2 },
    { id: "sboms", label: "Repository", icon: Boxes },
    { id: "scan", label: "Vulnerability Scan", icon: ShieldAlert },
    { id: "diff", label: "Diff & Version Drift", icon: GitCompare },
    { id: "insights", label: "Security Insights", icon: Eye },
    { id: "remediation", label: "Remediation Center", icon: Wrench },
    { id: "cloud", label: "Cloud Security", icon: Cloud },
  ];

  const renderSidebarContent = (expanded: boolean, isMobileDrawer: boolean) => (
    <div className="flex flex-col h-full py-5 px-3 overflow-hidden select-none">
      {/* Top Manual Control: Toggle Expand/Collapse */}
      <div
        className={`flex items-center ${
          expanded ? "justify-between px-2" : "justify-center"
        } min-h-[40px] mb-5`}
      >
        {expanded && (
          <span className="text-[13px] font-bold tracking-wider uppercase text-ink-secondary whitespace-nowrap">
            Modules
          </span>
        )}

        <div className="flex items-center gap-1.5">
          {!isMobileDrawer && (
            <button
              type="button"
              onClick={onToggleExpand}
              className="w-9 h-9 rounded-xl bg-app-card hover:bg-app-elevated text-ink-secondary hover:text-accent-primary border border-line flex items-center justify-center transition cursor-pointer"
              title={desktopExpanded ? "Collapse Sidebar" : "Expand Sidebar"}
              aria-label={desktopExpanded ? "Collapse Sidebar" : "Expand Sidebar"}
            >
              {desktopExpanded ? <ChevronLeft className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
            </button>
          )}

          {isMobileDrawer && (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="p-2 rounded-lg text-ink-secondary hover:bg-app-elevated transition cursor-pointer"
              aria-label="Close Navigation Drawer"
            >
              <X className="w-5 h-5" />
            </button>
          )}
        </div>
      </div>

      {/* Navigation Links */}
      <nav className="space-y-1.5 flex-1">
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveView(item.id);
                if (isMobileDrawer) setMobileOpen(false);
              }}
              title={!expanded ? item.label : undefined}
              className={`w-full flex items-center ${
                expanded ? "justify-start px-3.5 gap-3.5" : "justify-center px-0"
              } py-3 rounded-xl text-[15px] font-medium transition-all duration-200 cursor-pointer relative group ${
                isActive
                  ? "control-active border"
                  : "text-ink-secondary hover:text-ink-primary hover:bg-app-elevated/60 border border-transparent"
              }`}
            >
              <Icon
                className={`w-5 h-5 shrink-0 transition-colors ${
                  isActive ? "text-accent-primary" : "text-ink-secondary group-hover:text-accent-secondary"
                }`}
              />
              {expanded && <span className="truncate whitespace-nowrap">{item.label}</span>}
            </button>
          );
        })}
      </nav>
    </div>
  );

  return (
    <>
      {/* Desktop Manual Collapsible Sidebar: Pushes Main Content Smoothly */}
      <aside
        className={`hidden md:flex flex-col shrink-0 sticky top-[76px] h-[calc(100vh-76px)] z-30 sidebar-surface border-r transition-all duration-300 ease-in-out ${
          desktopExpanded ? "w-[268px]" : "w-[68px]"
        }`}
      >
        {renderSidebarContent(desktopExpanded, false)}
      </aside>

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm md:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Mobile Full-Height Left Sliding Drawer */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-[272px] sidebar-surface border-r transition-transform duration-300 ease-in-out md:hidden ${
          mobileOpen ? "translate-x-0 shadow-panel" : "-translate-x-full"
        }`}
      >
        {renderSidebarContent(true, true)}
      </aside>
    </>
  );
};
