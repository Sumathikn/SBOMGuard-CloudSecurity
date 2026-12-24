import React, { useState, useEffect } from "react";
import { Navbar } from "./components/Navbar";
import { Sidebar } from "./components/Sidebar";
import { DashboardView } from "./components/DashboardView";
import { GenerateView } from "./components/GenerateView";
import { SBOMRepositoryView } from "./components/SBOMRepositoryView";
import { ScanAuditView } from "./components/ScanAuditView";
import { DiffVisualizerView } from "./components/DiffVisualizerView";
import { RemediationGuidanceView } from "./components/RemediationGuidanceView";
import { SecurityInsightsView } from "./components/SecurityInsightsView";
import { CloudSecurityView } from "./components/CloudSecurityView";
import { CommandPalette } from "./components/CommandPalette";
import { FloatingActionMenu } from "./components/FloatingActionMenu";
import { DashboardStats, SBOM, ScanResult } from "./types";
import { api } from "./services/api";

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<string>("dashboard");
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    const saved = localStorage.getItem("sbomguard_theme");
    return saved !== null ? saved === "dark" : true;
  });
  const [sidebarExpanded, setSidebarExpanded] = useState<boolean>(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState<boolean>(false);

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [sboms, setSboms] = useState<SBOM[]>([]);
  const [scans, setScans] = useState<ScanResult[]>([]);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [refreshNonce, setRefreshNonce] = useState<number>(0);
  const [targetSbomId, setTargetSbomId] = useState<string | undefined>(undefined);
  const [globalSearchQuery, setGlobalSearchQuery] = useState<string>("");

  // Sync dark/light theme class with root html and localStorage
  useEffect(() => {
    if (darkMode) {
      document.documentElement.classList.add("dark");
      localStorage.setItem("sbomguard_theme", "dark");
    } else {
      document.documentElement.classList.remove("dark");
      localStorage.setItem("sbomguard_theme", "light");
    }
  }, [darkMode]);

  // Global Ctrl+K / Cmd+K / '/' keyboard shortcut for Command Palette (Windows, Linux, macOS)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
        return;
      }

      const target = e.target as HTMLElement | null;
      const isTypingField =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        target?.isContentEditable;

      if (!isTypingField && !e.metaKey && !e.ctrlKey && !e.altKey && e.key === "/") {
        e.preventDefault();
        setCommandPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  // Initial data loading
  useEffect(() => {
    refreshAllData();
  }, []);

  const refreshAllData = async () => {
    setIsRefreshing(true);
    try {
      const [statsData, sbomsData, scansData] = await Promise.allSettled([
        api.getDashboardStats(),
        api.listSBOMs(),
        api.listScans(),
      ]);

      if (statsData.status === "fulfilled") setStats(statsData.value);
      if (sbomsData.status === "fulfilled") setSboms(sbomsData.value);
      if (scansData.status === "fulfilled") setScans(scansData.value);
      setRefreshNonce((n) => n + 1);
    } catch (err) {
      console.error("Failed to fetch initial telemetry:", err);
    } finally {
      setIsRefreshing(false);
    }
  };

  const handleNavigateToScan = (sbomId: string) => {
    setTargetSbomId(sbomId);
    setActiveView("scan");
  };

  const handleNavigateToDiff = (_sbomA: string) => {
    setActiveView("diff");
  };

  const handleNavigateToRemediation = (_scanId: string) => {
    setActiveView("remediation");
  };

  const handleGlobalSearch = (query: string) => {
    const q = query.toLowerCase();
    if (q.startsWith("cve-") || q.startsWith("ghsa-")) {
      setGlobalSearchQuery(query);
      setActiveView("scan");
      return;
    }
    const matchedSbom = sboms.find(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        (s.source_file && s.source_file.toLowerCase().includes(q))
    );
    if (matchedSbom) {
      setTargetSbomId(matchedSbom.id);
      setGlobalSearchQuery(query);
      setActiveView("scan");
      return;
    }
    setGlobalSearchQuery(query);
    setActiveView("sboms");
  };

  const isSidebarOpen = sidebarExpanded;

  return (
    <div className="min-h-screen bg-app-main text-ink-primary flex flex-col relative selection:bg-accent-primary selection:text-ink-on-accent transition-colors duration-200">
      {/* Subtle Midnight Teal Ambient Depth */}
      <div className="ambient-glow-1" />
      <div className="ambient-glow-2" />

      {/* Top Sticky Glass Header */}
      <Navbar
        darkMode={darkMode}
        setDarkMode={setDarkMode}
        activeView={activeView}
        onRefresh={refreshAllData}
        isRefreshing={isRefreshing}
        onGlobalSearch={handleGlobalSearch}
        onOpenMobileMenu={() => setMobileMenuOpen(true)}
        onOpenCommandPalette={() => setCommandPaletteOpen(true)}
      />

      {/* Main Workspace Layout: Sidebar pushes content cleanly */}
      <div className="flex-1 flex w-full relative z-10 min-w-0">
        <Sidebar
          activeView={activeView}
          setActiveView={setActiveView}
          isExpanded={sidebarExpanded}
          onToggleExpand={() => setSidebarExpanded((prev) => !prev)}
          mobileOpen={mobileMenuOpen}
          setMobileOpen={setMobileMenuOpen}
        />

        <main className="flex-1 min-w-0 transition-all duration-300 ease-in-out">
          <div className="w-full max-w-[1600px] mx-auto p-6 lg:p-8 pb-24">
            <div key={activeView} className="view-enter">
              {activeView === "dashboard" && (
                <DashboardView stats={stats} onNavigate={setActiveView} />
              )}

              {activeView === "generate" && (
                <GenerateView
                  onSuccess={() => refreshAllData()}
                  onNavigateToScan={handleNavigateToScan}
                />
              )}

              {activeView === "sboms" && (
                <SBOMRepositoryView
                  sboms={sboms}
                  onRefresh={refreshAllData}
                  onNavigateToScan={handleNavigateToScan}
                  onNavigateToDiff={handleNavigateToDiff}
                  initialSearch={globalSearchQuery}
                />
              )}

              {activeView === "scan" && (
                <ScanAuditView
                  sboms={sboms}
                  scans={scans}
                  onScanCompleted={() => refreshAllData()}
                  onNavigateToRemediation={handleNavigateToRemediation}
                  onNavigateToCloud={() => setActiveView("cloud")}
                  targetSbomId={targetSbomId}
                  initialFilterTerm={globalSearchQuery}
                />
              )}

              {activeView === "diff" && <DiffVisualizerView sboms={sboms} />}

              {activeView === "insights" && (
                <SecurityInsightsView
                  stats={stats}
                  scans={scans}
                  onNavigate={setActiveView}
                />
              )}

              {activeView === "remediation" && (
                <RemediationGuidanceView scans={scans} />
              )}

              {activeView === "cloud" && (
                <CloudSecurityView
                  onNavigate={setActiveView}
                  refreshNonce={refreshNonce}
                  initialRepoSboms={sboms}
                  onRefreshGlobal={refreshAllData}
                />
              )}
            </div>
          </div>
        </main>
      </div>

      {/* Floating Action Button (Visible when sidebar is collapsed) */}
      <FloatingActionMenu
        visible={!isSidebarOpen}
        onNavigate={setActiveView}
        onOpenCommandPalette={() => setCommandPaletteOpen(true)}
      />

      {/* Global Command Palette (⌘/Ctrl + K) */}
      <CommandPalette
        isOpen={commandPaletteOpen}
        onClose={() => setCommandPaletteOpen(false)}
        sboms={sboms}
        darkMode={darkMode}
        onToggleTheme={() => setDarkMode(!darkMode)}
        onRefresh={refreshAllData}
        onNavigate={setActiveView}
        onSelectSbomForScan={handleNavigateToScan}
      />
    </div>
  );
};
