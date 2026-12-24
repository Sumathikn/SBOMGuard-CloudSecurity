import React, { useState } from "react";
import { Search, Moon, Sun, RefreshCw, Menu } from "lucide-react";

interface NavbarProps {
  darkMode: boolean;
  setDarkMode: (val: boolean) => void;
  activeView: string;
  onRefresh?: () => void;
  isRefreshing?: boolean;
  onGlobalSearch?: (query: string) => void;
  onOpenMobileMenu?: () => void;
  onOpenCommandPalette?: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  darkMode,
  setDarkMode,
  onRefresh,
  isRefreshing,
  onGlobalSearch,
  onOpenMobileMenu,
  onOpenCommandPalette,
}) => {
  const [globalQuery, setGlobalQuery] = useState("");

  const submitGlobalSearch = () => {
    const trimmed = globalQuery.trim();
    if (trimmed && onGlobalSearch) {
      onGlobalSearch(trimmed);
    }
  };

  return (
    <header className="sticky top-0 z-40 w-full h-[76px] glass-panel border-b border-line px-4 sm:px-6 flex items-center justify-between gap-4 transition-colors duration-200">
      {/* Left: Drawer / Sidebar Toggle + Brand */}
      <div className="flex items-center gap-3 shrink-0">
        {onOpenMobileMenu && (
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="md:hidden p-2.5 rounded-xl bg-app-card border border-line text-ink-primary hover:border-accent-primary transition cursor-pointer"
            aria-label="Open Navigation Menu"
          >
            <Menu className="w-5 h-5" />
          </button>
        )}

        <div
          className="w-11 h-11 rounded-xl p-[1px] bg-gradient-to-br from-cyan-400/80 via-teal-400/40 to-teal-500/80 shadow-card shrink-0"
          aria-hidden="true"
        >
          <div className="w-full h-full rounded-[11px] bg-[#041E2B] flex items-center justify-center">
            <svg
              viewBox="0 0 36 36"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              className="w-7 h-7"
            >
              <defs>
                <linearGradient id="sbomguard-shield-grad" x1="4" y1="3" x2="32" y2="33" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#22D3EE" />
                  <stop offset="100%" stopColor="#14B8A6" />
                </linearGradient>
                <linearGradient id="sbomguard-fill-grad" x1="6" y1="4" x2="30" y2="32" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.22" />
                  <stop offset="100%" stopColor="#14B8A6" stopOpacity="0.08" />
                </linearGradient>
              </defs>
              {/* Outer faceted security shield */}
              <path
                d="M18 3.5L6.5 8.2V17.4C6.5 24.4 11.4 30.2 18 32.5C24.6 30.2 29.5 24.4 29.5 17.4V8.2L18 3.5Z"
                fill="url(#sbomguard-fill-grad)"
                stroke="url(#sbomguard-shield-grad)"
                strokeWidth="2"
                strokeLinejoin="round"
              />
              {/* Supply-chain isometric dependency cube */}
              <path
                d="M18 10.5L23.5 13.7V20.1L18 23.3L12.5 20.1V13.7L18 10.5Z"
                stroke="#FFFFFF"
                strokeWidth="1.65"
                strokeLinejoin="round"
              />
              <path
                d="M12.5 13.7L18 16.9L23.5 13.7M18 16.9V23.3"
                stroke="url(#sbomguard-shield-grad)"
                strokeWidth="1.65"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              {/* Central core dependency node */}
              <circle cx="18" cy="16.9" r="1.6" fill="#22D3EE" />
            </svg>
          </div>
        </div>

        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-extrabold text-[21px] tracking-tight text-ink-primary leading-none">
              SBOM<span className="bg-gradient-to-r from-[#005863] to-[#0F4C5C] dark:from-[#22D3EE] dark:to-[#2DD4BF] bg-clip-text text-transparent">Guard</span>
            </span>
          </div>
          <p className="text-[11.5px] xl:text-[12px] text-ink-secondary hidden lg:block mt-0.5 leading-snug">
            An Integrated Framework for Cloud Security and Software Supply Chain Risk Assessment
          </p>
        </div>
      </div>

      {/* Center Search & Command Palette Bar */}
      <div className="hidden md:flex items-center flex-1 max-w-md mx-4">
        <div className="relative w-full flex items-center">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
          <input
            type="text"
            value={globalQuery}
            onChange={(e) => setGlobalQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                submitGlobalSearch();
              }
            }}
            placeholder="Search SBOMs, packages, or CVEs..."
            className="w-full bg-app-card text-[15px] text-ink-primary pl-10 pr-28 py-2 rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 transition-all placeholder:text-ink-muted"
          />

          <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1.5">
            {globalQuery.trim() ? (
              <button
                type="button"
                onClick={submitGlobalSearch}
                className="px-3 py-1 rounded-lg btn-gradient text-[13px] cursor-pointer"
              >
                Find
              </button>
            ) : (
              onOpenCommandPalette && (
                <button
                  type="button"
                  onClick={onOpenCommandPalette}
                  className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-app-elevated border border-line text-xs font-mono text-ink-secondary hover:border-accent-primary hover:text-accent-primary transition cursor-pointer"
                  title="Open Command Palette (Ctrl+K, Cmd+K, or /)"
                >
                  <span>Ctrl/⌘ K</span>
                </button>
              )
            )}
          </div>
        </div>
      </div>

      {/* Right Controls */}
      <div className="flex items-center gap-2.5 shrink-0">
        {onOpenCommandPalette && (
          <button
            type="button"
            onClick={onOpenCommandPalette}
            className="md:hidden p-2.5 rounded-xl bg-app-card border border-line text-ink-secondary hover:border-accent-primary transition cursor-pointer"
            title="Quick Search & Commands"
            aria-label="Open Command Palette"
          >
            <Search className="w-4 h-4" />
          </button>
        )}

        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            disabled={isRefreshing}
            className="p-2.5 rounded-xl bg-app-card border border-line text-ink-secondary hover:text-accent-primary hover:border-accent-primary transition cursor-pointer"
            title="Refresh Data"
            aria-label="Refresh Data"
          >
            <RefreshCw className={`w-4 h-4 ${isRefreshing ? "animate-spin text-accent-primary" : ""}`} />
          </button>
        )}

        <button
          type="button"
          onClick={() => setDarkMode(!darkMode)}
          className="p-2.5 rounded-xl bg-app-card border border-line text-ink-secondary hover:text-accent-primary hover:border-accent-primary transition cursor-pointer"
          title={darkMode ? "Switch to Light Theme" : "Switch to Dark Teal Theme"}
          aria-label="Toggle Theme"
        >
          {darkMode ? (
            <Sun className="w-4 h-4 text-severity-medium" />
          ) : (
            <Moon className="w-4 h-4 text-accent-primary" />
          )}
        </button>
      </div>
    </header>
  );
};
