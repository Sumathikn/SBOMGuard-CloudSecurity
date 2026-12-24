import React, { useState, useEffect } from "react";
import {
  ShieldAlert,
  Play,
  Download,
  AlertTriangle,
  Flame,
  Search,
  Wrench,
  Loader2,
  Cloud,
  ArrowUpRight,
} from "lucide-react";
import { SBOM, ScanResult } from "../types";
import { api } from "../services/api";

interface ScanAuditProps {
  sboms: SBOM[];
  scans: ScanResult[];
  onScanCompleted: () => void;
  onNavigateToRemediation: (scanId: string) => void;
  onNavigateToCloud?: () => void;
  targetSbomId?: string;
  initialFilterTerm?: string;
}

export const ScanAuditView: React.FC<ScanAuditProps> = ({
  sboms,
  scans,
  onScanCompleted,
  onNavigateToRemediation,
  onNavigateToCloud,
  targetSbomId,
  initialFilterTerm = "",
}) => {
  const [selectedSbomId, setSelectedSbomId] = useState<string>(
    targetSbomId || (sboms.length > 0 ? sboms[0].id : "")
  );
  const [sbomSearchQuery, setSbomSearchQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<ScanResult | null>(null);
  const [searchTerm, setSearchTerm] = useState(initialFilterTerm);
  const [severityFilter, setSeverityFilter] = useState<string>("all");

  useEffect(() => {
    if (initialFilterTerm) {
      setSearchTerm(initialFilterTerm);
    }
  }, [initialFilterTerm]);

  const filteredSboms = sboms.filter(
    (s) =>
      s.name.toLowerCase().includes(sbomSearchQuery.toLowerCase()) ||
      s.id.toLowerCase().includes(sbomSearchQuery.toLowerCase()) ||
      (s.format && s.format.toLowerCase().includes(sbomSearchQuery.toLowerCase()))
  );

  const fetchOrRunScan = async (sbomId: string) => {
    if (!sbomId) return;
    setLoading(true);
    setError(null);
    try {
      const existingSummary = scans.find(
        (s) => s.sbom_id === sbomId || s.id === sbomId
      );

      if (existingSummary) {
        try {
          const fullScan = await api.getScanResult(existingSummary.id);
          setActiveScan(fullScan);
          return;
        } catch {
          // Fall through to fresh scan
        }
      }

      const freshScan = await api.scanSBOM(sbomId);
      setActiveScan(freshScan);
      onScanCompleted();
    } catch (err: any) {
      setError(err?.response?.data?.detail || err.message || "Failed to load vulnerability scan");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (targetSbomId) {
      setSelectedSbomId(targetSbomId);
    } else if (!selectedSbomId && sboms.length > 0) {
      setSelectedSbomId(sboms[0].id);
    }
  }, [targetSbomId, sboms]);

  useEffect(() => {
    if (selectedSbomId) {
      fetchOrRunScan(selectedSbomId);
    }
  }, [selectedSbomId]);

  const handleSearchSbom = () => {
    const query = sbomSearchQuery.trim().toLowerCase();
    let targetId = selectedSbomId;

    if (query) {
      const match = sboms.find(
        (s) =>
          s.name.toLowerCase().includes(query) ||
          s.id.toLowerCase().includes(query)
      );
      if (match) {
        targetId = match.id;
        setSelectedSbomId(match.id);
      }
    }

    if (targetId) {
      fetchOrRunScan(targetId);
    }
  };

  const handleTriggerScan = () => {
    if (selectedSbomId) {
      fetchOrRunScan(selectedSbomId);
    }
  };

  const exportSarif = () => {
    if (!activeScan) return;
    const sarif = {
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "SBOMGuard",
              version: "2.0.0",
              informationUri: window.location.origin,
              rules: [],
            },
          },
          results: activeScan.risk_assessments.flatMap((ra) =>
            ra.vulnerabilities.map((v) => ({
              ruleId: v.id,
              level: v.severity === "critical" || v.severity === "high" ? "error" : "warning",
              message: {
                text: `${v.id}: ${v.title} on ${ra.component_name}@${ra.component_version}`,
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "sbom.json" },
                  },
                },
              ],
            }))
          ),
        },
      ],
    };

    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sbomguard-scan-${activeScan.id.slice(0, 8)}.sarif`;
    a.click();
  };

  const allVulns = activeScan
    ? activeScan.risk_assessments.flatMap((ra) =>
        ra.vulnerabilities.map((v) => ({
          ...v,
          affected_component: `${ra.component_name}@${ra.component_version}`,
        }))
      )
    : [];

  const filteredVulns = allVulns.filter((v) => {
    const matchesSearch =
      v.id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      v.affected_component.toLowerCase().includes(searchTerm.toLowerCase()) ||
      v.title.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesSev =
      severityFilter === "all" || v.severity.toLowerCase() === severityFilter.toLowerCase();
    return matchesSearch && matchesSev;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-[28px] lg:text-[30px] font-extrabold text-ink-primary flex items-center gap-2.5">
            <ShieldAlert className="w-6 h-6 text-severity-critical" />
            Vulnerability Correlation &amp; Threat Audit
          </h1>
          <p className="text-[15px] text-ink-secondary mt-1">
            Asynchronous correlation with OSV batch querying, NVD CVE database, CISA KEV catalog, and EPSS exploitability ratings.
          </p>
        </div>

        {activeScan && (
          <div className="flex flex-wrap items-center gap-2.5">
            {onNavigateToCloud && (
              <button
                onClick={onNavigateToCloud}
                className="flex items-center gap-2 px-4 py-2 rounded-xl btn-gradient text-sm shadow-card transition cursor-pointer"
              >
                <Cloud className="w-4 h-4" />
                Cloud Gate Check
                <ArrowUpRight className="w-4 h-4" />
              </button>
            )}
            <button
              onClick={() => onNavigateToRemediation(activeScan.id)}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-sm font-semibold text-accent-primary hover:bg-app-elevated transition cursor-pointer"
            >
              <Wrench className="w-4 h-4" />
              Remediation Plan
            </button>
            <button
              onClick={exportSarif}
              className="flex items-center gap-2 px-4 py-2 rounded-xl bg-app-card border border-line text-sm font-semibold text-ink-primary hover:border-accent-primary hover:bg-app-elevated transition cursor-pointer"
              title="Export SARIF 2.1.0 Security Report"
            >
              <Download className="w-4 h-4 text-accent-primary" />
              Export SARIF 2.1.0
            </button>
          </div>
        )}
      </div>

      {/* Launcher Bar */}
      <div className="glass-card p-5 rounded-2xl flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-sm font-semibold text-ink-primary">Target SBOM:</label>

          {/* Search SBOM Input & Button */}
          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            <div className="relative flex-1 sm:flex-initial min-w-0">
              <Search className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={sbomSearchQuery}
                onChange={(e) => {
                  const val = e.target.value;
                  setSbomSearchQuery(val);
                  const matches = sboms.filter(
                    (s) =>
                      s.name.toLowerCase().includes(val.toLowerCase()) ||
                      s.id.toLowerCase().includes(val.toLowerCase())
                  );
                  if (matches.length > 0) {
                    setSelectedSbomId(matches[0].id);
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleSearchSbom();
                  }
                }}
                placeholder="Type to search SBOM..."
                className="pl-10 pr-3.5 py-2.5 bg-app-main text-sm text-ink-primary rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 w-full sm:w-52 placeholder:text-ink-muted"
              />
            </div>
            <button
              type="button"
              onClick={handleSearchSbom}
              className="px-4 py-2.5 rounded-xl bg-app-elevated hover:border-accent-primary text-ink-primary text-sm font-semibold flex items-center gap-1.5 transition cursor-pointer border border-line shrink-0"
            >
              <Search className="w-4 h-4" />
              <span>Search</span>
            </button>
          </div>

          <select
            value={selectedSbomId}
            onChange={(e) => setSelectedSbomId(e.target.value)}
            className="bg-app-main text-sm text-ink-primary rounded-xl px-4 py-2.5 border border-line focus:outline-none focus:border-accent-primary w-full sm:w-auto sm:max-w-xs"
          >
            {filteredSboms.length === 0 ? (
              <option value="" className="bg-app-main">No matching SBOM</option>
            ) : (
              filteredSboms.map((s) => (
                <option key={s.id} value={s.id} className="bg-app-main text-ink-primary">
                  {s.name} ({s.component_count} components)
                </option>
              ))
            )}
          </select>
        </div>

        <button
          onClick={handleTriggerScan}
          disabled={loading || !selectedSbomId}
          className="flex items-center gap-2 px-5 py-2.5 rounded-xl btn-gradient text-sm shadow-card disabled:opacity-50 cursor-pointer shrink-0 whitespace-nowrap"
        >
          <Play className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
          {loading ? "Scanning Databases..." : "Run Vulnerability Scan"}
        </button>

        {error && (
          <div className="w-full p-3.5 rounded-xl sev-badge-critical text-sm flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-severity-critical shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Loading State Indicator */}
      {loading && (
        <div className="glass-card p-12 rounded-2xl text-center space-y-3">
          <Loader2 className="w-9 h-9 text-accent-primary animate-spin mx-auto" />
          <h3 className="text-lg font-bold text-ink-primary">
            Scanning Vulnerability Databases...
          </h3>
          <p className="text-sm text-ink-secondary">
            Correlating components with OSV, NVD CVE, CISA KEV catalog, and FIRST EPSS exploitability ratings.
          </p>
        </div>
      )}

      {/* Active Scan Telemetry */}
      {!loading && activeScan && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-4">
            <div className="glass-card p-5 rounded-2xl min-w-0 overflow-hidden">
              <span className="text-xs text-ink-secondary uppercase tracking-wider font-semibold block mb-1.5 truncate">Total Findings</span>
              <span className="text-2xl font-extrabold text-ink-primary font-mono tabular-nums">{activeScan.total_vulnerabilities}</span>
            </div>

            <div className="glass-card p-5 rounded-2xl min-w-0 overflow-hidden">
              <span className="text-xs text-severity-critical uppercase tracking-wider block font-semibold mb-1.5 truncate">Critical Severity</span>
              <span className="text-2xl font-extrabold text-severity-critical font-mono tabular-nums">{activeScan.critical_count}</span>
            </div>

            <div className="glass-card p-5 rounded-2xl min-w-0 overflow-hidden">
              <span className="text-xs text-severity-high uppercase tracking-wider block font-semibold mb-1.5 truncate">High Severity</span>
              <span className="text-2xl font-extrabold text-severity-high font-mono tabular-nums">{activeScan.high_count}</span>
            </div>

            <div className="glass-card p-5 rounded-2xl min-w-0 overflow-hidden">
              <span className="text-xs text-severity-medium uppercase tracking-wider block font-semibold mb-1.5 truncate">Medium Severity</span>
              <span className="text-2xl font-extrabold text-severity-medium font-mono tabular-nums">{activeScan.medium_count}</span>
            </div>

            <div className="glass-card p-5 rounded-2xl min-w-0 overflow-hidden">
              <span className="text-xs text-ink-secondary uppercase tracking-wider font-semibold block mb-1.5 truncate">Composite Risk</span>
              <span className="text-2xl font-extrabold text-accent-primary font-mono tabular-nums whitespace-nowrap">
                {activeScan.overall_risk_score} / 100
              </span>
            </div>
          </div>

          {/* Search & Filters */}
          <div className="glass-card p-5 rounded-2xl flex flex-wrap items-center justify-between gap-4">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
              <input
                type="text"
                placeholder="Search by CVE-ID, package name, or title..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full bg-app-main text-sm text-ink-primary pl-10 pr-4 py-2.5 rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 placeholder:text-ink-muted"
              />
            </div>

            <div className="flex items-center gap-2 text-sm flex-wrap">
              <span className="text-ink-secondary font-medium">Severity:</span>
              {(["all", "critical", "high", "medium", "low"] as const).map((s) => (
                <button
                  key={s}
                  onClick={() => setSeverityFilter(s)}
                  className={`px-3 py-1.5 rounded-xl uppercase tracking-wider text-xs font-bold transition cursor-pointer ${
                    severityFilter === s
                      ? "control-active border"
                      : "bg-app-main text-ink-secondary border border-line hover:text-ink-primary hover:bg-app-elevated"
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          {/* Vulnerabilities Table */}
          <div className="glass-card rounded-2xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm font-sans">
                <thead className="bg-app-table-header text-ink-secondary uppercase tracking-wider font-mono text-xs border-b border-line">
                  <tr>
                    <th className="py-3.5 px-4">Advisory ID</th>
                    <th className="py-3.5 px-4">Affected Component</th>
                    <th className="py-3.5 px-4">Severity</th>
                    <th className="py-3.5 px-4">CVSS Base</th>
                    <th className="py-3.5 px-4">EPSS Exploit</th>
                    <th className="py-3.5 px-4">Fixed Version</th>
                    <th className="py-3.5 px-4">Intelligence Feed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line-subtle font-mono">
                  {filteredVulns.length > 0 ? (
                    filteredVulns.map((v, i) => {
                      const badgeClass =
                        v.severity === "critical"
                          ? "sev-badge-critical"
                          : v.severity === "high"
                          ? "sev-badge-high"
                          : v.severity === "medium"
                          ? "sev-badge-medium"
                          : v.severity === "low"
                          ? "sev-badge-low"
                          : "sev-badge-unknown";
                      return (
                        <tr key={i} className="hover:bg-app-table-hover transition">
                          <td className="py-3.5 px-4 font-bold text-ink-primary flex items-center gap-2">
                            {v.in_kev && <Flame className="w-4 h-4 text-severity-critical shrink-0" />}
                            <span>{v.id}</span>
                          </td>
                          <td className="py-3.5 px-4 text-ink-primary">{v.affected_component}</td>
                          <td className="py-3.5 px-4">
                            <span className={`px-2.5 py-1 rounded-md text-xs font-bold uppercase tracking-wider ${badgeClass}`}>
                              {v.severity}
                            </span>
                          </td>
                          <td className="py-3.5 px-4 font-bold text-ink-primary tabular-nums">{v.cvss_score}</td>
                          <td className="py-3.5 px-4 text-ink-secondary tabular-nums">
                            {v.epss_score ? `${(v.epss_score * 100).toFixed(1)}%` : "0.0%"}
                          </td>
                          <td className="py-3.5 px-4">
                            {v.fixed_version ? (
                              <span className="sev-badge-success px-2.5 py-1 rounded-md font-semibold text-xs">
                                {v.fixed_version}
                              </span>
                            ) : (
                              <span className="text-ink-secondary italic text-xs">None announced</span>
                            )}
                          </td>
                          <td className="py-3.5 px-4 text-ink-secondary uppercase text-xs">
                            {v.source || "OSV"}
                          </td>
                        </tr>
                      );
                    })
                  ) : (
                    <tr>
                      <td colSpan={7} className="text-center py-8 text-ink-secondary font-sans">
                        No vulnerabilities found matching current filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Empty State */}
      {!loading && !activeScan && (
        <div className="glass-card p-12 rounded-2xl text-center space-y-3">
          <ShieldAlert className="w-11 h-11 text-ink-muted mx-auto" />
          <h3 className="text-lg font-bold text-ink-primary">
            No Vulnerability Scan Selected
          </h3>
          <p className="text-sm text-ink-secondary max-w-md mx-auto">
            Select an SBOM from the dropdown above or search for one, then click Run Vulnerability Scan.
          </p>
        </div>
      )}
    </div>
  );
};
