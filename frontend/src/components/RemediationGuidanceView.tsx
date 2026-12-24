import React, { useState, useEffect } from "react";
import {
  Wrench,
  Flame,
  CheckCircle2,
  AlertTriangle,
  GitPullRequest,
  Check,
  Copy,
  ArrowRight,
  FileCode,
  Terminal,
  Loader2,
  Package,
  ArrowUpCircle,
} from "lucide-react";
import { ScanResult, RemediationGuidance, PatchResult } from "../types";
import { api } from "../services/api";

interface RemediationProps {
  scans: ScanResult[];
}

export const RemediationGuidanceView: React.FC<RemediationProps> = ({ scans }) => {
  const [selectedScanId, setSelectedScanId] = useState<string>(
    scans.length > 0 ? scans[0].id : ""
  );
  const [guidanceList, setGuidanceList] = useState<RemediationGuidance[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [activeFixIdx, setActiveFixIdx] = useState<number | null>(null);
  const [patchResult, setPatchResult] = useState<PatchResult | null>(null);
  const [generatingPatch, setGeneratingPatch] = useState(false);
  const [copiedDiff, setCopiedDiff] = useState(false);
  const [copiedUpgrade, setCopiedUpgrade] = useState(false);

  const [severityFilter, setSeverityFilter] = useState<string>("all");

  useEffect(() => {
    if (selectedScanId) {
      loadGuidance(selectedScanId);
    }
  }, [selectedScanId]);

  const loadGuidance = async (scanId: string) => {
    setLoading(true);
    setError(null);
    setActiveFixIdx(null);
    setPatchResult(null);
    try {
      const data = await api.getRemediationPlan(scanId);
      const list = Array.isArray(data)
        ? data
        : ((data as any)?.guidances || (data as any)?.data || []);
      setGuidanceList(list);
      if (list.length === 0) {
        const raw = data as any;
        if (raw?.errors?.length > 0) {
          setError(`Remediation engine encountered errors: ${raw.errors.slice(0, 3).join("; ")}`);
        }
      }
    } catch (err: any) {
      setError(err?.response?.data?.detail || err.message || "Failed to load remediation guidance");
      setGuidanceList([]);
    } finally {
      setLoading(false);
    }
  };

  const copyText = (text: string, setter: (v: boolean) => void) => {
    navigator.clipboard.writeText(text);
    setter(true);
    setTimeout(() => setter(false), 2000);
  };

  const handleApplyFix = async (idx: number) => {
    setActiveFixIdx(idx);
    setPatchResult(null);
  };

  const handleGeneratePatch = async (item: RemediationGuidance) => {
    setGeneratingPatch(true);
    try {
      const filename =
        item.ecosystem === "pypi"
          ? "requirements.txt"
          : item.ecosystem === "npm"
          ? "package.json"
          : item.ecosystem === "maven"
          ? "pom.xml"
          : "manifest.txt";
      const content = `${item.component_name}==${item.current_version}`;
      const res = await api.generateManifestPatch(selectedScanId, filename, content);
      setPatchResult(res);
    } catch (err: any) {
      setError("Failed to generate patch: " + (err?.message || "Unknown error"));
    } finally {
      setGeneratingPatch(false);
    }
  };

  const selectedScan = scans.find(s => s.id === selectedScanId);

  const getGuidanceSeverity = (item: RemediationGuidance): string => {
    if (item.has_cisa_kev) return "critical";
    if (item.max_epss_score >= 0.5) return "critical";
    if (item.max_epss_score >= 0.25) return "high";
    if (item.breaking_change_risk === "high") return "high";
    if (item.breaking_change_risk === "medium") return "medium";
    return "low";
  };

  const getSeverityBadge = (item: RemediationGuidance) => {
    const sev = getGuidanceSeverity(item);
    const styles: Record<string, string> = {
      critical: "sev-badge-critical",
      high: "sev-badge-high",
      medium: "sev-badge-medium",
      low: "sev-badge-low",
    };
    return (
      <span className={`text-xs font-bold uppercase px-2.5 py-0.5 rounded-md ${styles[sev] || styles.low}`}>
        {sev}
      </span>
    );
  };

  const filteredGuidance = severityFilter === "all"
    ? guidanceList
    : guidanceList.filter(item => getGuidanceSeverity(item) === severityFilter);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-[28px] lg:text-[30px] font-extrabold text-ink-primary flex items-center gap-2.5">
          <Wrench className="w-6 h-6 text-accent-primary" />
          Fix Recommendations
        </h1>
        <p className="text-[15px] text-ink-secondary mt-1">
          Select a scan, review vulnerable packages, and apply fixes with one click.
        </p>
      </div>

      {/* Scan Selector */}
      <div className="glass-card p-5 rounded-2xl space-y-3">
        <label className="text-sm font-semibold text-ink-primary block">Select Scan:</label>
        <div className="relative">
          <select
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="w-full bg-app-main text-sm text-ink-primary rounded-xl px-4 py-3 border border-line focus:outline-none focus:border-accent-primary font-mono appearance-none pr-10"
          >
            {scans.length > 0 ? (
              scans.map((s) => (
                <option key={s.id} value={s.id} className="bg-app-main text-ink-primary">
                  {s.sbom_name || "SBOM Scan"} — {new Date(s.scanned_at).toLocaleDateString()} — {s.total_vulnerabilities} vulnerabilities
                </option>
              ))
            ) : (
              <option value="" className="bg-app-main">No scans available — run a vulnerability scan first</option>
            )}
          </select>
        </div>

        {selectedScan && (
          <div className="flex flex-wrap items-center gap-3 text-sm font-mono pt-1">
            <span className="text-ink-secondary">
              Total: <strong className="text-ink-primary">{selectedScan.total_vulnerabilities}</strong> vulnerabilities
            </span>
            {selectedScan.critical_count > 0 && (
              <span className="px-2.5 py-0.5 rounded-md sev-badge-critical font-bold text-xs">
                {selectedScan.critical_count} Critical
              </span>
            )}
            {selectedScan.high_count > 0 && (
              <span className="px-2.5 py-0.5 rounded-md sev-badge-high font-bold text-xs">
                {selectedScan.high_count} High
              </span>
            )}
            {selectedScan.medium_count > 0 && (
              <span className="px-2.5 py-0.5 rounded-md sev-badge-medium font-bold text-xs">
                {selectedScan.medium_count} Medium
              </span>
            )}
          </div>
        )}
      </div>

      {/* Severity Filter Chips */}
      {guidanceList.length > 0 && (
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm font-semibold text-ink-secondary">Filter:</span>
          {["all", "critical", "high", "medium", "low"].map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={`px-3.5 py-1.5 rounded-xl text-xs font-semibold border transition cursor-pointer ${
                severityFilter === sev
                  ? "control-active"
                  : "bg-app-main text-ink-secondary border-line hover:text-ink-primary hover:bg-app-elevated"
              }`}
            >
              {sev === "all" ? `All (${guidanceList.length})` : sev.charAt(0).toUpperCase() + sev.slice(1)}
            </button>
          ))}
        </div>
      )}

      {loading && (
        <div className="text-center py-12 text-ink-secondary font-mono text-base flex items-center justify-center gap-2">
          <Loader2 className="w-5 h-5 animate-spin text-accent-primary" />
          Loading fix recommendations...
        </div>
      )}

      {error && (
        <div className="p-4 rounded-xl sev-badge-critical text-sm flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-severity-critical shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Vulnerable Package Cards */}
      {!loading && filteredGuidance.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {filteredGuidance.map((item, idx) => {
            const originalIdx = guidanceList.indexOf(item);
            const isActive = activeFixIdx === originalIdx;

            return (
              <div
                key={idx}
                className={`rounded-2xl glass-card transition-all ${
                  item.has_cisa_kev
                    ? "border-[#F43F5E]/50"
                    : isActive
                    ? "border-[var(--accent-border)]"
                    : ""
                }`}
              >
                <div className="p-5 space-y-3.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Package className="w-4 h-4 text-accent-primary shrink-0" />
                        <span className="text-base font-bold text-ink-primary font-mono truncate">{item.component_name}</span>
                        {item.has_cisa_kev && (
                          <span className="text-xs font-bold px-2 py-0.5 rounded-full sev-badge-critical flex items-center gap-1">
                            <Flame className="w-3 h-3" /> KEV
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-ink-secondary mt-1">
                        {item.ecosystem} • {item.vulnerabilities_count} CVE(s) fixed
                      </div>
                    </div>
                    {getSeverityBadge(item)}
                  </div>

                  <div className="flex items-center gap-2.5 text-sm font-mono">
                    <span className="px-2.5 py-1 rounded-lg bg-app-main text-ink-secondary border border-line">
                      v{item.current_version}
                    </span>
                    <ArrowRight className="w-4 h-4 text-accent-primary shrink-0" />
                    <span className="px-2.5 py-1 rounded-lg sev-badge-success font-semibold">
                      v{item.recommended_version}
                    </span>
                  </div>

                  <button
                    onClick={() => handleApplyFix(originalIdx)}
                    className={`w-full py-2.5 rounded-xl font-bold text-sm transition cursor-pointer flex items-center justify-center gap-2 ${
                      isActive
                        ? "bg-accent-primary text-[var(--text-on-accent)] shadow-card"
                        : "bg-[var(--accent-tint)] text-accent-primary border border-[var(--accent-border)] hover:bg-app-elevated"
                    }`}
                  >
                    <ArrowUpCircle className="w-4 h-4" />
                    {isActive ? "Fix Panel Open ↓" : "Apply Fix"}
                  </button>
                </div>

                {isActive && (
                  <div className="border-t border-line p-5 space-y-3.5 bg-app-main/70 rounded-b-2xl">
                    <div className="space-y-1.5">
                      <label className="text-xs font-semibold text-ink-secondary uppercase tracking-wider">Upgrade Command</label>
                      <div className="flex items-center justify-between p-3 rounded-xl bg-app-table-header border border-line font-mono text-sm">
                        <code className="text-ink-primary overflow-x-auto whitespace-nowrap pr-2">
                          {item.upgrade_command}
                        </code>
                        <button
                          onClick={() => {
                            navigator.clipboard.writeText(item.upgrade_command);
                            setCopiedUpgrade(true);
                            setTimeout(() => setCopiedUpgrade(false), 2000);
                          }}
                          className="p-2 rounded-lg bg-app-elevated hover:border-accent-primary text-ink-secondary border border-line transition shrink-0 cursor-pointer"
                          title="Copy upgrade command"
                        >
                          {copiedUpgrade ? <Check className="w-4 h-4 text-severity-success" /> : <Copy className="w-4 h-4" />}
                        </button>
                      </div>
                    </div>

                    <button
                      onClick={() => handleGeneratePatch(item)}
                      disabled={generatingPatch}
                      className="w-full py-2.5 rounded-xl bg-app-elevated hover:border-accent-primary text-ink-primary border border-line font-semibold text-sm transition cursor-pointer flex items-center justify-center gap-2 disabled:opacity-50"
                    >
                      {generatingPatch ? (
                        <>
                          <Loader2 className="w-4 h-4 animate-spin text-accent-primary" />
                          Generating Diff...
                        </>
                      ) : (
                        <>
                          <GitPullRequest className="w-4 h-4 text-accent-primary" />
                          Generate Git Diff
                        </>
                      )}
                    </button>

                    {patchResult && (
                      <div className="space-y-2.5">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-ink-secondary uppercase tracking-wider flex items-center gap-1.5">
                            <FileCode className="w-3.5 h-3.5 text-accent-primary" /> Unified Diff
                          </span>
                          <button
                            onClick={() => copyText(patchResult.unified_diff, setCopiedDiff)}
                            className="text-xs text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-mono cursor-pointer"
                          >
                            {copiedDiff ? <Check className="w-3.5 h-3.5 text-severity-success" /> : <Copy className="w-3.5 h-3.5" />}
                            {copiedDiff ? "Copied!" : "Copy Diff"}
                          </button>
                        </div>
                        <div className="p-3.5 rounded-xl bg-app-table-header text-ink-primary font-mono text-xs border border-line max-h-48 overflow-y-auto">
                          <pre className="whitespace-pre">
                            {patchResult.unified_diff.split("\n").map((line, i) => {
                              let color = "text-ink-secondary";
                              if (line.startsWith("+")) color = "text-severity-success font-bold";
                              if (line.startsWith("-")) color = "text-severity-critical font-bold";
                              if (line.startsWith("@")) color = "text-accent-primary";
                              return <div key={i} className={color}>{line}</div>;
                            })}
                          </pre>
                        </div>
                        <div className="p-2.5 rounded-lg bg-app-card border border-line text-xs text-ink-secondary flex items-center gap-2">
                          <Terminal className="w-3.5 h-3.5 text-accent-primary" />
                          Apply locally: <code className="text-accent-primary font-mono">git apply patch.diff</code>
                        </div>
                      </div>
                    )}

                    <button
                      onClick={() => { setActiveFixIdx(null); setPatchResult(null); }}
                      className="w-full py-2 rounded-lg text-xs text-ink-secondary hover:text-ink-primary transition cursor-pointer"
                    >
                      Close Fix Panel
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {!loading && guidanceList.length === 0 && (
        <div className="glass-card rounded-2xl p-12 text-center space-y-3">
          <CheckCircle2 className="w-11 h-11 text-severity-success mx-auto" />
          <h3 className="text-lg font-bold text-ink-primary">All Clear — No Vulnerable Components</h3>
          <p className="text-sm text-ink-secondary max-w-md mx-auto">
            All components in the selected scan meet security policy standards. No remediation patches are currently required.
          </p>
        </div>
      )}
    </div>
  );
};
