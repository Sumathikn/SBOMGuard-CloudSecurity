import React, { useState, useEffect } from "react";
import {
  GitCompare,
  ArrowRight,
  PlusCircle,
  MinusCircle,
  AlertTriangle,
  ListTree,
  Columns,
  History,
  Download,
  Search,
} from "lucide-react";
import { SBOM, SBOMDiff } from "../types";
import { api } from "../services/api";

interface DiffProps {
  sboms: SBOM[];
}

export const DiffVisualizerView: React.FC<DiffProps> = ({ sboms }) => {
  const [sbomAId, setSbomAId] = useState<string>(sboms[0]?.id || "");
  const [sbomBId, setSbomBId] = useState<string>(sboms[1]?.id || sboms[0]?.id || "");
  const [searchQueryA, setSearchQueryA] = useState("");
  const [searchQueryB, setSearchQueryB] = useState("");
  const [diffResult, setDiffResult] = useState<SBOMDiff | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"side-by-side" | "tree" | "timeline">("side-by-side");
  const [filterType, setFilterType] = useState<"all" | "major" | "minor" | "patch">("all");

  const filteredSbomsA = sboms.filter(
    (s) =>
      s.name.toLowerCase().includes(searchQueryA.toLowerCase()) ||
      s.id.toLowerCase().includes(searchQueryA.toLowerCase()) ||
      (s.format && s.format.toLowerCase().includes(searchQueryA.toLowerCase()))
  );

  const filteredSbomsB = sboms.filter(
    (s) =>
      s.name.toLowerCase().includes(searchQueryB.toLowerCase()) ||
      s.id.toLowerCase().includes(searchQueryB.toLowerCase()) ||
      (s.format && s.format.toLowerCase().includes(searchQueryB.toLowerCase()))
  );

  const runComparison = async (idA: string, idB: string) => {
    if (!idA || !idB) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.compareSBOMs(idA, idB);
      setDiffResult(res);
    } catch (err: any) {
      setError(err.message || "Failed to compare SBOMs.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (sboms.length > 0) {
      const a = sbomAId || sboms[0].id;
      const b = sbomBId || sboms[1]?.id || sboms[0].id;
      if (!sbomAId) setSbomAId(a);
      if (!sbomBId) setSbomBId(b);
      if (a && b && !diffResult) {
        runComparison(a, b);
      }
    }
  }, [sboms]);

  const handleSearchA = () => {
    let targetA = sbomAId;
    if (searchQueryA.trim()) {
      const match = sboms.find(
        (s) =>
          s.name.toLowerCase().includes(searchQueryA.toLowerCase()) ||
          s.id.toLowerCase().includes(searchQueryA.toLowerCase())
      );
      if (match) {
        targetA = match.id;
        setSbomAId(match.id);
      }
    }
    if (targetA && sbomBId) {
      runComparison(targetA, sbomBId);
    }
  };

  const handleSearchB = () => {
    let targetB = sbomBId;
    if (searchQueryB.trim()) {
      const match = sboms.find(
        (s) =>
          s.name.toLowerCase().includes(searchQueryB.toLowerCase()) ||
          s.id.toLowerCase().includes(searchQueryB.toLowerCase())
      );
      if (match) {
        targetB = match.id;
        setSbomBId(match.id);
      }
    }
    if (sbomAId && targetB) {
      runComparison(sbomAId, targetB);
    }
  };

  const handleRunDiff = async () => {
    if (!sbomAId || !sbomBId) {
      setError("Please select both a Base and Target SBOM to compare.");
      return;
    }
    await runComparison(sbomAId, sbomBId);
  };

  const filteredChanges = diffResult?.version_changes.filter((c) => {
    if (filterType === "all") return true;
    return c.drift_type === filterType;
  });

  const exportDiffJson = () => {
    if (!diffResult) return;
    const blob = new Blob([JSON.stringify(diffResult, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sbom-diff-${diffResult.sbom_a.name}-vs-${diffResult.sbom_b.name}.json`;
    a.click();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-[28px] lg:text-[30px] font-extrabold text-ink-primary flex items-center gap-2.5">
            <GitCompare className="w-6 h-6 text-accent-primary" />
            Interactive SBOM Diff &amp; Version Drift Visualizer
          </h1>
          <p className="text-[15px] text-ink-secondary mt-1">
            Detect dependency drift, breaking SemVer changes, and supply chain alterations between software releases.
          </p>
        </div>

        {diffResult && (
          <button
            onClick={exportDiffJson}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-app-card border border-line text-sm font-semibold text-ink-primary hover:text-accent-primary hover:border-accent-primary transition cursor-pointer"
          >
            <Download className="w-4 h-4" />
            Export Diff Report
          </button>
        )}
      </div>

      {/* Selectors Bar */}
      <div className="glass-card p-6 rounded-2xl space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-start">
          {/* Base SBOM Selection */}
          <div className="md:col-span-5 space-y-2.5">
            <label className="text-sm font-semibold text-ink-primary block">Base Release (SBOM A)</label>

            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQueryA}
                  onChange={(e) => {
                    const val = e.target.value;
                    setSearchQueryA(val);
                    const matches = sboms.filter(
                      (s) =>
                        s.name.toLowerCase().includes(val.toLowerCase()) ||
                        s.id.toLowerCase().includes(val.toLowerCase())
                    );
                    if (matches.length > 0) setSbomAId(matches[0].id);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleSearchA();
                    }
                  }}
                  placeholder="Type to search SBOM A..."
                  className="w-full pl-10 pr-3.5 py-2 bg-app-main text-sm text-ink-primary rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 font-mono placeholder:text-ink-muted"
                />
              </div>
              <button
                type="button"
                onClick={handleSearchA}
                className="px-4 py-2 rounded-xl bg-app-elevated hover:border-accent-primary text-ink-primary text-sm font-semibold flex items-center gap-1.5 transition cursor-pointer border border-line shrink-0"
              >
                <Search className="w-4 h-4" />
                <span>Search</span>
              </button>
            </div>

            <select
              value={sbomAId}
              onChange={(e) => setSbomAId(e.target.value)}
              className="w-full bg-app-main text-sm text-ink-primary rounded-xl px-4 py-2.5 border border-line focus:outline-none focus:border-accent-primary font-mono"
            >
              <option value="" className="bg-app-main">-- Select Base SBOM --</option>
              {filteredSbomsA.map((s) => (
                <option key={s.id} value={s.id} className="bg-app-main text-ink-primary">
                  {s.name} (v{s.version} • {s.component_count} comps • {s.format})
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2 flex justify-center pt-10">
            <div className="w-10 h-10 rounded-full bg-app-elevated border border-line flex items-center justify-center text-accent-primary">
              <ArrowRight className="w-5 h-5" />
            </div>
          </div>

          {/* Target SBOM Selection */}
          <div className="md:col-span-5 space-y-2.5">
            <label className="text-sm font-semibold text-ink-primary block">Target Release (SBOM B)</label>

            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQueryB}
                  onChange={(e) => {
                    const val = e.target.value;
                    setSearchQueryB(val);
                    const matches = sboms.filter(
                      (s) =>
                        s.name.toLowerCase().includes(val.toLowerCase()) ||
                        s.id.toLowerCase().includes(val.toLowerCase())
                    );
                    if (matches.length > 0) setSbomBId(matches[0].id);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleSearchB();
                    }
                  }}
                  placeholder="Type to search SBOM B..."
                  className="w-full pl-10 pr-3.5 py-2 bg-app-main text-sm text-ink-primary rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 font-mono placeholder:text-ink-muted"
                />
              </div>
              <button
                type="button"
                onClick={handleSearchB}
                className="px-4 py-2 rounded-xl bg-app-elevated hover:border-accent-primary text-ink-primary text-sm font-semibold flex items-center gap-1.5 transition cursor-pointer border border-line shrink-0"
              >
                <Search className="w-4 h-4" />
                <span>Search</span>
              </button>
            </div>

            <select
              value={sbomBId}
              onChange={(e) => setSbomBId(e.target.value)}
              className="w-full bg-app-main text-sm text-ink-primary rounded-xl px-4 py-2.5 border border-line focus:outline-none focus:border-accent-primary font-mono"
            >
              <option value="" className="bg-app-main">-- Select Target SBOM --</option>
              {filteredSbomsB.map((s) => (
                <option key={s.id} value={s.id} className="bg-app-main text-ink-primary">
                  {s.name} (v{s.version} • {s.component_count} comps • {s.format})
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex justify-end pt-2">
          <button
            onClick={handleRunDiff}
            disabled={loading || !sbomAId || !sbomBId}
            className="flex items-center gap-2 px-6 py-2.5 rounded-xl btn-gradient text-[15px] shadow-card disabled:opacity-50 cursor-pointer"
          >
            <GitCompare className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            {loading ? "Computing Drift Matrix..." : "Analyze Version Drift"}
          </button>
        </div>

        {error && (
          <div className="p-3.5 rounded-xl sev-badge-critical text-sm flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-severity-critical shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Diff Results Container */}
      {diffResult && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
            <div className="glass-card p-4 rounded-2xl min-w-0 overflow-hidden">
              <span className="text-xs text-ink-secondary font-medium block mb-1">Added Packages</span>
              <div className="flex items-center gap-2">
                <PlusCircle className="w-5 h-5 text-severity-success" />
                <span className="text-2xl font-extrabold text-severity-success tabular-nums">+{diffResult.stats.added_count}</span>
              </div>
            </div>

            <div className="glass-card p-4 rounded-2xl">
              <span className="text-xs text-ink-secondary font-medium block mb-1">Removed Packages</span>
              <div className="flex items-center gap-2">
                <MinusCircle className="w-5 h-5 text-severity-critical" />
                <span className="text-2xl font-extrabold text-severity-critical tabular-nums">-{diffResult.stats.removed_count}</span>
              </div>
            </div>

            <div className="glass-card p-4 rounded-2xl">
              <span className="text-xs text-ink-secondary font-medium block mb-1">Version Drifts</span>
              <div className="flex items-center gap-2">
                <GitCompare className="w-5 h-5 text-accent-primary" />
                <span className="text-2xl font-extrabold text-accent-primary tabular-nums">{diffResult.stats.modified_count}</span>
              </div>
            </div>

            <div className="glass-card p-4 rounded-2xl">
              <span className="text-xs text-ink-secondary block mb-1 font-semibold">Major (Breaking)</span>
              <div className="flex items-center gap-2">
                <span className="w-3 h-3 rounded-full bg-severity-critical" />
                <span className="text-2xl font-extrabold text-severity-critical tabular-nums">{diffResult.stats.major_drift_count}</span>
              </div>
            </div>

            <div className="glass-card p-4 rounded-2xl">
              <span className="text-xs text-ink-secondary block mb-1 font-semibold">Minor (Features)</span>
              <div className="flex items-center gap-2">
                <span className="w-3 h-3 rounded-full bg-severity-medium" />
                <span className="text-2xl font-extrabold text-severity-medium tabular-nums">{diffResult.stats.minor_drift_count}</span>
              </div>
            </div>

            <div className="glass-card p-4 rounded-2xl">
              <span className="text-xs text-ink-secondary block mb-1 font-semibold">Patch (Bugfixes)</span>
              <div className="flex items-center gap-2">
                <span className="w-3 h-3 rounded-full bg-severity-success" />
                <span className="text-2xl font-extrabold text-severity-success tabular-nums">{diffResult.stats.patch_drift_count}</span>
              </div>
            </div>
          </div>

          {/* View Mode Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-3.5">
            <div className="flex items-center gap-1.5 bg-app-card p-1.5 rounded-xl border border-line">
              <button
                onClick={() => setViewMode("side-by-side")}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium transition cursor-pointer ${
                  viewMode === "side-by-side"
                    ? "control-active border"
                    : "text-ink-secondary hover:text-ink-primary"
                }`}
              >
                <Columns className="w-4 h-4" />
                Side-by-Side
              </button>
              <button
                onClick={() => setViewMode("tree")}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium transition cursor-pointer ${
                  viewMode === "tree"
                    ? "control-active border"
                    : "text-ink-secondary hover:text-ink-primary"
                }`}
              >
                <ListTree className="w-4 h-4" />
                Tree Hierarchy
              </button>
              <button
                onClick={() => setViewMode("timeline")}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium transition cursor-pointer ${
                  viewMode === "timeline"
                    ? "control-active border"
                    : "text-ink-secondary hover:text-ink-primary"
                }`}
              >
                <History className="w-4 h-4" />
                Drift Timeline
              </button>
            </div>

            <div className="flex items-center gap-1.5 text-sm">
              <span className="text-ink-secondary mr-1 font-medium">Filter Drift:</span>
              {(["all", "major", "minor", "patch"] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => setFilterType(t)}
                  className={`px-3 py-1.5 rounded-lg uppercase tracking-wider text-xs font-bold transition cursor-pointer ${
                    filterType === t
                      ? "control-active border"
                      : "bg-app-main text-ink-secondary border border-line hover:text-ink-primary hover:bg-app-elevated"
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>

          {/* 1. Side-by-Side View */}
          {viewMode === "side-by-side" && (
            <div className="space-y-6">
              <div className="glass-card rounded-2xl overflow-hidden">
                <div className="px-5 py-4 bg-app-table-header border-b border-line flex items-center justify-between">
                  <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2">
                    <GitCompare className="w-5 h-5 text-accent-primary" />
                    Component Version Drift ({filteredChanges?.length || 0})
                  </h3>
                  <span className="text-sm text-ink-secondary">
                    Showing direct &amp; transitive dependencies
                  </span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-app-table-header text-ink-secondary uppercase tracking-wider border-b border-line font-mono text-xs">
                      <tr>
                        <th className="py-3.5 px-4">Dependency</th>
                        <th className="py-3.5 px-4">Ecosystem</th>
                        <th className="py-3.5 px-4">Type</th>
                        <th className="py-3.5 px-4">Base Version (A)</th>
                        <th className="py-3.5 px-4">Target Version (B)</th>
                        <th className="py-3.5 px-4">SemVer Drift</th>
                        <th className="py-3.5 px-4">Breaking Risk</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line-subtle font-mono">
                      {filteredChanges && filteredChanges.length > 0 ? (
                        filteredChanges.map((vc, i) => (
                          <tr key={i} className="hover:bg-app-table-hover transition">
                            <td className="py-3.5 px-4 font-bold text-ink-primary">{vc.name}</td>
                            <td className="py-3.5 px-4 text-ink-secondary capitalize">{vc.ecosystem || "n/a"}</td>
                            <td className="py-3.5 px-4">
                              <span
                                className={`px-2.5 py-1 rounded text-xs font-semibold ${
                                  vc.is_direct
                                    ? "bg-[var(--accent-tint)] text-accent-primary border border-[var(--accent-border)]"
                                    : "bg-app-elevated text-ink-secondary border border-line"
                                }`}
                              >
                                {vc.is_direct ? "DIRECT" : "TRANSITIVE"}
                              </span>
                            </td>
                            <td className="py-3.5 px-4 text-ink-secondary">v{vc.version_before || vc.version_a}</td>
                            <td className="py-3.5 px-4 font-bold text-ink-primary">v{vc.version_after || vc.version_b}</td>
                            <td className="py-3.5 px-4">
                              <span
                                className={`px-2.5 py-1 rounded text-xs font-bold uppercase tracking-wider ${
                                  vc.drift_type === "major"
                                    ? "sev-badge-critical"
                                    : vc.drift_type === "minor"
                                    ? "sev-badge-medium"
                                    : vc.drift_type === "patch"
                                    ? "sev-badge-success"
                                    : "sev-badge-unknown"
                                }`}
                              >
                                {vc.drift_type}
                              </span>
                            </td>
                            <td className="py-3.5 px-4 text-sm font-sans">
                              {vc.drift_type === "major" ? (
                                <span className="text-severity-critical font-semibold">High Potential Breakage</span>
                              ) : vc.drift_type === "minor" ? (
                                <span className="text-severity-medium">New API Features</span>
                              ) : (
                                <span className="text-severity-success">Safe Bugfix</span>
                              )}
                            </td>
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan={7} className="text-center py-8 text-ink-secondary font-sans">
                            No component version differences found matching current filters.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="glass-card rounded-2xl p-6 space-y-3.5">
                  <h4 className="text-base font-bold text-severity-success flex items-center gap-2">
                    <PlusCircle className="w-5 h-5" />
                    Newly Introduced Dependencies ({diffResult.added_components.length})
                  </h4>
                  {diffResult.added_components.length > 0 ? (
                    <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                      {diffResult.added_components.map((c, i) => (
                        <div
                          key={i}
                          className="flex items-center justify-between p-3 rounded-xl bg-app-main border border-line text-sm font-mono"
                        >
                          <span className="font-semibold text-ink-primary">{c.name}</span>
                          <span className="sev-badge-success px-2.5 py-0.5 rounded text-xs font-bold">
                            v{c.version}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-ink-secondary italic">No new packages introduced.</p>
                  )}
                </div>

                <div className="glass-card rounded-2xl p-6 space-y-3.5">
                  <h4 className="text-base font-bold text-severity-critical flex items-center gap-2">
                    <MinusCircle className="w-5 h-5" />
                    Removed Dependencies ({diffResult.removed_components.length})
                  </h4>
                  {diffResult.removed_components.length > 0 ? (
                    <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                      {diffResult.removed_components.map((c, i) => (
                        <div
                          key={i}
                          className="flex items-center justify-between p-3 rounded-xl bg-app-main border border-line text-sm font-mono"
                        >
                          <span className="font-semibold text-ink-primary">{c.name}</span>
                          <span className="sev-badge-critical px-2.5 py-0.5 rounded text-xs font-bold">
                            v{c.version}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-ink-secondary italic">No packages removed.</p>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* 2. Hierarchical Tree View */}
          {viewMode === "tree" && (
            <div className="glass-card rounded-2xl p-6 space-y-6">
              <div>
                <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2">
                  <ListTree className="w-5 h-5 text-accent-primary" />
                  Hierarchical Dependency Drift Tree
                </h3>
                <p className="text-sm text-ink-secondary mt-0.5">
                  Visualizing root direct dependencies vs deep transitive version alterations.
                </p>
              </div>

              <div className="space-y-3">
                <div className="text-xs font-bold uppercase tracking-wider text-accent-primary flex items-center gap-2">
                  <span>ROOT / DIRECT DEPENDENCIES ({diffResult.direct_drift.length})</span>
                </div>
                <div className="space-y-2.5 pl-4 border-l-2 border-[var(--accent-border)]">
                  {diffResult.direct_drift.map((item, i) => (
                    <div
                      key={i}
                      className="p-3.5 rounded-xl bg-app-main border border-line flex items-center justify-between text-sm font-mono"
                    >
                      <div className="flex items-center gap-3">
                        <span className="text-accent-primary font-bold">├── {item.name}</span>
                        <span className="text-ink-secondary text-xs">{item.purl_after || item.ecosystem}</span>
                      </div>
                      <div className="flex items-center gap-2.5">
                        <span className="text-ink-secondary">v{item.version_before}</span>
                        <ArrowRight className="w-4 h-4 text-ink-muted" />
                        <span className="text-ink-primary font-bold">v{item.version_after}</span>
                        <span
                          className={`text-xs px-2.5 py-0.5 rounded font-bold uppercase ${
                            item.drift_type === "major"
                              ? "sev-badge-critical"
                              : item.drift_type === "minor"
                              ? "sev-badge-medium"
                              : "sev-badge-success"
                          }`}
                        >
                          {item.drift_type}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-3 pt-4">
                <div className="text-xs font-bold uppercase tracking-wider text-ink-secondary flex items-center gap-2">
                  <span>TRANSITIVE / SUB-DEPENDENCIES ({diffResult.transitive_drift.length})</span>
                </div>
                <div className="space-y-2.5 pl-4 border-l-2 border-line">
                  {diffResult.transitive_drift.map((item, i) => (
                    <div
                      key={i}
                      className="p-3 rounded-xl bg-app-main border border-line flex items-center justify-between text-sm font-mono"
                    >
                      <div className="flex items-center gap-2">
                        <span className="text-ink-secondary">└── {item.name}</span>
                      </div>
                      <div className="flex items-center gap-2.5">
                        <span className="text-ink-secondary">v{item.version_before}</span>
                        <ArrowRight className="w-4 h-4 text-ink-muted" />
                        <span className="text-ink-primary font-bold">v{item.version_after}</span>
                        <span className="text-xs px-2 py-0.5 rounded bg-app-elevated text-ink-primary border border-line">
                          {item.drift_type}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* 3. Timeline View */}
          {viewMode === "timeline" && (
            <div className="glass-card rounded-2xl p-6 space-y-6">
              <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2">
                <History className="w-5 h-5 text-accent-primary" />
                Release Progression Timeline
              </h3>

              <div className="relative pl-8 space-y-8 before:absolute before:left-3.5 before:top-3 before:bottom-3 before:w-0.5 before:bg-line">
                <div className="relative">
                  <div className="absolute -left-[27px] top-1.5 w-4 h-4 rounded-full bg-app-card border-2 border-accent-primary" />
                  <div className="p-4 rounded-xl bg-app-main border border-line space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-accent-primary">BASE RELEASE: {diffResult.sbom_a.name}</span>
                      <span className="text-xs text-ink-secondary font-mono">
                        {new Date(diffResult.sbom_a.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-sm text-ink-primary">
                      Version: {diffResult.sbom_a.version} • Components: {diffResult.sbom_a.component_count}
                    </p>
                  </div>
                </div>

                <div className="relative">
                  <div className="absolute -left-[27px] top-1.5 w-4 h-4 rounded-full bg-accent-primary border-2 border-app-card" />
                  <div className="p-4 rounded-xl bg-app-main border border-[var(--accent-border)] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold text-ink-primary">TARGET RELEASE: {diffResult.sbom_b.name}</span>
                      <span className="text-xs text-ink-secondary font-mono">
                        {new Date(diffResult.sbom_b.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-sm text-ink-primary">
                      Version: {diffResult.sbom_b.version} • Components: {diffResult.sbom_b.component_count}
                    </p>
                    <div className="pt-2 text-sm text-accent-primary font-mono">
                      Delta: {diffResult.summary}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {loading && (
        <div className="glass-card p-12 rounded-2xl text-center space-y-3">
          <GitCompare className="w-9 h-9 text-accent-primary animate-spin mx-auto" />
          <h3 className="text-lg font-bold text-ink-primary">
            Analyzing Version Drift...
          </h3>
          <p className="text-sm text-ink-secondary">
            Comparing components, SemVer version leaps, and supply chain alterations.
          </p>
        </div>
      )}

      {!loading && !diffResult && (
        <div className="glass-card p-12 rounded-2xl text-center space-y-3">
          <GitCompare className="w-11 h-11 text-ink-muted mx-auto" />
          <h3 className="text-lg font-bold text-ink-primary">
            No Release Comparison Active
          </h3>
          <p className="text-sm text-ink-secondary max-w-md mx-auto">
            Select a Base Release (SBOM A) and Target Release (SBOM B) above, or search by name and press Enter to display the diff report.
          </p>
        </div>
      )}
    </div>
  );
};
