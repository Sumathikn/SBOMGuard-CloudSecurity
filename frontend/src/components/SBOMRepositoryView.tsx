import React, { useState, useEffect } from "react";
import {
  Boxes,
  FileCheck2,
  Trash2,
  Download,
  Search,
} from "lucide-react";
import { SBOM, SBOMFormat } from "../types";
import { api } from "../services/api";

interface SBOMRepositoryProps {
  sboms: SBOM[];
  onRefresh: () => void;
  onNavigateToScan: (sbomId: string) => void;
  onNavigateToDiff: (sbomA: string) => void;
  initialSearch?: string;
}

export const SBOMRepositoryView: React.FC<SBOMRepositoryProps> = ({
  sboms,
  onRefresh,
  onNavigateToScan,
  onNavigateToDiff,
  initialSearch = "",
}) => {
  const [searchTerm, setSearchTerm] = useState(initialSearch);
  const [selectedFormat, setSelectedFormat] = useState<"all" | SBOMFormat>("all");
  const [deletingId, setDeletingId] = useState<string | null>(null);

  useEffect(() => {
    if (initialSearch !== undefined) {
      setSearchTerm(initialSearch);
    }
  }, [initialSearch]);

  const filtered = sboms.filter((s) => {
    const matchesSearch =
      s.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      (s.source_file && s.source_file.toLowerCase().includes(searchTerm.toLowerCase()));
    const matchesFormat = selectedFormat === "all" || s.format.toLowerCase() === selectedFormat;
    return matchesSearch && matchesFormat;
  });

  const handleDelete = async (id: string) => {
    if (!confirm("Are you sure you want to permanently delete this SBOM artifact?")) return;
    setDeletingId(id);
    try {
      await api.deleteSBOM(id);
      onRefresh();
    } catch (err) {
      alert("Failed to delete SBOM: " + err);
    } finally {
      setDeletingId(null);
    }
  };

  const downloadJson = async (id: string, name: string) => {
    try {
      const data = await api.getSBOM(id);
      const blob = new Blob([JSON.stringify(data.raw_document || data, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${name.toLowerCase().replace(/\s+/g, "-")}-sbom.json`;
      a.click();
    } catch (err) {
      alert("Failed to download SBOM JSON: " + err);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-[28px] lg:text-[30px] font-extrabold text-ink-primary flex items-center gap-2.5">
            <Boxes className="w-6 h-6 text-accent-primary" />
            Software Bill of Materials Repository
          </h1>
          <p className="text-[15px] text-ink-secondary mt-1">
            Cataloged software manifests with PURL indexing and NTIA quality scoring.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-sm font-mono text-ink-secondary">
            Total Cataloged: <strong className="text-ink-primary">{sboms.length}</strong>
          </span>
        </div>
      </div>

      {/* Search & Filter Toolbar */}
      <div className="glass-card p-5 rounded-2xl flex flex-wrap items-center justify-between gap-4">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-muted" />
          <input
            type="text"
            placeholder="Search SBOMs by name or source manifest..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-app-main text-sm text-ink-primary pl-10 pr-4 py-2.5 rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 placeholder:text-ink-muted"
          />
        </div>

        <div className="flex items-center gap-2">
          <span className="text-sm text-ink-secondary">Format:</span>
          {(["all", "cyclonedx", "spdx", "swid"] as const).map((fmt) => (
            <button
              key={fmt}
              onClick={() => setSelectedFormat(fmt)}
              className={`px-3.5 py-2 rounded-xl text-xs font-semibold uppercase transition cursor-pointer ${
                selectedFormat === fmt
                  ? "control-active border"
                  : "bg-app-main text-ink-secondary border border-line hover:text-ink-primary hover:bg-app-elevated"
              }`}
            >
              {fmt}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="glass-card rounded-2xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm font-sans">
            <thead className="bg-app-table-header text-ink-secondary uppercase tracking-wider font-mono text-xs border-b border-line">
              <tr>
                <th className="py-3.5 px-4">Artifact / Release Name</th>
                <th className="py-3.5 px-4">Standard</th>
                <th className="py-3.5 px-4">Source File</th>
                <th className="py-3.5 px-4">Components</th>
                <th className="py-3.5 px-4">Quality Score</th>
                <th className="py-3.5 px-4">Cataloged Date</th>
                <th className="py-3.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle font-mono">
              {filtered.length > 0 ? (
                filtered.map((s) => (
                  <tr key={s.id} className="hover:bg-app-table-hover transition">
                    <td className="py-4 px-4 font-bold text-ink-primary flex items-center gap-2.5">
                      <FileCheck2 className="w-4 h-4 text-accent-primary shrink-0" />
                      <span>{s.name}</span>
                    </td>
                    <td className="py-4 px-4 uppercase text-accent-secondary font-semibold">{s.format}</td>
                    <td className="py-4 px-4 text-ink-secondary">{s.source_file || "n/a"}</td>
                    <td className="py-4 px-4 text-ink-primary font-bold tabular-nums">{s.component_count}</td>
                    <td className="py-4 px-4">
                      <span className="px-2.5 py-1 rounded-md sev-badge-success text-xs font-bold tabular-nums">
                        {s.quality_score}%
                      </span>
                    </td>
                    <td className="py-4 px-4 text-ink-secondary">
                      {new Date(s.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-4 px-4 text-right space-x-1.5 font-sans">
                      <button
                        onClick={() => onNavigateToScan(s.id)}
                        className="px-3 py-1.5 rounded-lg sev-badge-critical hover:bg-[#F43F5E]/25 text-xs font-semibold transition cursor-pointer"
                        title="Scan For Vulnerabilities"
                      >
                        Scan
                      </button>
                      <button
                        onClick={() => onNavigateToDiff(s.id)}
                        className="px-3 py-1.5 rounded-lg bg-app-elevated hover:border-accent-primary text-ink-primary border border-line text-xs font-semibold transition cursor-pointer"
                        title="Compare Diff"
                      >
                        Diff
                      </button>
                      <button
                        onClick={() => downloadJson(s.id, s.name)}
                        className="p-2 rounded-lg bg-app-elevated hover:border-accent-primary text-ink-secondary hover:text-accent-primary border border-line transition inline-block align-middle cursor-pointer"
                        title="Download JSON Document"
                      >
                        <Download className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => handleDelete(s.id)}
                        disabled={deletingId === s.id}
                        className="p-2 rounded-lg bg-app-elevated hover:bg-[#F43F5E]/20 text-ink-secondary hover:text-severity-critical border border-line transition inline-block align-middle disabled:opacity-50 cursor-pointer"
                        title="Delete SBOM"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="text-center py-10 text-ink-secondary font-sans">
                    No SBOMs found. Use &ldquo;Generate SBOM&rdquo; to ingest your first manifest.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
