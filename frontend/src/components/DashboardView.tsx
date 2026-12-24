import React, { useEffect, useState } from "react";
import {
  ShieldAlert,
  Boxes,
  FileCheck2,
  ArrowUpRight,
  Activity,
  Layers,
  Flame,
  Download,
  Cloud,
  CheckCircle2,
  XCircle,
  Box,
  Server,
} from "lucide-react";
import { CloudSecuritySummary, DashboardStats } from "../types";
import { api } from "../services/api";

interface DashboardProps {
  stats: DashboardStats | null;
  onNavigate: (view: string) => void;
}

export const DashboardView: React.FC<DashboardProps> = ({ stats, onNavigate }) => {
  const [cloudSummary, setCloudSummary] = useState<CloudSecuritySummary | null>(null);

  useEffect(() => {
    api
      .getCloudSummary()
      .then((res) => setCloudSummary(res))
      .catch(() => setCloudSummary(null));
  }, [stats]);

  if (!stats) {
    return (
      <div className="text-center py-20 text-ink-secondary font-mono text-base animate-pulse">
        Loading real-time security telemetry...
      </div>
    );
  }

  const exportReport = (format: "json" | "csv") => {
    let content = "";
    let mime = "";
    let filename = `sbomguard-telemetry-${new Date().toISOString().slice(0, 10)}`;

    if (format === "json") {
      content = JSON.stringify(stats, null, 2);
      mime = "application/json";
      filename += ".json";
    } else {
      content =
        "Metric,Value\n" +
        `Total SBOMs,${stats.total_sboms}\n` +
        `Total Dependencies,${stats.total_components}\n` +
        `Total Scans,${stats.total_scans}\n` +
        `Total Vulnerabilities,${stats.total_vulnerabilities}\n` +
        `Critical,${stats.critical_vulns}\n` +
        `High,${stats.high_vulns}\n` +
        `Medium,${stats.medium_vulns}\n` +
        `Low,${stats.low_vulns}\n` +
        `Average Risk Score,${stats.avg_risk_score}\n`;
      mime = "text/csv";
      filename += ".csv";
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
  };

  const totalDeps = (stats.dependency_ratio.direct || 0) + (stats.dependency_ratio.transitive || 0);
  const directPct = totalDeps > 0 ? Math.round((stats.dependency_ratio.direct / totalDeps) * 100) : 50;

  return (
    <div className="space-y-6">
      {/* Executive Security Posture Hero Bar */}
      <div className="glass-card p-6 rounded-2xl border border-[var(--accent-border)] flex flex-col xl:flex-row xl:items-center justify-between gap-5">
        <div className="min-w-0">
          <h1 className="text-[22px] lg:text-[24px] font-extrabold tracking-tight text-ink-primary">
            Unified Security &amp; Risk Command Center
          </h1>
          <p className="text-[14px] text-ink-secondary mt-0.5">
            End-to-end telemetry across Application SBOMs, Container Images, Infrastructure-as-Code, and Cloud Policies.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            onClick={() => onNavigate("cloud")}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl btn-gradient text-sm shadow-card transition cursor-pointer"
          >
            <Cloud className="w-4 h-4" />
            Cloud Security Gate
            <ArrowUpRight className="w-4 h-4" />
          </button>
          <button
            onClick={() => exportReport("csv")}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-app-card border border-line text-sm font-medium text-ink-primary hover:border-accent-primary hover:bg-app-elevated transition cursor-pointer"
          >
            <Download className="w-4 h-4 text-ink-secondary" />
            CSV Export
          </button>
          <button
            onClick={() => exportReport("json")}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-sm font-semibold text-accent-primary hover:bg-app-elevated transition cursor-pointer"
          >
            <Download className="w-4 h-4" />
            JSON Telemetry
          </button>
        </div>
      </div>

      {/* ═══════════════════════════════════════════════════════════════════ */}
      {/* SECTION 1: SOFTWARE SUPPLY CHAIN & SBOM SECURITY ANALYTICS          */}
      {/* ═══════════════════════════════════════════════════════════════════ */}
      <div className="space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-line pb-3">
          <div className="flex items-center gap-2.5">
            <span className="px-2.5 py-1 rounded-lg bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary text-xs font-mono font-bold uppercase tracking-wider">
              Module 1
            </span>
            <h2 className="text-[20px] font-bold text-ink-primary">
              Software Supply Chain &amp; SBOM Security
            </h2>
          </div>
          <button
            onClick={() => onNavigate("sboms")}
            className="text-sm text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-semibold cursor-pointer self-start sm:self-auto"
          >
            Open SBOM Repository <ArrowUpRight className="w-4 h-4" />
          </button>
        </div>

        {/* SBOM Telemetry KPI Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="glass-card p-6 rounded-2xl space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">Cataloged SBOMs</span>
            <div className="p-2.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary">
              <FileCheck2 className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-ink-primary font-mono tabular-nums">{stats.total_sboms}</span>
            <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-success">
              Active Repos
            </span>
          </div>
        </div>

        <div className="glass-card p-6 rounded-2xl space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">Dependencies Monitored</span>
            <div className="p-2.5 rounded-xl bg-[#60A5FA]/15 border border-[#60A5FA]/35 text-severity-low">
              <Boxes className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-ink-primary font-mono tabular-nums">{stats.total_components}</span>
            <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-low">
              Direct &amp; Transitive
            </span>
          </div>
        </div>

        <div className="glass-card p-6 rounded-2xl space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">Known CVEs &amp; GHSA</span>
            <div className="p-2.5 rounded-xl bg-[#F43F5E]/15 border border-[#F43F5E]/35 text-severity-critical">
              <ShieldAlert className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-severity-critical font-mono tabular-nums">{stats.total_vulnerabilities}</span>
            <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-critical">
              {stats.critical_vulns} Critical
            </span>
          </div>
        </div>

        <div className="glass-card p-6 rounded-2xl space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">Avg Risk Exposure</span>
            <div className="p-2.5 rounded-xl bg-[#F97316]/15 border border-[#F97316]/35 text-severity-high">
              <Activity className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline justify-between">
            <span className="text-3xl font-extrabold text-severity-high font-mono tabular-nums">
              {stats.avg_risk_score} <span className="text-sm text-ink-secondary font-normal">/ 100</span>
            </span>
            <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-high">
              Weighted EPSS
            </span>
          </div>
        </div>
      </div>

      {/* Main Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 glass-card rounded-2xl p-6 space-y-5">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
              <ShieldAlert className="w-5 h-5 text-accent-primary" />
              Vulnerability Severity Distribution
            </h3>
            <span className="text-sm text-ink-secondary font-mono">
              Total Identified: <strong className="text-ink-primary">{stats.total_vulnerabilities}</strong>
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="p-4 rounded-xl sev-badge-critical space-y-1.5">
              <div className="text-xs font-bold uppercase tracking-wider">CRITICAL</div>
              <div className="text-3xl font-extrabold font-mono tabular-nums">{stats.critical_vulns}</div>
              <div className="text-xs text-ink-secondary">CVSS 9.0 - 10.0</div>
            </div>

            <div className="p-4 rounded-xl sev-badge-high space-y-1.5">
              <div className="text-xs font-bold uppercase tracking-wider">HIGH</div>
              <div className="text-3xl font-extrabold font-mono tabular-nums">{stats.high_vulns}</div>
              <div className="text-xs text-ink-secondary">CVSS 7.0 - 8.9</div>
            </div>

            <div className="p-4 rounded-xl sev-badge-medium space-y-1.5">
              <div className="text-xs font-bold uppercase tracking-wider">MEDIUM</div>
              <div className="text-3xl font-extrabold font-mono tabular-nums">{stats.medium_vulns}</div>
              <div className="text-xs text-ink-secondary">CVSS 4.0 - 6.9</div>
            </div>

            <div className="p-4 rounded-xl sev-badge-low space-y-1.5">
              <div className="text-xs font-bold uppercase tracking-wider">LOW</div>
              <div className="text-3xl font-extrabold font-mono tabular-nums">{stats.low_vulns}</div>
              <div className="text-xs text-ink-secondary">CVSS 0.1 - 3.9</div>
            </div>
          </div>

          <div className="space-y-1.5 pt-2">
            <div className="h-3.5 w-full rounded-full bg-app-main border border-line overflow-hidden flex">
              <div
                style={{ width: `${stats.total_vulnerabilities > 0 ? (stats.critical_vulns / stats.total_vulnerabilities) * 100 : 0}%` }}
                className="bg-severity-critical h-full"
                title="Critical"
              />
              <div
                style={{ width: `${stats.total_vulnerabilities > 0 ? (stats.high_vulns / stats.total_vulnerabilities) * 100 : 0}%` }}
                className="bg-severity-high h-full"
                title="High"
              />
              <div
                style={{ width: `${stats.total_vulnerabilities > 0 ? (stats.medium_vulns / stats.total_vulnerabilities) * 100 : 0}%` }}
                className="bg-severity-medium h-full"
                title="Medium"
              />
              <div
                style={{ width: `${stats.total_vulnerabilities > 0 ? (stats.low_vulns / stats.total_vulnerabilities) * 100 : 0}%` }}
                className="bg-severity-low h-full"
                title="Low"
              />
            </div>
          </div>
        </div>

        <div className="lg:col-span-4 glass-card rounded-2xl p-6 space-y-5">
          <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
            <Layers className="w-5 h-5 text-accent-secondary" />
            Supply Chain Structure
          </h3>

          <div className="space-y-2.5">
            <div className="flex justify-between text-sm font-medium text-ink-secondary">
              <span>Direct ({stats.dependency_ratio.direct})</span>
              <span>Transitive ({stats.dependency_ratio.transitive})</span>
            </div>
            <div className="h-2.5 w-full rounded-full bg-app-main border border-line overflow-hidden flex">
              <div style={{ width: `${directPct}%` }} className="bg-accent-primary h-full" />
              <div style={{ width: `${100 - directPct}%` }} className="bg-severity-low h-full" />
            </div>
          </div>

          <div className="space-y-2.5 pt-3 border-t border-line">
            <span className="text-xs font-bold uppercase tracking-wider text-ink-secondary block">Package Registries</span>
            {Object.entries(stats.ecosystem_distribution).map(([eco, count], idx) => (
              <div key={idx} className="flex items-center justify-between text-sm font-mono">
                <span className="capitalize text-ink-primary">{eco}</span>
                <span className="font-bold text-accent-primary">{count} packages</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Highest Priority Vulnerable Dependencies */}
      <div className="glass-card rounded-2xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
            <Flame className="w-5 h-5 text-severity-critical" />
            Highest Priority Vulnerable Dependencies
          </h3>
          <button
            onClick={() => onNavigate("remediation")}
            className="text-sm text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-semibold cursor-pointer"
          >
            Open Remediation Center <ArrowUpRight className="w-4 h-4" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-app-table-header text-ink-secondary uppercase tracking-wider font-mono text-xs border-b border-line">
              <tr>
                <th className="py-3.5 px-4">Component</th>
                <th className="py-3.5 px-4">Vulnerability Count</th>
                <th className="py-3.5 px-4">Max CVSS Score</th>
                <th className="py-3.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle font-mono">
              {stats.top_vulnerable_components.length > 0 ? (
                stats.top_vulnerable_components.map((c, i) => (
                  <tr key={i} className="hover:bg-app-table-hover transition">
                    <td className="py-3.5 px-4 font-bold text-ink-primary">{c.affected_component}</td>
                    <td className="py-3.5 px-4 text-severity-critical font-bold">{c.vuln_count} CVEs</td>
                    <td className="py-3.5 px-4">
                      <span className="px-2.5 py-1 rounded-md sev-badge-critical font-bold text-xs">
                        {c.max_cvss}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-right font-sans">
                      <button
                        onClick={() => onNavigate("remediation")}
                        className="px-3.5 py-1.5 rounded-lg bg-[var(--accent-tint)] hover:bg-app-elevated border border-[var(--accent-border)] text-accent-primary text-xs font-semibold transition cursor-pointer"
                      >
                        Remediate
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={4} className="text-center py-6 text-ink-secondary font-sans">
                    No vulnerable components recorded.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      </div>

      {/* ═══════════════════════════════════════════════════════════════════ */}
      {/* SECTION 2: CLOUD SECURITY & DEPLOYMENT GATE                         */}
      {/* ═══════════════════════════════════════════════════════════════════ */}
      <div className="space-y-5 pt-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-line pb-3">
          <div className="flex items-center gap-2.5">
            <span className="px-2.5 py-1 rounded-lg bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary text-xs font-mono font-bold uppercase tracking-wider">
              Module 2
            </span>
            <h2 className="text-[20px] font-bold text-ink-primary flex items-center gap-2">
              <Cloud className="w-5 h-5 text-accent-primary" />
              Cloud Security &amp; Deployment Gate
            </h2>
          </div>
          <button
            onClick={() => onNavigate("cloud")}
            className="text-sm text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-semibold cursor-pointer self-start sm:self-auto"
          >
            Open Cloud Security Module <ArrowUpRight className="w-4 h-4" />
          </button>
        </div>

        {/* Dedicated Cloud Security KPI Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          <div className="glass-card p-6 rounded-2xl space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-ink-secondary">Deployment Readiness</span>
              <div className="p-2.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary">
                <Cloud className="w-5 h-5" />
              </div>
            </div>
            <div className="flex items-baseline justify-between gap-2">
              {cloudSummary?.gate?.verdict === "PASS" ? (
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-xl sev-badge-success text-lg font-extrabold font-mono">
                  <CheckCircle2 className="w-4 h-4" />
                  PASS
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-xl sev-badge-critical text-lg font-extrabold font-mono">
                  <XCircle className="w-4 h-4" />
                  {cloudSummary?.gate ? "FAIL" : "N/A"}
                </span>
              )}
              <span className="text-xs text-ink-secondary font-mono">
                {cloudSummary?.gate
                  ? `${cloudSummary.gate.passed_policies.length}/${cloudSummary.gate.passed_policies.length + cloudSummary.gate.failed_policies.length} rules`
                  : "Policy Gate"}
              </span>
            </div>
          </div>

          <div className="glass-card p-6 rounded-2xl space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-ink-secondary">Cloud Deployment Risk</span>
              <div className="p-2.5 rounded-xl bg-[#F97316]/15 border border-[#F97316]/35 text-severity-high">
                <Activity className="w-5 h-5" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-3xl font-extrabold text-severity-high font-mono tabular-nums">
                {cloudSummary?.gate
                  ? cloudSummary.gate.cloud_deployment_risk_score.toFixed(1)
                  : "0.0"}{" "}
                <span className="text-sm text-ink-secondary font-normal">/ 100</span>
              </span>
              <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-critical">
                {cloudSummary?.gate?.totals.critical ?? 0} Crit · {cloudSummary?.gate?.totals.high ?? 0} High
              </span>
            </div>
          </div>

          <div className="glass-card p-6 rounded-2xl space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-ink-secondary">Container Image Risk</span>
              <div className="p-2.5 rounded-xl bg-[#60A5FA]/15 border border-[#60A5FA]/35 text-severity-low">
                <Box className="w-5 h-5" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-3xl font-extrabold text-ink-primary font-mono tabular-nums">
                {cloudSummary?.gate?.domain_scores.container_risk !== null &&
                cloudSummary?.gate?.domain_scores.container_risk !== undefined
                  ? cloudSummary.gate.domain_scores.container_risk.toFixed(1)
                  : "N/A"}
              </span>
              <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-low">
                Trivy / Syft
              </span>
            </div>
          </div>

          <div className="glass-card p-6 rounded-2xl space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-ink-secondary">IaC &amp; Config Risk</span>
              <div className="p-2.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary">
                <Server className="w-5 h-5" />
              </div>
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-3xl font-extrabold text-ink-primary font-mono tabular-nums">
                {cloudSummary?.gate?.domain_scores.iac_risk !== null &&
                cloudSummary?.gate?.domain_scores.iac_risk !== undefined
                  ? cloudSummary.gate.domain_scores.iac_risk.toFixed(1)
                  : "N/A"}
              </span>
              <span className="text-xs font-semibold px-2.5 py-0.5 rounded-md sev-badge-medium">
                Checkov / CSPM
              </span>
            </div>
          </div>
        </div>

        {/* Recent Cloud Security Scans Snapshot */}
        <div className="glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
              <Cloud className="w-5 h-5 text-accent-primary" />
              Recent Cloud Security Scans
            </h3>
            <button
              onClick={() => onNavigate("cloud")}
              className="text-sm text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-semibold cursor-pointer"
            >
              Inspect Findings &amp; Download JSON <ArrowUpRight className="w-4 h-4" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-app-table-header text-ink-secondary uppercase tracking-wider font-mono text-xs border-b border-line">
                <tr>
                  <th className="py-3.5 px-4">Domain</th>
                  <th className="py-3.5 px-4">Target Artifact</th>
                  <th className="py-3.5 px-4">Scanner Engine</th>
                  <th className="py-3.5 px-4">Findings</th>
                  <th className="py-3.5 px-4 text-right">Risk Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle font-mono">
                {cloudSummary?.recent_scans && cloudSummary.recent_scans.length > 0 ? (
                  cloudSummary.recent_scans.slice(0, 5).map((cs) => (
                    <tr
                      key={cs.id}
                      onClick={() => onNavigate("cloud")}
                      className="hover:bg-app-table-hover transition cursor-pointer"
                    >
                      <td className="py-3.5 px-4">
                        <span className="px-2.5 py-0.5 rounded-md bg-app-elevated border border-line text-xs uppercase text-accent-primary font-semibold">
                          {cs.scan_domain}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 font-bold text-ink-primary">{cs.target}</td>
                      <td className="py-3.5 px-4 text-ink-secondary">{cs.scanner_tool}</td>
                      <td className="py-3.5 px-4 text-ink-primary">
                        {cs.critical_count}C / {cs.high_count}H / {cs.medium_count}M ({cs.total_findings})
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <span
                          className={`px-2.5 py-1 rounded-md font-bold text-xs ${
                            cs.risk_score >= 70
                              ? "sev-badge-critical"
                              : cs.risk_score >= 30
                              ? "sev-badge-high"
                              : "sev-badge-success"
                          }`}
                        >
                          {cs.risk_score} / 100
                        </span>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5} className="text-center py-6 text-ink-secondary font-sans">
                      No cloud scans recorded yet. Click Open Cloud Security Module to scan containers, IaC, or configs.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
