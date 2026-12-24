import React from "react";
import {
  ShieldAlert,
  TrendingUp,
  AlertTriangle,
  Clock,
  Flame,
  CheckCircle2,
  ArrowUpRight,
  BarChart3,
  Activity,
  Eye,
} from "lucide-react";
import { DashboardStats, ScanResult } from "../types";

interface SecurityInsightsProps {
  stats: DashboardStats | null;
  scans: ScanResult[];
  onNavigate: (view: string) => void;
}

export const SecurityInsightsView: React.FC<SecurityInsightsProps> = ({ stats, scans, onNavigate }) => {
  if (!stats) {
    return (
      <div className="text-center py-20 text-ink-secondary font-mono text-base animate-pulse">
        Loading security intelligence data...
      </div>
    );
  }

  const totalVulns = stats.total_vulnerabilities;
  const severityData = [
    { label: "Critical", count: stats.critical_vulns, color: "bg-severity-critical", textColor: "text-severity-critical" },
    { label: "High", count: stats.high_vulns, color: "bg-severity-high", textColor: "text-severity-high" },
    { label: "Medium", count: stats.medium_vulns, color: "bg-severity-medium", textColor: "text-severity-medium" },
    { label: "Low", count: stats.low_vulns, color: "bg-severity-low", textColor: "text-severity-low" },
  ];

  const riskLevel = stats.avg_risk_score >= 70 ? "Critical" : stats.avg_risk_score >= 50 ? "High" : stats.avg_risk_score >= 25 ? "Moderate" : "Low";
  const riskColor = stats.avg_risk_score >= 70 ? "text-severity-critical" : stats.avg_risk_score >= 50 ? "text-severity-high" : stats.avg_risk_score >= 25 ? "text-severity-medium" : "text-severity-success";

  const kevVulns: Array<{ id: string; component: string; severity: string; cvss: number }> = [];
  scans.forEach(s => {
    s.risk_assessments?.forEach(r => {
      r.vulnerabilities?.forEach(v => {
        if (v.in_kev && !kevVulns.find(k => k.id === v.id)) {
          kevVulns.push({ id: v.id, component: v.affected_component, severity: v.severity, cvss: v.cvss_score });
        }
      });
    });
  });

  const recentScans = [...(stats.recent_scans || [])].sort((a, b) =>
    new Date(b.scanned_at).getTime() - new Date(a.scanned_at).getTime()
  ).slice(0, 8);

  const maxSeverity = Math.max(...severityData.map(d => d.count), 1);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-[28px] lg:text-[30px] font-extrabold text-ink-primary flex items-center gap-2.5">
            <Eye className="w-6 h-6 text-accent-primary" />
            Security Insights &amp; Risk Overview
          </h1>
          <p className="text-[15px] text-ink-secondary mt-1">
            Aggregated security posture, threat signals, and vulnerability trends across all scanned SBOMs.
          </p>
        </div>
        <button
          onClick={() => onNavigate("remediation")}
          className="flex items-center gap-2 px-5 py-2.5 rounded-xl btn-gradient text-sm shadow-card cursor-pointer shrink-0"
        >
          <ShieldAlert className="w-4 h-4" />
          Open Remediation Center
        </button>
      </div>

      {/* Top-Level Risk Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="glass-card p-6 rounded-2xl space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">Overall Risk Level</span>
            <div className="p-2.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary">
              <Activity className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className={`text-3xl font-extrabold font-mono ${riskColor}`}>{riskLevel}</span>
          </div>
          <div className="text-xs text-ink-secondary font-mono">
            Score: {stats.avg_risk_score}/100 (Weighted EPSS)
          </div>
        </div>

        <div className="glass-card p-6 rounded-2xl space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">Total Vulnerabilities</span>
            <div className="p-2.5 rounded-xl bg-[#F43F5E]/15 border border-[#F43F5E]/35 text-severity-critical">
              <ShieldAlert className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-3xl font-extrabold font-mono tabular-nums text-severity-critical">{totalVulns}</span>
            <span className="text-sm text-ink-secondary">across {stats.total_scans} scans</span>
          </div>
        </div>

        <div className="glass-card p-6 rounded-2xl space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">SBOMs Analyzed</span>
            <div className="p-2.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] text-accent-primary">
              <BarChart3 className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-3xl font-extrabold font-mono tabular-nums text-ink-primary">{stats.total_sboms}</span>
            <span className="text-sm text-ink-secondary">{stats.total_components} components</span>
          </div>
        </div>

        <div className="glass-card p-6 rounded-2xl space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-ink-secondary">CISA KEV Alerts</span>
            <div className="p-2.5 rounded-xl bg-[#F97316]/15 border border-[#F97316]/35 text-severity-high">
              <Flame className="w-5 h-5" />
            </div>
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-3xl font-extrabold font-mono tabular-nums text-severity-high">{kevVulns.length}</span>
            <span className="text-sm text-ink-secondary">actively exploited</span>
          </div>
        </div>
      </div>

      {/* Severity Distribution Chart + Top Vulnerable Components */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 glass-card rounded-2xl p-6 space-y-5">
          <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
            <BarChart3 className="w-5 h-5 text-accent-primary" />
            Severity Distribution
          </h3>
          <div className="space-y-4">
            {severityData.map((item) => (
              <div key={item.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-sm">
                  <span className={`font-semibold ${item.textColor}`}>{item.label}</span>
                  <span className="font-mono font-bold text-ink-primary tabular-nums">{item.count}</span>
                </div>
                <div className="h-3.5 w-full rounded-full bg-app-main border border-line overflow-hidden">
                  <div
                    className={`${item.color} h-full rounded-full transition-all duration-700`}
                    style={{ width: `${(item.count / maxSeverity) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
          <div className="pt-3 border-t border-line">
            <div className="text-xs text-ink-secondary text-center font-mono">
              Total: {totalVulns} vulnerabilities identified
            </div>
          </div>
        </div>

        <div className="lg:col-span-7 glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
              <AlertTriangle className="w-5 h-5 text-severity-critical" />
              Top 5 Most Critical Components
            </h3>
            <button
              onClick={() => onNavigate("remediation")}
              className="text-sm text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-semibold cursor-pointer"
            >
              Remediate All <ArrowUpRight className="w-4 h-4" />
            </button>
          </div>

          {stats.top_vulnerable_components.length > 0 ? (
            <div className="space-y-3">
              {stats.top_vulnerable_components.slice(0, 5).map((comp, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between p-4 rounded-xl bg-app-main border border-line hover:border-accent-primary transition"
                >
                  <div className="flex items-center gap-3.5">
                    <div className="w-8 h-8 rounded-lg sev-badge-critical flex items-center justify-center text-sm font-bold">
                      #{idx + 1}
                    </div>
                    <div>
                      <div className="text-base font-bold text-ink-primary font-mono">{comp.affected_component}</div>
                      <div className="text-xs text-ink-secondary">
                        {comp.vuln_count} vulnerabilities found
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-xs font-bold px-3 py-1 rounded-lg sev-badge-critical font-mono">
                      CVSS {comp.max_cvss}
                    </span>
                    <button
                      onClick={() => onNavigate("remediation")}
                      className="px-3.5 py-1.5 rounded-lg bg-[var(--accent-tint)] hover:bg-app-elevated border border-[var(--accent-border)] text-accent-primary text-xs font-semibold transition cursor-pointer"
                    >
                      Fix
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-8 text-center">
              <CheckCircle2 className="w-9 h-9 text-severity-success mx-auto mb-2" />
              <p className="text-base font-medium text-ink-secondary">No critical components detected</p>
            </div>
          )}
        </div>
      </div>

      {/* CISA KEV Alerts + Recent Scan Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 glass-card rounded-2xl p-6 space-y-4">
          <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
            <Flame className="w-5 h-5 text-severity-high" />
            CISA Known Exploited Vulnerabilities
          </h3>
          {kevVulns.length > 0 ? (
            <div className="space-y-2.5">
              {kevVulns.slice(0, 6).map((kev, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between p-3.5 rounded-xl bg-[#F97316]/10 border border-[#F97316]/30"
                >
                  <div>
                    <div className="text-sm font-bold text-ink-primary font-mono">{kev.id}</div>
                    <div className="text-xs text-ink-secondary">{kev.component}</div>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <span className={`text-xs font-bold uppercase px-2.5 py-0.5 rounded ${
                      kev.severity === "critical" ? "sev-badge-critical" : "sev-badge-high"
                    }`}>
                      {kev.severity}
                    </span>
                    <span className="text-sm font-mono font-bold text-severity-critical">{kev.cvss}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-6 text-center rounded-xl sev-badge-success">
              <CheckCircle2 className="w-7 h-7 text-severity-success mx-auto mb-2" />
              <p className="text-sm font-medium">No CISA KEV alerts in current scan results</p>
              <p className="text-xs text-ink-secondary mt-1">All components are clear of known actively exploited vulnerabilities.</p>
            </div>
          )}
        </div>

        <div className="lg:col-span-7 glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
              <Clock className="w-5 h-5 text-accent-primary" />
              Recent Scan Timeline
            </h3>
            <button
              onClick={() => onNavigate("scan")}
              className="text-sm text-accent-primary hover:text-accent-secondary flex items-center gap-1 font-semibold cursor-pointer"
            >
              View All Scans <ArrowUpRight className="w-4 h-4" />
            </button>
          </div>

          {recentScans.length > 0 ? (
            <div className="relative">
              <div className="absolute left-4 top-0 bottom-0 w-px bg-line" />

              <div className="space-y-3">
                {recentScans.map((scan, idx) => {
                  const riskColor =
                    scan.overall_risk_level === "critical" ? "bg-severity-critical"
                    : scan.overall_risk_level === "high" ? "bg-severity-high"
                    : scan.overall_risk_level === "medium" ? "bg-severity-medium"
                    : "bg-severity-success";
                  const badgeClass =
                    scan.overall_risk_level === "critical" ? "sev-badge-critical"
                    : scan.overall_risk_level === "high" ? "sev-badge-high"
                    : scan.overall_risk_level === "medium" ? "sev-badge-medium"
                    : "sev-badge-success";
                  return (
                    <div key={idx} className="flex items-start gap-4 pl-1 relative">
                      <div className={`w-3.5 h-3.5 rounded-full ${riskColor} mt-2 ring-4 ring-app-card z-10 shrink-0 relative left-[5px]`} />
                      <div className="flex-1 p-3.5 rounded-xl bg-app-main border border-line ml-1">
                        <div className="flex items-center justify-between">
                          <span className="text-sm font-bold text-ink-primary">{scan.sbom_name || "SBOM Scan"}</span>
                          <span className="text-xs text-ink-secondary font-mono">
                            {new Date(scan.scanned_at).toLocaleDateString()} {new Date(scan.scanned_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 mt-1.5">
                          <span className="text-xs font-mono text-ink-secondary">
                            {scan.total_vulnerabilities} vulns
                          </span>
                          <span className={`text-xs font-bold uppercase px-2 py-0.5 rounded ${badgeClass}`}>
                            {scan.overall_risk_level}
                          </span>
                          <span className="text-xs font-mono text-ink-secondary">
                            Risk: {scan.overall_risk_score}/100
                          </span>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="p-8 text-center">
              <Clock className="w-9 h-9 text-ink-muted mx-auto mb-2" />
              <p className="text-sm text-ink-secondary">No scans recorded yet. Run your first vulnerability scan to see timeline data.</p>
            </div>
          )}
        </div>
      </div>

      {/* Ecosystem Breakdown */}
      <div className="glass-card rounded-2xl p-6 space-y-4">
        <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
          <TrendingUp className="w-5 h-5 text-accent-primary" />
          Supply Chain Ecosystem Breakdown
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3.5">
          {Object.entries(stats.ecosystem_distribution).map(([eco, count], idx) => (
            <div key={idx} className="p-4 rounded-xl bg-app-main border border-line text-center min-w-0 overflow-hidden">
              <div className="text-2xl font-extrabold text-accent-primary font-mono tabular-nums">{count}</div>
              <div className="text-xs font-semibold text-ink-primary uppercase tracking-wider mt-1 capitalize">{eco}</div>
              <div className="text-xs text-ink-secondary">packages</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
