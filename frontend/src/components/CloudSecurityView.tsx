import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  Box,
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  FilePlus2,
  FolderGit2,
  KeyRound,
  Loader2,
  RefreshCw,
  Server,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
  XCircle,
} from "lucide-react";
import { api } from "../services/api";
import { CloudFinding, CloudScan, CloudSecuritySummary, SBOM } from "../types";

const SAMPLE_TERRAFORM = `resource "aws_s3_bucket" "artifact_store" {
  bucket = "sbomguard-public-artifacts"
  acl    = "public-read"
}

resource "aws_security_group" "open_ingress" {
  name        = "allow_all_ssh"
  description = "Insecure open SSH ingress"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`;

const SAMPLE_KUBERNETES = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: sbomguard-api
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: api
          image: python:3.11-slim
          securityContext:
            privileged: true
            runAsNonRoot: false
`;

const SAMPLE_HARDENED_TERRAFORM = `resource "aws_s3_account_public_access_block" "org_block" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
`;

const SAMPLE_CLOUD_CONFIG_VULNERABLE = `{
  "service": "sbomguard-aws-production",
  "public_access": true,
  "encryption_enabled": false,
  "mfa_enabled": false,
  "audit_logging": false,
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*",
      "Principal": "*"
    }
  ]
}`;

const SAMPLE_CLOUD_CONFIG_CLEAN = `{
  "service": "sbomguard-aws-production",
  "public_access": false,
  "encryption_enabled": true,
  "mfa_enabled": true,
  "audit_logging": true,
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::sbomguard-private-artifacts/*"
    }
  ]
}`;

function severityBadgeClass(sev: string): string {
  switch (sev.toUpperCase()) {
    case "CRITICAL":
      return "sev-badge-critical";
    case "HIGH":
      return "sev-badge-high";
    case "MEDIUM":
      return "sev-badge-medium";
    case "LOW":
      return "sev-badge-low";
    default:
      return "bg-app-elevated text-ink-secondary border border-line";
  }
}

function riskColorClass(score: number | null | undefined): string {
  if (score === null || score === undefined) return "text-ink-muted";
  if (score >= 70) return "text-sev-critical";
  if (score >= 40) return "text-sev-high";
  if (score >= 15) return "text-sev-medium";
  return "text-sev-success";
}

function splitRemediationAndUrl(text?: string | null): { body: string; url: string | null } {
  const raw = text || "Review security policy baseline.";
  const match = raw.match(/https?:\/\/[^\s)]+/);
  if (!match) return { body: raw, url: null };
  const url = match[0];
  const cleaned = raw
    .replace(url, "")
    .replace(/\s*—\s*Docs:\s*$/, "")
    .replace(/\(\s*\)\s*$/, "")
    .trim();
  return { body: cleaned || "Review policy documentation.", url };
}

function cleanFilePath(p?: string | null): string | null {
  if (!p) return null;
  if (p.includes("/sbomguard_iac_") || p.startsWith("/var/folders/") || p.startsWith("/tmp/")) {
    return p.split("/").pop() || p;
  }
  return p;
}

type EnrichedFinding = CloudFinding & {
  domain: string;
  target: string;
  scannerTool: string;
};

interface CloudSecurityProps {
  onNavigate?: (view: string) => void;
  refreshNonce?: number;
  initialRepoSboms?: SBOM[];
  onRefreshGlobal?: () => Promise<void> | void;
}

export const CloudSecurityView: React.FC<CloudSecurityProps> = ({
  onNavigate,
  refreshNonce = 0,
  initialRepoSboms = [],
  onRefreshGlobal,
}) => {
  const [summary, setSummary] = useState<CloudSecuritySummary | null>(null);
  const [allScans, setAllScans] = useState<CloudScan[]>([]);
  const [repoSboms, setRepoSboms] = useState<SBOM[]>(initialRepoSboms);
  const [selectedRepoSbomId, setSelectedRepoSbomId] = useState<string>(
    initialRepoSboms[0]?.id || ""
  );
  const [scanningRepoSbom, setScanningRepoSbom] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Policy Gate Thresholds
  const [maxCritical, setMaxCritical] = useState<number>(0);
  const [maxHigh, setMaxHigh] = useState<number>(5);
  const [maxDeploymentRisk, setMaxDeploymentRisk] = useState<number>(70);
  const [evaluatingGate, setEvaluatingGate] = useState<boolean>(false);

  // Scanner Tabs
  const [scanTab, setScanTab] = useState<"container" | "iac" | "config">("container");

  // Container Scan Form
  const [imageRef, setImageRef] = useState<string>("nginx:1.25.0");
  const [archiveFile, setArchiveFile] = useState<File | null>(null);
  const [includeSyft, setIncludeSyft] = useState<boolean>(true);
  const [offlineMode, setOfflineMode] = useState<boolean>(true);
  const [scanningContainer, setScanningContainer] = useState<boolean>(false);

  // IaC Scan Form
  const [iacTargetName, setIacTargetName] = useState<string>("infra/terraform-baseline");
  const [iacFramework, setIacFramework] = useState<string>("auto");
  const [iacFilename, setIacFilename] = useState<string>("main.tf");
  const [iacContent, setIacContent] = useState<string>(SAMPLE_TERRAFORM);
  const [iacFiles, setIacFiles] = useState<File[]>([]);
  const [scanningIac, setScanningIac] = useState<boolean>(false);
  const [hardeningIac, setHardeningIac] = useState<boolean>(false);

  // Cloud Config & Secrets Audit Form
  const [configTargetName, setConfigTargetName] = useState<string>("aws-iam-policy.json");
  const [configContent, setConfigContent] = useState<string>(SAMPLE_CLOUD_CONFIG_VULNERABLE);
  const [configFile, setConfigFile] = useState<File | null>(null);
  const [scanningConfig, setScanningConfig] = useState<boolean>(false);

  // Findings Inspector
  const [selectedScan, setSelectedScan] = useState<CloudScan | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [domainFilter, setDomainFilter] = useState<string>("ALL");
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const loadSummary = useCallback(async (showToast: boolean = false, resetSelection: boolean = false) => {
    setLoading(true);
    setErrorMsg(null);
    if (showToast) setStatusMsg(null);
    try {
      const [sumData, scansData, sbomsData] = await Promise.all([
        api.getCloudSummary({
          maxCritical,
          maxHigh,
          maxDeploymentRisk,
        }),
        api.listCloudScans(),
        api.listSBOMs().catch(() => [] as SBOM[]),
      ]);
      setSummary(sumData);
      setAllScans(scansData);
      setRepoSboms(sbomsData);
      if (sbomsData.length > 0) {
        setSelectedRepoSbomId((prev) =>
          prev && sbomsData.some((s) => s.id === prev) ? prev : sbomsData[0].id
        );
      } else {
        setSelectedRepoSbomId("");
      }
      if (resetSelection) {
        setSelectedScan(null);
        setDomainFilter("ALL");
        setSeverityFilter("ALL");
      } else {
        setSelectedScan((prev) =>
          prev ? scansData.find((s) => s.id === prev.id) || null : null
        );
      }
      if (showToast) {
        const now = new Date().toLocaleTimeString();
        setStatusMsg(
          `Refreshed at ${now}: ${scansData.length} cloud scan(s) · ${sbomsData.length} repository SBOM(s) · Gate ${sumData.gate.verdict}.`
        );
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load Cloud Security summary");
    } finally {
      setLoading(false);
    }
  }, [maxCritical, maxHigh, maxDeploymentRisk]);

  useEffect(() => {
    loadSummary(refreshNonce > 0, refreshNonce > 0);
  }, [loadSummary, refreshNonce]);

  const handleManualRefresh = async () => {
    await Promise.all([
      loadSummary(true, true),
      onRefreshGlobal ? Promise.resolve(onRefreshGlobal()) : Promise.resolve(),
    ]);
  };

  const handleContainerScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanningContainer(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const scan = await api.scanContainerImage({
        imageRef: archiveFile ? undefined : imageRef.trim(),
        archiveFile,
        includeSyft,
        offline: offlineMode,
      });
      setSelectedScan(scan);
      setDomainFilter("ALL");
      setSeverityFilter("ALL");
      const isFallback = Boolean(scan.raw_metadata?.fallback_mode);
      const fallbackNote = isFallback
        ? ` (Offline baseline engine: ${String(scan.raw_metadata?.fallback_reason || "fallback")})`
        : ` via ${scan.scanner_tool}`;
      setStatusMsg(
        `Container scan completed for ${scan.target}${fallbackNote} — ${scan.total_findings} finding(s), Risk ${scan.risk_score}/100.`
      );
      await loadSummary();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Container image scan failed");
    } finally {
      setScanningContainer(false);
    }
  };

  const handleRepoSbomScan = async () => {
    if (!selectedRepoSbomId) return;
    setScanningRepoSbom(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const scan = await api.scanRepositorySBOM(selectedRepoSbomId, offlineMode);
      setSelectedScan(scan);
      setDomainFilter("ALL");
      setSeverityFilter("ALL");
      setStatusMsg(
        `Scanned repository SBOM ${scan.target} via ${scan.scanner_tool} — ${scan.total_findings} finding(s), Risk ${scan.risk_score}/100.`
      );
      await loadSummary(false);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Repository SBOM scan failed");
    } finally {
      setScanningRepoSbom(false);
    }
  };

  const handleIaCScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanningIac(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const scan = await api.scanIaCManifests({
        targetName: iacTargetName.trim() || "iac-bundle",
        framework: iacFramework,
        manifestContent: iacFiles.length === 0 ? iacContent : undefined,
        filename: iacFilename,
        files: iacFiles,
      });
      setSelectedScan(scan);
      setDomainFilter("ALL");
      setSeverityFilter("ALL");
      setStatusMsg(
        `IaC scan completed for ${scan.target} via ${scan.scanner_tool} — ${scan.total_findings} misconfiguration(s), Risk ${scan.risk_score}/100.`
      );
      await loadSummary();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "IaC manifest scan failed");
    } finally {
      setScanningIac(false);
    }
  };

  const handleAutoHardenIaC = async () => {
    if (!iacContent.trim() || iacFiles.length > 0) return;
    setHardeningIac(true);
    setErrorMsg(null);
    try {
      const res = await api.hardenIaCManifest(iacContent, iacFilename);
      setIacContent(res.hardened_content);
      setIacTargetName(`${iacTargetName.replace(/ \(Hardened\)$/i, "")} (Hardened)`);
      if (res.changes_count > 0) {
        setStatusMsg(
          `Applied ${res.changes_count} security hardening fix(es): ${res.changes.join(" ")}`
        );
      } else {
        setStatusMsg("No insecure patterns found to auto-harden in this manifest.");
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Auto-hardening failed");
    } finally {
      setHardeningIac(false);
    }
  };

  const handleCloudConfigScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanningConfig(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const scan = await api.scanCloudConfig({
        targetName: configTargetName.trim() || "cloud-config.json",
        configContent: configFile ? undefined : configContent,
        file: configFile,
      });
      setSelectedScan(scan);
      setDomainFilter("ALL");
      setSeverityFilter("ALL");
      setStatusMsg(
        `Cloud Config & Secrets audit finished for ${scan.target} — ${scan.total_findings} finding(s), Risk ${scan.risk_score}/100.`
      );
      await loadSummary();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Cloud Config audit failed");
    } finally {
      setScanningConfig(false);
    }
  };

  const handleEvaluateGate = async () => {
    setEvaluatingGate(true);
    setErrorMsg(null);
    try {
      const gate = await api.evaluateCloudGate({
        maxCritical,
        maxHigh,
        maxDeploymentRisk,
      });
      setSummary((prev) => (prev ? { ...prev, gate } : prev));
      setStatusMsg(`Deployment gate re-evaluated: verdict ${gate.verdict}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Gate evaluation failed");
    } finally {
      setEvaluatingGate(false);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    try {
      await api.deleteCloudScan(scanId);
      if (selectedScan?.id === scanId) setSelectedScan(null);
      await loadSummary();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to delete cloud scan");
    }
  };

  const handleClearAllScans = async () => {
    try {
      await api.clearAllCloudScans();
      setSelectedScan(null);
      setStatusMsg("Cleared all stored cloud scans.");
      await loadSummary();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to clear cloud scans");
    }
  };

  const handleExport = () => {
    const qs = new URLSearchParams({ format: "json" });
    if (selectedScan) qs.set("scan_id", selectedScan.id);
    window.open(`/api/v1/cloud/export?${qs.toString()}`, "_blank");
  };

  const handleDownloadScanSBOM = (scanId: string) => {
    window.open(`/api/v1/cloud/scans/${encodeURIComponent(scanId)}/sbom`, "_blank");
  };

  const activeFindings: EnrichedFinding[] = useMemo(() => {
    if (selectedScan) {
      return (selectedScan.findings || []).map((f) => ({
        ...f,
        domain: selectedScan.scan_domain,
        target: selectedScan.target,
        scannerTool: selectedScan.scanner_tool,
      }));
    }
    const items: EnrichedFinding[] = [];
    for (const scan of allScans) {
      for (const f of scan.findings || []) {
        items.push({
          ...f,
          domain: scan.scan_domain,
          target: scan.target,
          scannerTool: scan.scanner_tool,
        });
      }
    }
    return items;
  }, [selectedScan, allScans]);

  const filteredFindings = useMemo(() => {
    return activeFindings.filter((f) => {
      if (domainFilter !== "ALL" && f.domain !== domainFilter) return false;
      if (severityFilter !== "ALL" && f.severity.toUpperCase() !== severityFilter) return false;
      return true;
    });
  }, [activeFindings, domainFilter, severityFilter]);

  const gate = summary?.gate;

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Header, Tool Readiness & Unified Downloads */}
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <Cloud className="w-7 h-7 text-accent-primary shrink-0" />
            <h1 className="text-[28px] font-bold tracking-tight text-ink-primary leading-tight">
              Cloud Security & Deployment Gate
            </h1>
          </div>
          <p className="text-[15px] text-ink-secondary mt-1">
            Container scanning (Trivy / Syft), IaC auditing (Checkov), Cloud IAM & Secrets inspection, and unified JSON reporting.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate("generate")}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[var(--accent-tint)] hover:bg-app-table-hover text-accent-primary border border-[var(--accent-border)] text-[13px] font-semibold transition-colors whitespace-nowrap cursor-pointer"
            >
              <FilePlus2 className="w-4 h-4" />
              Generate SBOM
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}

          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-app-elevated hover:bg-app-table-hover text-ink-primary border border-line text-[13px] font-semibold transition-colors whitespace-nowrap"
          >
            <Download className="w-4 h-4 text-accent-primary" />
            Download JSON
          </button>

          <button
            type="button"
            onClick={handleManualRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-app-elevated hover:bg-app-table-hover text-ink-primary border border-line text-[13px] font-semibold transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin text-accent-primary" : ""}`} />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* Status / Error Alerts */}
      {errorMsg && (
        <div className="p-4 rounded-2xl bg-sev-critical/10 border border-sev-critical/35 text-sev-critical flex items-start gap-3 text-[14px]">
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          <div className="min-w-0 flex-1 break-words">{errorMsg}</div>
        </div>
      )}

      {statusMsg && (
        <div className="p-4 rounded-2xl bg-sev-success/10 border border-sev-success/35 text-sev-success flex items-start gap-3 text-[14px]">
          <CheckCircle2 className="w-5 h-5 shrink-0 mt-0.5" />
          <div className="min-w-0 flex-1 break-words">{statusMsg}</div>
        </div>
      )}

      {/* Unified Cloud Deployment Readiness Banner */}
      <div className="glass-card rounded-2xl p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-6">
          <div className="flex flex-wrap items-center gap-5 min-w-0">
            <div className="px-5 py-4 rounded-2xl bg-app-elevated border border-line min-w-[170px]">
              <div className="text-[13px] font-semibold uppercase tracking-wider text-ink-muted">
                Cloud Deployment Risk
              </div>
              <div className="flex items-baseline gap-1.5 mt-1">
                <span
                  className={`text-[34px] font-extrabold font-mono leading-none ${riskColorClass(
                    gate?.cloud_deployment_risk_score
                  )}`}
                >
                  {gate ? gate.cloud_deployment_risk_score.toFixed(1) : "0.0"}
                </span>
                <span className="text-[14px] text-ink-muted font-mono">/ 100</span>
              </div>
            </div>

            <div className="min-w-0">
              <div className="text-[13px] font-semibold uppercase tracking-wider text-ink-muted mb-1.5">
                Deployment Readiness Status
              </div>
              {gate?.verdict === "FAIL" ? (
                <div className="inline-flex items-center gap-2.5 px-4 py-2 rounded-xl sev-badge-critical text-[16px] font-bold">
                  <XCircle className="w-5 h-5 shrink-0" />
                  <span>FAIL — Release Blocked</span>
                </div>
              ) : (
                <div className="inline-flex items-center gap-2.5 px-4 py-2 rounded-xl sev-badge-success text-[16px] font-bold">
                  <CheckCircle2 className="w-5 h-5 shrink-0" />
                  <span>PASS — Deployment Ready</span>
                </div>
              )}
              <p className="text-[13px] text-ink-secondary mt-2">
                Combined Critical:{" "}
                <span className="font-mono font-bold text-ink-primary">
                  {gate?.totals.critical ?? 0}
                </span>
                {" · "}
                Combined High:{" "}
                <span className="font-mono font-bold text-ink-primary">
                  {gate?.totals.high ?? 0}
                </span>
                {" · "}
                Total Stored Findings:{" "}
                <span className="font-mono font-bold text-ink-primary">
                  {allScans.reduce((acc, s) => acc + (s.findings?.length || 0), 0)}
                </span>
              </p>
            </div>
          </div>

          {/* Threshold Controls */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 items-end shrink-0">
            <div>
              <label className="block text-[12px] font-semibold text-ink-secondary mb-1">
                Max Critical
              </label>
              <input
                type="number"
                min={0}
                value={maxCritical}
                onChange={(e) => setMaxCritical(Math.max(0, Number(e.target.value)))}
                className="w-full px-3 py-2 rounded-xl bg-app-elevated border border-line text-ink-primary font-mono text-[14px] focus:outline-none focus:border-accent-primary"
              />
            </div>
            <div>
              <label className="block text-[12px] font-semibold text-ink-secondary mb-1">
                Max High
              </label>
              <input
                type="number"
                min={0}
                value={maxHigh}
                onChange={(e) => setMaxHigh(Math.max(0, Number(e.target.value)))}
                className="w-full px-3 py-2 rounded-xl bg-app-elevated border border-line text-ink-primary font-mono text-[14px] focus:outline-none focus:border-accent-primary"
              />
            </div>
            <div>
              <label className="block text-[12px] font-semibold text-ink-secondary mb-1">
                Max Risk Score
              </label>
              <input
                type="number"
                min={0}
                max={100}
                value={maxDeploymentRisk}
                onChange={(e) =>
                  setMaxDeploymentRisk(Math.min(100, Math.max(0, Number(e.target.value))))
                }
                className="w-full px-3 py-2 rounded-xl bg-app-elevated border border-line text-ink-primary font-mono text-[14px] focus:outline-none focus:border-accent-primary"
              />
            </div>
            <button
              type="button"
              onClick={handleEvaluateGate}
              disabled={evaluatingGate}
              className="btn-gradient px-4 py-2.5 rounded-xl text-[14px] font-semibold inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
            >
              {evaluatingGate && <Loader2 className="w-4 h-4 animate-spin" />}
              Evaluate Gate
            </button>
          </div>
        </div>

        {/* Domain Risk Cards */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="p-4 rounded-2xl bg-app-elevated/80 border border-line min-w-0 overflow-hidden">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-ink-primary min-w-0">
                <FolderGit2 className="w-4 h-4 text-accent-primary shrink-0" />
                <span className="truncate">Application SBOM Risk</span>
              </div>
              <span className="text-[12px] font-mono text-ink-muted shrink-0">Weight 40%</span>
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span
                className={`text-[26px] font-bold font-mono ${riskColorClass(
                  gate?.domain_scores.app_risk
                )}`}
              >
                {gate?.domain_scores.app_risk !== null &&
                gate?.domain_scores.app_risk !== undefined
                  ? gate.domain_scores.app_risk.toFixed(1)
                  : "N/A"}
              </span>
              <div className="flex flex-col items-end gap-1">
                <span className="text-[13px] text-ink-secondary">
                  {gate?.latest_scans.app
                    ? `${gate.latest_scans.app.critical_count} Crit · ${gate.latest_scans.app.high_count} High`
                    : "No SBOM scan recorded"}
                </span>
                {onNavigate && (
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => onNavigate("generate")}
                      className="text-[12px] font-semibold text-accent-primary hover:underline cursor-pointer"
                    >
                      + Generate SBOM
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigate("scan")}
                      className="text-[12px] font-semibold text-accent-primary hover:underline cursor-pointer"
                    >
                      Inspect App SBOM →
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="p-4 rounded-2xl bg-app-elevated/80 border border-line min-w-0 overflow-hidden">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-ink-primary min-w-0">
                <Box className="w-4 h-4 text-accent-primary shrink-0" />
                <span className="truncate">Container Image Risk</span>
              </div>
              <span className="text-[12px] font-mono text-ink-muted shrink-0">Weight 35%</span>
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span
                className={`text-[26px] font-bold font-mono ${riskColorClass(
                  gate?.domain_scores.container_risk
                )}`}
              >
                {gate?.domain_scores.container_risk !== null &&
                gate?.domain_scores.container_risk !== undefined
                  ? gate.domain_scores.container_risk.toFixed(1)
                  : "N/A"}
              </span>
              <span className="text-[13px] text-ink-secondary truncate max-w-[180px]">
                {gate?.latest_scans.container
                  ? `${gate.latest_scans.container.critical_count} Crit · ${gate.latest_scans.container.high_count} High`
                  : "Run Trivy scan below"}
              </span>
            </div>
          </div>

          <div className="p-4 rounded-2xl bg-app-elevated/80 border border-line min-w-0 overflow-hidden">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-ink-primary min-w-0">
                <Server className="w-4 h-4 text-accent-primary shrink-0" />
                <span className="truncate">IaC & Config Risk</span>
              </div>
              <span className="text-[12px] font-mono text-ink-muted shrink-0">Weight 25%</span>
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span
                className={`text-[26px] font-bold font-mono ${riskColorClass(
                  gate?.domain_scores.iac_risk
                )}`}
              >
                {gate?.domain_scores.iac_risk !== null &&
                gate?.domain_scores.iac_risk !== undefined
                  ? gate.domain_scores.iac_risk.toFixed(1)
                  : "N/A"}
              </span>
              <span className="text-[13px] text-ink-secondary truncate max-w-[180px]">
                {gate?.latest_scans.iac
                  ? `${gate.latest_scans.iac.critical_count} Crit · ${gate.latest_scans.iac.high_count} High`
                  : "Run Checkov / Config audit"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Interactive Scanners (3 Modules) + Policy Gatekeeper & History */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-7 glass-card rounded-2xl p-6 space-y-5 min-w-0">
          <div className="flex flex-wrap items-center gap-2 border-b border-line pb-4">
            <button
              type="button"
              onClick={() => setScanTab("container")}
              className={`px-3.5 py-2 rounded-xl text-[13px] font-semibold transition-all inline-flex items-center gap-2 ${
                scanTab === "container"
                  ? "control-active"
                  : "bg-app-elevated text-ink-secondary hover:text-ink-primary border border-line"
              }`}
            >
              <Box className="w-4 h-4" />
              Container Scan (Trivy / Syft)
            </button>
            <button
              type="button"
              onClick={() => setScanTab("iac")}
              className={`px-3.5 py-2 rounded-xl text-[13px] font-semibold transition-all inline-flex items-center gap-2 ${
                scanTab === "iac"
                  ? "control-active"
                  : "bg-app-elevated text-ink-secondary hover:text-ink-primary border border-line"
              }`}
            >
              <FileCode2 className="w-4 h-4" />
              IaC Audit (Checkov)
            </button>
            <button
              type="button"
              onClick={() => setScanTab("config")}
              className={`px-3.5 py-2 rounded-xl text-[13px] font-semibold transition-all inline-flex items-center gap-2 ${
                scanTab === "config"
                  ? "control-active"
                  : "bg-app-elevated text-ink-secondary hover:text-ink-primary border border-line"
              }`}
            >
              <KeyRound className="w-4 h-4" />
              Cloud Config & Secrets
            </button>
          </div>

          {scanTab === "container" && (
            <form onSubmit={handleContainerScan} className="space-y-4">
              <div>
                <label className="block text-[14px] font-semibold text-ink-primary mb-1.5">
                  Container Image Reference
                </label>
                <input
                  type="text"
                  value={imageRef}
                  onChange={(e) => setImageRef(e.target.value)}
                  disabled={Boolean(archiveFile)}
                  placeholder="e.g., nginx:1.25.0, python:3.11-slim, alpine:3.18"
                  className="w-full px-4 py-2.5 rounded-xl bg-app-elevated border border-line text-ink-primary text-[15px] focus:outline-none focus:border-accent-primary disabled:opacity-50"
                />
                <div className="flex flex-wrap items-center gap-2 mt-2">
                  <span className="text-[12px] text-ink-muted">Demo Presets:</span>
                  {["nginx:1.25.0", "python:3.11-slim", "alpine:3.18", "distroless/nonroot"].map(
                    (preset) => (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => {
                          setArchiveFile(null);
                          setImageRef(preset);
                        }}
                        className="px-2.5 py-1 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[12px] font-mono text-ink-primary"
                      >
                        {preset}
                      </button>
                    )
                  )}
                </div>
              </div>

              <div>
                <label className="block text-[14px] font-semibold text-ink-primary mb-1.5">
                  Or Upload Container Archive, Dockerfile, Compose, or SBOM
                </label>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-app-elevated hover:bg-app-table-hover border border-line text-ink-primary text-[14px] cursor-pointer">
                    <Upload className="w-4 h-4 text-accent-primary shrink-0" />
                    <span>
                      {archiveFile
                        ? archiveFile.name
                        : "Choose Container File (.tar, .tgz, Dockerfile, .yml, .cdx.json)"}
                    </span>
                    <input
                      type="file"
                      accept=".tar,.tar.gz,.tgz,.oci,.dockerfile,.yaml,.yml,.json,.cdx,.spdx,Dockerfile"
                      className="hidden"
                      onChange={(e) => setArchiveFile(e.target.files?.[0] || null)}
                    />
                  </label>
                  {archiveFile && (
                    <button
                      type="button"
                      onClick={() => setArchiveFile(null)}
                      className="text-[13px] text-sev-critical hover:underline"
                    >
                      Clear file
                    </button>
                  )}
                </div>
                <p className="text-[12px] text-ink-muted mt-1.5">
                  Supports: <span className="font-mono">.tar, .tar.gz, .tgz, .oci</span> archives ·{" "}
                  <span className="font-mono">Dockerfile</span> ·{" "}
                  <span className="font-mono">docker-compose.yml</span> · CycloneDX / SPDX{" "}
                  <span className="font-mono">.json</span> SBOMs
                </p>
              </div>

              {/* Scan Stored SBOM from Repository */}
              <div className="p-4 rounded-xl bg-app-elevated/60 border border-line space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="block text-[13px] font-semibold text-ink-primary">
                    Or Scan Stored SBOM Directly from Repository ({repoSboms.length} available)
                  </label>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate("generate")}
                      className="inline-flex items-center gap-1 text-[12px] font-semibold text-accent-primary hover:underline cursor-pointer"
                    >
                      <FilePlus2 className="w-3.5 h-3.5" />
                      Generate New SBOM
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <select
                    value={selectedRepoSbomId}
                    onChange={(e) => setSelectedRepoSbomId(e.target.value)}
                    className="flex-1 min-w-0 bg-app-card text-[13px] text-ink-primary rounded-xl px-3.5 py-2 border border-line font-mono focus:outline-none focus:border-accent-primary"
                  >
                    {repoSboms.length === 0 ? (
                      <option value="">No SBOMs stored in repository yet</option>
                    ) : (
                      repoSboms.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} (v{s.version} · {(s.format || "cyclonedx").toUpperCase()} · {s.component_count} comps)
                        </option>
                      ))
                    )}
                  </select>
                  <button
                    type="button"
                    onClick={handleRepoSbomScan}
                    disabled={scanningRepoSbom || !selectedRepoSbomId}
                    className="px-4 py-2 rounded-xl bg-[var(--accent-tint)] hover:bg-app-table-hover border border-[var(--accent-border)] text-accent-primary text-[13px] font-semibold inline-flex items-center justify-center gap-2 shrink-0 whitespace-nowrap disabled:opacity-50 cursor-pointer"
                  >
                    {scanningRepoSbom ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <FolderGit2 className="w-4 h-4" />
                    )}
                    {scanningRepoSbom ? "Scanning SBOM..." : "Scan Repository SBOM"}
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-5 pt-1">
                <label className="inline-flex items-center gap-2 text-[14px] text-ink-secondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeSyft}
                    onChange={(e) => setIncludeSyft(e.target.checked)}
                    className="rounded border-line accent-cyan-400"
                  />
                  Generate CycloneDX Image SBOM (Syft)
                </label>
                <label className="inline-flex items-center gap-2 text-[14px] text-ink-secondary cursor-pointer">
                  <input
                    type="checkbox"
                    checked={offlineMode}
                    onChange={(e) => setOfflineMode(e.target.checked)}
                    className="rounded border-line accent-cyan-400"
                  />
                  Offline Local DB Mode
                </label>
              </div>

              <button
                type="submit"
                disabled={scanningContainer || (!imageRef.trim() && !archiveFile)}
                className="btn-gradient px-5 py-2.5 rounded-xl text-[15px] font-semibold inline-flex items-center gap-2 disabled:opacity-50"
              >
                {scanningContainer ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <ShieldAlert className="w-4 h-4" />
                )}
                {scanningContainer ? "Scanning Container..." : "Run Container Scan"}
              </button>
            </form>
          )}

          {scanTab === "iac" && (
            <form onSubmit={handleIaCScan} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-[14px] font-semibold text-ink-primary mb-1.5">
                    Target / Bundle Name
                  </label>
                  <input
                    type="text"
                    value={iacTargetName}
                    onChange={(e) => setIacTargetName(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-xl bg-app-elevated border border-line text-ink-primary text-[14px] focus:outline-none focus:border-accent-primary"
                  />
                </div>
                <div>
                  <label className="block text-[14px] font-semibold text-ink-primary mb-1.5">
                    IaC Framework
                  </label>
                  <select
                    value={iacFramework}
                    onChange={(e) => setIacFramework(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-xl bg-app-elevated border border-line text-ink-primary text-[14px] focus:outline-none focus:border-accent-primary"
                  >
                    <option value="auto">Auto-detect (Terraform / K8s / Docker)</option>
                    <option value="terraform">Terraform (.tf)</option>
                    <option value="kubernetes">Kubernetes (.yaml / .yml)</option>
                    <option value="dockerfile">Dockerfile</option>
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setIacFilename("main.tf");
                      setIacFramework("terraform");
                      setIacTargetName("sample/aws-terraform");
                      setIacContent(SAMPLE_TERRAFORM);
                      setIacFiles([]);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] font-medium text-ink-primary"
                  >
                    Sample Terraform
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setIacFilename("deployment.yaml");
                      setIacFramework("kubernetes");
                      setIacTargetName("sample/k8s-deployment");
                      setIacContent(SAMPLE_KUBERNETES);
                      setIacFiles([]);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] font-medium text-ink-primary"
                  >
                    Sample Kubernetes
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setIacFilename("hardened.tf");
                      setIacFramework("terraform");
                      setIacTargetName("sample/hardened-terraform");
                      setIacContent(SAMPLE_HARDENED_TERRAFORM);
                      setIacFiles([]);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] font-medium text-sev-success"
                  >
                    Hardened Terraform
                  </button>
                </div>

                <label className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] text-ink-primary cursor-pointer">
                  <Upload className="w-4 h-4 text-accent-primary" />
                  <span>
                    {iacFiles.length > 0
                      ? `${iacFiles.length} file(s) selected`
                      : "Upload .tf / .yaml / Dockerfile / Bicep"}
                  </span>
                  <input
                    type="file"
                    multiple
                    accept=".tf,.tfvars,.hcl,.yaml,.yml,.json,.bicep,.dockerfile,Dockerfile"
                    className="hidden"
                    onChange={(e) => setIacFiles(Array.from(e.target.files || []))}
                  />
                </label>
              </div>

              {iacFiles.length === 0 && (
                <div>
                  <label className="block text-[13px] font-semibold text-ink-secondary mb-1.5">
                    Inline IaC Manifest ({iacFilename})
                  </label>
                  <textarea
                    rows={8}
                    value={iacContent}
                    onChange={(e) => setIacContent(e.target.value)}
                    className="w-full p-3.5 rounded-xl bg-app-table-header border border-line text-ink-primary font-mono text-[13px] focus:outline-none focus:border-accent-primary"
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="submit"
                  disabled={scanningIac || (iacFiles.length === 0 && !iacContent.trim())}
                  className="btn-gradient px-5 py-2.5 rounded-xl text-[15px] font-semibold inline-flex items-center gap-2 disabled:opacity-50"
                >
                  {scanningIac ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <FileCode2 className="w-4 h-4" />
                  )}
                  {scanningIac ? "Scanning IaC..." : "Run Checkov IaC Scan"}
                </button>

                {iacFiles.length === 0 && (
                  <button
                    type="button"
                    onClick={handleAutoHardenIaC}
                    disabled={hardeningIac || !iacContent.trim()}
                    className="px-4 py-2.5 rounded-xl bg-app-elevated hover:bg-app-table-hover border border-line text-ink-primary text-[14px] font-semibold inline-flex items-center gap-2 disabled:opacity-50"
                  >
                    {hardeningIac ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Sparkles className="w-4 h-4 text-accent-primary" />
                    )}
                    Auto-Fix & Harden Manifest
                  </button>
                )}
              </div>
            </form>
          )}

          {scanTab === "config" && (
            <form onSubmit={handleCloudConfigScan} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
                <div>
                  <label className="block text-[14px] font-semibold text-ink-primary mb-1.5">
                    Config / Snapshot Target
                  </label>
                  <input
                    type="text"
                    value={configTargetName}
                    onChange={(e) => setConfigTargetName(e.target.value)}
                    className="w-full px-3.5 py-2 rounded-xl bg-app-elevated border border-line text-ink-primary text-[14px] focus:outline-none focus:border-accent-primary"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setConfigFile(null);
                      setConfigTargetName("aws-iam-vulnerable.json");
                      setConfigContent(SAMPLE_CLOUD_CONFIG_VULNERABLE);
                    }}
                    className="px-3 py-2 rounded-xl bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] font-medium text-ink-primary"
                  >
                    Sample IAM (Vulnerable)
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setConfigFile(null);
                      setConfigTargetName("aws-iam-hardened.json");
                      setConfigContent(SAMPLE_CLOUD_CONFIG_CLEAN);
                    }}
                    className="px-3 py-2 rounded-xl bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] font-medium text-sev-success"
                  >
                    Hardened IAM (Clean)
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2">
                <label className="text-[13px] font-semibold text-ink-secondary">
                  Cloud IAM Policy / CSPM JSON / Secrets Config
                </label>
                <label className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[13px] text-ink-primary cursor-pointer">
                  <Upload className="w-4 h-4 text-accent-primary" />
                  <span>{configFile ? configFile.name : "Upload .json / .yaml / .env / .conf / .toml"}</span>
                  <input
                    type="file"
                    accept=".json,.yaml,.yml,.env,.conf,.ini,.toml,.txt"
                    className="hidden"
                    onChange={(e) => setConfigFile(e.target.files?.[0] || null)}
                  />
                </label>
              </div>

              {!configFile && (
                <textarea
                  rows={8}
                  value={configContent}
                  onChange={(e) => setConfigContent(e.target.value)}
                  className="w-full p-3.5 rounded-xl bg-app-table-header border border-line text-ink-primary font-mono text-[13px] focus:outline-none focus:border-accent-primary"
                />
              )}

              <button
                type="submit"
                disabled={scanningConfig || (!configFile && !configContent.trim())}
                className="btn-gradient px-5 py-2.5 rounded-xl text-[15px] font-semibold inline-flex items-center gap-2 disabled:opacity-50"
              >
                {scanningConfig ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <KeyRound className="w-4 h-4" />
                )}
                {scanningConfig ? "Auditing Config..." : "Run Cloud Config & Secrets Audit"}
              </button>
            </form>
          )}
        </div>

        {/* Policy Gatekeeper Breakdown & Scan History */}
        <div className="xl:col-span-5 space-y-6 min-w-0">
          <div className="glass-card rounded-2xl p-6 space-y-4">
            <h2 className="text-[20px] font-bold text-ink-primary">
              Security Policy Gate Checks
            </h2>

            {gate?.failed_policies && gate.failed_policies.length > 0 && (
              <div className="space-y-2.5">
                {gate.failed_policies.map((pol) => (
                  <div
                    key={pol.policy_id}
                    className="p-3.5 rounded-xl bg-sev-critical/10 border border-sev-critical/30 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[14px] font-bold text-sev-critical">
                        {pol.policy_id}: {pol.name}
                      </span>
                      <span className="text-[12px] font-mono px-2 py-0.5 rounded sev-badge-critical">
                        FAIL
                      </span>
                    </div>
                    <p className="text-[13px] text-ink-primary">{pol.reason}</p>
                  </div>
                ))}
              </div>
            )}

            {gate?.passed_policies && gate.passed_policies.length > 0 && (
              <div className="space-y-2">
                {gate.passed_policies.map((pol) => (
                  <div
                    key={pol.policy_id}
                    className="p-3 rounded-xl bg-app-elevated/70 border border-line flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold text-ink-primary truncate">
                        {pol.policy_id}: {pol.name}
                      </div>
                      <div className="text-[12px] font-mono text-ink-muted">
                        {pol.threshold} (observed: {pol.observed})
                      </div>
                    </div>
                    <span className="text-[12px] font-mono px-2 py-0.5 rounded sev-badge-success shrink-0">
                      PASS
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="glass-card rounded-2xl p-6 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-[18px] font-bold text-ink-primary">
                Recent Cloud Scans ({allScans.length})
              </h2>
              <div className="flex items-center gap-3">
                {selectedScan && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedScan(null);
                      setDomainFilter("ALL");
                      setSeverityFilter("ALL");
                    }}
                    className="text-[13px] font-semibold text-accent-primary hover:underline"
                  >
                    Show All Findings
                  </button>
                )}
                {allScans.length > 0 && (
                  <button
                    type="button"
                    onClick={handleClearAllScans}
                    className="text-[12px] text-sev-critical hover:underline"
                  >
                    Clear All
                  </button>
                )}
              </div>
            </div>

            {!allScans.length ? (
              <p className="text-[14px] text-ink-muted py-3">
                No cloud scans stored yet. Run a Container, IaC, or Cloud Config scan.
              </p>
            ) : (
              <div className="space-y-2 max-h-[260px] overflow-y-auto pr-1">
                {allScans.map((scan) => {
                  const isActive = selectedScan?.id === scan.id;
                  return (
                    <div
                      key={scan.id}
                      className={`p-3 rounded-xl border flex items-center justify-between gap-3 cursor-pointer transition-colors ${
                        isActive
                          ? "control-active"
                          : "bg-app-elevated/70 border-line hover:bg-app-table-hover"
                      }`}
                      onClick={() => {
                        setSelectedScan(scan);
                        setDomainFilter("ALL");
                        setSeverityFilter("ALL");
                      }}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span
                            className={`text-[11px] font-mono uppercase px-2 py-0.5 rounded border shrink-0 ${
                              isActive
                                ? "bg-white/15 border-white/30 text-[var(--text-on-accent)]"
                                : "bg-app-card border-line text-accent-primary"
                            }`}
                          >
                            {scan.scan_domain}
                          </span>
                          <span
                            className={`text-[14px] font-semibold truncate ${
                              isActive ? "text-[var(--text-on-accent)]" : "text-ink-primary"
                            }`}
                          >
                            {scan.target}
                          </span>
                        </div>
                        <div
                          className={`text-[12px] mt-1 font-mono ${
                            isActive
                              ? "control-subtext text-[var(--text-on-accent)]"
                              : "text-ink-secondary"
                          }`}
                        >
                          {scan.scanner_tool} · Risk {scan.risk_score}/100 · {scan.critical_count}C /{" "}
                          {scan.high_count}H / {scan.medium_count}M · {scan.total_findings} finding(s)
                        </div>
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          title="Download Scan JSON Report"
                          onClick={(e) => {
                            e.stopPropagation();
                            window.open(
                              `/api/v1/cloud/export?format=json&scan_id=${encodeURIComponent(scan.id)}`,
                              "_blank"
                            );
                          }}
                          className={`p-1.5 rounded-lg transition-colors ${
                            isActive
                              ? "text-[var(--text-on-accent)] hover:bg-white/15"
                              : "text-accent-primary hover:bg-app-card"
                          }`}
                        >
                          <Download className="w-4 h-4" />
                        </button>
                        {scan.has_syft_sbom && (
                          <button
                            type="button"
                            title="Download CycloneDX Image SBOM (.cdx.json)"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDownloadScanSBOM(scan.id);
                            }}
                            className={`px-2 py-1 rounded-lg text-[11px] font-mono font-semibold border transition-colors ${
                              isActive
                                ? "border-white/30 text-[var(--text-on-accent)] hover:bg-white/15"
                                : "border-line text-accent-primary bg-app-card hover:bg-app-table-hover"
                            }`}
                          >
                            SBOM
                          </button>
                        )}
                        <button
                          type="button"
                          title="Delete scan"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleDeleteScan(scan.id);
                          }}
                          className={`p-1.5 rounded-lg transition-colors ${
                            isActive
                              ? "text-[var(--text-on-accent)] hover:bg-white/15"
                              : "text-ink-muted hover:text-sev-critical hover:bg-app-card"
                          }`}
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Findings & Remediation Table */}
      <div className="glass-card rounded-2xl p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <h2 className="text-[20px] font-bold text-ink-primary">
              {selectedScan
                ? `Findings for ${selectedScan.target} (${selectedScan.scanner_tool})`
                : "All Cloud Security Findings & Remediation"}
            </h2>
            <p className="text-[13px] text-ink-secondary">
              Showing {filteredFindings.length} of {activeFindings.length} finding(s)
              {!selectedScan && allScans.length > 0 ? ` across ${allScans.length} scan(s)` : ""}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(["ALL", "container", "iac", "cloud_config"] as const).map((dom) => (
              <button
                key={dom}
                type="button"
                onClick={() => setDomainFilter(dom)}
                className={`px-3 py-1.5 rounded-lg text-[13px] font-semibold ${
                  domainFilter === dom
                    ? "control-active"
                    : "bg-app-elevated text-ink-secondary border border-line"
                }`}
              >
                {dom === "ALL"
                  ? "All Domains"
                  : dom === "cloud_config"
                  ? "Cloud Config"
                  : dom.toUpperCase()}
              </button>
            ))}

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-app-elevated border border-line text-ink-primary text-[13px] font-semibold"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>

            <button
              type="button"
              onClick={handleExport}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-ink-primary text-[13px] font-semibold"
            >
              <Download className="w-3.5 h-3.5 text-accent-primary" />
              Download JSON
            </button>
          </div>
        </div>

        {filteredFindings.length === 0 ? (
          <div className="p-8 text-center text-[15px] text-ink-muted border border-dashed border-line rounded-xl">
            {activeFindings.length > 0
              ? "No cloud findings matching the active filters. Click All Domains and All Severities above to view all."
              : "No cloud findings detected yet. Run a Container, IaC, or Cloud Config scan above."}
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-line">
            <table className="w-full table-fixed text-left border-collapse min-w-[920px]">
              <thead>
                <tr className="bg-app-table-header text-ink-secondary text-[12px] uppercase tracking-wider">
                  <th className="py-3 px-4 font-semibold w-[110px]">Severity</th>
                  <th className="py-3 px-4 font-semibold w-[140px]">Domain / Rule</th>
                  <th className="py-3 px-4 font-semibold w-[190px]">Resource</th>
                  <th className="py-3 px-4 font-semibold w-[250px]">Issue</th>
                  <th className="py-3 px-4 font-semibold w-[300px]">Remediation Recommendation</th>
                  <th className="py-3 px-3 font-semibold w-[80px] text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle text-[14px]">
                {filteredFindings.map((f, idx) => {
                  const { body, url } = splitRemediationAndUrl(f.remediation);
                  return (
                    <tr
                      key={`${f.rule_id}-${f.target}-${idx}`}
                      className="hover:bg-app-table-hover transition-colors align-top"
                    >
                      <td className="py-3.5 px-4">
                        <span
                          className={`inline-block px-2.5 py-0.5 rounded-lg text-[12px] font-bold font-mono ${severityBadgeClass(
                            f.severity
                          )}`}
                        >
                          {f.severity}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 break-words">
                        <div className="text-[11px] font-mono uppercase text-ink-muted mb-0.5">
                          {f.domain}
                        </div>
                        <div className="font-mono text-[13px] text-accent-primary font-semibold break-all">
                          {f.rule_id}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-[13px] text-ink-primary break-words [overflow-wrap:anywhere]">
                        <div>{f.resource}</div>
                        <div className="text-[11px] text-ink-muted mt-0.5 truncate" title={f.target}>
                          {f.target}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-ink-primary break-words [overflow-wrap:anywhere]">
                        <div className="font-medium leading-snug">{f.title}</div>
                        {f.file_path && (
                          <div className="text-[12px] font-mono text-ink-muted mt-1 break-all">
                            {cleanFilePath(f.file_path)}
                          </div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 text-ink-secondary break-words [overflow-wrap:anywhere]">
                        <div className="leading-snug">{body}</div>
                        {url && (
                          <a
                            href={url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[12px] text-accent-primary hover:underline mt-1"
                          >
                            Policy Docs <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </td>
                      <td className="py-3.5 px-3 text-right">
                        <button
                          type="button"
                          title="Copy remediation advice"
                          onClick={() => {
                            navigator.clipboard?.writeText(`${f.rule_id}: ${body}`);
                            setCopiedIdx(idx);
                            setTimeout(() => setCopiedIdx(null), 1500);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-app-elevated hover:bg-app-table-hover border border-line text-[12px] text-ink-primary"
                        >
                          {copiedIdx === idx ? (
                            <Check className="w-3.5 h-3.5 text-sev-success" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
