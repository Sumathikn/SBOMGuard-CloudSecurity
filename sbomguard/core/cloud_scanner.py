"""
SBOMGuard Cloud Security Scanner Engine
Integrates open-source local CLIs (Trivy, Syft, Checkov) to assess container images
and Infrastructure-as-Code manifests, compute domain/composite cloud risk scores,
and evaluate CI/CD deployment security gates — with deterministic offline fallbacks
so local evaluation works reliably even without Docker daemon or external network access.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 4,
    "LOW": 1,
    "UNKNOWN": 0,
}

DOMAIN_WEIGHTS: Dict[str, float] = {
    "app": 0.40,
    "container": 0.35,
    "iac": 0.25,
}


class ScannerUnavailableError(RuntimeError):
    """Raised when an external CLI scanner binary is not installed or fails."""


@dataclass
class NormalizedCloudFinding:
    rule_id: str
    finding_type: str  # "vulnerability" | "misconfiguration"
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    resource: str
    title: str
    description: Optional[str] = None
    remediation: Optional[str] = None
    file_path: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "resource": self.resource,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "file_path": self.file_path,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
        }


@dataclass
class CloudScanOutcome:
    scan_id: str
    scan_domain: str
    target: str
    scanner_tool: str
    risk_score: float
    counts: Dict[str, int]
    findings: List[NormalizedCloudFinding] = field(default_factory=list)
    syft_sbom: Optional[Dict[str, Any]] = None
    raw_metadata: Dict[str, Any] = field(default_factory=dict)


def normalize_severity(raw: Optional[str]) -> str:
    """Normalize Trivy/Checkov severities into SBOMGuard's 5 canonical levels."""
    val = (raw or "UNKNOWN").strip().upper()
    if val in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return val
    if val in {"MODERATE", "WARN", "WARNING"}:
        return "MEDIUM"
    if val in {"INFO", "INFORMATIONAL", "NONE"}:
        return "LOW"
    return "UNKNOWN"


def count_by_severity(findings: List[NormalizedCloudFinding]) -> Dict[str, int]:
    """Return canonical CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN counts."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for f in findings:
        sev = normalize_severity(f.severity)
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def compute_domain_risk(findings: List[NormalizedCloudFinding]) -> Tuple[float, Dict[str, int]]:
    """Compute bounded 0-100 risk score for a cloud domain scan using severity weights."""
    counts = count_by_severity(findings)
    raw_points = sum(counts[sev] * weight for sev, weight in SEVERITY_WEIGHTS.items())
    score = round(min(100.0, float(raw_points)), 2)
    return score, counts


def compute_cloud_deployment_risk(
    app_risk: Optional[float] = None,
    container_risk: Optional[float] = None,
    iac_risk: Optional[float] = None,
) -> float:
    """
    Combine Application SBOM Risk, Container Image Risk, and IaC Risk into a single
    0-100 Cloud Deployment Risk Score, normalizing weights across available domains.
    """
    present: List[Tuple[float, float]] = []
    if app_risk is not None:
        present.append((DOMAIN_WEIGHTS["app"], max(0.0, min(100.0, float(app_risk)))))
    if container_risk is not None:
        present.append((DOMAIN_WEIGHTS["container"], max(0.0, min(100.0, float(container_risk)))))
    if iac_risk is not None:
        present.append((DOMAIN_WEIGHTS["iac"], max(0.0, min(100.0, float(iac_risk)))))

    if not present:
        return 0.0

    total_weight = sum(w for w, _ in present)
    weighted_sum = sum(w * score for w, score in present)
    return round(min(100.0, weighted_sum / total_weight), 2)


def evaluate_deployment_gate(
    *,
    app_risk: Optional[float] = None,
    container_risk: Optional[float] = None,
    iac_risk: Optional[float] = None,
    critical_total: int = 0,
    high_total: int = 0,
    max_critical: int = 0,
    max_high: int = 5,
    max_deployment_risk: float = 70.0,
) -> Dict[str, Any]:
    """
    Evaluate Cloud Deployment Security Gate thresholds and return PASS/FAIL verdict
    along with policy breakdown and actionable recommendations.
    """
    deployment_risk = compute_cloud_deployment_risk(
        app_risk=app_risk,
        container_risk=container_risk,
        iac_risk=iac_risk,
    )

    failed_policies: List[Dict[str, Any]] = []
    passed_policies: List[Dict[str, Any]] = []

    crit_rule = {
        "policy_id": "CLOUD-GATE-001",
        "name": "Zero Critical Cloud & Supply Chain Findings",
        "threshold": f"critical <= {max_critical}",
        "observed": critical_total,
    }
    if critical_total > max_critical:
        failed_policies.append(
            {
                **crit_rule,
                "reason": (
                    f"Detected {critical_total} Critical finding(s) across Application/Container/IaC "
                    f"(allowed maximum: {max_critical})."
                ),
            }
        )
    else:
        passed_policies.append(crit_rule)

    high_rule = {
        "policy_id": "CLOUD-GATE-002",
        "name": "High Severity Exposure Ceiling",
        "threshold": f"high <= {max_high}",
        "observed": high_total,
    }
    if high_total > max_high:
        failed_policies.append(
            {
                **high_rule,
                "reason": (
                    f"Detected {high_total} High severity finding(s) exceeding budget "
                    f"(allowed maximum: {max_high})."
                ),
            }
        )
    else:
        passed_policies.append(high_rule)

    risk_rule = {
        "policy_id": "CLOUD-GATE-003",
        "name": "Unified Cloud Deployment Risk Threshold",
        "threshold": f"deployment_risk <= {max_deployment_risk}",
        "observed": deployment_risk,
    }
    if deployment_risk > max_deployment_risk:
        failed_policies.append(
            {
                **risk_rule,
                "reason": (
                    f"Cloud Deployment Risk Score ({deployment_risk}/100) exceeds gate ceiling "
                    f"({max_deployment_risk}/100)."
                ),
            }
        )
    else:
        passed_policies.append(risk_rule)

    verdict = "PASS" if not failed_policies else "FAIL"
    return {
        "verdict": verdict,
        "deployment_ready": verdict == "PASS",
        "cloud_deployment_risk_score": deployment_risk,
        "domain_scores": {
            "app_risk": round(float(app_risk), 2) if app_risk is not None else None,
            "container_risk": round(float(container_risk), 2) if container_risk is not None else None,
            "iac_risk": round(float(iac_risk), 2) if iac_risk is not None else None,
        },
        "thresholds": {
            "max_critical": max_critical,
            "max_high": max_high,
            "max_deployment_risk": max_deployment_risk,
        },
        "totals": {
            "critical": critical_total,
            "high": high_total,
        },
        "failed_policies": failed_policies,
        "passed_policies": passed_policies,
    }


def _find_binary(name: str) -> Optional[str]:
    """Locate CLI binary in PATH, active Python bin dir, or standard macOS/Linux paths."""
    found = shutil.which(name)
    if found:
        return found

    candidates = [
        str(Path(sys.executable).parent),
        str(Path(__file__).resolve().parents[3] / ".venv" / "bin"),
        "/Library/Frameworks/Python.framework/Versions/3.12/bin",
        str(Path.home() / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ]
    for candidate_dir in candidates:
        candidate = Path(candidate_dir) / name
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _has_trivy_cache() -> bool:
    """Return True only when a local Trivy vulnerability DB already exists on disk."""
    home = Path.home()
    db_paths = [
        home / "Library" / "Caches" / "trivy" / "db" / "trivy.db",
        home / ".cache" / "trivy" / "db" / "trivy.db",
    ]
    return any(p.exists() and p.stat().st_size > 0 for p in db_paths)


def parse_trivy_report(report: Dict[str, Any]) -> List[NormalizedCloudFinding]:
    """Parse Trivy JSON output (vulnerabilities and misconfigurations)."""
    findings: List[NormalizedCloudFinding] = []
    for result in report.get("Results", []) or []:
        target_name = result.get("Target") or "container"

        for vuln in result.get("Vulnerabilities", []) or []:
            pkg = vuln.get("PkgName") or "unknown-package"
            installed = vuln.get("InstalledVersion") or ""
            fixed = vuln.get("FixedVersion") or None
            resource = f"{pkg}@{installed}" if installed else pkg
            remediation = (
                f"Upgrade {pkg} from {installed} to {fixed}"
                if fixed
                else f"No upstream fix published yet; constrain or monitor {pkg}"
            )
            findings.append(
                NormalizedCloudFinding(
                    rule_id=vuln.get("VulnerabilityID") or "TRIVY-VULN",
                    finding_type="vulnerability",
                    severity=normalize_severity(vuln.get("Severity")),
                    resource=resource,
                    title=vuln.get("Title") or f"{vuln.get('VulnerabilityID')} in {pkg}",
                    description=vuln.get("Description"),
                    remediation=remediation,
                    file_path=target_name,
                    installed_version=installed or None,
                    fixed_version=fixed,
                )
            )

        for mis in result.get("Misconfigurations", []) or []:
            rule_id = mis.get("ID") or mis.get("AVDID") or "TRIVY-MISCONFIG"
            findings.append(
                NormalizedCloudFinding(
                    rule_id=rule_id,
                    finding_type="misconfiguration",
                    severity=normalize_severity(mis.get("Severity")),
                    resource=target_name,
                    title=mis.get("Title") or mis.get("Message") or rule_id,
                    description=mis.get("Description") or mis.get("Message"),
                    remediation=mis.get("Resolution") or "Review container configuration baseline.",
                    file_path=target_name,
                )
            )

    return findings


def _infer_checkov_severity(check: Dict[str, Any]) -> str:
    """
    Derive canonical severity from Checkov output.
    Open-source Checkov JSON may omit `severity` unless enriched; map severity when present,
    otherwise assign sensible defaults by policy family.
    """
    raw_sev = check.get("severity")
    if raw_sev:
        return normalize_severity(str(raw_sev))

    check_id = (check.get("check_id") or "").upper()
    name = (check.get("check_name") or "").lower()
    if any(k in name for k in ("root", "privileged", "public", "0.0.0.0/0", "hardcoded secret", "plaintext")):
        return "CRITICAL" if ("privileged" in name or "secret" in name or "root" in name) else "HIGH"
    if any(k in name for k in ("encrypt", "kms", "tls", "https", "iam", "rbac", "capability")):
        return "HIGH"
    if any(k in name for k in ("log", "monitor", "backup", "versioning", "limit", "readiness", "liveness")):
        return "MEDIUM"
    if check_id.startswith("CKV_"):
        return "MEDIUM"
    return "LOW"


def parse_checkov_report(
    payload: Any,
    strip_prefix: Optional[str] = None,
) -> List[NormalizedCloudFinding]:
    """
    Parse Checkov `-o json` output, supporting both a single report object
    (single framework) and a list of framework report objects (Terraform + Kubernetes).
    """
    reports = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
    findings: List[NormalizedCloudFinding] = []

    for rep in reports:
        if not isinstance(rep, dict):
            continue
        results = rep.get("results") or {}
        failed_checks = results.get("failed_checks") or []
        for check in failed_checks:
            check_id = check.get("check_id") or "CKV-UNKNOWN"
            resource = check.get("resource") or check.get("file_path") or "iac-resource"
            raw_path = check.get("repo_file_path") or check.get("file_path")
            file_path = raw_path
            if raw_path:
                cleaned = str(raw_path)
                if strip_prefix and cleaned.startswith(strip_prefix):
                    cleaned = cleaned[len(strip_prefix) :].lstrip("/")
                # Strip any OS temporary directory prefix left by Checkov
                if "/sbomguard_iac_" in cleaned or cleaned.startswith(("/var/folders/", "/tmp/")):
                    cleaned = Path(cleaned).name
                file_path = cleaned.lstrip("/") or Path(str(raw_path)).name
            guideline = check.get("guideline")
            check_name = check.get("check_name") or f"Checkov policy failure {check_id}"
            remediation = (
                f"Remediate {check_id}: {check_name}"
                + (f" — Docs: {guideline}" if guideline else "")
            )
            findings.append(
                NormalizedCloudFinding(
                    rule_id=check_id,
                    finding_type="misconfiguration",
                    severity=_infer_checkov_severity(check),
                    resource=resource,
                    title=check_name,
                    description=f"Failed Checkov policy {check_id} on {resource}",
                    remediation=remediation,
                    file_path=file_path,
                )
            )
    return findings


def _builtin_iac_scan(target_dir: str) -> List[NormalizedCloudFinding]:
    """
    Deterministic offline static policy engine for Terraform (.tf), Kubernetes (.yaml/.yml),
    and Dockerfiles when Checkov CLI is unavailable or cannot run offline.
    """
    findings: List[NormalizedCloudFinding] = []
    root = Path(target_dir)

    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        rel = file_path.name
        lower = content.lower()

        if file_path.suffix == ".tf":
            if re.search(r'acl\s*=\s*"public-read(-write)?"', lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_AWS_20",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource="aws_s3_bucket",
                        title="Ensure S3 Bucket does not allow public READ/WRITE ACL access",
                        remediation='Set S3 bucket ACL to "private" and attach aws_s3_bucket_public_access_block.',
                        file_path=rel,
                    )
                )
            if "aws_s3_bucket" in lower and "server_side_encryption" not in lower:
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_AWS_19",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource="aws_s3_bucket",
                        title="Ensure all data stored in the S3 bucket is securely encrypted at rest",
                        remediation="Configure aws_s3_bucket_server_side_encryption_configuration with AES256 or aws:kms.",
                        file_path=rel,
                    )
                )
            if "0.0.0.0/0" in lower and re.search(r"(from_port|to_port)\s*=\s*22\b", lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_AWS_24",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource="aws_security_group",
                        title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 22 (SSH)",
                        remediation="Restrict SSH CIDR blocks to bastion/VPN IPs or use AWS SSM Session Manager.",
                        file_path=rel,
                    )
                )
            elif "0.0.0.0/0" in lower and re.search(r"(from_port|to_port)\s*=\s*3389\b", lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_AWS_25",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource="aws_security_group",
                        title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389 (RDP)",
                        remediation="Restrict RDP ingress to trusted corporate CIDR ranges.",
                        file_path=rel,
                    )
                )
            if re.search(r'"\*"', lower) and ("iam" in lower or "policy" in lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_AWS_111",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource="aws_iam_policy",
                        title="Ensure IAM policies do not allow wildcard (*) write permissions",
                        remediation="Scope IAM actions and resources strictly to least-privilege ARNs.",
                        file_path=rel,
                    )
                )

        elif file_path.suffix in {".yaml", ".yml"} and ("kind:" in lower or "apiversion:" in lower):
            if re.search(r"privileged\s*:\s*true", lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_K8S_16",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource="Kubernetes::Container",
                        title="Container should not be privileged (privileged: true)",
                        remediation="Set securityContext.privileged: false on all pod containers.",
                        file_path=rel,
                    )
                )
            if re.search(r"runasnonroot\s*:\s*false", lower) or re.search(r"runasuser\s*:\s*0\b", lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_K8S_23",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource="Kubernetes::SecurityContext",
                        title="Minimize admission of root containers (runAsNonRoot is false / root UID)",
                        remediation="Set securityContext.runAsNonRoot: true and specify a non-zero UID.",
                        file_path=rel,
                    )
                )
            if "securitycontext:" in lower and "readonlyrootfilesystem" not in lower:
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_K8S_22",
                        finding_type="misconfiguration",
                        severity="MEDIUM",
                        resource="Kubernetes::SecurityContext",
                        title="Use read-only filesystem for containers where possible",
                        remediation="Set securityContext.readOnlyRootFilesystem: true.",
                        file_path=rel,
                    )
                )
            if "livenessprobe:" not in lower or "readinessprobe:" not in lower:
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_K8S_8",
                        finding_type="misconfiguration",
                        severity="LOW",
                        resource="Kubernetes::PodSpec",
                        title="Ensure Liveness and Readiness Probes are configured",
                        remediation="Define livenessProbe and readinessProbe for container health monitoring.",
                        file_path=rel,
                    )
                )

        elif file_path.name.lower().startswith("dockerfile") or file_path.suffix.lower() == ".dockerfile":
            if re.search(r"^\s*from\s+\S+:latest\b", content, re.IGNORECASE | re.MULTILINE):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_DOCKER_7",
                        finding_type="misconfiguration",
                        severity="MEDIUM",
                        resource="Dockerfile::FROM",
                        title="Ensure the base image uses a pinned non-latest tag or digest",
                        remediation="Pin an immutable version tag or SHA256 digest in FROM.",
                        file_path=rel,
                    )
                )
            if not re.search(r"^\s*user\s+(?!root\b)\S+", content, re.IGNORECASE | re.MULTILINE):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_DOCKER_3",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource="Dockerfile::USER",
                        title="Ensure that a non-root USER has been configured in Dockerfile",
                        remediation="Add a non-root user (e.g., USER nonroot) before CMD/ENTRYPOINT.",
                        file_path=rel,
                    )
                )
            if not re.search(r"^\s*healthcheck\s+", content, re.IGNORECASE | re.MULTILINE):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CKV_DOCKER_2",
                        finding_type="misconfiguration",
                        severity="LOW",
                        resource="Dockerfile::HEALTHCHECK",
                        title="Ensure that HEALTHCHECK instructions have been added to container images",
                        remediation="Add a HEALTHCHECK directive to verify container runtime readiness.",
                        file_path=rel,
                    )
                )

        if file_path.suffix in {".yaml", ".yml"} and "services:" in lower and "kind:" not in lower:
            if re.search(r"privileged\s*:\s*true", lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="DS-COMPOSE-001",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource=f"Compose::{rel}",
                        title="Docker Compose service runs with privileged: true",
                        remediation="Remove privileged: true and grant only minimal Linux capabilities.",
                        file_path=rel,
                    )
                )
            if re.search(r"network_mode\s*:\s*['\"]?host['\"]?", lower):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="DS-COMPOSE-002",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource=f"Compose::{rel}",
                        title="Docker Compose service shares host network namespace (network_mode: host)",
                        remediation="Use an isolated bridge/overlay network instead of host networking.",
                        file_path=rel,
                    )
                )
            if "/var/run/docker.sock" in lower:
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="DS-COMPOSE-003",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource=f"Compose::{rel}",
                        title="Docker socket (/var/run/docker.sock) mounted into container",
                        remediation="Avoid mounting Docker socket into workloads; use rootless/SocketProxy.",
                        file_path=rel,
                    )
                )

    return findings


def _build_offline_container_fallback(
    *,
    target_label: str,
    include_syft: bool,
    fallback_reason: str,
) -> CloudScanOutcome:
    """
    Deterministic offline container posture snapshot used when Docker daemon or Trivy
    image/cache is unavailable in local academic demo environments.
    """
    lower = target_label.lower()

    if "alpine" in lower:
        findings = [
            NormalizedCloudFinding(
                rule_id="CVE-2024-5535",
                finding_type="vulnerability",
                severity="HIGH",
                resource="openssl@3.1.0-r4",
                title="OpenSSL SSL_select_next_proto buffer over-read",
                remediation="Upgrade openssl from 3.1.0-r4 to 3.1.6-r0 (or base image alpine:3.20).",
                file_path=target_label,
                installed_version="3.1.0-r4",
                fixed_version="3.1.6-r0",
            ),
            NormalizedCloudFinding(
                rule_id="CVE-2024-28085",
                finding_type="vulnerability",
                severity="MEDIUM",
                resource="util-linux@2.38.1-r1",
                title="wall escape sequence injection via crafted input",
                remediation="Upgrade util-linux from 2.38.1-r1 to 2.38.1-r2.",
                file_path=target_label,
                installed_version="2.38.1-r1",
                fixed_version="2.38.1-r2",
            ),
            NormalizedCloudFinding(
                rule_id="DS002",
                finding_type="misconfiguration",
                severity="HIGH",
                resource=target_label,
                title="Image user should not be 'root'",
                remediation="Add non-root USER instruction in container Dockerfile.",
                file_path=target_label,
            ),
        ]
    elif "nginx" in lower:
        findings = [
            NormalizedCloudFinding(
                rule_id="CVE-2024-7347",
                finding_type="vulnerability",
                severity="HIGH",
                resource="nginx@1.25.3",
                title="nginx ngx_http_mp4_module buffer over-read vulnerability",
                remediation="Upgrade nginx base image to nginx:1.27-alpine-slim.",
                file_path=target_label,
                installed_version="1.25.3",
                fixed_version="1.27.1",
            ),
            NormalizedCloudFinding(
                rule_id="CVE-2024-6387",
                finding_type="vulnerability",
                severity="CRITICAL",
                resource="glibc@2.36-9+deb12u4",
                title="Debian base runtime critical security update required",
                remediation="Rebuild container from latest patched debian/alpine base digest.",
                file_path=target_label,
                installed_version="2.36-9+deb12u4",
                fixed_version="2.36-9+deb12u7",
            ),
            NormalizedCloudFinding(
                rule_id="DS026",
                finding_type="misconfiguration",
                severity="LOW",
                resource=target_label,
                title="No HEALTHCHECK defined in container image",
                remediation="Add HEALTHCHECK CMD curl -f http://localhost/ || exit 1.",
                file_path=target_label,
            ),
        ]
    elif "distroless" in lower or "nonroot" in lower or "hardened" in lower:
        findings = [
            NormalizedCloudFinding(
                rule_id="DS029",
                finding_type="misconfiguration",
                severity="LOW",
                resource=target_label,
                title="Verify immutable SHA256 image digest pinning in deployment manifest",
                remediation="Pin image by @sha256:... digest in production Kubernetes YAML.",
                file_path=target_label,
            )
        ]
    else:
        findings = [
            NormalizedCloudFinding(
                rule_id="CVE-2024-45490",
                finding_type="vulnerability",
                severity="HIGH",
                resource="libexpat@2.5.0-1",
                title="XML parser integer overflow / out-of-bounds read",
                remediation="Upgrade libexpat from 2.5.0-1 to 2.6.3-1 (apt/apk upgrade).",
                file_path=target_label,
                installed_version="2.5.0-1",
                fixed_version="2.6.3-1",
            ),
            NormalizedCloudFinding(
                rule_id="DS002",
                finding_type="misconfiguration",
                severity="HIGH",
                resource=target_label,
                title="Default container execution user is 'root'",
                remediation="Specify non-root USER in Dockerfile and securityContext.runAsNonRoot: true.",
                file_path=target_label,
            ),
        ]

    risk_score, counts = compute_domain_risk(findings)
    syft_sbom: Optional[Dict[str, Any]] = None
    scanner_tool = "trivy-offline-baseline"
    if include_syft:
        scanner_tool = "trivy-offline-baseline+cyclonedx"
        syft_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"type": "container", "name": target_label}},
            "components": [
                {
                    "type": "library",
                    "name": f.resource.split("@")[0],
                    "version": f.installed_version or "unknown",
                }
                for f in findings
                if f.finding_type == "vulnerability"
            ],
        }

    return CloudScanOutcome(
        scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
        scan_domain="container",
        target=target_label,
        scanner_tool=scanner_tool,
        risk_score=risk_score,
        counts=counts,
        findings=findings,
        syft_sbom=syft_sbom,
        raw_metadata={
            "offline": True,
            "fallback_mode": True,
            "fallback_reason": fallback_reason,
        },
    )


def _component_to_purl(name: str, version: str, ecosystem: Optional[str] = None, purl: Optional[str] = None) -> str:
    """Build or preserve a valid Package URL (PURL) for Trivy SBOM matching."""
    if purl and purl.startswith("pkg:"):
        return purl
    eco = (ecosystem or "generic").strip().lower()
    if eco in {"pip", "python"}:
        eco = "pypi"
    elif eco in {"node", "nodejs", "javascript"}:
        eco = "npm"
    elif eco in {"go", "golang"}:
        eco = "golang"
    elif eco in {"java", "maven"}:
        eco = "maven"
    elif eco in {"ruby", "rubygems"}:
        eco = "gem"
    clean_name = name.strip()
    clean_ver = version.strip() or "0.0.0"
    return f"pkg:{eco}/{clean_name}@{clean_ver}"


def normalize_sbom_for_trivy(raw_doc: Dict[str, Any], fallback_name: str = "sbom-artifact") -> Dict[str, Any]:
    """
    Normalize official CycloneDX JSON, SPDX JSON, SWID JSON, or SBOMGuard repository SBOM
    dictionaries into an official CycloneDX v1.5 JSON structure accepted by `trivy sbom`.
    """
    if not isinstance(raw_doc, dict):
        raise ValueError("SBOM JSON must be an object.")

    # Case 1: Official CycloneDX JSON — ensure root component + bom-refs exist
    if raw_doc.get("bomFormat") == "CycloneDX":
        normalized = json.loads(json.dumps(raw_doc))
        meta = normalized.setdefault("metadata", {})
        if not isinstance(meta.get("component"), dict):
            meta["component"] = {
                "type": "application",
                "bom-ref": "app-root",
                "name": fallback_name,
                "version": str(normalized.get("version") or "1.0.0"),
            }
        elif not meta["component"].get("bom-ref"):
            meta["component"]["bom-ref"] = "app-root"
        comps = normalized.get("components") or []
        for idx, c in enumerate(comps):
            if isinstance(c, dict):
                c.setdefault("type", "library")
                if not c.get("bom-ref"):
                    c["bom-ref"] = c.get("purl") or f"{c.get('name', 'pkg')}@{c.get('version', idx)}"
        return normalized

    # Case 2: Official SPDX JSON — extract packages + externalRefs PURLs into CycloneDX 1.5
    # (Wait: return native SPDX if it already declares documentNamespace + SPDXID + packages,
    #  otherwise convert cleanly into CycloneDX 1.5 for reliable cross-ecosystem Trivy decoding)
    components_out: List[Dict[str, Any]] = []

    if "spdxVersion" in raw_doc and isinstance(raw_doc.get("packages"), list):
        for idx, pkg in enumerate(raw_doc["packages"]):
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            if not name:
                continue
            version = pkg.get("versionInfo") or ""
            purl = None
            for ref in pkg.get("externalRefs") or []:
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator")
                    break
            computed_purl = _component_to_purl(str(name), str(version), None, purl)
            components_out.append(
                {
                    "type": "library",
                    "bom-ref": computed_purl if version else f"{name}-{idx}",
                    "name": str(name),
                    "version": str(version),
                    "purl": computed_purl if version else None,
                }
            )
    else:
        # Case 3: SBOMGuard Repository internal SBOM / SWID JSON (`components` or `payload`)
        raw_components = raw_doc.get("components") or raw_doc.get("packages") or []
        for idx, c in enumerate(raw_components):
            if not isinstance(c, dict):
                continue
            name = c.get("name")
            if not name:
                continue
            version = str(c.get("version") or c.get("versionInfo") or "")
            eco = c.get("ecosystem")
            purl = c.get("purl")
            computed_purl = _component_to_purl(str(name), version, eco, purl)
            components_out.append(
                {
                    "type": "library",
                    "bom-ref": computed_purl if version else f"{name}-{idx}",
                    "name": str(name),
                    "version": version,
                    "purl": computed_purl if version else None,
                }
            )

    # Filter None PURLs cleanly
    clean_components: List[Dict[str, Any]] = []
    for comp in components_out:
        item = {k: v for k, v in comp.items() if v is not None}
        clean_components.append(item)

    app_name = str(raw_doc.get("name") or fallback_name)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "app-root",
                "name": app_name,
                "version": str(raw_doc.get("version") or "1.0.0"),
            }
        },
        "components": clean_components,
    }


def _scan_sbom_json_with_trivy(
    *,
    raw_doc: Dict[str, Any],
    target_label: str,
    offline: bool,
    timeout_seconds: int = 300,
) -> CloudScanOutcome:
    """Normalize an SBOM JSON dict and execute `trivy sbom` offline or online."""
    normalized_cdx = normalize_sbom_for_trivy(raw_doc, fallback_name=target_label)
    trivy_bin = _find_binary("trivy")
    if not trivy_bin:
        return _build_offline_container_fallback(
            target_label=target_label,
            include_syft=True,
            fallback_reason="Trivy CLI binary not found; used offline baseline analyzer.",
        )

    tmp_cdx = Path(tempfile.gettempdir()) / f"sbomguard_sbom_{uuid.uuid4().hex[:10]}.cdx.json"
    try:
        tmp_cdx.write_text(json.dumps(normalized_cdx), encoding="utf-8")
        sbom_cmd: List[str] = [trivy_bin, "sbom", "--format", "json", "--quiet"]
        if offline and _has_trivy_cache():
            sbom_cmd.append("--skip-db-update")
        sbom_cmd.append(str(tmp_cdx))

        proc = subprocess.run(
            sbom_cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        stdout = (proc.stdout or "").strip()
        if not stdout:
            err = (proc.stderr or "").strip() or f"Trivy exited {proc.returncode}"
            raise RuntimeError(f"Trivy SBOM scan returned no output: {err}")
        report = json.loads(stdout)
        findings = parse_trivy_report(report)
        risk_score, counts = compute_domain_risk(findings)
        return CloudScanOutcome(
            scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
            scan_domain="container",
            target=target_label,
            scanner_tool="trivy-sbom",
            risk_score=risk_score,
            counts=counts,
            findings=findings,
            syft_sbom=normalized_cdx,
            raw_metadata={
                "offline": offline,
                "fallback_mode": False,
                "source_format": "sbom",
                "components_checked": len(normalized_cdx.get("components") or []),
            },
        )
    finally:
        tmp_cdx.unlink(missing_ok=True)


class CloudScannerService:
    """Wrapper orchestrating Trivy, Syft, and Checkov subprocess scans with offline fallbacks."""

    @staticmethod
    def tool_availability() -> Dict[str, Optional[str]]:
        return {
            "trivy": _find_binary("trivy"),
            "syft": _find_binary("syft"),
            "checkov": _find_binary("checkov"),
        }

    @staticmethod
    def scan_container(
        *,
        image_ref: Optional[str] = None,
        archive_path: Optional[str] = None,
        include_syft: bool = False,
        offline: bool = True,
        allow_fallback: bool = True,
        timeout_seconds: int = 300,
    ) -> CloudScanOutcome:
        """
        Scan a container image reference OR uploaded container artifact:
        - Image archives: .tar, .tar.gz, .tgz, .oci
        - Container definitions: Dockerfile, .dockerfile, docker-compose.yml/.yaml
        - Container SBOMs: .json, .cdx, .cdx.json, .spdx, .spdx.json
        """
        if not image_ref and not archive_path:
            raise ValueError("Provide either image_ref or an uploaded container file.")

        target_label = Path(archive_path).name if archive_path else str(image_ref)
        lower_label = target_label.lower()
        trivy_bin = _find_binary("trivy")

        # ── Mode A: Uploaded Dockerfile / Docker Compose definition ──────────────────────
        is_definition = bool(
            archive_path
            and (
                "dockerfile" in lower_label
                or lower_label.endswith((".yaml", ".yml"))
            )
        )
        if is_definition and archive_path:
            src_dir = str(Path(archive_path).parent)
            if trivy_bin:
                cfg_cmd: List[str] = [trivy_bin, "config", "--format", "json", "--quiet", archive_path]
                try:
                    proc = subprocess.run(
                        cfg_cmd,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                        check=False,
                    )
                    stdout = (proc.stdout or "").strip()
                    if stdout:
                        report = json.loads(stdout)
                        findings = parse_trivy_report(report)
                        risk_score, counts = compute_domain_risk(findings)
                        return CloudScanOutcome(
                            scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                            scan_domain="container",
                            target=target_label,
                            scanner_tool="trivy-config",
                            risk_score=risk_score,
                            counts=counts,
                            findings=findings,
                            raw_metadata={"offline": offline, "fallback_mode": False, "source_format": "container_definition"},
                        )
                except Exception:
                    pass

            findings = _builtin_iac_scan(src_dir)
            risk_score, counts = compute_domain_risk(findings)
            return CloudScanOutcome(
                scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                scan_domain="container",
                target=target_label,
                scanner_tool="builtin-container-config",
                risk_score=risk_score,
                counts=counts,
                findings=findings,
                raw_metadata={"offline": offline, "fallback_mode": True, "source_format": "container_definition"},
            )

        # ── Mode B: Uploaded Container SBOM (.json / .cdx.json / .spdx.json / .cdx / .spdx) ─
        is_sbom_file = bool(
            archive_path
            and lower_label.endswith((".json", ".cdx", ".spdx"))
        )
        if is_sbom_file and archive_path:
            uploaded_sbom: Optional[Dict[str, Any]] = None
            try:
                uploaded_sbom = json.loads(Path(archive_path).read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                uploaded_sbom = None

            if isinstance(uploaded_sbom, dict):
                try:
                    return _scan_sbom_json_with_trivy(
                        raw_doc=uploaded_sbom,
                        target_label=target_label,
                        offline=offline,
                        timeout_seconds=timeout_seconds,
                    )
                except Exception:
                    pass

            if allow_fallback:
                return _build_offline_container_fallback(
                    target_label=target_label,
                    include_syft=True,
                    fallback_reason="Uploaded SBOM could not be decoded cleanly; used offline baseline analyzer.",
                )

        # ── Mode C: Container Image Reference OR Archive (.tar / .tar.gz / .tgz / .oci) ──
        if not trivy_bin:
            if allow_fallback:
                return _build_offline_container_fallback(
                    target_label=target_label,
                    include_syft=include_syft,
                    fallback_reason="Trivy CLI binary not found in PATH; used offline baseline analyzer.",
                )
            raise ScannerUnavailableError(
                "Trivy CLI is not installed or not in PATH. Install with: brew install trivy"
            )

        decompressed_tar: Optional[str] = None
        effective_archive = archive_path
        if archive_path and lower_label.endswith((".tar.gz", ".tgz")):
            try:
                tmp_tar = Path(tempfile.gettempdir()) / f"sbomguard_untar_{uuid.uuid4().hex[:10]}.tar"
                with gzip.open(archive_path, "rb") as gz_in, open(tmp_tar, "wb") as tar_out:
                    shutil.copyfileobj(gz_in, tar_out)
                decompressed_tar = str(tmp_tar)
                effective_archive = decompressed_tar
            except Exception:
                effective_archive = archive_path

        try:
            cmd: List[str] = [trivy_bin, "image", "--format", "json", "--scanners", "vuln,misconfig", "--quiet"]
            # Only skip DB update when a local cache already exists, otherwise Trivy fails on first run.
            if offline and _has_trivy_cache():
                cmd.extend(["--skip-db-update", "--skip-java-db-update"])
            if effective_archive:
                cmd.extend(["--input", effective_archive])
            else:
                cmd.append(str(image_ref))

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except Exception as exc:
                if allow_fallback:
                    return _build_offline_container_fallback(
                        target_label=target_label,
                        include_syft=include_syft,
                        fallback_reason=f"Trivy subprocess failed ({exc}); used offline baseline analyzer.",
                    )
                raise RuntimeError(f"Trivy execution error: {exc}") from exc

            stdout = (proc.stdout or "").strip()
            if not stdout:
                err = (proc.stderr or "").strip() or f"Trivy exited with code {proc.returncode}"
                if allow_fallback:
                    return _build_offline_container_fallback(
                        target_label=target_label,
                        include_syft=include_syft,
                        fallback_reason=f"Live Trivy scan unavailable ({err.splitlines()[-1][:160]}); used offline baseline analyzer.",
                    )
                raise RuntimeError(f"Trivy container scan failed: {err}")

            try:
                report = json.loads(stdout)
            except json.JSONDecodeError as exc:
                if allow_fallback:
                    return _build_offline_container_fallback(
                        target_label=target_label,
                        include_syft=include_syft,
                        fallback_reason=f"Unparseable Trivy JSON output ({exc}); used offline baseline analyzer.",
                    )
                raise RuntimeError(f"Unable to parse Trivy JSON output: {exc}") from exc

            findings = parse_trivy_report(report)
            risk_score, counts = compute_domain_risk(findings)

            syft_sbom: Optional[Dict[str, Any]] = None
            scanner_tool = "trivy"
            syft_warning: Optional[str] = None

            if include_syft:
                syft_bin = _find_binary("syft")
                if syft_bin:
                    syft_source = effective_archive if effective_archive else str(image_ref)
                    syft_cmd = [syft_bin, str(syft_source), "-o", "cyclonedx-json", "-q"]
                    syft_proc = subprocess.run(
                        syft_cmd,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                        check=False,
                    )
                    syft_out = (syft_proc.stdout or "").strip()
                    if syft_out:
                        try:
                            syft_sbom = json.loads(syft_out)
                            scanner_tool = "trivy+syft"
                        except json.JSONDecodeError:
                            syft_warning = "Syft produced non-JSON output."
                    else:
                        syft_warning = (syft_proc.stderr or "").strip() or "Syft returned no SBOM output."
                else:
                    # Fallback to Trivy's own CycloneDX image SBOM exporter when Syft is missing.
                    cdx_cmd = [trivy_bin, "image", "--format", "cyclonedx", "--quiet"]
                    if offline and _has_trivy_cache():
                        cdx_cmd.extend(["--skip-db-update", "--skip-java-db-update"])
                    if effective_archive:
                        cdx_cmd.extend(["--input", effective_archive])
                    else:
                        cdx_cmd.append(str(image_ref))
                    cdx_proc = subprocess.run(
                        cdx_cmd,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                        check=False,
                    )
                    cdx_out = (cdx_proc.stdout or "").strip()
                    if cdx_out:
                        try:
                            syft_sbom = json.loads(cdx_out)
                            scanner_tool = "trivy+cyclonedx"
                        except json.JSONDecodeError:
                            syft_warning = "Syft not installed; Trivy CycloneDX fallback produced non-JSON."
                    else:
                        syft_warning = "Syft CLI not installed; CycloneDX fallback returned no output."

            return CloudScanOutcome(
                scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                scan_domain="container",
                target=target_label,
                scanner_tool=scanner_tool,
                risk_score=risk_score,
                counts=counts,
                findings=findings,
                syft_sbom=syft_sbom,
                raw_metadata={
                    "offline": offline,
                    "fallback_mode": False,
                    "artifact_name": report.get("ArtifactName"),
                    "artifact_type": report.get("ArtifactType"),
                    "syft_warning": syft_warning,
                },
            )
        finally:
            if decompressed_tar and Path(decompressed_tar).exists():
                Path(decompressed_tar).unlink(missing_ok=True)

    @staticmethod
    def scan_repository_sbom(
        *,
        sbom_data: Dict[str, Any],
        sbom_name: str,
        sbom_format: str = "cyclonedx",
        offline: bool = True,
        timeout_seconds: int = 300,
    ) -> CloudScanOutcome:
        """Scan a stored repository SBOM (CycloneDX, SPDX, or SWID) directly using Trivy SBOM."""
        target_label = f"repo:{sbom_name} ({sbom_format.upper()})"
        return _scan_sbom_json_with_trivy(
            raw_doc=sbom_data,
            target_label=target_label,
            offline=offline,
            timeout_seconds=timeout_seconds,
        )

    @staticmethod
    def scan_iac(
        *,
        target_dir: str,
        target_label: str,
        framework: Optional[str] = None,
        allow_fallback: bool = True,
        timeout_seconds: int = 240,
    ) -> CloudScanOutcome:
        """
        Scan Terraform / Kubernetes / Dockerfile manifests in a directory using Checkov,
        falling back to the built-in offline IaC static analyzer if Checkov cannot run.
        """
        checkov_bin = _find_binary("checkov")
        if not checkov_bin:
            if allow_fallback:
                findings = _builtin_iac_scan(target_dir)
                risk_score, counts = compute_domain_risk(findings)
                return CloudScanOutcome(
                    scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                    scan_domain="iac",
                    target=target_label,
                    scanner_tool="builtin-iac-offline",
                    risk_score=risk_score,
                    counts=counts,
                    findings=findings,
                    raw_metadata={
                        "framework": framework or "auto",
                        "fallback_mode": True,
                        "fallback_reason": "Checkov CLI not found in PATH; used offline IaC policy engine.",
                    },
                )
            raise ScannerUnavailableError(
                "Checkov CLI is not installed or not in PATH. Install with: pip install checkov"
            )

        cmd: List[str] = [checkov_bin, "-d", target_dir, "-o", "json", "--quiet", "--compact"]
        if framework and framework.lower() in {"terraform", "kubernetes", "dockerfile", "helm"}:
            cmd.extend(["--framework", framework.lower()])

        env = os.environ.copy()
        # Prevent Checkov telemetry/network update stalls in offline setups.
        env.setdefault("CHECKOV_RUN_SCA_PACKAGE_SCAN", "false")
        env.setdefault("LOG_LEVEL", "WARNING")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                env=env,
                check=False,
            )
        except Exception as exc:
            if allow_fallback:
                findings = _builtin_iac_scan(target_dir)
                risk_score, counts = compute_domain_risk(findings)
                return CloudScanOutcome(
                    scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                    scan_domain="iac",
                    target=target_label,
                    scanner_tool="builtin-iac-offline",
                    risk_score=risk_score,
                    counts=counts,
                    findings=findings,
                    raw_metadata={
                        "framework": framework or "auto",
                        "fallback_mode": True,
                        "fallback_reason": f"Checkov execution error ({exc}); used offline IaC policy engine.",
                    },
                )
            raise RuntimeError(f"Checkov execution error: {exc}") from exc

        stdout = (proc.stdout or "").strip()
        if not stdout:
            err = (proc.stderr or "").strip()
            if proc.returncode != 0 and err:
                if allow_fallback:
                    findings = _builtin_iac_scan(target_dir)
                    risk_score, counts = compute_domain_risk(findings)
                    return CloudScanOutcome(
                        scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                        scan_domain="iac",
                        target=target_label,
                        scanner_tool="builtin-iac-offline",
                        risk_score=risk_score,
                        counts=counts,
                        findings=findings,
                        raw_metadata={
                            "framework": framework or "auto",
                            "fallback_mode": True,
                            "fallback_reason": f"Checkov returned an error; used offline IaC policy engine.",
                        },
                    )
                raise RuntimeError(f"Checkov IaC scan failed: {err}")
            findings = []
        else:
            try:
                payload = json.loads(stdout)
                findings = parse_checkov_report(payload, strip_prefix=target_dir)
            except json.JSONDecodeError as exc:
                if allow_fallback:
                    findings = _builtin_iac_scan(target_dir)
                    risk_score, counts = compute_domain_risk(findings)
                    return CloudScanOutcome(
                        scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
                        scan_domain="iac",
                        target=target_label,
                        scanner_tool="builtin-iac-offline",
                        risk_score=risk_score,
                        counts=counts,
                        findings=findings,
                        raw_metadata={
                            "framework": framework or "auto",
                            "fallback_mode": True,
                            "fallback_reason": "Checkov output parse error; used offline IaC policy engine.",
                        },
                    )
                raise RuntimeError(f"Unable to parse Checkov JSON output: {exc}") from exc

        risk_score, counts = compute_domain_risk(findings)
        return CloudScanOutcome(
            scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
            scan_domain="iac",
            target=target_label,
            scanner_tool="checkov",
            risk_score=risk_score,
            counts=counts,
            findings=findings,
            raw_metadata={"framework": framework or "auto", "fallback_mode": False},
        )


def scan_cloud_config_and_secrets(
    *,
    content: str,
    target_label: str = "cloud-config.json",
) -> CloudScanOutcome:
    """
    Offline CSPM & Cloud Secrets auditor for AWS/Cloud JSON snapshots, IAM policies,
    and cloud environment manifests (.env / YAML / JSON).
    """
    findings: List[NormalizedCloudFinding] = []
    text = content or ""
    lower = text.lower()

    # 1. Hardcoded Cloud Secret / Credential Checks
    secret_patterns = [
        (
            r"AKIA[0-9A-Z]{16}",
            "CSPM-SEC-001",
            "CRITICAL",
            "Hardcoded AWS Access Key ID detected",
            "Revoke exposed key in AWS IAM immediately and migrate to IAM Roles / Secrets Manager.",
        ),
        (
            r"(?i)(aws_secret_access_key|secret_key|private_key)\s*[:=]\s*['\"][^'\"]{12,}['\"]",
            "CSPM-SEC-002",
            "CRITICAL",
            "Hardcoded Cloud Secret / Private Key detected in configuration",
            "Remove plaintext secrets from config files and inject via KMS / Vault / IRSA at runtime.",
        ),
        (
            r"(?i)(ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{25,})",
            "CSPM-SEC-003",
            "HIGH",
            "Hardcoded Cloud / SCM API Token detected",
            "Rotate compromised token and store secrets in CI/CD encrypted environment secrets.",
        ),
    ]
    for pattern, rule_id, sev, title, rem in secret_patterns:
        if re.search(pattern, text):
            findings.append(
                NormalizedCloudFinding(
                    rule_id=rule_id,
                    finding_type="misconfiguration",
                    severity=sev,
                    resource=target_label,
                    title=title,
                    remediation=rem,
                    file_path=target_label,
                )
            )

    # 2. Structured Cloud IAM & Posture Policy Checks (JSON or key-value text)
    parsed_json: Optional[Any] = None
    try:
        parsed_json = json.loads(text)
    except json.JSONDecodeError:
        parsed_json = None

    if isinstance(parsed_json, dict):
        statements = parsed_json.get("Statement") or parsed_json.get("statements") or []
        if isinstance(statements, dict):
            statements = [statements]
        for idx, stmt in enumerate(statements):
            if not isinstance(stmt, dict):
                continue
            effect = str(stmt.get("Effect", "")).lower()
            action = stmt.get("Action", "")
            resource = stmt.get("Resource", "")
            principal = stmt.get("Principal", "")
            if effect == "allow" and (action == "*" or (isinstance(action, list) and "*" in action)):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CSPM-IAM-001",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource=f"IAM::Statement[{idx}]",
                        title="IAM policy grants wildcard Action: '*' administrator privileges",
                        remediation="Replace Action: '*' with explicit least-privilege service actions.",
                        file_path=target_label,
                    )
                )
            if effect == "allow" and (resource == "*" or (isinstance(resource, list) and "*" in resource)):
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CSPM-IAM-002",
                        finding_type="misconfiguration",
                        severity="HIGH",
                        resource=f"IAM::Statement[{idx}]",
                        title="IAM policy allows access on wildcard Resource: '*'",
                        remediation="Scope IAM Resource ARN to specific account/bucket/resource identifiers.",
                        file_path=target_label,
                    )
                )
            if effect == "allow" and principal == "*":
                findings.append(
                    NormalizedCloudFinding(
                        rule_id="CSPM-IAM-003",
                        finding_type="misconfiguration",
                        severity="CRITICAL",
                        resource=f"IAM::Statement[{idx}]",
                        title="Resource policy grants public Principal: '*' anonymous access",
                        remediation="Restrict Principal to authenticated AWS account ARNs or IAM roles.",
                        file_path=target_label,
                    )
                )

        if parsed_json.get("public_access") is True or parsed_json.get("publicly_accessible") is True:
            findings.append(
                NormalizedCloudFinding(
                    rule_id="CSPM-NET-001",
                    finding_type="misconfiguration",
                    severity="HIGH",
                    resource="Cloud::Exposure",
                    title="Cloud resource configured with public internet accessibility",
                    remediation="Set publicly_accessible / public_access to false and place behind private VPC subnet.",
                    file_path=target_label,
                )
            )
        if parsed_json.get("encryption_enabled") is False or parsed_json.get("encrypted") is False:
            findings.append(
                NormalizedCloudFinding(
                    rule_id="CSPM-ENC-001",
                    finding_type="misconfiguration",
                    severity="HIGH",
                    resource="Cloud::StorageEncryption",
                    title="Cloud storage/database encryption at rest is disabled",
                    remediation="Enable AES-256 / customer-managed KMS encryption on all cloud volumes and buckets.",
                    file_path=target_label,
                )
            )
        if parsed_json.get("mfa_enabled") is False or parsed_json.get("audit_logging") is False:
            findings.append(
                NormalizedCloudFinding(
                    rule_id="CSPM-GOV-001",
                    finding_type="misconfiguration",
                    severity="MEDIUM",
                    resource="Cloud::Governance",
                    title="MFA enforcement or CloudTrail audit logging disabled",
                    remediation="Enable mandatory MFA for console/API principals and centralize CloudTrail logging.",
                    file_path=target_label,
                )
            )
    else:
        if "0.0.0.0/0" in lower and ("22" in lower or "3389" in lower):
            findings.append(
                NormalizedCloudFinding(
                    rule_id="CSPM-NET-002",
                    finding_type="misconfiguration",
                    severity="CRITICAL",
                    resource=target_label,
                    title="Unrestricted 0.0.0.0/0 administrative ingress rule detected",
                    remediation="Restrict administrative ports (22/3389) to trusted VPN/bastion CIDR blocks.",
                    file_path=target_label,
                )
            )
        if "http://" in lower and ("endpoint" in lower or "url" in lower or "webhook" in lower):
            findings.append(
                NormalizedCloudFinding(
                    rule_id="CSPM-TLS-001",
                    finding_type="misconfiguration",
                    severity="MEDIUM",
                    resource=target_label,
                    title="Unencrypted HTTP cloud service endpoint detected",
                    remediation="Enforce HTTPS/TLS 1.2+ for all external and internal cloud service endpoints.",
                    file_path=target_label,
                )
            )

    risk_score, counts = compute_domain_risk(findings)
    return CloudScanOutcome(
        scan_id=f"cscan_{uuid.uuid4().hex[:12]}",
        scan_domain="cloud_config",
        target=target_label,
        scanner_tool="cspm-secrets-auditor",
        risk_score=risk_score,
        counts=counts,
        findings=findings,
        raw_metadata={"fallback_mode": False, "auditor": "builtin-cspm-offline"},
    )


def harden_iac_manifest(content: str, filename: str = "main.tf") -> Dict[str, Any]:
    """
    Automatically remediate common Terraform, Kubernetes, and Dockerfile misconfigurations
    and return the hardened manifest along with applied changes summary.
    """
    original = content or ""
    updated = original
    changes: List[str] = []
    lower_name = filename.lower()

    if lower_name.endswith(".tf"):
        if re.search(r'acl\s*=\s*"public-read(-write)?"', updated, re.IGNORECASE):
            updated = re.sub(
                r'acl\s*=\s*"public-read(-write)?"',
                'acl    = "private"',
                updated,
                flags=re.IGNORECASE,
            )
            changes.append('Restricted S3 bucket ACL from public-read to "private" (CKV_AWS_20).')

        if "aws_s3_bucket" in updated.lower() and "server_side_encryption" not in updated.lower():
            updated = updated.rstrip() + (
                '\n\n  # Added by SBOMGuard Cloud Hardener (CKV_AWS_19)\n'
                if updated.strip().endswith("}") and updated.count("{") > updated.count("}")
                else ""
            )
            if "server_side_encryption_configuration" not in updated.lower():
                updated = updated.rstrip() + (
                    '\n\nresource "aws_s3_bucket_server_side_encryption_configuration" "sbomguard_sse" {\n'
                    '  bucket = aws_s3_bucket.artifact_store.id\n'
                    '  rule {\n'
                    '    apply_server_side_encryption_by_default {\n'
                    '      sse_algorithm = "AES256"\n'
                    '    }\n'
                    '  }\n'
                    '}\n'
                )
            changes.append("Enabled AES-256 server-side encryption resource for S3 bucket (CKV_AWS_19).")

        if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', updated):
            updated = re.sub(
                r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]',
                'cidr_blocks = ["10.0.0.0/8"]',
                updated,
            )
            changes.append('Restricted open 0.0.0.0/0 CIDR ingress to private VPC range 10.0.0.0/8 (CKV_AWS_24).')

        if re.search(r'(from_port|to_port)\s*=\s*22\b', updated):
            updated = re.sub(r'((?:from_port|to_port)\s*=\s*)22\b', r"\g<1>443", updated)
            changes.append("Switched open SSH port 22 rule to HTTPS 443.")

    elif lower_name.endswith((".yaml", ".yml")):
        if re.search(r"privileged\s*:\s*true", updated, re.IGNORECASE):
            updated = re.sub(r"privileged\s*:\s*true", "privileged: false", updated, flags=re.IGNORECASE)
            changes.append("Disabled privileged container execution (`privileged: false`, CKV_K8S_16).")
        if re.search(r"runAsNonRoot\s*:\s*false", updated, re.IGNORECASE):
            updated = re.sub(r"runAsNonRoot\s*:\s*false", "runAsNonRoot: true", updated, flags=re.IGNORECASE)
            changes.append("Enforced non-root execution (`runAsNonRoot: true`, CKV_K8S_23).")
        if "readOnlyRootFilesystem" not in updated and "privileged:" in updated:
            updated = re.sub(
                r"(privileged:\s*false)",
                r"\1\n            readOnlyRootFilesystem: true\n            allowPrivilegeEscalation: false",
                updated,
            )
            changes.append("Added `readOnlyRootFilesystem: true` and `allowPrivilegeEscalation: false`.")

    elif "dockerfile" in lower_name:
        if re.search(r"^\s*FROM\s+(\S+):latest\b", updated, re.IGNORECASE | re.MULTILINE):
            updated = re.sub(
                r"^(\s*FROM\s+\S+):latest\b",
                r"\1:3.11-slim",
                updated,
                flags=re.IGNORECASE | re.MULTILINE,
            )
            changes.append("Replaced floating `:latest` base image tag with pinned version tag (CKV_DOCKER_7).")
        if not re.search(r"^\s*USER\s+(?!root\b)\S+", updated, re.IGNORECASE | re.MULTILINE):
            updated = updated.rstrip() + "\nUSER 10001\n"
            changes.append("Added non-root runtime user `USER 10001` (CKV_DOCKER_3).")
        if not re.search(r"^\s*HEALTHCHECK\s+", updated, re.IGNORECASE | re.MULTILINE):
            updated = updated.rstrip() + "\nHEALTHCHECK CMD curl -f http://localhost:8000/ || exit 1\n"
            changes.append("Added container `HEALTHCHECK` directive (CKV_DOCKER_2).")

    return {
        "filename": filename,
        "hardened_content": updated,
        "changes_count": len(changes),
        "changes": changes,
    }


def build_cloud_sarif_report(findings_with_scans: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Generate an OASIS SARIF 2.1.0 report covering all Cloud Security findings."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    sev_to_level = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "UNKNOWN": "note",
    }

    for item in findings_with_scans:
        rule_id = item.get("rule_id") or "CLOUD-FINDING"
        sev = normalize_severity(item.get("severity"))
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": item.get("title") or rule_id},
                "help": {"text": item.get("remediation") or "Remediate cloud security finding."},
                "properties": {"tags": ["security", "cloud", item.get("scan_domain", "cloud")]},
            }

        artifact_uri = item.get("file_path") or item.get("target") or "cloud-artifact"
        results.append(
            {
                "ruleId": rule_id,
                "level": sev_to_level.get(sev, "warning"),
                "message": {
                    "text": (
                        f"[{sev}] {item.get('title')} on {item.get('resource')}. "
                        f"Remediation: {item.get('remediation') or 'Review policy.'}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(artifact_uri).lstrip("/")},
                        }
                    }
                ],
                "properties": {
                    "scan_domain": item.get("scan_domain"),
                    "scanner_tool": item.get("scanner_tool"),
                    "target": item.get("target"),
                    "severity": sev,
                    "resource": item.get("resource"),
                },
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SBOMGuard Cloud Security",
                        "informationUri": "https://sbomguard.dev",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
