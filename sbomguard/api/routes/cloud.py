"""
SBOMGuard Cloud Security & Deployment Gate API Routes
Provides container image scanning (Trivy/Syft), IaC scanning (Checkov),
deployment readiness gate evaluation (PASS/FAIL), and unified cloud summary metrics.
"""
from __future__ import annotations

import csv
import io
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import selectinload

from sbomguard.core.cloud_scanner import (
    CloudScanOutcome,
    CloudScannerService,
    build_cloud_sarif_report,
    evaluate_deployment_gate,
    harden_iac_manifest,
    scan_cloud_config_and_secrets,
)
from sbomguard.database.models import CloudFindingModel, CloudScanModel, SBOMModel, ScanModel
from sbomguard.database.session import get_db_context

router = APIRouter(prefix="/api/v1/cloud", tags=["Cloud Security"])


class GateEvaluateRequest(BaseModel):
    app_scan_id: Optional[str] = None
    container_scan_id: Optional[str] = None
    iac_scan_id: Optional[str] = None
    max_critical: int = Field(default=0, ge=0, le=1000)
    max_high: int = Field(default=5, ge=0, le=1000)
    max_deployment_risk: float = Field(default=70.0, ge=0.0, le=100.0)


class IaCHardenRequest(BaseModel):
    manifest_content: str
    filename: str = "main.tf"


def _serialize_finding(finding: CloudFindingModel) -> Dict[str, Any]:
    return {
        "id": finding.id,
        "cloud_scan_id": finding.cloud_scan_id,
        "rule_id": finding.rule_id,
        "finding_type": finding.finding_type,
        "severity": finding.severity,
        "resource": finding.resource,
        "title": finding.title,
        "description": finding.description,
        "remediation": finding.remediation,
        "file_path": finding.file_path,
        "installed_version": finding.installed_version,
        "fixed_version": finding.fixed_version,
    }


def _serialize_cloud_scan(scan: CloudScanModel, include_findings: bool = True) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "id": scan.id,
        "project_id": scan.project_id,
        "scan_domain": scan.scan_domain,
        "target": scan.target,
        "scanner_tool": scan.scanner_tool,
        "status": scan.status,
        "risk_score": round(float(scan.risk_score or 0.0), 2),
        "critical_count": scan.critical_count or 0,
        "high_count": scan.high_count or 0,
        "medium_count": scan.medium_count or 0,
        "low_count": scan.low_count or 0,
        "total_findings": scan.total_findings or 0,
        "has_syft_sbom": scan.syft_sbom_json is not None,
        "raw_metadata": scan.raw_metadata or {},
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }
    if include_findings:
        payload["findings"] = [_serialize_finding(f) for f in (scan.findings or [])]
    return payload


async def _persist_cloud_scan(
    outcome: CloudScanOutcome,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    async with get_db_context() as session:
        model = CloudScanModel(
            id=outcome.scan_id,
            project_id=project_id,
            scan_domain=outcome.scan_domain,
            target=outcome.target,
            scanner_tool=outcome.scanner_tool,
            status="COMPLETED",
            risk_score=outcome.risk_score,
            critical_count=outcome.counts.get("CRITICAL", 0),
            high_count=outcome.counts.get("HIGH", 0),
            medium_count=outcome.counts.get("MEDIUM", 0),
            low_count=outcome.counts.get("LOW", 0),
            total_findings=len(outcome.findings),
            syft_sbom_json=outcome.syft_sbom,
            raw_metadata=outcome.raw_metadata,
        )
        for item in outcome.findings:
            model.findings.append(
                CloudFindingModel(
                    rule_id=item.rule_id,
                    finding_type=item.finding_type,
                    severity=item.severity,
                    resource=item.resource,
                    title=item.title,
                    description=item.description,
                    remediation=item.remediation,
                    file_path=item.file_path,
                    installed_version=item.installed_version,
                    fixed_version=item.fixed_version,
                )
            )
        session.add(model)
        await session.flush()

        stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .where(CloudScanModel.id == outcome.scan_id)
        )
        saved = (await session.execute(stmt)).scalar_one()
        return _serialize_cloud_scan(saved, include_findings=True)


async def _compute_latest_gate(
    *,
    app_scan_id: Optional[str] = None,
    container_scan_id: Optional[str] = None,
    iac_scan_id: Optional[str] = None,
    max_critical: int = 0,
    max_high: int = 5,
    max_deployment_risk: float = 70.0,
) -> Dict[str, Any]:
    async with get_db_context() as session:
        # Latest Application SBOM Vulnerability Scan
        app_stmt = (
            select(ScanModel).where(ScanModel.id == app_scan_id)
            if app_scan_id
            else select(ScanModel).order_by(desc(ScanModel.scanned_at)).limit(1)
        )
        app_scan = (await session.execute(app_stmt)).scalar_one_or_none()

        # Latest Container Scan
        cont_stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .where(CloudScanModel.id == container_scan_id)
            if container_scan_id
            else select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .where(CloudScanModel.scan_domain == "container")
            .order_by(desc(CloudScanModel.created_at))
            .limit(1)
        )
        container_scan = (await session.execute(cont_stmt)).scalar_one_or_none()

        # Latest IaC Scan
        iac_stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .where(CloudScanModel.id == iac_scan_id)
            if iac_scan_id
            else select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .where(CloudScanModel.scan_domain == "iac")
            .order_by(desc(CloudScanModel.created_at))
            .limit(1)
        )
        iac_scan = (await session.execute(iac_stmt)).scalar_one_or_none()

        cfg_stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .where(CloudScanModel.scan_domain == "cloud_config")
            .order_by(desc(CloudScanModel.created_at))
            .limit(1)
        )
        cfg_scan = (await session.execute(cfg_stmt)).scalar_one_or_none()

        app_risk = (
            float(app_scan.overall_risk_score)
            if app_scan and app_scan.overall_risk_score is not None
            else None
        )
        cont_risk = float(container_scan.risk_score) if container_scan else None
        iac_risk = float(iac_scan.risk_score) if iac_scan else None
        if cfg_scan is not None:
            cfg_risk = float(cfg_scan.risk_score or 0.0)
            iac_risk = round(max(iac_risk or 0.0, cfg_risk), 2)

        crit_total = (
            (app_scan.critical_count or 0 if app_scan else 0)
            + (container_scan.critical_count or 0 if container_scan else 0)
            + (iac_scan.critical_count or 0 if iac_scan else 0)
            + (cfg_scan.critical_count or 0 if cfg_scan else 0)
        )
        high_total = (
            (app_scan.high_count or 0 if app_scan else 0)
            + (container_scan.high_count or 0 if container_scan else 0)
            + (iac_scan.high_count or 0 if iac_scan else 0)
            + (cfg_scan.high_count or 0 if cfg_scan else 0)
        )

        gate = evaluate_deployment_gate(
            app_risk=app_risk,
            container_risk=cont_risk,
            iac_risk=iac_risk,
            critical_total=crit_total,
            high_total=high_total,
            max_critical=max_critical,
            max_high=max_high,
            max_deployment_risk=max_deployment_risk,
        )

        gate["latest_scans"] = {
            "app": (
                {
                    "id": app_scan.id,
                    "sbom_id": app_scan.sbom_id,
                    "risk_score": round(float(app_scan.overall_risk_score or 0.0), 2),
                    "critical_count": app_scan.critical_count or 0,
                    "high_count": app_scan.high_count or 0,
                    "total_vulnerabilities": app_scan.total_vulnerabilities or 0,
                    "created_at": app_scan.scanned_at.isoformat() if app_scan.scanned_at else None,
                }
                if app_scan
                else None
            ),
            "container": _serialize_cloud_scan(container_scan, include_findings=True) if container_scan else None,
            "iac": _serialize_cloud_scan(iac_scan, include_findings=True) if iac_scan else None,
        }
        return gate


@router.post("/scan/container")
async def scan_container_image(
    image_ref: Optional[str] = Form(default=None),
    include_syft: bool = Form(default=False),
    offline: bool = Form(default=True),
    project_id: Optional[str] = Form(default=None),
    archive_file: Optional[UploadFile] = File(default=None),
):
    """Scan a container image tag or uploaded `.tar` archive with Trivy (and optionally Syft)."""
    clean_ref = image_ref.strip() if image_ref else None
    if not clean_ref and archive_file is None:
        raise HTTPException(
            status_code=400,
            detail="Provide either a container image reference (e.g., alpine:3.18) or a .tar image archive.",
        )

    tmp_dir: Optional[str] = None
    archive_path: Optional[str] = None
    try:
        if archive_file is not None:
            tmp_dir = tempfile.mkdtemp(prefix="sbomguard_img_")
            safe_name = Path(archive_file.filename or "image.tar").name
            dest = Path(tmp_dir) / safe_name
            content = await archive_file.read()
            dest.write_bytes(content)
            archive_path = str(dest)

        outcome = CloudScannerService.scan_container(
            image_ref=clean_ref,
            archive_path=archive_path,
            include_syft=include_syft,
            offline=offline,
        )
        saved = await _persist_cloud_scan(outcome, project_id=project_id)
        return {"status": "success", "data": saved}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except RuntimeError as exc:
        # ScannerUnavailableError subclasses RuntimeError
        code = 503 if "not installed" in str(exc).lower() else 500
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Container scan failed: {exc}") from exc
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)


@router.post("/scan/sbom/{sbom_id}")
async def scan_stored_repository_sbom(
    sbom_id: str,
    offline: bool = True,
):
    """Scan any stored SBOM from the Repository (CycloneDX / SPDX / SWID) via Trivy SBOM."""
    async with get_db_context() as session:
        stmt = select(SBOMModel).where(SBOMModel.id == sbom_id)
        sbom_row = (await session.execute(stmt)).scalar_one_or_none()

    if not sbom_row:
        raise HTTPException(status_code=404, detail=f"SBOM '{sbom_id}' not found in repository.")

    outcome = CloudScannerService.scan_repository_sbom(
        sbom_data=sbom_row.sbom_data,
        sbom_name=sbom_row.name,
        sbom_format=sbom_row.format or "cyclonedx",
        offline=offline,
    )
    saved = await _persist_cloud_scan(outcome, project_id=sbom_row.project_id)
    return {"status": "success", "data": saved}


@router.post("/scan/iac")
async def scan_iac_manifests(
    target_name: str = Form(default="iac-bundle"),
    framework: Optional[str] = Form(default=None),
    manifest_content: Optional[str] = Form(default=None),
    filename: Optional[str] = Form(default="main.tf"),
    project_id: Optional[str] = Form(default=None),
    files: Optional[List[UploadFile]] = File(default=None),
):
    """Scan Terraform, Kubernetes, or Dockerfile IaC manifests with Checkov."""
    has_files = bool(files and len(files) > 0)
    has_inline = bool(manifest_content and manifest_content.strip())
    if not has_files and not has_inline:
        raise HTTPException(
            status_code=400,
            detail="Upload at least one IaC manifest (.tf, .yaml, .yml, Dockerfile) or provide manifest_content.",
        )

    tmp_dir = tempfile.mkdtemp(prefix="sbomguard_iac_")
    try:
        saved_names: List[str] = []
        if has_files and files:
            for up in files:
                safe_name = Path(up.filename or "manifest.tf").name
                (Path(tmp_dir) / safe_name).write_bytes(await up.read())
                saved_names.append(safe_name)
        elif has_inline and manifest_content is not None:
            safe_name = Path(filename or "main.tf").name
            (Path(tmp_dir) / safe_name).write_text(manifest_content, encoding="utf-8")
            saved_names.append(safe_name)

        label = target_name.strip() if target_name and target_name.strip() else ", ".join(saved_names)
        outcome = CloudScannerService.scan_iac(
            target_dir=tmp_dir,
            target_label=label,
            framework=framework,
        )
        saved = await _persist_cloud_scan(outcome, project_id=project_id)
        return {"status": "success", "data": saved}
    except RuntimeError as exc:
        code = 503 if "not installed" in str(exc).lower() else 500
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"IaC scan failed: {exc}") from exc
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@router.post("/gate/evaluate")
async def evaluate_cloud_gate(request: GateEvaluateRequest):
    """Evaluate unified Application + Container + IaC deployment readiness gate."""
    gate = await _compute_latest_gate(
        app_scan_id=request.app_scan_id,
        container_scan_id=request.container_scan_id,
        iac_scan_id=request.iac_scan_id,
        max_critical=request.max_critical,
        max_high=request.max_high,
        max_deployment_risk=request.max_deployment_risk,
    )
    return {"status": "success", "data": gate}


@router.get("/summary")
async def get_cloud_summary(
    max_critical: int = 0,
    max_high: int = 5,
    max_deployment_risk: float = 70.0,
):
    """Return latest Cloud Security posture, tool status, recent scans, and gate verdict."""
    gate = await _compute_latest_gate(
        max_critical=max_critical,
        max_high=max_high,
        max_deployment_risk=max_deployment_risk,
    )
    async with get_db_context() as session:
        stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .order_by(desc(CloudScanModel.created_at))
            .limit(20)
        )
        recent = (await session.execute(stmt)).scalars().all()

    return {
        "status": "success",
        "data": {
            "tools": CloudScannerService.tool_availability(),
            "gate": gate,
            "recent_scans": [_serialize_cloud_scan(s, include_findings=False) for s in recent],
        },
    }


@router.get("/scans")
async def list_cloud_scans(limit: int = 25):
    """List recent Container & IaC cloud scans with findings."""
    async with get_db_context() as session:
        stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .order_by(desc(CloudScanModel.created_at))
            .limit(min(max(limit, 1), 100))
        )
        rows = (await session.execute(stmt)).scalars().all()
    return {
        "status": "success",
        "data": [_serialize_cloud_scan(s, include_findings=True) for s in rows],
    }


@router.delete("/scans/{scan_id}")
async def delete_cloud_scan(scan_id: str):
    """Delete a stored cloud scan and its cascaded findings."""
    async with get_db_context() as session:
        stmt = select(CloudScanModel).where(CloudScanModel.id == scan_id)
        row = (await session.execute(stmt)).scalar_one_or_none()
        if not row:
            raise HTTPException(status_code=404, detail=f"Cloud scan '{scan_id}' not found.")
        await session.delete(row)
    return {"status": "success", "deleted_id": scan_id}


@router.delete("/scans")
async def clear_all_cloud_scans():
    """Delete all stored cloud scans."""
    async with get_db_context() as session:
        rows = (await session.execute(select(CloudScanModel))).scalars().all()
        count = len(rows)
        for row in rows:
            await session.delete(row)
    return {"status": "success", "deleted_count": count}


@router.post("/scan/config")
async def scan_cloud_configuration(
    target_name: str = Form(default="cloud-config.json"),
    config_content: Optional[str] = Form(default=None),
    project_id: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
):
    """Audit AWS/Cloud JSON snapshots, IAM policies, or config files for CSPM & secret flaws."""
    raw_text = config_content or ""
    label = target_name.strip() or "cloud-config.json"
    if file is not None:
        raw_text = (await file.read()).decode("utf-8", errors="ignore")
        if file.filename:
            label = Path(file.filename).name
    if not raw_text.strip():
        raise HTTPException(status_code=400, detail="Provide configuration content or upload a config file.")

    outcome = scan_cloud_config_and_secrets(content=raw_text, target_label=label)
    saved = await _persist_cloud_scan(outcome, project_id=project_id)
    return {"status": "success", "data": saved}


@router.post("/iac/harden")
async def auto_harden_iac(request: IaCHardenRequest):
    """Generate an auto-remediated IaC manifest fixing common security misconfigurations."""
    if not request.manifest_content.strip():
        raise HTTPException(status_code=400, detail="Manifest content cannot be empty.")
    result = harden_iac_manifest(request.manifest_content, request.filename)
    return {"status": "success", "data": result}


@router.get("/scans/{scan_id}/sbom")
async def download_container_sbom(scan_id: str):
    """Download the generated CycloneDX Image SBOM for a container scan."""
    async with get_db_context() as session:
        stmt = select(CloudScanModel).where(CloudScanModel.id == scan_id)
        row = (await session.execute(stmt)).scalar_one_or_none()
        if not row:
            raise HTTPException(status_code=404, detail=f"Cloud scan '{scan_id}' not found.")
        if not row.syft_sbom_json:
            raise HTTPException(
                status_code=404,
                detail="No CycloneDX image SBOM was generated for this scan. Re-run with Syft/SBOM enabled.",
            )
        safe_target = row.target.replace("/", "_").replace(":", "_")
        return Response(
            content=json.dumps(row.syft_sbom_json, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_target}.cdx.json"'
            },
        )


@router.get("/export")
async def export_cloud_report(
    format: str = "json",
    scan_id: Optional[str] = None,
):
    """
    Export Cloud Security posture & all findings in a single unified file:
    - json: SBOMGuard Cloud Security Bundle (Gate verdict + Domain scores + Scans + Findings)
    - sarif: OASIS SARIF 2.1.0 alerts format
    - csv: Spreadsheet-ready findings table
    """
    fmt = format.strip().lower()
    if fmt not in {"json", "sarif", "csv"}:
        raise HTTPException(status_code=400, detail="Supported formats: json, sarif, csv")

    gate = await _compute_latest_gate()
    async with get_db_context() as session:
        stmt = (
            select(CloudScanModel)
            .options(selectinload(CloudScanModel.findings))
            .order_by(desc(CloudScanModel.created_at))
        )
        if scan_id:
            stmt = stmt.where(CloudScanModel.id == scan_id)
        scans = (await session.execute(stmt)).scalars().all()

    serialized_scans = [_serialize_cloud_scan(s, include_findings=True) for s in scans]
    flattened_findings: List[Dict[str, Any]] = []
    for s in serialized_scans:
        for f in s.get("findings") or []:
            flattened_findings.append(
                {
                    **f,
                    "scan_id": s["id"],
                    "scan_domain": s["scan_domain"],
                    "target": s["target"],
                    "scanner_tool": s["scanner_tool"],
                }
            )

    if fmt == "sarif":
        sarif_doc = build_cloud_sarif_report(flattened_findings)
        return Response(
            content=json.dumps(sarif_doc, indent=2),
            media_type="application/sarif+json",
            headers={
                "Content-Disposition": 'attachment; filename="sbomguard-cloud-report.sarif.json"'
            },
        )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Domain",
                "Target",
                "Scanner",
                "Severity",
                "Rule / CVE",
                "Resource",
                "Title",
                "File Path",
                "Remediation",
            ]
        )
        for item in flattened_findings:
            writer.writerow(
                [
                    item.get("scan_domain"),
                    item.get("target"),
                    item.get("scanner_tool"),
                    item.get("severity"),
                    item.get("rule_id"),
                    item.get("resource"),
                    item.get("title"),
                    item.get("file_path") or "",
                    item.get("remediation") or "",
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="sbomguard-cloud-findings.csv"'
            },
        )

    bundle = {
        "schema": "SBOMGuard-CloudSecurity-Bundle-1.0",
        "gate_verdict": gate,
        "total_scans": len(serialized_scans),
        "total_findings": len(flattened_findings),
        "scans": serialized_scans,
    }
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="sbomguard-cloud-report.json"'
        },
    )
