"""
SBOMGuard — Remediation & Patch Intelligence API Routes
Endpoints for intelligent upgrade paths, SemVer compatibility, and automated PR patch generation.
"""
import logging
from typing import Optional, List
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from sbomguard.database import get_scan, get_sbom
from sbomguard.core.remediation import remediation_engine, RemediationGuidance

router = APIRouter(prefix="/api/v1/remediation", tags=["Remediation"])
logger = logging.getLogger("sbomguard.api.remediation")


class GeneratePatchRequest(BaseModel):
    manifest_content: str = Field(..., description="Original content of manifest file (e.g. requirements.txt)")
    filename: str = Field(..., description="Manifest filename, e.g. requirements.txt or package.json")
    scan_id: Optional[str] = Field(None, description="Optional scan ID to generate patches from")


def _resolve_ecosystem(ra: dict, sbom_ecosystems: dict) -> str:
    """Resolve the ecosystem for a risk assessment component."""
    # 1. Try the ecosystem field from the risk assessment (new scans have this)
    eco = ra.get("ecosystem", "")
    if eco and eco != "unknown":
        return eco

    # 2. Look up from the SBOM's component ecosystem mapping
    comp_name = ra.get("component_name", "")
    eco = sbom_ecosystems.get(comp_name, "")
    if eco:
        return eco

    # 3. Try to infer from vulnerabilities' affected_component or structure
    for v in ra.get("vulnerabilities", []):
        affected = v.get("affected_component", "")
        # Check purl-style hints
        purl = v.get("purl", "")
        if "pkg:pypi/" in purl:
            return "pypi"
        elif "pkg:npm/" in purl:
            return "npm"
        elif "pkg:maven/" in purl:
            return "maven"
        elif "pkg:golang/" in purl:
            return "go"

    return "unknown"


def _build_ecosystem_map(scan: dict) -> dict:
    """Build component_name → ecosystem mapping from the scan's linked SBOM."""
    eco_map = {}
    sbom_id = scan.get("sbom_id", "")
    if not sbom_id:
        return eco_map
    try:
        sbom = get_sbom(sbom_id)
        if sbom:
            for comp in sbom.get("components", []):
                name = comp.get("name", "")
                eco = comp.get("ecosystem", "")
                if name and eco:
                    eco_map[name] = eco
    except Exception as e:
        logger.debug(f"Failed to load SBOM {sbom_id} for ecosystem lookup: {e}")
    return eco_map


@router.get("/scan/{scan_id}")
async def get_scan_remediation_plan(scan_id: str):
    """
    Generate an intelligent remediation and safe upgrade plan for all vulnerable
    components in a completed scan.
    """
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")

    assessments = scan.get("risk_assessments", [])
    if not assessments:
        logger.warning(f"Scan {scan_id} has no risk_assessments in stored data.")

    # Build ecosystem map from the linked SBOM
    sbom_ecosystems = _build_ecosystem_map(scan)

    recommendations = []
    errors = []

    for ra in assessments:
        vulns = ra.get("vulnerabilities", [])
        if not vulns:
            continue

        comp_name = ra.get("component_name", "")
        comp_version = ra.get("component_version", "")
        ecosystem = _resolve_ecosystem(ra, sbom_ecosystems)

        # Strip @version suffix if present (e.g. from npm-style names)
        if "@" in comp_name and not comp_name.startswith("@"):
            comp_name = comp_name.split("@")[0]

        try:
            guidance = await remediation_engine.generate_guidance(
                component_name=comp_name,
                current_version=comp_version,
                ecosystem=ecosystem,
                vulnerabilities=vulns,
            )
            if guidance:
                recommendations.append(guidance.to_dict())
        except Exception as e:
            logger.warning(f"Remediation guidance failed for {comp_name}@{comp_version}: {e}")
            errors.append(f"{comp_name}@{comp_version}: {str(e)}")

    # Sort recommendations: CISA KEV and Critical/High first, then by confidence
    recommendations.sort(
        key=lambda r: (r["has_cisa_kev"], r["breaking_change_risk"] == "low", r["confidence_score"]),
        reverse=True,
    )

    return {
        "status": "success",
        "scan_id": scan_id,
        "total_vulnerable_components": len(recommendations),
        "data": recommendations,
        "errors": errors,
    }


@router.post("/patch")
async def generate_fix_patch(req: GeneratePatchRequest):
    """
    Generate updated manifest contents and unified git diff for automated Pull Request creation.
    """
    guidances: List[RemediationGuidance] = []

    if req.scan_id:
        scan = get_scan(req.scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan not found: {req.scan_id}")

        # Build ecosystem map from the linked SBOM
        sbom_ecosystems = _build_ecosystem_map(scan)

        for ra in scan.get("risk_assessments", []):
            vulns = ra.get("vulnerabilities", [])
            if not vulns:
                continue

            comp_name = ra.get("component_name", "")
            if "@" in comp_name and not comp_name.startswith("@"):
                comp_name = comp_name.split("@")[0]

            ecosystem = _resolve_ecosystem(ra, sbom_ecosystems)

            try:
                g = await remediation_engine.generate_guidance(
                    component_name=comp_name,
                    current_version=ra.get("component_version", ""),
                    ecosystem=ecosystem,
                    vulnerabilities=vulns,
                )
                if g:
                    guidances.append(g)
            except Exception as e:
                logger.warning(f"Guidance generation failed for {comp_name}: {e}")

    if not guidances:
        raise HTTPException(
            status_code=400,
            detail="No valid remediation recommendations found to generate patch.",
        )

    patch_result = remediation_engine.generate_manifest_patch(
        manifest_content=req.manifest_content,
        filename=req.filename,
        recommendations=guidances,
    )

    return {
        "status": "success",
        "data": patch_result,
    }
