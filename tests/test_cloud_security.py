"""
Unit and API integration tests for SBOMGuard Cloud Security Upgrade:
- Trivy & Checkov report parsing
- Domain risk & unified Cloud Deployment Risk Score calculation
- Deployment Readiness Gate PASS/FAIL policy enforcement
- Mocked CLI execution (Trivy + Syft + Checkov)
- FastAPI /api/v1/cloud/* endpoints backed by an isolated temporary SQLite DB
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from sbomguard.core.cloud_scanner import (
    CloudScannerService,
    NormalizedCloudFinding,
    _builtin_iac_scan,
    build_cloud_sarif_report,
    compute_cloud_deployment_risk,
    compute_domain_risk,
    evaluate_deployment_gate,
    harden_iac_manifest,
    parse_checkov_report,
    parse_trivy_report,
    scan_cloud_config_and_secrets,
)
from sbomguard.database import session as db_session
from sbomguard.database.models import Base, ProjectModel, SBOMModel, ScanModel
from sbomguard.main import app


SAMPLE_TRIVY_JSON = {
    "ArtifactName": "alpine:3.18",
    "ArtifactType": "container_image",
    "Results": [
        {
            "Target": "alpine:3.18 (alpine 3.18.0)",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "openssl",
                    "InstalledVersion": "3.1.0-r0",
                    "FixedVersion": "3.1.4-r0",
                    "Severity": "CRITICAL",
                    "Title": "OpenSSL buffer overflow",
                    "Description": "Critical flaw in OpenSSL.",
                },
                {
                    "VulnerabilityID": "CVE-2024-0002",
                    "PkgName": "curl",
                    "InstalledVersion": "8.0.0-r0",
                    "FixedVersion": "8.5.0-r0",
                    "Severity": "HIGH",
                    "Title": "libcurl header injection",
                },
            ],
            "Misconfigurations": [
                {
                    "ID": "DS002",
                    "Severity": "HIGH",
                    "Title": "Image user should not be 'root'",
                    "Description": "Container runs as root.",
                    "Resolution": "Add USER nonroot to Dockerfile.",
                }
            ],
        }
    ],
}

SAMPLE_CHECKOV_JSON = [
    {
        "check_type": "terraform",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_20",
                    "check_name": "Ensure S3 Bucket has an ACL defined which allows public READ access",
                    "resource": "aws_s3_bucket.artifact_store",
                    "repo_file_path": "/main.tf",
                    "severity": "HIGH",
                    "guideline": "https://docs.prismacloud.io/ckv-aws-20",
                },
                {
                    "check_id": "CKV_AWS_24",
                    "check_name": "Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
                    "resource": "aws_security_group.open_ingress",
                    "repo_file_path": "/main.tf",
                    "severity": "CRITICAL",
                },
            ]
        },
    }
]


def test_parse_trivy_and_domain_risk():
    findings = parse_trivy_report(SAMPLE_TRIVY_JSON)
    assert len(findings) == 3
    assert findings[0].finding_type == "vulnerability"
    assert findings[0].fixed_version == "3.1.4-r0"
    assert findings[2].finding_type == "misconfiguration"
    assert findings[2].rule_id == "DS002"

    score, counts = compute_domain_risk(findings)
    assert counts == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    # 1*25 + 2*12 = 49.0
    assert score == 49.0


def test_parse_checkov_report_and_inferred_severity():
    findings = parse_checkov_report(SAMPLE_CHECKOV_JSON)
    assert len(findings) == 2
    assert findings[0].rule_id == "CKV_AWS_20"
    assert findings[0].severity == "HIGH"
    assert findings[1].severity == "CRITICAL"

    # Also test dict payload where severity key is absent
    minimal_dict = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_K8S_16",
                    "check_name": "Container should not be privileged",
                    "resource": "Deployment.default.api",
                    "file_path": "/deploy.yaml",
                }
            ]
        }
    }
    inferred = parse_checkov_report(minimal_dict)
    assert len(inferred) == 1
    assert inferred[0].severity == "CRITICAL"


def test_compute_cloud_deployment_risk_normalization():
    # All 3 domains: 0.40*20 + 0.35*40 + 0.25*80 = 8 + 14 + 20 = 42.0
    assert compute_cloud_deployment_risk(app_risk=20.0, container_risk=40.0, iac_risk=80.0) == 42.0
    # Only container & iac present: (0.35*60 + 0.25*0) / 0.60 = 35.0
    assert compute_cloud_deployment_risk(container_risk=60.0, iac_risk=0.0) == 35.0
    # No domains yet
    assert compute_cloud_deployment_risk() == 0.0


def test_evaluate_deployment_gate_pass_and_fail():
    passed = evaluate_deployment_gate(
        app_risk=15.0,
        container_risk=20.0,
        iac_risk=10.0,
        critical_total=0,
        high_total=2,
        max_critical=0,
        max_high=5,
        max_deployment_risk=70.0,
    )
    assert passed["verdict"] == "PASS"
    assert passed["deployment_ready"] is True
    assert passed["failed_policies"] == []

    failed = evaluate_deployment_gate(
        app_risk=50.0,
        container_risk=80.0,
        iac_risk=90.0,
        critical_total=2,
        high_total=8,
        max_critical=0,
        max_high=5,
        max_deployment_risk=65.0,
    )
    assert failed["verdict"] == "FAIL"
    assert failed["deployment_ready"] is False
    assert len(failed["failed_policies"]) == 3
    ids = {p["policy_id"] for p in failed["failed_policies"]}
    assert ids == {"CLOUD-GATE-001", "CLOUD-GATE-002", "CLOUD-GATE-003"}


def test_cloud_scanner_service_mocked_clis(monkeypatch, tmp_path: Path):
    def fake_find_binary(name: str) -> str:
        return f"/usr/local/bin/{name}"

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        exe = cmd[0]
        if "trivy" in exe:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(SAMPLE_TRIVY_JSON), stderr="")
        if "syft" in exe:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}),
                stderr="",
            )
        if "checkov" in exe:
            return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(SAMPLE_CHECKOV_JSON), stderr="")
        raise AssertionError(f"Unexpected binary {exe}")

    monkeypatch.setattr("sbomguard.core.cloud_scanner._find_binary", fake_find_binary)
    monkeypatch.setattr(subprocess, "run", fake_run)

    cont_outcome = CloudScannerService.scan_container(
        image_ref="alpine:3.18",
        include_syft=True,
        offline=True,
    )
    assert cont_outcome.scanner_tool == "trivy+syft"
    assert cont_outcome.syft_sbom is not None
    assert cont_outcome.risk_score == 49.0
    assert cont_outcome.counts["CRITICAL"] == 1

    iac_outcome = CloudScannerService.scan_iac(
        target_dir=str(tmp_path),
        target_label="infra/test",
        framework="terraform",
    )
    assert iac_outcome.scanner_tool == "checkov"
    assert iac_outcome.counts["CRITICAL"] == 1
    assert iac_outcome.counts["HIGH"] == 1
    # 1*25 + 1*12 = 37.0
    assert iac_outcome.risk_score == 37.0


def test_offline_fallbacks_without_binaries(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("sbomguard.core.cloud_scanner._find_binary", lambda _name: None)

    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
        'resource "aws_security_group" "sg" {\n  ingress {\n    from_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )

    iac_outcome = CloudScannerService.scan_iac(
        target_dir=str(tmp_path),
        target_label="offline-tf",
        framework="terraform",
        allow_fallback=True,
    )
    assert iac_outcome.scanner_tool == "builtin-iac-offline"
    assert iac_outcome.raw_metadata["fallback_mode"] is True
    rule_ids = {f.rule_id for f in iac_outcome.findings}
    assert {"CKV_AWS_20", "CKV_AWS_19", "CKV_AWS_24"}.issubset(rule_ids)

    cont_outcome = CloudScannerService.scan_container(
        image_ref="alpine:3.18",
        include_syft=True,
        allow_fallback=True,
    )
    assert "offline-baseline" in cont_outcome.scanner_tool
    assert cont_outcome.raw_metadata["fallback_mode"] is True
    assert cont_outcome.syft_sbom is not None
    assert len(cont_outcome.findings) >= 2

    # Clean hardened Terraform should produce 0 built-in findings
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "clean.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n'
        '  acl = "private"\n'
        '  server_side_encryption_configuration {}\n'
        '}\n'
    )
    assert _builtin_iac_scan(str(clean_dir)) == []


def test_multi_format_container_uploads(monkeypatch, tmp_path: Path):
    # 1. Dockerfile uploaded to container scanner falls back/runs cleanly
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:latest\nCMD [\"python\", \"app.py\"]\n")
    monkeypatch.setattr("sbomguard.core.cloud_scanner._find_binary", lambda _n: None)
    df_outcome = CloudScannerService.scan_container(archive_path=str(df), allow_fallback=True)
    assert df_outcome.scan_domain == "container"
    assert any(f.rule_id in {"CKV_DOCKER_7", "CKV_DOCKER_3"} for f in df_outcome.findings)

    # 2. docker-compose.yml uploaded to container scanner
    dc = tmp_path / "docker-compose.yml"
    dc.write_text("services:\n  api:\n    image: alpine:3.18\n    privileged: true\n")
    dc_outcome = CloudScannerService.scan_container(archive_path=str(dc), allow_fallback=True)
    assert any(f.rule_id == "DS-COMPOSE-001" for f in dc_outcome.findings)

    # 3. CycloneDX .cdx.json uploaded to container scanner uses trivy sbom when available
    cdx = tmp_path / "image.cdx.json"
    cdx.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}))
    monkeypatch.setattr("sbomguard.core.cloud_scanner._find_binary", lambda n: f"/usr/local/bin/{n}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(SAMPLE_TRIVY_JSON), stderr=""),
    )
    sbom_outcome = CloudScannerService.scan_container(archive_path=str(cdx), allow_fallback=True)
    assert sbom_outcome.scanner_tool == "trivy-sbom"
    assert sbom_outcome.syft_sbom is not None
    assert sbom_outcome.counts["CRITICAL"] == 1


@pytest.mark.asyncio
async def test_cloud_api_routes_end_to_end(monkeypatch, tmp_path: Path):
    test_db_path = tmp_path / "cloud_api_test.db"
    test_engine = create_async_engine(
        f"sqlite+aiosqlite:///{test_db_path}",
        connect_args={"check_same_thread": False},
        echo=False,
    )
    test_factory = async_sessionmaker(test_engine, expire_on_commit=False)

    orig_engine = db_session._engine
    orig_factory = db_session._session_factory
    db_session._engine = test_engine
    db_session._session_factory = test_factory

    try:
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        # Seed a baseline Project, SBOM & ScanModel row to verify 3-domain aggregation
        async with test_factory() as seed_sess:
            seed_sess.add(ProjectModel(id="default", name="Default Project"))
            seed_sess.add(
                SBOMModel(
                    id="sbom_app_1",
                    project_id="default",
                    name="demo-api",
                    format="cyclonedx",
                    component_count=1,
                    sbom_data={"components": []},
                )
            )
            seed_sess.add(
                ScanModel(
                    id="scan_app_1",
                    project_id="default",
                    sbom_id="sbom_app_1",
                    sbom_name="demo-api",
                    total_components=1,
                    components_scanned=1,
                    total_vulnerabilities=1,
                    critical_count=0,
                    high_count=1,
                    medium_count=0,
                    low_count=0,
                    overall_risk_level="high",
                    overall_risk_score=20.0,
                    scan_data={"vulnerabilities": []},
                )
            )
            await seed_sess.commit()

        monkeypatch.setattr(
            "sbomguard.core.cloud_scanner._find_binary",
            lambda name: f"/usr/local/bin/{name}",
        )

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
            if "trivy" in cmd[0]:
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(SAMPLE_TRIVY_JSON), stderr="")
            if "checkov" in cmd[0]:
                return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(SAMPLE_CHECKOV_JSON), stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Scan container image
            c_res = await client.post(
                "/api/v1/cloud/scan/container",
                data={"image_ref": "alpine:3.18", "include_syft": "false", "offline": "true"},
            )
            assert c_res.status_code == 200
            c_data = c_res.json()["data"]
            assert c_data["scan_domain"] == "container"
            assert c_data["risk_score"] == 49.0

            # 2. Scan IaC manifest inline
            i_res = await client.post(
                "/api/v1/cloud/scan/iac",
                data={
                    "target_name": "terraform-sample",
                    "framework": "terraform",
                    "manifest_content": 'resource "aws_s3_bucket" "b" {}',
                    "filename": "main.tf",
                },
            )
            assert i_res.status_code == 200
            i_data = i_res.json()["data"]
            assert i_data["scan_domain"] == "iac"
            assert i_data["risk_score"] == 37.0

            # 3. Evaluate gate (should FAIL due to 2 Criticals total > max_critical=0)
            g_res = await client.post(
                "/api/v1/cloud/gate/evaluate",
                json={"max_critical": 0, "max_high": 5, "max_deployment_risk": 70.0},
            )
            assert g_res.status_code == 200
            gate = g_res.json()["data"]
            assert gate["verdict"] == "FAIL"
            assert gate["domain_scores"]["app_risk"] == 20.0
            assert gate["totals"]["critical"] == 2
            assert gate["totals"]["high"] == 4

            # 4. Summary endpoint
            s_res = await client.get("/api/v1/cloud/summary")
            assert s_res.status_code == 200
            summary = s_res.json()["data"]
            assert len(summary["recent_scans"]) == 2
            assert summary["gate"]["verdict"] == "FAIL"

            # 5. Delete container scan
            d_res = await client.delete(f"/api/v1/cloud/scans/{c_data['id']}")
            assert d_res.status_code == 200

            # 6. Cloud Config & Secrets Audit endpoint
            cfg_res = await client.post(
                "/api/v1/cloud/scan/config",
                data={
                    "target_name": "aws-iam.json",
                    "config_content": json.dumps(
                        {
                            "public_access": True,
                            "encryption_enabled": False,
                            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                        }
                    ),
                },
            )
            assert cfg_res.status_code == 200
            cfg_data = cfg_res.json()["data"]
            assert cfg_data["scan_domain"] == "cloud_config"
            assert cfg_data["critical_count"] >= 1

            # 7. Export endpoints (SARIF 2.1.0, JSON Bundle, CSV)
            sarif_res = await client.get("/api/v1/cloud/export?format=sarif")
            assert sarif_res.status_code == 200
            sarif_json = sarif_res.json()
            assert sarif_json["version"] == "2.1.0"
            assert len(sarif_json["runs"][0]["results"]) >= 3

            json_res = await client.get("/api/v1/cloud/export?format=json")
            assert json_res.status_code == 200
            assert json_res.json()["schema"] == "SBOMGuard-CloudSecurity-Bundle-1.0"

            csv_res = await client.get("/api/v1/cloud/export?format=csv")
            assert csv_res.status_code == 200
            assert "Domain,Target,Scanner,Severity" in csv_res.text

            # 8. Auto-harden IaC manifest endpoint
            harden_res = await client.post(
                "/api/v1/cloud/iac/harden",
                json={
                    "filename": "main.tf",
                    "manifest_content": (
                        'resource "aws_s3_bucket" "artifact_store" {\n'
                        '  acl = "public-read"\n'
                        '}\n'
                        'resource "aws_security_group" "sg" {\n'
                        '  ingress {\n    from_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
                        '}\n'
                    ),
                },
            )
            assert harden_res.status_code == 200
            hardened = harden_res.json()["data"]
            assert hardened["changes_count"] >= 3
            assert 'acl    = "private"' in hardened["hardened_content"]
            assert "server_side_encryption" in hardened["hardened_content"]
            assert '["10.0.0.0/8"]' in hardened["hardened_content"]

            # 9. Scan stored repository SBOM directly via POST /api/v1/cloud/scan/sbom/{id}
            repo_sbom_res = await client.post("/api/v1/cloud/scan/sbom/sbom_app_1")
            assert repo_sbom_res.status_code == 200
            repo_scan = repo_sbom_res.json()["data"]
            assert repo_scan["scanner_tool"] == "trivy-sbom"
            assert repo_scan["has_syft_sbom"] is True
    finally:
        await test_engine.dispose()
        db_session._engine = orig_engine
        db_session._session_factory = orig_factory
