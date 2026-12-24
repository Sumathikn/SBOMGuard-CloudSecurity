# 🛡️ SBOMGuard Enterprise Platform

**SBOMGuard: An Integrated Framework for Cloud Security and Software Supply Chain Risk Assessment**

> **MCA Major Project — Cybersecurity, Cloud Security & DevSecOps Platform**  
> **Chanakya University** | Sep 2026 – Dec 2026  
> **Milestone:** Integrated Cloud Security & Software Supply Chain Security Platform
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![Database](https://img.shields.io/badge/database-PostgreSQL%2016-336791.svg)](https://www.postgresql.org/)
[![Cache](https://img.shields.io/badge/cache-Redis%207-DC382D.svg)](https://redis.io/)
[![Frontend](https://img.shields.io/badge/frontend-React%2018%20%2B%20TypeScript%20%2B%20Vite%205-61DAFB.svg)](https://react.dev/)
[![Styling](https://img.shields.io/badge/styling-Tailwind%20CSS-38B2AC.svg)](https://tailwindcss.com/)
[![DevSecOps](https://img.shields.io/badge/DevSecOps-SARIF%202.1.0%20%7C%20CISA%20KEV-brightgreen.svg)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
[![Cloud Security](https://img.shields.io/badge/Cloud%20Security-Trivy%20%7C%20Syft%20%7C%20Checkov-00D9E8.svg)](./sbomguard/core/cloud_scanner.py)
[![Tests](https://img.shields.io/badge/tests-125%20passed-success.svg)](./tests)

---

## 📄 Abstract

Modern cloud-native applications assemble open-source software packages, container images, and Infrastructure-as-Code (IaC) templates across rapid continuous delivery pipelines. Conventional security utilities operate in silos—generating Bills of Materials without exploitability prioritization or auditing cloud templates independently of application dependencies—leaving critical deployment blind spots. **SBOMGuard** introduces an integrated framework for cloud security and software supply chain risk assessment built with FastAPI, SQLAlchemy, React, TypeScript, and open-source security analyzers. At the application layer, SBOMGuard generates deterministic SBOMs in **CycloneDX v1.5**, **SPDX v2.3**, and **ISO/IEC 19770-2 SWID** formats and correlates dependencies across **OSV**, **NVD**, **CISA KEV**, and **FIRST EPSS**, paired with SemVer-safe remediation patches. At the cloud infrastructure layer, it integrates **Trivy** and **Syft** for container image and SBOM scanning, **Checkov** for Terraform, Kubernetes, and Dockerfile misconfigurations, and a built-in Cloud IAM/Secrets auditor with automated manifest hardening. Domain scores combine into a weighted **Cloud Deployment Risk Score (`0–100`)** enforced via an automated **PASS/FAIL Deployment Gate** locally and within GitHub Actions CI/CD pipelines.

---

## 🎯 Objectives & Executive Overview

**Objectives:**
1. **Automate Tri-Standard SBOM Provenance** in **CycloneDX v1.5**, **SPDX v2.3**, and **ISO/IEC 19770-2 SWID** (JSON & XML).
2. **Prioritize Application Threats** via batched **OSV**, **NVD CVSS**, **CISA KEV**, and **FIRST EPSS** threat correlation.
3. **Integrate Container & IaC Cloud Security** using local **Trivy**, **Syft**, and **Checkov** pipelines plus a built-in **Cloud IAM & Secrets** auditor with offline resilience.
4. **Formulate a Unified Cloud Deployment Risk Score (`0–100`)** across application, container, and infrastructure domains.
5. **Enforce Automated Release Gates (`PASS`/`FAIL`)** in the interactive web console and GitHub Actions CI/CD workflows.
6. **Accelerate Remediation** with SemVer-safe Git Diff patches for application manifests and one-click auto-hardening for IaC definitions.

**Key Capabilities:**

1. **Deterministic SBOM Generation** — Compliant with NTIA minimum elements in **CycloneDX v1.5**, **SPDX v2.3**, and **ISO/IEC 19770-2 SWID** (JSON & XML) formats.
2. **High-Speed Vulnerability Correlation** — Batched lookups against OSV, NVD, and GitHub Security Advisories with Redis caching.
3. **Active Threat Intelligence** — Real-time synchronization with **CISA Known Exploited Vulnerabilities (KEV)** catalog and **FIRST EPSS (Exploit Prediction Scoring System)**.
4. **Intelligent Patch & Remediation Guidance** — Automated safe upgrade version resolution with SemVer drift classification, compatibility scoring, and automated Pull Request git diff generation.
5. **Interactive SBOM Diff & Version Drift Visualizer** — Side-by-side comparison, hierarchical dependency tree drift, and release progression timeline.
6. **DevSecOps CI/CD Gatekeeping** — Local `sbomguard scan` CLI and reusable GitHub Actions with configurable severity thresholds and **OASIS SARIF 2.1.0** alerts export.
7. **Cloud Security & Deployment Gate** — Container image & SBOM vulnerability scanning (**Trivy / Syft**), Infrastructure-as-Code posture auditing (**Checkov** across Terraform, Kubernetes, Dockerfiles), **Cloud IAM & Secrets** auditing, auto-hardening patches, and unified **PASS / FAIL Cloud Deployment Risk** gating.

---

## 📁 Standardized Manifest Formats

To ensure enterprise consistency across all workflows, SBOMGuard strictly standardizes on three core manifest file formats:

| Format Extension | Target Ecosystem | Primary Manifest Filename | Default Package Manager |
| :--- | :--- | :--- | :--- |
| **`.txt`** | Python | `requirements.txt` | `pip` |
| **`.json`** | JavaScript / Node.js | `package.json` | `npm` / `yarn` / `pnpm` |
| **`.xml`** | Java / JVM | `pom.xml` | Apache Maven |

All SBOM generation pipelines, URL fetching tools, file upload validators, and remediation diff generators are strictly calibrated for `.txt`, `.json`, and `.xml`.

---

## 🔬 5-Stage Methodology

1. **Stage 1 — Software Supply Chain Ingestion & Tri-Standard SBOM Generation:** Ingests manifests (`.txt`, `.json`, `.xml`) via file upload, paste, or `certifi`-verified URL import and normalizes components/PURLs into **CycloneDX v1.5**, **SPDX v2.3**, and **SWID** records (`sboms`, `components`).
2. **Stage 2 — Vulnerability Correlation & Threat Intelligence Enrichment:** Correlates components asynchronously against **OSV**, **NVD**, **CISA KEV**, and **FIRST EPSS** (`scans`, `vulnerabilities`), tracks cross-release version drift, and generates safe upgrade Git Diff patches.
3. **Stage 3 — Container, IaC & Cloud Config Auditing:** Executes **Trivy** (`image`, `sbom`, `config`) + **Syft** on images, `.tar`/`.tgz`/`.oci` archives, `Dockerfile`, `docker-compose.yml`, and stored Repository SBOMs; runs **Checkov** + offline static analyzers on Terraform, Kubernetes, and Dockerfiles with 1-click **Auto-Fix Hardening**; and audits IAM/secrets JSON/ENV configurations (`cloud_scans`, `cloud_findings`).
4. **Stage 4 — Unified Domain & Cloud Deployment Risk Scoring:** Computes domain risk ($0–100$) and normalizes weighted application, container, and IaC/Config posture scores.
5. **Stage 5 — Automated Security Gate Enforcement (`PASS` / `FAIL`):** Enforces threshold policies locally and inside GitHub Actions (`.github/workflows/cloud-deployment-gate.yml` & `.github/workflows/sbomguard-scan.yml`) with JSON bundle and SARIF 2.1.0 reporting.

---

## 📐 Risk Scoring & Cloud Deployment Gate Logic

### 1. Domain Risk Formula (`sbomguard/core/cloud_scanner.py`)

$$R_{\text{domain}} = \min\Bigl(100,\; 25 N_{\text{CRIT}} + 12 N_{\text{HIGH}} + 4 N_{\text{MED}} + 1 N_{\text{LOW}}\Bigr)$$

### 2. Unified Cloud Deployment Risk Score

Active domains are weighted and normalized dynamically so missing domains never skew the `0–100` scale:

$$R_{\text{deploy}} = \frac{w_{\text{app}} R_{\text{app}} + w_{\text{container}} R_{\text{container}} + w_{\text{iac}} R_{\text{iac}}}{\sum_{i \in \text{present}} w_i}, \quad (w_{\text{app}}=0.40,\; w_{\text{container}}=0.35,\; w_{\text{iac}}=0.25)$$

### 3. Deployment Gate Rules (`evaluate_deployment_gate`)

| Policy ID | Rule Name | Default Threshold | Gate Outcome on Violation |
| :--- | :--- | :---: | :---: |
| **`CLOUD-GATE-001`** | Zero Critical Cloud & Supply Chain Findings | `critical <= 0` | **`FAIL — Release Blocked`** |
| **`CLOUD-GATE-002`** | High Severity Exposure Ceiling | `high <= 5` | **`FAIL — Release Blocked`** |
| **`CLOUD-GATE-003`** | Unified Cloud Deployment Risk Threshold | `deployment_risk <= 70.0` | **`FAIL — Release Blocked`** |

---

## ✨ Novelty & Contribution

| Dimension | Standalone SBOM Tools (`cdxgen`, Syft) | Standalone Cloud Scanners (Trivy, Checkov) | **SBOMGuard** |
| :--- | :--- | :--- | :--- |
| **Coverage** | Application manifests / BOM files only | Container layers OR IaC files separately | **Unified App SBOM + Container + IaC + Cloud IAM** |
| **Standards** | Single format focus | Rare SPDX/SWID release diffing | **CycloneDX v1.5 + SPDX v2.3 + SWID (JSON/XML)** |
| **Prioritization** | Unranked CVE lists | Domain-isolated severity counts | **CISA KEV + EPSS + Weighted Cloud Risk (`0–100`)** |
| **Remediation** | Vulnerability report only | Guideline links only | **App Git Diff Patches + 1-Click IaC Auto-Hardener** |
| **Release Gate** | No unified multi-domain policy gate | Separate CLI exit codes | **Single Configurable PASS/FAIL Gate + CI/CD Workflow** |

---

## 🔌 Cloud Security API Reference

| Method & Endpoint | Purpose |
| :--- | :--- |
| `POST /api/v1/cloud/scan/container` | Scan image ref, `.tar`/`.tgz`/`.oci`, `Dockerfile`, `docker-compose.yml`, or SBOM JSON |
| `POST /api/v1/cloud/scan/sbom/{sbom_id}` | Normalize & scan any stored Repository SBOM via offline `trivy sbom` |
| `POST /api/v1/cloud/scan/iac` | Scan Terraform, Kubernetes, Bicep, or Dockerfile manifests via Checkov / fallback |
| `POST /api/v1/cloud/iac/harden` | Auto-remediate common Terraform, Kubernetes, and Dockerfile misconfigurations |
| `POST /api/v1/cloud/scan/config` | Audit AWS/Cloud IAM JSON policies, exposure flags, and hardcoded credentials |
| `POST /api/v1/cloud/gate/evaluate` | Evaluate App + Container + IaC risk thresholds (`PASS` / `FAIL`) |
| `GET /api/v1/cloud/summary` | Retrieve Cloud Deployment Gate verdict, domain scores, and recent scans |
| `GET /api/v1/cloud/export?format=json` | Export unified Cloud Security report bundle (all scans or single `scan_id`) |
| `GET /api/v1/cloud/scans/{scan_id}/sbom` | Download CycloneDX v1.5 container/workload SBOM (`.cdx.json`) |

---

## 🏗️ Architecture

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        Modern React 18 + TypeScript Web Console                        │
│     (Vite 5 • Tailwind CSS • Two-Module Dashboard • Dark Teal-Navy & Light Themes)     │
├────────────────────────────────────────────────────────────────────────────────────────┤
│                                   FastAPI Backend                                      │
│            (Stateless Async Workers • OpenTelemetry • Prometheus /metrics)             │
├────────────────────┬───────────────────────┬───────────────────────┬───────────────────┤
│    SBOM Engine     │ Vulnerability Engine  │  Remediation Engine   │   Cloud Engine    │
│ • CycloneDX v1.5   │ • OSV Batch Queries   │ • PyPI/npm/Maven Res. │ • Trivy & Syft    │
│ • SPDX v2.3        │ • CISA KEV Catalog    │ • SemVer Risk Scorer  │ • Checkov IaC     │
│ • SWID (19770-2)   │ • FIRST EPSS API      │ • Automated Git Patch │ • CSPM & Secrets  │
│ • Diff & Drift     │ • NVD CVSS Scorer     │ • IaC Auto-Hardener   │ • PASS/FAIL Gate  │
├────────────────────┴───────────────────────┴───────────────────────┴───────────────────┤
│                          Enterprise Persistence & Caching                              │
│ • PostgreSQL 16 / SQLite Fallback (`sbomguard_v2.db`: SBOMs, Scans, `cloud_scans`,     │
│   `cloud_findings`) via SQLAlchemy 2.0 Async                                           │
│ • Redis 7 In-Memory Cache (TTL Caching for CVEs, Registries, KEV Catalog)              │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                           ↕
             ┌────────────────────────────────────────────────────────────┐
             │             CI/CD DevSecOps & Cloud Gatekeeping            │
             │ • `cloud-deployment-gate.yml` (Trivy + Syft + Checkov)     │
             │ • `sbomguard-scan.yml` + CLI (`sbomguard scan`)            │
             │ • SARIF 2.1.0 & Unified Cloud JSON Bundle Exports          │
             └────────────────────────────────────────────────────────────┘
```

---

## 📂 Project Directory Structure

```text
SBOM/
├── .github/workflows/          # CI/CD workflows (`cloud-deployment-gate.yml`, `sbomguard-scan.yml`, `ci.yml`, `release.yml`)
├── config/                     # Environment settings & startup configuration validator
├── sbomguard/                  # Core Python backend package
│   ├── main.py                 # FastAPI entrypoint, middleware & router registration
│   ├── cli.py                  # DevSecOps CLI (`scan`, `generate`, `diff`, `version`)
│   ├── api/routes/             # REST endpoints (`sbom`, `vulnerability`, `remediation`, `governance`, `dashboard`, `cloud`)
│   ├── core/                   # Security engines (`generator`, `vulnerability`, `threat_intel`, `risk_scorer`, `remediation`, `sarif`, `cloud_scanner`, `formats/{spdx,swid}`)
│   ├── database/               # SQLAlchemy 2.0 async ORM (`models.py`: SBOMs, Scans, `cloud_scans`, `cloud_findings`) & repository layer
│   └── models/                 # Pydantic domain & API schemas
├── frontend/                   # React 18 + TypeScript + Vite 5 + Tailwind CSS console
│   ├── index.html              # Application shell & page metadata
│   └── src/
│       ├── App.tsx             # Root state, navigation, Command Palette & global Refresh sync
│       ├── index.css           # Midnight Teal / Light Mode theme tokens & `.control-active` styles
│       ├── services/api.ts     # Typed API client (`no-store` refresh support)
│       ├── types/index.ts      # TypeScript interfaces (`SBOM`, `ScanResult`, `CloudScan`, `CloudGateResult`)
│       └── components/         # Modular UI views (`DashboardView`, `GenerateView`, `SBOMRepositoryView`, `ScanAuditView`, `DiffVisualizerView`, `SecurityInsightsView`, `RemediationGuidanceView`, `CloudSecurityView`, `Sidebar`, `Navbar`, `CommandPalette`, `FloatingActionMenu`)
├── alembic/                    # Relational database migration scripts
├── benchmarks/                 # Performance evaluation benchmark suite
├── data/                       # Runtime SQLite fallback (`sbomguard_v2.db`) & sample manifests
├── docs/                       # Architecture, Thesis, API Reference, User Guide, Benchmark docs & screenshots/
├── tests/                      # 125 automated unit, property-based, DB, CLI & Cloud API tests
├── Dockerfile & docker-compose.yml  # Containerized full-stack deployment
└── requirements.txt & pyproject.toml
```

---

## 🚀 Key Modules & Platform Features

### 1. Deterministic SBOM Generation (`/generate`)
- **Tri-Standard Output Support**: Generate **CycloneDX v1.5**, **SPDX v2.3**, and **ISO/IEC 19770-2 SWID** (downloadable as JSON corpus tags or XML via `/api/v1/sbom/download/{id}?as_xml=true`).
- **System Browser Integration**: Quick launcher buttons for **Chrome**, **Firefox**, and **Safari** to locate dependency files online.
- **Smart Web Repository & URL Import**: Accepts direct raw file URLs, GitHub/GitLab `/blob/` URLs, or repository root URLs (e.g. `https://github.com/owner/repo` or `owner/repo` paired with `requirements.txt`, `package.json`, or `pom.xml`) using `certifi`-backed TLS verification and `Enter`-key fetch support.
- **Interactive Input Modes**: Browse the Web, Paste Manifest, Load from URL, and Local File Upload (`.txt`, `.json`, `.xml`).
- **Instant Pre-built Manifests**: One-click sample manifests with known historical CVEs for Python (`requirements.txt`), Node.js (`package.json`), and Java (`pom.xml`).

### 2. Vulnerability Correlation & Threat Audit (`/scan`)
- **Zero-Blank Auto-Load**: Automatically loads and renders scan findings for the active or default SBOM on navigation, preventing empty or unrendered views.
- **Real-Time Search & Enter**: Type an SBOM name or scan query and press `Enter` (or click `Search`) to immediately filter and display findings.
- **Multi-Source Correlation**: Queries OSV API in batches, correlates against the NVD CVE database, evaluates CISA KEV exploitation flags, and fetches FIRST EPSS probability scores.
- **OASIS SARIF 2.1.0 Export**: One-click download of standardized SARIF 2.1.0 reports for direct integration with GitHub Advanced Security and IDE code analysis engines.

### 3. Interactive SBOM Diff & Version Drift Visualizer (`/diff`)
- **Dual Release Selection**: Select or search for Base Release (SBOM A) and Target Release (SBOM B) with instant Enter-to-display comparison.
- **Three Visualization Modes**:
  - **Side-by-Side Comparison**: Detailed tabular view displaying added packages, removed packages, and version shifts.
  - **Hierarchical Dependency Tree**: Visual breakdown separating direct from transitive dependency changes.
  - **Release Progression Timeline**: Milestone tracking showing exact timestamps, component counts, and delta summaries.
- **SemVer Drift Badging**: Visual indicators for breaking Major updates, feature Minor updates, and fix Patch updates.

### 4. Security Insights & Analytics (`/insights`)
- **Executive Security Dashboard**: High-level platform health metrics, risk distribution breakdowns, and ecosystem statistics.
- **Active Exploitation Radar**: Direct visibility into components flagged under the CISA Known Exploited Vulnerabilities (KEV) catalog.
- **EPSS Probability Distribution**: Quantitative exploitability ratings identifying packages most likely to be weaponized in the wild.

### 5. Automated Remediation Center (`/remediation`)
- **Dual Upgrade Pathways**:
  - **Minimum Safe Version**: Lowest non-vulnerable release that minimizes the risk of breaking API changes.
  - **Recommended Version**: Latest stable release for long-term support and comprehensive feature improvements.
- **Single "Apply Fix" Workflow**: Clean, unified interface to review and apply security upgrades.
- **Live Git Diff Modal**: Generates syntax-highlighted unified git diffs (`diff -u`) with ready-to-merge pull request descriptions.
- **Copyable CLI Commands**: One-click ecosystem-native commands (`pip install --upgrade`, `npm update`, `mvn versions:use-latest-releases`).

### 6. Cloud Security & Deployment Gate (`/cloud`)
- **Container Image, Archive & SBOM Scanning (`POST /api/v1/cloud/scan/container` & `POST /api/v1/cloud/scan/sbom/{sbom_id}`):**
  - Orchestrates local **Trivy** (`vuln,misconfig`, `trivy sbom`, `trivy config`) and **Syft** (CycloneDX v1.5 image SBOMs), with automatic offline baseline fallback when Docker daemon or external network is unavailable.
  - Supports image references (`nginx:1.25.0`, `python:3.11-slim`, `alpine:3.18`), uploaded archives (`.tar`, `.tar.gz`, `.tgz`, `.oci`), `Dockerfile`, `docker-compose.yml`, uploaded `.cdx.json`/`.spdx.json`/`.json` SBOMs, and **direct 1-click scanning of stored Repository SBOMs** (with automatic CycloneDX v1.5 normalization).
- **Infrastructure-as-Code (IaC) Auditing & Auto-Hardening (`POST /api/v1/cloud/scan/iac` & `POST /api/v1/cloud/iac/harden`):**
  - Runs local **Checkov** (with built-in offline static rule fallback) on Terraform (`.tf`, `.tfvars`, `.hcl`), Kubernetes/Helm/CloudFormation (`.yaml`, `.yml`), Azure Bicep (`.bicep`), and Dockerfiles.
  - Includes one-click **Auto-Fix & Harden Manifest** to remediate public S3 ACLs, unencrypted storage, open `0.0.0.0/0` SSH/RDP rules, privileged pods, and root container users.
- **Cloud Config & Secrets Audit (`POST /api/v1/cloud/scan/config`):**
  - Offline CSPM & secret scanner inspecting AWS/Cloud IAM JSON policies, public access flags, encryption/MFA/logging posture, and hardcoded API/AWS credentials across `.json`, `.yaml`, `.env`, `.conf`, `.ini`, and `.toml` files.
- **Unified Cloud Deployment Gate (`PASS` / `FAIL`) & Reporting (`POST /api/v1/cloud/gate/evaluate`, `GET /api/v1/cloud/export?format=json`):**
  - Combines **Application SBOM Risk (`40%`)**, **Container Risk (`35%`)**, and **IaC & Config Risk (`25%`)** into a `0–100` Deployment Risk Score evaluated against `CLOUD-GATE-001` (`max_critical`), `CLOUD-GATE-002` (`max_high`), and `CLOUD-GATE-003` (`max_deployment_risk`).
  - Displays all findings across scans cleanly, supports JSON-only export (global bundle or per-scan report + `.cdx.json` SBOM download), and includes direct cross-navigation links to **Generate SBOM** and **Vulnerability Scan**.

### 7. Enterprise Persistence & Database Architecture
- **PostgreSQL 16 & Local SQLite Fallback:** Async **SQLAlchemy 2.0** storage covering `projects`, `sboms`, `components`, `scans`, `vulnerabilities`, `cloud_scans` (`CloudScanModel`), and `cloud_findings` (`CloudFindingModel`).
- **High-Cardinality Indexes:** Sub-millisecond indexing across package URLs (`purl`), CVE IDs (`cve_id`), cloud scan domains/severities, and timestamps.
- **Redis 7 Cache:** In-memory caching with 12-hour TTL for CVE vulnerability lookups and 6-hour TTL for package registry version responses.
- **Alembic Migrations:** Relational schema migrations tracked and version-controlled.

---

## 📸 Platform Walkthrough & Screenshots

### Integrated Executive Dashboard (Module 1: SBOM Security & Module 2: Cloud Gate)
| Module 1 — Software Supply Chain & SBOM Analytics | Module 2 — Cloud Security & Deployment Gate |
| :---: | :---: |
| ![Dashboard Module 1 — SBOM Security](docs/screenshots/01-dashboard-sbom.jpg) | ![Dashboard Module 2 — Cloud Security Gate](docs/screenshots/02-dashboard-cloud-gate.jpg) |

### Core Application Supply Chain Modules
| Automated SBOM Generator (`CycloneDX`, `SPDX`, `SWID`) | Software Bill of Materials Repository (`50` Cataloged) |
| :---: | :---: |
| ![Automated SBOM Generator](docs/screenshots/03-generate-sbom.jpg) | ![SBOM Repository](docs/screenshots/04-sbom-repository.jpg) |

| Vulnerability Correlation & Threat Audit (`OSV`, `KEV`, `EPSS`) | Interactive SBOM Diff & Version Drift Visualizer |
| :---: | :---: |
| ![Vulnerability Correlation & Threat Audit](docs/screenshots/05-vulnerability-scan.jpg) | ![Interactive SBOM Diff & Version Drift](docs/screenshots/06-sbom-diff-drift.jpg) |

| Security Insights & Risk Overview | Automated Fix Recommendations & Remediation Center |
| :---: | :---: |
| ![Security Insights & Risk Overview](docs/screenshots/07-security-insights.jpg) | ![Remediation Center](docs/screenshots/08-remediation-center.jpg) |

### Cloud Security, Deployment Gate & Unified Findings
| Cloud Security & Deployment Gate (`Trivy`, `Syft`, `Checkov`, `CSPM`) | All Cloud Security Findings & Remediation (`311` Findings) |
| :---: | :---: |
| ![Cloud Security & Deployment Gate](docs/screenshots/09-cloud-security-gate.jpg) | ![Cloud Security Findings Table](docs/screenshots/10-cloud-findings-table.jpg) |

---

## ⚡ Quick Start

### Option A: One-Command Docker Compose (Recommended)

Run the full stack (PostgreSQL 16, Redis 7, FastAPI Backend, Built React Frontend):

```bash
docker compose up -d --build
```

- **Web Dashboard**: [http://localhost:8000/dashboard](http://localhost:8000/dashboard)
- **Interactive Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Prometheus Metrics**: [http://localhost:8000/metrics](http://localhost:8000/metrics)
- **Health Check**: [http://localhost:8000/health/live](http://localhost:8000/health/live)

---

### Option B: Local Development Setup

#### 1. Backend Setup
```bash
# From the project root (/Users/mac/Desktop/SBOM)
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
pip install -e .

# Run database migrations
alembic upgrade head

# Start API server with auto-reload
python3 -m sbomguard.main
```

#### 2. Frontend Setup (Development Mode)
The production bundle is pre-built in `frontend/dist/` and served automatically by FastAPI. For frontend development with Hot Module Replacement (HMR):

```bash
cd frontend
npm install
npm run dev
```

#### 3. Local Open-Source Cloud Scanners (macOS / Linux Offline Setup)
```bash
# Container & SBOM vulnerability scanner (with offline DB pre-download)
brew install trivy
trivy image --download-db-only

# Container SBOM generator
curl -sSfL https://get.anchore.io/syft | sh -s -- -b ~/.local/bin

# Infrastructure-as-Code scanner
pip install checkov
```

---

## 💻 CLI Usage Guide

The `sbomguard` command is available directly in your shell:

### 1. Scan a Manifest with Policy Gatekeeping
```bash
# Scan a Python manifest with default failure threshold (High/Critical)
sbomguard scan requirements.txt

# Scan and fail if any vulnerability is in CISA KEV or CVSS >= 7.0
sbomguard scan requirements.txt --fail-on high --max-cvss 7.0 --fail-on-kev

# Export findings to GitHub Code Scanning SARIF 2.1.0 format
sbomguard scan package.json --sarif results.sarif --json results.json
```

### 2. Generate an SBOM
```bash
# Generate CycloneDX v1.5 JSON
sbomguard generate requirements.txt --format cyclonedx --output sbom-cyclonedx.json

# Generate SPDX v2.3 JSON
sbomguard generate pom.xml --format spdx --output sbom-spdx.json

# Generate ISO/IEC 19770-2 SWID JSON or XML
sbomguard generate requirements.txt --format swid --output sbom-swid.json
sbomguard generate requirements.txt --format swid --output sbom-swid.xml
```

### 3. Compare Two SBOMs (Version Drift)
```bash
sbomguard diff sbom-v1.json sbom-v2.json
```

---

## 📊 Benchmark Summary

Comprehensive performance and accuracy benchmarks were measured across 4 major ecosystems:

| Target Project | Ecosystem | Components | Scan Latency | Memory Footprint | Accuracy | False Positives |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Django Framework** | Python (.txt) | 48 | **0.84s** | 42.1 MB | 100.0% | 0.0% |
| **React / Express Stack**| Node.js (.json) | 64 | **0.96s** | 46.5 MB | 100.0% | 0.0% |
| **Kubernetes Cloud Native**| Cloud (.json) | 76 | **1.12s** | 51.3 MB | 100.0% | 0.0% |
| **Spring Cloud Microservice**| Java (.xml) | 52 | **0.91s** | 44.8 MB | 100.0% | 0.0% |

> Read the full report with breakdown charts in [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md).

---

## 🧪 Testing & Verification

Execute the full automated test suite (Unit, Integration, API, Property-Based, CLI, and Cloud Security):

```bash
pytest tests/ -q
```

- **Full Suite Passing:** **125 passed** across all test modules in `tests/` (including `test_cloud_security.py`, format generators, risk scoring, threat intelligence, remediation, CLI, and database suites)
- **Local Cloud Scanners Verified:** `trivy` (`v0.77.0` with offline vulnerability DB & Check Bundle), `syft` (`v1.58.0`), `checkov` (`3.4.15`), plus built-in offline fallbacks
- **Frontend Build Verified:** `npx tsc --noEmit && npm run build` (Vite 5 + TypeScript)

---

## 📈 Observed Evaluation Results & Discussion

- **Repository SBOM Correlation (`trivy-sbom`):** Scanning stored `sample-python-app` normalized CycloneDX metadata detected **13 CVEs** (`100.0` domain risk) offline; `e2e-cloud-microservice` detected **16 findings**.
- **Container Scanning (`trivy` / `syft`):** Identified **221 findings** on `python:3.11-slim`, **3 baseline findings** + CycloneDX BOM on `nginx:1.25.0`, and **0 findings** on patched `alpine:3.18`.
- **IaC & Cloud Config Auditing (`checkov` / CSPM):** Detected **19 Kubernetes misconfigurations** (`k8s/sbomguard-deployment`), **11 Terraform issues** (`infra/terraform-baseline`), and **6 Cloud IAM/Config issues** (`aws-iam-production.json`), while clean `aws_s3_account_public_access_block` Terraform returned **0 failed checks**.
- **Gate Enforcement (`FAIL` vs `PASS`):** Active vulnerable workloads scored **`81.68 / 100`** (`4` Critical, `187` High) triggering **`FAIL — Release Blocked`**, whereas hardened baselines evaluated to **`0.0 / 100`** **`PASS — Deployment Ready`**.

---

## 🏁 Conclusion & Future Scope

### Conclusion
**SBOMGuard** unifies software supply chain transparency and cloud infrastructure security inside a single offline-capable DevSecOps platform—combining tri-standard SBOM generation, OSV/NVD/KEV/EPSS threat correlation, Trivy/Syft/Checkov/CSPM scanning, automated code/IaC remediation, and a deterministic **PASS/FAIL Cloud Deployment Gate**.

### Future Scope
1. **Kubernetes Admission Webhook (OPA/Kyverno):** Enforce Gate verdicts directly at cluster admission time.
2. **Sigstore Cosign Attestation:** Cryptographically sign CycloneDX SBOMs and release gate evaluations.
3. **OpenVEX Exploitability Exchange:** Suppress non-reachable dependency findings automatically across microservices.
4. **Live Cloud Provider Connectors:** Read-only AWS/Azure/GCP IAM & bucket posture polling alongside local IaC auditing.

---

## 📝 Comprehensive Changelog & Project Evolution

Below is the complete audit of all engineering updates, UI enhancements, and security fixes delivered across the project:

### 1. File Format Standardization (.txt, .json, .xml)
- **Format Constraint**: Standardized strictly on three core manifest file extensions:
  - Python: `.txt` (`requirements.txt`)
  - Node.js / JavaScript: `.json` (`package.json`)
  - Java / Maven: `.xml` (`pom.xml`)
- **Cleaned Up Dependencies**: Removed all references, sample cards, and parser handlers for unsupported formats (`go.mod`, etc.) across both the frontend React application and backend routers.

### 2. Browser Integration & Navigation Upgrades
- **Unified Browser Launcher Bar**: Implemented a single horizontal bar on `/generate` with options for **Google Chrome**, **Mozilla Firefox**, and **Apple Safari**.
- **Cohesive Gradient Styling**: Aligned all three browser launch buttons to use an identical teal/cyan gradient block styling (`bg-gradient-to-r from-cyan-600 to-teal-600`) with hover transitions and subtle shadows.
- **Search-Focused Launch**: Configured the backend browser launcher (`/api/v1/sbom/open-browser`) to launch system browsers directly into search mode (`https://www.google.com`) without opening unintended secondary localhost tabs or redirecting the user's active session away from SBOMGuard.
- **Removed Disruptive Overlays**: Eliminated the inline *"Browser opened for search... Click below to return"* banners, floating UI pills, and redirect overlays.

### 3. Vulnerability Scan Auto-Load & Instant Search (`/scan`)
- **Auto-Load On Navigation**: Fixed the unrendered/empty scan view by automatically fetching full vulnerability reports (`api.getScanResult`) or triggering an automatic scan on initial view load and SBOM selection.
- **Interactive Search with Enter Key Execution**: Added an SBOM search input and `Search` button. Pressing `Enter` or clicking `Search` immediately locates the target SBOM and displays the findings table and severity telemetry.
- **Telemetry Cards & Empty States**: Integrated visual loading spinners (`Loader2`) and descriptive placeholder cards so the screen is never blank.

### 4. Interactive SBOM Diff & Version Drift Visualizer (`/diff`)
- **Dual Release Search**: Added dedicated search inputs and `Search` buttons for both Base Release (SBOM A) and Target Release (SBOM B).
- **Enter-to-Display**: Pressing `Enter` or clicking `Search` instantly locates the matching SBOM and triggers `runComparison()`.
- **Auto-Comparison on Mount**: Comparison automatically evaluates and renders on mount or when the SBOM repository updates.
- **Three Visualization Modes**: Side-by-side table, hierarchical direct/transitive tree, and release progression timeline with SemVer drift indicators (Major, Minor, Patch).

### 5. UI Polishing & Header Modernization
- **Removed PostgreSQL Connection Pill**: Removed the `PostgreSQL 16: Connected` status pill from the top navigation bar for a cleaner, distraction-free header.
- **Clean Sidebar**: Stripped all `New` and `AI` badge chips from sidebar navigation items for a streamlined enterprise aesthetic.

### 6. New Security Insights Module (`/insights`)
- **Executive Security Dashboard**: Added high-level KPI cards, composite risk scores, and ecosystem health meters.
- **Active Exploitation Radar**: Interactive tracker for vulnerabilities listed on the CISA Known Exploited Vulnerabilities (KEV) catalog.
- **EPSS Probability Metrics**: Real-time distribution breakdown identifying packages with high real-world exploitation probabilities.

### 7. Automated Remediation Center (`/remediation`)
- **Simplified Single-Action Flow**: Streamlined the remediation interface to a clear "Apply Fix" workflow.
- **Dual Safe Pathways**: Displays Minimum Safe Version (lowest breaking risk) alongside Recommended Safe Version (latest stable).
- **Live Git Diff Modal**: Synthesizes syntax-highlighted unified git diffs (`diff -u`) with ready-to-merge Pull Request descriptions.
- **Copyable CLI Fix Commands**: One-click ecosystem-native commands (`pip install --upgrade`, `npm update`, `mvn`).

### 8. Enterprise Persistence & Database Architecture
- **PostgreSQL 16 Connection Pooling**: Production database engine using **SQLAlchemy 2.0 Async** + `asyncpg` with `pool_size=10`, `max_overflow=20`, and automatic connection recycling.
- **Redis 7 Caching**: In-memory caching with 12-hour TTL for CVE advisories and 6-hour TTL for package registries.
- **Alembic Migrations**: Relational schema migrations tracked and version-controlled.

### 9. DevSecOps Tooling & Universal Platform Support
- **CLI Gatekeeping**: `sbomguard scan`, `sbomguard generate`, `sbomguard diff`, and `sbomguard version` supporting `cyclonedx`, `spdx`, and `swid`.
- **SARIF 2.1.0 Export**: OASIS-compliant static analysis alerts export for GitHub Code Scanning.
- **Cross-Platform UX & Shortcuts**: Command Palette accessible via `Ctrl+K`, `Cmd+K`, or `/`.

### 10. SWID Support, Web Fetch Reliability & UI Redesign
- **ISO/IEC 19770-2 SWID Integration**: Added `swid.py` format generator (`generate_swid` JSON corpus + `generate_swid_xml` XML serializer), updated `SBOMFormat`, `SBOMGenerator`, `SBOMManager` diffing, API download XML export, CLI flags, UI format selector cards, Repository format filters, and `tests/test_formats_swid.py`.
- **TLS & Repository URL Fetch Fix**: Upgraded `/api/v1/sbom/fetch-url` to use async `httpx` with `certifi` CA verification, IPv4 transport fallback, GitHub/GitLab repository & `/blob/` resolution, HTML response checks, and clear diagnostics.
- **Dark Teal-Navy UI & Unmistakable Selection States**: Styled the console in Dark Teal-Navy (`#062634` background, `#041E2B` sidebar, `#0B3545` glass cards, `#22D3EE` / `#14B8A6` accents) and crisp high-contrast Light Mode, added custom vector shield SVG branding, manual push-layout sidebar (`w-[68px]` ↔ `w-[268px]`), responsive grid/card overflow fixes, and `.control-active` active-state styling across all selectors and filters.

### 11. Cloud Security & Deployment Gate Upgrade
- **Database & API Routes**: Added `CloudScanModel` / `CloudFindingModel` (`cloud_scans` & `cloud_findings`) and `/api/v1/cloud/*` FastAPI endpoints (`scan/container`, `scan/iac`, `scan/config`, `scan/sbom/{sbom_id}`, `iac/harden`, `gate/evaluate`, `summary`, `scans`, `export`, `scans/{id}/sbom`).
- **Offline-Resilient Scanners**: Integrated local **Trivy**, **Syft**, and **Checkov** alongside deterministic built-in IaC/container/CSPM offline engines, CycloneDX v1.5 Repository SBOM normalization, and `.tar`/`.tgz`/`.oci`/`Dockerfile`/`docker-compose.yml`/SBOM JSON multi-format support.
- **Dashboard Split, Exports & UX Polish**: Split the main Dashboard into separate **Module 1 (Software Supply Chain & SBOM Security)** and **Module 2 (Cloud Security & Deployment Gate)** sections beneath the **Unified Security & Risk Command Center** banner; standardized JSON-only download buttons across all Recent Cloud Scans; unified `<select>` chevron spacing globally via CSS; wired `cache: "no-store"` Refresh across Navbar & Cloud Security; and added `.github/workflows/cloud-deployment-gate.yml`.

