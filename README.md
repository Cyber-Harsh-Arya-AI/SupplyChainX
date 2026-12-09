# SupplyChainX

### Supply Chain Risk Intelligence & DevSecOps Platform

**Secure your software supply chain. Detect vulnerabilities. Understand risk.**

SupplyChainX is a security-focused software supply chain intelligence platform for repository ingestion, SBOM generation, vulnerability and secret detection, and coverage-aware finding history. The React landing page leads to an authenticated, owner-scoped workspace.

It combines automated security scanning, dependency intelligence, secure repository ingestion, historical scan tracking, and structured security findings in one self-hosted platform.

> **Project Status:** Active Development  
> **Current Focus:** Finding intelligence, lifecycle persistence, security analytics, and platform hardening.

---

## Overview

Modern applications depend on hundreds of third-party libraries, packages, and components. These dependencies introduce security risks that are difficult to track manually.

SupplyChainX addresses this problem through an automated scanning workflow.

Users upload a ZIP archive of a software project. SupplyChainX securely validates and extracts the archive, processes it through isolated scanning stages, and generates structured security intelligence.

The platform currently integrates:

- **Syft** — Software Bill of Materials generation.
- **OSV-Scanner** — Open-source dependency vulnerability detection.
- **Gitleaks** — Secret and credential detection.
- **Trivy** — Filesystem misconfiguration scanning.
- **Semgrep** — Static application security analysis using curated rules.

The resulting findings are stored, normalized, and presented through a centralized web interface.

---

## Key Features

| Feature | Description |
|---|---|
| Project Management | Owner-scoped project creation and management |
| Secure Repository Ingestion | Bounded ZIP upload, validation, and extraction |
| SBOM Generation | CycloneDX SBOM generation using Syft |
| Dependency Vulnerability Analysis | OSV-based vulnerability intelligence |
| Secret Detection | Gitleaks-based credential and secret detection |
| Misconfiguration Detection | Trivy filesystem configuration analysis |
| Static Analysis | Curated Semgrep security rules |
| Historical Scanning | Persistent scan execution history |
| Security Findings | Structured, normalized security findings |
| Finding Identity | Canonical finding identity and project-scoped tracking |
| Finding Scopes | Scope and generation-aware finding management |
| Lifecycle Persistence | Persistent lifecycle evaluation records |
| Risk Intelligence | Security triage and finding prioritization |
| Interactive Dashboard | Centralized project and security visualization |

---

## Architecture

SupplyChainX uses a modular architecture that separates the frontend, API, database, background processing, and security scanning components.

```mermaid
flowchart TB
    U["User"] --> FE["React Frontend"]
    FE --> API["FastAPI Backend"]

    API --> AUTH["Authentication"]
    API --> PG[("PostgreSQL")]
    API --> STORAGE["Private Archive Storage"]
    API --> REDIS[("Redis Queue")]

    REDIS --> WORKER["Background Workers"]
    WORKER --> VALIDATE["Archive Validation"]
    VALIDATE --> SCAN["Scanning Pipeline"]

    SCAN --> SYFT["Syft - SBOM"]
    SYFT --> OSV["OSV-Scanner"]
    OSV --> GITLEAKS["Gitleaks"]
    GITLEAKS --> TRIVY["Trivy"]
    TRIVY --> SEMGREP["Semgrep"]

    SEMGREP --> NORMALIZE["Finding Normalization"]
    NORMALIZE --> PG

    PG --> INTEL["Security Intelligence"]
    INTEL --> FE
```

### Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Tailwind CSS |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| ORM | SQLAlchemy 2 |
| Migrations | Alembic |
| Background Jobs | Redis, RQ |
| Containerization | Docker / Podman Compose |
| SBOM | Syft |
| Vulnerability Scanning | OSV-Scanner |
| Secret Detection | Gitleaks |
| Misconfiguration Scanning | Trivy |
| Static Analysis | Semgrep |

---

## Security Scanning Pipeline

Each uploaded project passes through a controlled scanning workflow.

### 1. Secure Ingestion

- Accepts ZIP-based project uploads.
- Enforces upload and extraction limits.
- Validates archive paths and metadata.
- Rejects unsafe archive entries.
- Calculates and verifies SHA-256 archive integrity.
- Stores archives in private storage.

### 2. Software Bill of Materials

**Syft**

Generates a CycloneDX SBOM describing the software components identified in the uploaded project.

### 3. Dependency Vulnerability Analysis

**OSV-Scanner**

Analyzes the generated SBOM against OSV vulnerability intelligence and identifies affected dependencies.

### 4. Secret Detection

**Gitleaks**

Scans extracted project files for potentially exposed credentials, tokens, and secrets.

Raw reports are discarded after processing. Stored evidence is redacted, and detected secret values are not exposed through APIs.

### 5. Misconfiguration Analysis

**Trivy**

Performs filesystem misconfiguration scanning using an explicitly supported check set.

Vulnerability, secret, and license scanning are disabled in this stage.

### 6. Static Application Security Testing

**Semgrep**

Uses a trusted, image-installed curated ruleset to identify selected security weaknesses in source code.

Repository-provided Semgrep configuration is not trusted or executed.

### 7. Finding Normalization

Scanner results are converted into structured findings with source information, severity, evidence, and relevant metadata.

The platform preserves scanner-stage outcomes rather than treating failed or unavailable scans as clean results.

---

## Security Engineering

Security is a core design consideration rather than an additional feature.

SupplyChainX incorporates the following controls:

- Argon2id password hashing.
- Expiring HS256 JWT authentication using HttpOnly cookies.
- Owner-scoped project and scan access.
- Private archive and workspace storage.
- ZIP path traversal and extraction-limit protections.
- SHA-256 archive integrity verification.
- PostgreSQL-backed job-state authority.
- JSON-serialized RQ jobs rather than RQ's default pickle serialization.
- Bounded scanner output and execution timeouts.
- Process-group termination for timed-out scanner processes.
- Scanner attempt fencing to prevent stale workers from committing results.
- Separate migration and runtime database credentials.
- No Docker socket access for scanning workers.
- Uploaded repository code is treated as data and is not executed.
- Redaction and sanitization of security evidence.

### Important Security Boundary

SupplyChainX scans uploaded repository contents as data. It does not execute uploaded build scripts, application code, or repository-provided automation.

This boundary is particularly important when analyzing potentially malicious repositories.

---

## Finding Intelligence

SupplyChainX is designed to move beyond simply displaying raw scanner output.

Its finding intelligence foundation includes:

- Finding normalization.
- Canonical finding identity.
- Project-scoped finding cases.
- Finding scope and generation management.
- Sequence-based scan ordering.
- Lifecycle evaluation persistence.
- Structured scanner-stage outcomes.
- Deterministic security triage.

Lifecycle classifications are designed to distinguish newly observed, persistent, not-observed, and recurring findings.

Absence is not automatically interpreted as resolution: the evaluator must consider scan eligibility, identity, ordering, and scanner-stage coverage.

Lifecycle evaluations are persisted by migration `0021_lifecycle_persistence` and available through owner-scoped read-only endpoints at `/api/v1/projects/{project_id}/lifecycle/evaluations` and `/api/v1/projects/{project_id}/lifecycle/cases`. The Risk Intelligence dashboard displays classifications and coverage evidence. `NOT_OBSERVED` is non-terminal, failed or incompatible evidence cannot establish absence, and current metadata does not prove exhaustive per-file coverage. See [architecture documentation](docs/architecture.md#finding-lifecycle-evaluations).

---

## Application Structure

```text
SupplyChainX/
│
├── backend/
│   ├── alembic/
│   │   └── versions/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── intelligence/
│   │   ├── models/
│   │   ├── scanners/
│   │   ├── schemas/
│   │   ├── services/
│   │   └── workers/
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── lib/
│   │   ├── App.tsx
│   │   └── style.css
│   └── package.json
│
├── docs/
│   └── architecture.md
│
├── docker-compose.yml
├── .env.example
└── README.md
```

---

## Getting Started

### Prerequisites

- Docker Engine or Podman
- Docker Compose or compatible Compose support
- Git

### 1. Clone the repository

```bash
git clone https://github.com/Cyber-Harsh-Arya-AI/SupplyChainX.git

cd SupplyChainX
```

### 2. Configure environment variables

```bash
cp -n .env.example .env
```

Configure unique values for:

- `POSTGRES_PASSWORD`
- `JWT_SECRET_KEY`
- `SUPPLYCHAINX_RUNTIME_DB_PASSWORD`
- `RUNTIME_DATABASE_URL`
- `TEST_RUNTIME_DATABASE_URL`
- `MIGRATION_DATABASE_URL`

Keep migration credentials separate from runtime application credentials.

Never commit `.env` or expose its contents in logs.

### 3. Validate Compose configuration

```bash
docker compose config --quiet
```

### 4. Build and start

```bash
docker compose up --build -d
```

The Compose configuration runs database migrations through a separate one-shot migration service before starting the API. The API, worker and reconciler use restricted runtime database credentials. Back up and verify PostgreSQL recovery before upgrading to migration `0021_lifecycle_persistence`; review lifecycle watermarks and service health after upgrade. Do not edit immutable lifecycle evaluation records.

### 5. Access the application

| Service | Address |
|---|---|
| Frontend | http://localhost:5173 |
| Backend API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |
| Health Endpoint | http://localhost:8000/api/v1/health |

---

## Testing

SupplyChainX includes backend, migration, scanner, and frontend tests.

### Backend integration tests

```bash
docker compose --profile test run --build --rm test-runner
```

### Database migration tests

```bash
docker compose --profile test run --build --rm test-migration-runner
```

### Frontend tests

```bash
cd frontend

npm ci
npm test
npm run build
```

The test profile uses isolated PostgreSQL and Redis services rather than the development database volume.

---

## API Capabilities

The API currently supports:

| Area | Capabilities |
|---|---|
| Authentication | Register, login, session restoration, logout |
| Projects | Create, list, update, archive |
| Ingestion | Upload ZIP archives and track processing jobs |
| Scanning | Start scans and retrieve scan history |
| SBOM | Retrieve SBOM metadata and content |
| Dependency Findings | Retrieve OSV findings and vulnerability evidence |
| Security Findings | Retrieve normalized security findings with filters |
| Health | API health endpoint |

All project and scan resources are authenticated and owner-scoped.

API documentation is available at `/docs` when the application is running.

---

## Current Development Roadmap

| Milestone | Area | Status |
|---|---|---|
| 1 | Platform foundation | Complete |
| 1.5 | Authentication foundation | Complete |
| 2 | Secure ZIP ingestion and background jobs | Implemented |
| 3 | SBOM generation and dependency scanning | Implemented |
| 4 | Gitleaks, Semgrep and Trivy integration | Implemented |
| 5 | Finding identity, scopes and intelligence | In progress |
| 5.3 | Lifecycle policy, persistence, API and frontend | Implemented; real-scanner validation pending |
| 6 | Evidence-grounded remediation and CI security gate | Planned |
| 7 | Advanced reporting and audit logs | Planned |
| 8 | Additional testing and production hardening | Ongoing |

---

## Current Limitations

The landing page sample scan, history and Demo Telemetry Preview are synthetic and labelled. A live scanner scan is not represented by those views. Real scanner validation remains gated on network-egress policy acceptance.

SupplyChainX is actively developed and is not yet presented as a production-certified security product.

Current limitations include:

- GitHub URL-based repository cloning is not implemented.
- Full lifecycle API and frontend integration remain under development.
- MFA, password recovery, account lockout, and server-side token revocation are not implemented.
- Request rate limiting is not implemented.
- AI-assisted remediation is planned rather than currently available.
- Security scanning coverage depends on scanner capabilities, supported file types, and configuration.

---

## Project Goals

The long-term objective is to develop SupplyChainX into a practical software supply chain security platform combining:

1. Automated dependency intelligence.
2. Secure repository ingestion.
3. Multi-engine security analysis.
4. Finding correlation and lifecycle tracking.
5. Context-aware security prioritization.
6. Evidence-grounded remediation.
7. CI/CD security integration.
8. Historical security reporting.

---

## Author

**Harsh Arya**

B.Tech — Computer Science & Engineering  
Specialization: IoT and Cybersecurity, Including Blockchain Technology

- GitHub: [Cyber-Harsh-Arya-AI](https://github.com/Cyber-Harsh-Arya-AI)
- LinkedIn: [Harsh Arya](https://linkedin.com/in/harsh-arya-830440370)

---

## License

No license has been specified yet. All rights are reserved unless a license is added to this repository.

---

**SupplyChainX — Building visibility, intelligence, and security into the software supply chain.**
