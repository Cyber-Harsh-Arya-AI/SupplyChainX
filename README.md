# SupplyChainX

SupplyChainX is a local software supply chain risk intelligence and DevSecOps platform. It provides owner-scoped project management, bounded ZIP ingestion, and separate Redis/RQ lifecycles for ingestion and dependency scans. Scans generate CycloneDX SBOMs with Syft, query OSV.dev with OSV-Scanner, detect secrets with Gitleaks, run Trivy misconfiguration checks, and use curated Semgrep static-analysis rules against extracted files without executing repository code.

## Included

- React, TypeScript, Vite, and Tailwind application with login, registration, session restoration, logout, and a protected demo dashboard.
- FastAPI authentication endpoints and `GET /api/v1/health`.
- PostgreSQL persistence with SQLAlchemy 2 and Alembic migrations.
- Argon2id password hashing and expiring HS256 JWTs delivered only in HttpOnly cookies.
- Owner-scoped project create/list/update/archive API and dashboard.
- Private ZIP upload storage, archive validation, bounded extraction, and queued/running/completed/failed job status.
- PostgreSQL, Redis, API, worker, frontend, and isolated ephemeral PostgreSQL/Redis test services in Compose.
- JSON serialized RQ jobs, so queue messages do not use RQ's unsafe default pickle serializer.
- Redis queue keys use `noeviction`; when the 96 MiB Redis data cap is reached, writes fail instead of silently evicting queue entries. The API keeps the PostgreSQL job queued, returns its status, and retries dispatch with bounded backoff; after the configured attempt limit the job becomes `failed` with `queue_unavailable`.
- A lightweight reconciler recovers database-queued jobs, stale worker attempts, and expired storage without relying on RQ callbacks after hard process termination.
- Dependency scanning stores historical scan executions, CycloneDX SBOMs, scanner stage provenance, and normalized OSV findings in PostgreSQL. OSV failure is reported as partial success when SBOM generation succeeded.
- Gitleaks secret detection is an independent scan stage. Scanner binaries are pinned in the backend image to Syft 1.57.2, OSV-Scanner 2.7.1, and Gitleaks 8.30.1. The image build checks each installed binary's version and CLI. Scanner output is captured with per-stream byte caps, process-group timeouts, and no shell; scanner workers have no container runtime socket.
- Trivy 0.76.2 performs filesystem misconfiguration scanning only, with an explicit set of supported checks, one parallel worker, offline mode, update/version checks and telemetry disabled, and repository Trivy config/ignore files disabled. Vulnerability, secret, and license scanners remain off. Findings use the generic security findings API with sanitized evidence; the image build checks the exact binary version and filesystem CLI.
- Gitleaks uses its built-in rules with a trusted private configuration and JSON output with maximum redaction. Raw Gitleaks reports are discarded; only allowlisted metadata and redacted evidence are stored. Secret values are not returned by APIs or written to application logs.
- Semgrep 1.187.0 runs after Trivy with one job, a 512 MiB engine memory cap, bounded process output, and a timeout. It uses only the image-installed, read-only `supplychainx-curated-v1` ruleset; repository Semgrep configuration is ignored. The ruleset SHA-256 is recorded on the stage and findings. CWE/OWASP metadata and a size-limited code excerpt are stored only after credential redaction; raw Semgrep output is discarded.
- Structured JSON backend logs and local-development CORS configuration.

## Start the application

Requirements: Docker Engine or Podman with Compose support.

```sh
cp -n .env.example .env
# Set unique POSTGRES_PASSWORD and JWT_SECRET_KEY values.
# Set a separate SUPPLYCHAINX_RUNTIME_DB_PASSWORD and keep it consistent with
# RUNTIME_DATABASE_URL / TEST_RUNTIME_DATABASE_URL. Keep MIGRATION_DATABASE_URL
# on the PostgreSQL owner account. Use URL-safe passwords or URL-encode them.
docker compose config --quiet
docker compose up --build -d
```

Compose runs Alembic in a one-shot `migrate` service using `MIGRATION_DATABASE_URL`. The API starts only after that service exits successfully and receives only `RUNTIME_DATABASE_URL`; workers and the reconciler also receive only the runtime URL. Keep migration credentials out of long-lived API/worker environments. Do not configure application runtime services with database owner/superuser credentials.

Open the dashboard at <http://localhost:5173>. The API docs are at <http://localhost:8000/docs>; health is at <http://localhost:8000/api/v1/health>. Compose applies pending Alembic migrations in the one-shot migration service before the API starts. Existing PostgreSQL data remains in the `postgres_data` volume; do not use `down -v` to stop the stack.

Generate secrets locally with:

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Never commit `.env` or paste its values into logs or support output.

## Run the integration suite

The test profile creates separate PostgreSQL and Redis services; PostgreSQL data uses a container-local tmpfs. It does not use SQLite or the development database volume. The one-shot `test-migrate` service upgrades that database before the test services start. `test-runner` runs non-migration tests and does not receive `MIGRATION_DATABASE_URL`. Migration tests run separately in the short-lived `test-migration-runner` service, which uses only the isolated test database and can create private schemas for migration verification. The deterministic scanner tests use controlled executables and fixtures; a live scanner workflow additionally needs access to the OSV vulnerability service.

```sh
docker compose --profile test run --build --rm test-runner
docker compose --profile test run --build --rm test-migration-runner
```

The migration test service receives the isolated `TEST_DATABASE_URL` needed to create/drop private test schemas and invoke Alembic subprocesses. It does not receive the deployment `MIGRATION_DATABASE_URL`; that variable is configured only on the production `migrate` service. The ordinary test runner retains its test-only database URL for fixture cleanup, but migration test modules are excluded from its run.

For a live network smoke test against the same isolated databases, start `test-api` and `test-worker`, then use `http://127.0.0.1:18000`. Their temporary test database and storage are separate from development services.

The test database is separate from `postgres_data`; tests only clear user records in `supplychainx_test`. The test service may remain running after the command; stop it without deleting volumes with:

```sh
docker compose --profile test stop test-api test-worker test-db test-redis
```

## Local development

Backend (Python 3.12, from `backend/`, after installing `requirements.txt`):

```sh
alembic upgrade head
uvicorn app.main:app --reload
```

Frontend (Node 22, from `frontend/`):

```sh
npm ci
npm run dev
npm run build
npm test
```

Vite proxies `/api` to the local FastAPI service. The browser sends cookies with `credentials: include`; JavaScript cannot read the HttpOnly session cookie.

## Authentication and project APIs

- `POST /api/v1/auth/register` creates a user with a 12–128 character password.
- `POST /api/v1/auth/login` validates credentials and sets the expiring HttpOnly session cookie.
- `GET /api/v1/auth/me` returns the authenticated user's public profile.
- `POST /api/v1/auth/logout` clears the session cookie.
- `GET /api/v1/health` is the API liveness endpoint.
- `POST /api/v1/projects`, `GET /api/v1/projects`, `GET/PATCH/DELETE /api/v1/projects/{id}` manage only the signed-in user's projects. Delete archives a project.
- `POST /api/v1/projects/{id}/uploads` accepts a multipart ZIP file and returns its upload record and queued job.
- `GET /api/v1/projects/{id}/jobs` lists the project's processing history; `GET /api/v1/jobs/{id}` checks a job owned by the signed-in user.
- `POST /api/v1/uploads/{upload_id}/scans` starts a new scan after ingestion completes. `GET /api/v1/uploads/{upload_id}/scans` lists its history; `GET /api/v1/scans/{scan_id}` returns status and stage summary; `/sbom` and `/sbom/content` return SBOM metadata/content; `/findings` lists paginated OSV findings and `/findings/{finding_id}` returns vulnerability evidence. `/security-findings` lists paginated generic security findings and supports `source`, `category`, and `severity` filters; `/security-findings/{finding_id}` returns normalized safe evidence, including Trivy misconfiguration details and Semgrep CWE/OWASP metadata where available. Every endpoint is authenticated and owner-scoped; raw Gitleaks/Trivy/Semgrep output and detected secret values are never exposed.

Passwords use Argon2id. Login failures for unknown email and incorrect password share the same response. Cookies use `SameSite=Lax`, the `/api/v1` API path, and `Secure` automatically in production; set `COOKIE_SECURE=true` when terminating TLS in front of a development-mode API.

ZIP archives are streamed to a named private volume at `/var/lib/supplychainx`; it is shared only by the API, worker, and reconciler and is not served as static content. Default limits are 50 MiB per upload, 5,000 entries, 64 MiB per expanded file, 512 MiB expanded total per archive, a 100:1 compression ratio, 1 GiB stored per user, 2 GiB expanded per user, and three active jobs per user. Set `MAX_UPLOAD_BYTES`, `MAX_ARCHIVE_FILES`, `MAX_ARCHIVE_FILE_BYTES`, `MAX_ARCHIVE_EXPANDED_BYTES`, `MAX_ARCHIVE_COMPRESSION_RATIO`, `MAX_USER_STORAGE_BYTES`, `MAX_USER_EXPANDED_BYTES`, and `MAX_ACTIVE_JOBS_PER_USER` in `.env` to adjust local limits. Completed archives and extracted workspaces are retained for 30 days by default; failed-job files are retained for 7 days. Old unreferenced files and abandoned `.part` files are swept after 24 hours. Job and upload rows remain as history while deletion timestamps release quota. Configure these periods with `COMPLETED_ARCHIVE_RETENTION_DAYS`, `COMPLETED_WORKSPACE_RETENTION_DAYS`, `FAILED_UPLOAD_RETENTION_DAYS`, and `ORPHAN_FILE_RETENTION_HOURS`.

The ingestion worker accepts only a generated job UUID from the JSON queue, rechecks stored archive size and SHA-256, validates paths and metadata again, and writes extracted regular files with private permissions. It never invokes a shell, a build tool, or repository-provided code. Dependency and source scanning share a separate historical scan lifecycle: Syft reads extracted files as data and emits CycloneDX JSON; OSV-Scanner consumes that stored SBOM; Gitleaks, Trivy misconfiguration checks, and Semgrep scan the extracted directory sequentially. A successful SBOM and completed scanner stages are retained when later stages fail. Attempt UUIDs fence database writes; each attempt uses a separate private output directory, and stale attempts cannot commit results or remove a live attempt's workspace. Scanner output is limited to 16 MiB per stream by default; timeouts and process-group termination are enforced. OSV service outages and scanner failures produce explicit partial/failed stage states and bounded retries, not fabricated clean results. Gitleaks and Trivy reports are sanitized and discarded; Trivy runs offline with misconfiguration checks only and ignores repository Trivy config/ignore files. Semgrep uses the trusted local ruleset, one job, and a 512 MiB engine memory cap; raw reports are discarded after normalization and code excerpt redaction. The worker has no Docker socket mount. PostgreSQL is the source of job state. The API and reconciler dispatch under a PostgreSQL row lock with deterministic RQ delivery IDs; the worker claims jobs with a conditional state transition. Ingestion and scan attempts are bounded independently by their respective configuration. Redis failures are logged by job ID and error category, not connection strings, scanner output, or archive contents.

Email verification, password reset, MFA, refresh tokens, account lockout, server-side token revocation, and request rate limiting are not implemented. A logged-out token remains valid until its short access-token expiration, though the browser cookie is cleared.

## Roadmap

1. Project foundation.
1.5. Authentication foundation — complete.
2. Secure ZIP repository ingestion and background jobs — complete. GitHub URL cloning is not implemented.
3. Syft SBOM generation and OSV scanning — implemented.
4. Gitleaks, Semgrep, and Trivy filesystem misconfiguration scanning — implemented.
5. Finding normalization, correlation, contextual risk, and dependency graph.
6. Optional evidence-grounded AI remediation and GitHub Actions security gate.
7. Dashboard data, reports, and audit logs.
8. Testing, hardening, and documentation.

Future scanner workers must not have Docker socket access and must never execute uploaded repository code or build scripts.
