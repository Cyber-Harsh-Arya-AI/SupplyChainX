# SupplyChainX

SupplyChainX is a local software supply chain risk intelligence and DevSecOps platform. Milestone 2 adds owner-scoped project management, bounded ZIP ingestion, and a Redis/RQ worker that extracts repository data without executing it. Vulnerability scanners, findings, and AI remediation are not implemented.

## Included

- React, TypeScript, Vite, and Tailwind application with login, registration, session restoration, logout, and a protected demo dashboard.
- FastAPI authentication endpoints and `GET /api/v1/health`.
- PostgreSQL persistence with SQLAlchemy 2 and Alembic migrations.
- Argon2id password hashing and expiring HS256 JWTs delivered only in HttpOnly cookies.
- Owner-scoped project create/list/update/archive API and dashboard.
- Private ZIP upload storage, archive validation, bounded extraction, and queued/running/completed/failed job status.
- PostgreSQL, Redis, API, worker, frontend, and isolated ephemeral PostgreSQL/Redis test services in Compose.
- JSON serialized RQ jobs, so queue messages do not use RQ's unsafe default pickle serializer.
- Structured JSON backend logs and local-development CORS configuration.

## Start the application

Requirements: Docker Engine or Podman with Compose support.

```sh
cp -n .env.example .env
# Set unique POSTGRES_PASSWORD and JWT_SECRET_KEY values.
# Keep the PostgreSQL password in DATABASE_URL consistent; URL-encode special characters.
docker compose config --quiet
docker compose up --build -d
```

Open the dashboard at <http://localhost:5173>. The API docs are at <http://localhost:8000/docs>; health is at <http://localhost:8000/api/v1/health>. Compose applies pending Alembic migrations before the API starts. Existing PostgreSQL data remains in the `postgres_data` volume; do not use `down -v` to stop the stack.

Generate secrets locally with:

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Never commit `.env` or paste its values into logs or support output.

## Run the integration suite

The test profile creates separate PostgreSQL and Redis services; PostgreSQL data uses a container-local tmpfs. It does not use SQLite or the development database volume. The test runner applies migrations and sends HTTP requests to the ASGI application, including queue consumption by an RQ SimpleWorker.

```sh
docker compose --profile test run --rm test-runner
```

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

Passwords use Argon2id. Login failures for unknown email and incorrect password share the same response. Cookies use `SameSite=Lax`, the `/api/v1` API path, and `Secure` automatically in production; set `COOKIE_SECURE=true` when terminating TLS in front of a development-mode API.

ZIP archives are streamed to a named private volume at `/var/lib/supplychainx`; the volume is shared only by the API and worker and is not served as static content. Default limits are 50 MiB per upload, 5,000 entries, 64 MiB per expanded file, 512 MiB expanded total, a 100:1 compression ratio, 1 GiB stored per user, and three active jobs per user. Set `MAX_UPLOAD_BYTES`, `MAX_ARCHIVE_FILES`, `MAX_ARCHIVE_FILE_BYTES`, `MAX_ARCHIVE_EXPANDED_BYTES`, `MAX_ARCHIVE_COMPRESSION_RATIO`, `MAX_USER_STORAGE_BYTES`, and `MAX_ACTIVE_JOBS_PER_USER` in `.env` to adjust local limits. Completed extracted workspaces remain private for subsequent analysis milestones; failed extraction workspaces are removed. Set a retention policy before using this for long-lived or multi-user production data.

The worker accepts only a generated job UUID from the JSON queue, rechecks stored archive size and SHA-256, validates paths and metadata again, and writes extracted regular files with private permissions. It never invokes a shell, a build tool, or repository-provided code. The worker has no Docker socket mount.

Email verification, password reset, MFA, refresh tokens, account lockout, server-side token revocation, and request rate limiting are not implemented. A logged-out token remains valid until its short access-token expiration, though the browser cookie is cleared.

## Roadmap

1. Project foundation.
1.5. Authentication foundation — complete.
2. Secure ZIP repository ingestion and background jobs — current. GitHub URL cloning is not implemented.
3. Syft SBOM generation and OSV scanning.
4. Gitleaks, Semgrep, then Trivy integrations.
5. Finding normalization, correlation, contextual risk, and dependency graph.
6. Optional evidence-grounded AI remediation and GitHub Actions security gate.
7. Dashboard data, reports, and audit logs.
8. Testing, hardening, and documentation.

Future scanner workers must not have Docker socket access and must never execute uploaded repository code or build scripts.
