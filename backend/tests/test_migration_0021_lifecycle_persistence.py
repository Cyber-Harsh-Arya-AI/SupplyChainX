"""PostgreSQL migration tests for 0021_lifecycle_persistence."""

from __future__ import annotations

import os
import subprocess
import sys
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from app.core.database import engine as test_engine


def _isolated_schema(revision: str = "head"):
    schema = f"m5321_{uuid4().hex[:16]}"
    with test_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    base_url = make_url(os.environ["TEST_DATABASE_URL"])
    schema_url = base_url.set(query={**base_url.query, "options": f"-csearch_path={schema}"})
    migration_env = os.environ.copy()
    migration_env["DATABASE_URL"] = schema_url.render_as_string(hide_password=False)
    owner_engine = create_engine(schema_url)
    runtime_url = make_url(os.environ["TEST_RUNTIME_DATABASE_URL"])
    runtime_url = runtime_url.set(query={**runtime_url.query, "options": f"-csearch_path={schema}"})
    runtime_engine = create_engine(runtime_url)

    def alembic(*args: str, expected: int = 0):
        result = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=".",
            env=migration_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == expected, (
            f"Alembic {' '.join(args)} exit={result.returncode}, expected={expected}: "
            f"{result.stderr[-2500:]}"
        )
        return result

    alembic("upgrade", revision)
    return owner_engine, runtime_engine, alembic


def _seed_terminal_scan(engine, *, sequence: int = 1, scan_status: str = "completed"):
    project_id = int.from_bytes(uuid4().bytes[:4], "big") % 2_000_000_000 + 1
    scope_id, upload_id, job_id, scan_id = uuid4(), uuid4(), uuid4(), uuid4()
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO projects(id, name) VALUES (:id, 'm53c3 migration fixture')"),
            {"id": project_id},
        )
        conn.execute(
            text("""
                INSERT INTO finding_scopes
                    (id, project_id, generation, target_identity, lineage_policy,
                     lifecycle_policy_version, next_sequence)
                VALUES (:id, :project, 1, 'target', 'declared', 'm5.3b.1', 1)
            """),
            {"id": scope_id, "project": project_id},
        )
        conn.execute(
            text("""
                INSERT INTO repository_uploads
                    (id, project_id, finding_scope_id, lineage_policy, original_filename,
                     archive_path, archive_sha256, archive_size_bytes, expanded_size_bytes)
                VALUES (:id, :project, :scope, 'declared', 'repo.zip', :path, :sha, 10, 20)
            """),
            {
                "id": upload_id,
                "project": project_id,
                "scope": scope_id,
                "path": f"/tmp/{upload_id}.zip",
                "sha": "a" * 64,
            },
        )
        conn.execute(
            text("""
                INSERT INTO scan_jobs(id, project_id, upload_id, status, attempt_count, workspace_path)
                VALUES (:id, :project, :upload, 'completed', 1, '/tmp/ws')
            """),
            {"id": job_id, "project": project_id, "upload": upload_id},
        )
        conn.execute(
            text("UPDATE finding_scopes SET next_sequence = next_sequence + 1 WHERE id = :scope"),
            {"scope": scope_id},
        )
        conn.execute(
            text("""
                INSERT INTO scan_executions
                    (id, upload_id, ingestion_job_id, finding_scope_id, sequence_number,
                     status, attempt_count)
                VALUES (:id, :upload, :job, :scope, :seq, :status, 1)
            """),
            {
                "id": scan_id,
                "upload": upload_id,
                "job": job_id,
                "scope": scope_id,
                "seq": sequence,
                "status": scan_status,
            },
        )
    return project_id, scope_id, scan_id


def test_empty_downgrade_and_reupgrade():
    owner, runtime, alembic = _isolated_schema("head")
    alembic("downgrade", "0020_archive_sha256")
    with owner.connect() as conn:
        for table_name in (
            "scope_lifecycle_watermarks",
            "lifecycle_scan_evaluations",
            "lifecycle_stage_evaluations",
            "lifecycle_case_evaluations",
            "lifecycle_case_evidence_refs",
        ):
            assert conn.scalar(text("SELECT to_regclass(:t)"), {"t": table_name}) is None

    alembic("upgrade", "head")
    with owner.connect() as conn:
        for table_name in (
            "scope_lifecycle_watermarks",
            "lifecycle_scan_evaluations",
            "lifecycle_stage_evaluations",
            "lifecycle_case_evaluations",
            "lifecycle_case_evidence_refs",
        ):
            assert conn.scalar(text("SELECT to_regclass(:t)"), {"t": table_name}) is not None

    # Runtime role can insert into lifecycle_scan_evaluations (and advance watermark via trigger)
    project_id, scope_id, scan_id = _seed_terminal_scan(owner)
    eval_id = uuid4()
    with runtime.begin() as conn:
        conn.execute(
            text("""
                INSERT INTO lifecycle_scan_evaluations
                    (id, project_id, scope_id, scope_generation, scan_execution_id,
                     sequence_number, overall_scan_status, ingestion_succeeded,
                     workspace_valid, scan_eligible, reason_codes, limitations, policy_version)
                VALUES
                    (:id, :project, :scope, 1, :scan, 1, 'completed', true,
                     true, true, '["scan_coverage_eligible"]'::jsonb, '["per_file_coverage_unverified"]'::jsonb, 'm5.3c.1')
            """),
            {"id": eval_id, "project": project_id, "scope": scope_id, "scan": scan_id},
        )
    with runtime.connect() as conn:
        seq = conn.scalar(
            text("SELECT last_evaluated_sequence FROM scope_lifecycle_watermarks WHERE scope_id = :s"),
            {"s": scope_id},
        )
        assert seq == 1


def test_downgrade_refuses_when_lifecycle_history_exists_and_db_guards_enforced():
    owner, runtime, alembic = _isolated_schema("head")
    project_id, scope_id, scan_id = _seed_terminal_scan(owner, scan_status="running")

    # Non-terminal scan cannot be evaluated
    with pytest.raises(DBAPIError):
        with runtime.begin() as conn:
            conn.execute(
                text("""
                    INSERT INTO lifecycle_scan_evaluations
                        (id, project_id, scope_id, scope_generation, scan_execution_id,
                         sequence_number, overall_scan_status, ingestion_succeeded,
                         workspace_valid, scan_eligible, reason_codes, limitations, policy_version)
                    VALUES
                        (:id, :project, :scope, 1, :scan, 1, 'completed', true,
                         true, true, '[]'::jsonb, '[]'::jsonb, 'm5.3c.1')
                """),
                {"id": uuid4(), "project": project_id, "scope": scope_id, "scan": scan_id},
            )

    # Complete scan 1 and add scan 2, then try inserting seq=2 directly before seq=1
    with owner.begin() as conn:
        conn.execute(text("UPDATE scan_executions SET status = 'completed' WHERE id = :s"), {"s": scan_id})
        upload2_id, job2_id, scan2_id = uuid4(), uuid4(), uuid4()
        conn.execute(
            text("""
                INSERT INTO repository_uploads
                    (id, project_id, finding_scope_id, lineage_policy, original_filename,
                     archive_path, archive_sha256, archive_size_bytes, expanded_size_bytes)
                VALUES (:id, :project, :scope, 'declared', 'repo2.zip', :path, :sha, 10, 20)
            """),
            {"id": upload2_id, "project": project_id, "scope": scope_id, "path": f"/tmp/{upload2_id}.zip", "sha": "b" * 64},
        )
        conn.execute(
            text("""
                INSERT INTO scan_jobs(id, project_id, upload_id, status, attempt_count, workspace_path)
                VALUES (:id, :project, :upload, 'completed', 1, '/tmp/ws2')
            """),
            {"id": job2_id, "project": project_id, "upload": upload2_id},
        )
        conn.execute(text("UPDATE finding_scopes SET next_sequence = next_sequence + 1 WHERE id = :s"), {"s": scope_id})
        conn.execute(
            text("""
                INSERT INTO scan_executions
                    (id, upload_id, ingestion_job_id, finding_scope_id, sequence_number, status, attempt_count)
                VALUES (:id, :upload, :job, :scope, 2, 'completed', 1)
            """),
            {"id": scan2_id, "upload": upload2_id, "job": job2_id, "scope": scope_id},
        )

    with pytest.raises(DBAPIError):
        with runtime.begin() as conn:
            conn.execute(
                text("""
                    INSERT INTO lifecycle_scan_evaluations
                        (id, project_id, scope_id, scope_generation, scan_execution_id,
                         sequence_number, overall_scan_status, ingestion_succeeded,
                         workspace_valid, scan_eligible, reason_codes, limitations, policy_version)
                    VALUES
                        (:id, :project, :scope, 1, :scan, 2, 'completed', true,
                         true, true, '[]'::jsonb, '[]'::jsonb, 'm5.3c.1')
                """),
                {"id": uuid4(), "project": project_id, "scope": scope_id, "scan": scan2_id},
            )

    # Persist seq=1, then confirm runtime cannot mutate/delete and downgrade refuses
    with runtime.begin() as conn:
        conn.execute(
            text("""
                INSERT INTO lifecycle_scan_evaluations
                    (id, project_id, scope_id, scope_generation, scan_execution_id,
                     sequence_number, overall_scan_status, ingestion_succeeded,
                     workspace_valid, scan_eligible, reason_codes, limitations, policy_version)
                VALUES
                    (:id, :project, :scope, 1, :scan, 1, 'completed', true,
                     true, true, '["scan_coverage_eligible"]'::jsonb, '["per_file_coverage_unverified"]'::jsonb, 'm5.3c.1')
            """),
            {"id": uuid4(), "project": project_id, "scope": scope_id, "scan": scan_id},
        )

    with pytest.raises(DBAPIError):
        with runtime.begin() as conn:
            conn.execute(text("DELETE FROM lifecycle_scan_evaluations"))

    alembic("downgrade", "0020_archive_sha256", expected=1)
