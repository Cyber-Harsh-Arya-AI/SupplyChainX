"""PostgreSQL-only tests for database-enforced scope sequence allocation."""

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


def _isolated_schema():
    schema = f"m5316_{uuid4().hex[:16]}"
    with test_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    base_url = make_url(os.environ["TEST_DATABASE_URL"])
    schema_url = base_url.set(query={**base_url.query, "options": f"-csearch_path={schema}"})
    migration_env = os.environ.copy()
    migration_env["DATABASE_URL"] = schema_url.render_as_string(hide_password=False)
    engine = create_engine(schema_url)

    def alembic(*args: str, expected: int = 0) -> subprocess.CompletedProcess[str]:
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
            f"{result.stderr[-1800:]}"
        )
        return result

    return engine, alembic


def _expect_rejected(engine, sql: str, params: dict[str, object], text_fragment: str) -> None:
    with engine.connect() as connection:
        with pytest.raises(DBAPIError, match=text_fragment):
            with connection.begin():
                connection.execute(text(sql), params)


def _seed_scope_upload(engine):
    scope_id, upload_id, job_id = uuid4(), uuid4(), uuid4()
    with engine.begin() as connection:
        project_id = connection.execute(
            text("INSERT INTO projects (name) VALUES ('sequence ledger fixture') RETURNING id")
        ).scalar_one()
        connection.execute(text("""
            INSERT INTO finding_scopes
                (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
            VALUES (:scope,:project,1,'declared-target','declared','m5.3b.1',1)
        """), {"scope": scope_id, "project": project_id})
        connection.execute(text("""
            INSERT INTO repository_uploads
                (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                 expanded_size_bytes,finding_scope_id,lineage_policy)
            VALUES (:upload,:project,'fixture.zip',:path,:sha,1,1,:scope,'declared')
        """), {"upload": upload_id, "project": project_id, "path": f"/{upload_id}.zip",
                "sha": "c" * 64, "scope": scope_id})
        connection.execute(text("""
            INSERT INTO scan_jobs (id,project_id,upload_id,status,attempt_count)
            VALUES (:job,:project,:upload,'completed',1)
        """), {"job": job_id, "project": project_id, "upload": upload_id})
    return scope_id, upload_id, job_id


def test_database_requires_one_allocation_for_each_sequenced_scan_and_rolls_back():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0016_sequence_allocation_ledger")
        scope_id, upload_id, job_id = _seed_scope_upload(engine)

        # The 0015 one-step trigger alone used to permit this. The deferred
        # allocation constraint now rejects it at transaction commit.
        _expect_rejected(
            engine,
            "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope",
            {"scope": scope_id},
            "allocation must match exactly one sequenced scan",
        )
        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:scan,:upload,:job,'queued',0,:scope,1)
        """, {"scan": uuid4(), "upload": upload_id, "job": job_id, "scope": scope_id},
            "requires one unused scope allocation")

        first_scan = uuid4()
        with engine.begin() as connection:
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
            ), {"scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                VALUES (:scan,:upload,:job,'failed',1,:scope,1)
            """), {"scan": first_scan, "upload": upload_id, "job": job_id, "scope": scope_id})
            assert connection.scalar(text("""
                SELECT count(*) FROM scope_sequence_allocations
                WHERE scope_id=:scope AND sequence_number=1 AND consumed_at IS NOT NULL
            """), {"scope": scope_id}) == 1
            assert connection.scalar(text("""
                SELECT count(*) FROM scan_executions
                WHERE finding_scope_id=:scope AND sequence_number=1
            """), {"scope": scope_id}) == 1

        with engine.connect() as connection:
            assert connection.scalar(text(
                "SELECT next_sequence FROM finding_scopes WHERE id=:scope"
            ), {"scope": scope_id}) == 2
            assert connection.scalar(text("""
                SELECT count(*) FROM scope_sequence_allocations
                WHERE scope_id=:scope AND sequence_number=1 AND consumed_at IS NOT NULL
            """), {"scope": scope_id}) == 1
            assert connection.scalar(text(
                "SELECT count(*) FROM scan_executions WHERE id=:scan"
            ), {"scan": first_scan}) == 1

        # The consumed allocation cannot be used again, and uniqueness also
        # protects duplicate sequence insertion.
        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:scan,:upload,:job,'queued',0,:scope,1)
        """, {"scan": uuid4(), "upload": upload_id, "job": job_id, "scope": scope_id},
            "requires one unused scope allocation|uq_scan_executions_scope_sequence")

        # A later allocation is sequence 2. Attempting to use sequence 3 does
        # not consume the transaction's allocation and forces rollback.
        with engine.connect() as connection:
            with pytest.raises(DBAPIError, match="requires one unused scope allocation"):
                with connection.begin():
                    connection.execute(text(
                        "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
                    ), {"scope": scope_id})
                    connection.execute(text("""
                        INSERT INTO scan_executions
                            (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                        VALUES (:scan,:upload,:job,'queued',0,:scope,3)
                    """), {"scan": uuid4(), "upload": upload_id, "job": job_id,
                            "scope": scope_id})

        rolled_back_scan = uuid4()
        with engine.connect() as connection:
            transaction = connection.begin()
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
            ), {"scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                VALUES (:scan,:upload,:job,'queued',0,:scope,2)
            """), {"scan": rolled_back_scan, "upload": upload_id, "job": job_id, "scope": scope_id})
            transaction.rollback()

        with engine.connect() as connection:
            assert connection.scalar(text(
                "SELECT next_sequence FROM finding_scopes WHERE id=:scope"
            ), {"scope": scope_id}) == 2
            assert connection.scalar(text("""
                SELECT count(*) FROM scope_sequence_allocations WHERE scope_id=:scope
            """), {"scope": scope_id}) == 1
            assert connection.scalar(text(
                "SELECT count(*) FROM scan_executions WHERE id=:scan"
            ), {"scan": rolled_back_scan}) == 0
    finally:
        engine.dispose()


def test_sequence_allocation_ledger_rejects_forgery_and_guards_downgrade():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0016_sequence_allocation_ledger")
        scope_id, _upload_id, _job_id = _seed_scope_upload(engine)
        _expect_rejected(engine, """
            INSERT INTO scope_sequence_allocations(scope_id,sequence_number)
            VALUES (:scope,1)
        """, {"scope": scope_id}, "must originate from a scope counter update")
        # There is no sequence allocation yet, so the 0016 downgrade is safe.
        alembic("downgrade", "0015_scope_immutability")
        alembic("upgrade", "head")
        with engine.begin() as connection:
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
            ), {"scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                SELECT :scan, upload.id, job.id, 'queued', 0, :scope, 1
                FROM repository_uploads AS upload
                JOIN scan_jobs AS job ON job.upload_id=upload.id
                WHERE upload.finding_scope_id=:scope
            """), {"scan": uuid4(), "scope": scope_id})
        failed = alembic("downgrade", "0015_scope_immutability", expected=1)
        assert "Cannot downgrade 0020" in failed.stdout + failed.stderr
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM scope_sequence_allocations")) == 1
    finally:
        engine.dispose()

