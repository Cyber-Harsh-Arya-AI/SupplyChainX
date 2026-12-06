"""Exercise the scope migration only inside private isolated PostgreSQL schemas."""

from __future__ import annotations

import os
import subprocess
import sys
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.engine import make_url

from app.core.database import engine as test_engine


def _isolated_schema():
    schema = f"m53b_{uuid4().hex[:16]}"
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

    return schema, engine, alembic


def test_scope_migration_empty_downgrade_and_upgrade_again():
    _schema, engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0013_finding_identity")
        alembic("upgrade", "head")
        alembic("downgrade", "0013_finding_identity")
        with engine.connect() as connection:
            tables = set(connection.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"
            )).scalars())
            assert "finding_scopes" not in tables
            assert "finding_scope_id" not in {
                row["column_name"] for row in connection.execute(text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema=current_schema() AND table_name='repository_uploads'"
                )).mappings()
            }
        alembic("upgrade", "head")
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM finding_scopes")) == 0
    finally:
        engine.dispose()


def test_scope_migration_downgrade_refuses_populated_history_and_preserves_it():
    _schema, engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0013_finding_identity")
        # Exercise 0014's own guard without the later 0015 guard intercepting
        # the downgrade first.
        alembic("upgrade", "0014_finding_scopes")
        scope_id, upload_id, job_id, scan_id = uuid4(), uuid4(), uuid4(), uuid4()
        with engine.begin() as connection:
            project_id = connection.execute(text(
                "INSERT INTO projects (name) VALUES ('migration fixture') RETURNING id"
            )).scalar_one()
            connection.execute(text("""
                INSERT INTO finding_scopes
                    (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
                VALUES (:id,:project,1,'declared-fixture','declared','m5.3b.1',2)
            """), {"id": scope_id, "project": project_id})
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                     expanded_size_bytes,finding_scope_id,lineage_policy)
                VALUES (:id,:project,'fixture.zip',:path,:sha,1,1,:scope,'declared')
            """), {"id": upload_id, "project": project_id, "path": f"/{upload_id}.zip",
                    "sha": "a" * 64, "scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_jobs (id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": job_id, "project": project_id, "upload": upload_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                VALUES (:id,:upload,:job,'failed',1,:scope,1)
            """), {"id": scan_id, "upload": upload_id, "job": job_id, "scope": scope_id})

        with engine.connect() as connection:
            transaction = connection.begin()
            with pytest.raises(DBAPIError, match="scan scope and sequence are immutable"):
                connection.execute(text(
                    "UPDATE scan_executions SET sequence_number=2 WHERE id=:id"
                ), {"id": scan_id})
            transaction.rollback()
            transaction = connection.begin()
            with pytest.raises(DBAPIError, match="upload scope is immutable after scan sequencing"):
                connection.execute(text(
                    "UPDATE repository_uploads SET finding_scope_id=NULL,lineage_policy=NULL WHERE id=:id"
                ), {"id": upload_id})
            transaction.rollback()

        failed = alembic("downgrade", "0013_finding_identity", expected=1)
        assert "Cannot downgrade 0014_finding_scopes while scope or sequence history exists" in (
            failed.stdout + failed.stderr
        )
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM finding_scopes WHERE id=:id"), {"id": scope_id}) == 1
            assert connection.scalar(text("SELECT next_sequence FROM finding_scopes WHERE id=:id"), {"id": scope_id}) == 2
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id AND sequence_number=1"), {"id": scan_id}) == 1
            assert connection.scalar(text("SELECT count(*) FROM repository_uploads WHERE id=:id AND finding_scope_id=:scope"), {"id": upload_id, "scope": scope_id}) == 1
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0014_finding_scopes"
        alembic("downgrade", "0013_finding_identity", expected=1)
    finally:
        engine.dispose()
