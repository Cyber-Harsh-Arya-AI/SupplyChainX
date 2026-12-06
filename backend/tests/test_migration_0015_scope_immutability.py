"""Direct-SQL coverage for scope immutability triggers in private PostgreSQL schemas."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from app.core.database import engine as test_engine


def _isolated_schema():
    schema = f"m53b1_{uuid4().hex[:16]}"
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


def _expect_sql_rejected(engine, sql: str, params: dict[str, object], message: str | None = None) -> None:
    with engine.connect() as connection:
        with pytest.raises(DBAPIError, match=message):
            with connection.begin():
                connection.execute(text(sql), params)


def test_direct_sql_scope_upload_scan_immutability_and_delete_guards():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0014_finding_scopes")
        alembic("upgrade", "head")
        project_id, other_project_id = None, None
        scope_id, other_scope_id = uuid4(), uuid4()
        upload_id, legacy_upload_id = uuid4(), uuid4()
        job_id, legacy_job_id = uuid4(), uuid4()
        scan_id, legacy_scan_id = uuid4(), uuid4()
        stage_id = uuid4()
        created = datetime.now(UTC)
        with engine.begin() as connection:
            project_id = connection.execute(
                text("INSERT INTO projects (name) VALUES ('scope owner') RETURNING id")
            ).scalar_one()
            other_project_id = connection.execute(
                text("INSERT INTO projects (name) VALUES ('other project') RETURNING id")
            ).scalar_one()
            connection.execute(text("""
                INSERT INTO finding_scopes
                    (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
                VALUES (:id,:project,1,'asset-v1','declared','m5.3b.1',1)
            """), {"id": scope_id, "project": project_id})
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                     expanded_size_bytes,finding_scope_id,lineage_policy)
                VALUES (:id,:project,'scoped.zip',:path,:sha,1,1,:scope,'declared')
            """), {"id": upload_id, "project": project_id, "path": f"/{upload_id}.zip",
                    "sha": "a" * 64, "scope": scope_id})
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,expanded_size_bytes)
                VALUES (:id,:project,'legacy.zip',:path,:sha,1,1)
            """), {"id": legacy_upload_id, "project": project_id,
                    "path": f"/{legacy_upload_id}.zip", "sha": "b" * 64})
            connection.execute(text("""
                INSERT INTO scan_jobs (id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": job_id, "project": project_id, "upload": upload_id})
            connection.execute(text("""
                INSERT INTO scan_jobs (id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": legacy_job_id, "project": project_id, "upload": legacy_upload_id})

        # Upload immutability begins at creation, before any scan exists.
        _expect_sql_rejected(engine,
            "UPDATE repository_uploads SET finding_scope_id=:scope,lineage_policy='declared' WHERE id=:id",
            {"scope": scope_id, "id": legacy_upload_id}, "upload scope lineage is immutable")
        _expect_sql_rejected(engine,
            "UPDATE repository_uploads SET finding_scope_id=NULL,lineage_policy=NULL WHERE id=:id",
            {"id": upload_id}, "upload scope lineage is immutable")
        _expect_sql_rejected(engine,
            "UPDATE repository_uploads SET lineage_policy='verified' WHERE id=:id",
            {"id": upload_id}, "upload scope lineage is immutable")
        # No-op changes are valid. A second scope is created only after the
        # first one is retired through its permitted transition.
        with engine.begin() as connection:
            connection.execute(text("""
                UPDATE repository_uploads SET finding_scope_id=finding_scope_id,
                    lineage_policy=lineage_policy WHERE id=:id
            """), {"id": upload_id})
            connection.execute(text("""
                UPDATE finding_scopes SET retired_at=:retired,retirement_reason='target changed'
                WHERE id=:id
            """), {"id": scope_id, "retired": created})
            connection.execute(text("""
                INSERT INTO finding_scopes
                    (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
                VALUES (:id,:project,2,'asset-v2','declared','m5.3b.1',1)
            """), {"id": other_scope_id, "project": project_id})

        for sql, params in (
            ("UPDATE repository_uploads SET finding_scope_id=:scope WHERE id=:id",
             {"scope": other_scope_id, "id": upload_id}),
            ("UPDATE repository_uploads SET lineage_policy='verified' WHERE id=:id", {"id": upload_id}),
        ):
            _expect_sql_rejected(engine, sql, params, "upload scope lineage is immutable")

        other_project_id = int(other_project_id)
        identity_mutations = (
            ("project_id=:value", {"value": other_project_id}),
            ("generation=3", {}),
            ("target_identity='forged-target'", {}),
            ("lineage_policy='verified'", {}),
            ("lifecycle_policy_version='forged-version'", {}),
        )
        for assignment, params in identity_mutations:
            _expect_sql_rejected(
                engine,
                f"UPDATE finding_scopes SET {assignment} WHERE id=:id",
                {**params, "id": other_scope_id},
                "finding scope identity is immutable",
            )

        # Retirement must carry a finite, non-blank reason; once retired its
        # timestamp and reason cannot be reset or changed. Same-value updates pass.
        retirement_time = datetime.now(UTC) + timedelta(seconds=1)
        _expect_sql_rejected(engine,
            "UPDATE finding_scopes SET retired_at=:retired WHERE id=:id",
            {"retired": retirement_time, "id": other_scope_id},
            "scope retirement requires a non-empty reason")
        _expect_sql_rejected(engine,
            "UPDATE finding_scopes SET retired_at='infinity',retirement_reason='invalid time' WHERE id=:id",
            {"id": other_scope_id}, "scope retirement timestamp must be finite")
        _expect_sql_rejected(engine,
            "UPDATE finding_scopes SET retirement_reason='premature' WHERE id=:id",
            {"id": other_scope_id}, "retirement reason requires scope retirement")
        with engine.begin() as connection:
            connection.execute(text("""
                UPDATE finding_scopes SET retired_at=:retired,retirement_reason='valid reason' WHERE id=:id
            """), {"retired": retirement_time, "id": other_scope_id})
            connection.execute(text("""
                UPDATE finding_scopes SET retired_at=retired_at,retirement_reason=retirement_reason WHERE id=:id
            """), {"id": other_scope_id})
        for sql, params in (
            ("UPDATE finding_scopes SET retired_at=NULL WHERE id=:id", {"id": other_scope_id}),
            ("UPDATE finding_scopes SET retired_at=:time WHERE id=:id",
             {"time": retirement_time + timedelta(seconds=1), "id": other_scope_id}),
            ("UPDATE finding_scopes SET retirement_reason='changed' WHERE id=:id", {"id": other_scope_id}),
        ):
            _expect_sql_rejected(engine, sql, params, "scope retirement metadata is immutable")

        # Counter advances are now committed only when consumed by a scan.
        _expect_sql_rejected(
            engine,
            "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:id",
            {"id": other_scope_id},
            "allocation must match exactly one sequenced scan",
        )

        # A retired-scope scan is valid historical provenance, but requires
        # the database allocation created by advancing that same scope.
        _expect_sql_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,:scope,1)
        """, {"id": scan_id, "upload": upload_id, "job": job_id, "scope": scope_id},
            "requires one unused scope allocation")
        with engine.begin() as connection:
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:id"
            ), {"id": scope_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                VALUES (:id,:upload,:job,'failed',1,:scope,1)
            """), {"id": scan_id, "upload": upload_id, "job": job_id, "scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count)
                VALUES (:id,:upload,:job,'failed',1)
            """), {"id": legacy_scan_id, "upload": legacy_upload_id, "job": legacy_job_id})
            connection.execute(text("""
                INSERT INTO scanner_stages
                    (id,scan_execution_id,attempt_id,stage_name,scanner_name,status)
                VALUES (:id,:scan,:attempt,'sbom','syft','failed')
            """), {"id": stage_id, "scan": legacy_scan_id, "attempt": uuid4()})

        _expect_sql_rejected(engine,
            "DELETE FROM scan_executions WHERE id=:id", {"id": scan_id},
            "sequenced scan history cannot be deleted")
        _expect_sql_rejected(engine,
            "DELETE FROM repository_uploads WHERE id=:id", {"id": upload_id},
            "scoped upload provenance cannot be deleted")
        _expect_sql_rejected(engine,
            "DELETE FROM finding_scopes WHERE id=:id", {"id": scope_id})
        # A project cascade containing scoped provenance is also rejected.
        _expect_sql_rejected(engine,
            "DELETE FROM projects WHERE id=:id", {"id": project_id})

        # Legacy unscoped deletion behavior is intentionally preserved.
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM repository_uploads WHERE id=:id"), {"id": legacy_upload_id})
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id"), {"id": scan_id}) == 1
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id"), {"id": legacy_scan_id}) == 0
            assert connection.scalar(text("SELECT count(*) FROM scanner_stages WHERE id=:id"), {"id": stage_id}) == 0
            assert connection.scalar(text("SELECT count(*) FROM repository_uploads WHERE id=:id"), {"id": upload_id}) == 1
    finally:
        engine.dispose()


def test_scope_immutability_migration_empty_downgrade_and_populated_guard():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0014_finding_scopes")
        alembic("upgrade", "head")
        alembic("downgrade", "0014_finding_scopes")
        alembic("upgrade", "head")
        # The next downgrade intentionally exercises migration 0015 itself;
        # later revisions add earlier guards for their protected history.
        alembic("downgrade", "0015_scope_immutability")
        scope_id = uuid4()
        with engine.begin() as connection:
            project_id = connection.execute(
                text("INSERT INTO projects (name) VALUES ('downgrade guard') RETURNING id")
            ).scalar_one()
            connection.execute(text("""
                INSERT INTO finding_scopes
                    (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
                VALUES (:id,:project,1,'guard-target','declared','m5.3b.1',1)
            """), {"id": scope_id, "project": project_id})
        failed = alembic("downgrade", "0014_finding_scopes", expected=1)
        assert "Cannot downgrade 0015_scope_immutability" in failed.stdout + failed.stderr
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM finding_scopes WHERE id=:id"), {"id": scope_id}) == 1
            # The test deliberately entered the 0015 revision before inserting
            # the protected scope, so the failed downgrade leaves that revision.
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0015_scope_immutability"
    finally:
        engine.dispose()
