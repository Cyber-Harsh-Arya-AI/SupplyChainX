"""PostgreSQL integration tests for upload-to-scan scope lineage enforcement."""

from __future__ import annotations

import os
import json
import subprocess
import sys
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from app.core.database import engine as test_engine


def _isolated_schema():
    schema = f"m5317_{uuid4().hex[:16]}"
    with test_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    base_url = make_url(os.environ["TEST_DATABASE_URL"])
    schema_url = base_url.set(query={**base_url.query, "options": f"-csearch_path={schema}"})
    migration_env = os.environ.copy()
    migration_env["DATABASE_URL"] = schema_url.render_as_string(hide_password=False)
    engine = create_engine(schema_url)

    def alembic(*args: str, expected: int = 0, baselines: dict | None = None) -> subprocess.CompletedProcess[str]:
        if baselines is None:
            migration_env.pop("SUPPLYCHAINX_LEGACY_SEQUENCE_BASELINES", None)
        else:
            migration_env["SUPPLYCHAINX_LEGACY_SEQUENCE_BASELINES"] = json.dumps(baselines)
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

    return engine, alembic


def _seed_project(engine):
    with engine.begin() as connection:
        return connection.execute(
            text("INSERT INTO projects(name) VALUES ('lineage fixture') RETURNING id")
        ).scalar_one()


def _insert_scope(connection, project_id: int, generation: int, target: str):
    scope_id = uuid4()
    connection.execute(text("""
        INSERT INTO finding_scopes
            (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
        VALUES (:id,:project,:generation,:target,'declared','m5.3b.1',1)
    """), {"id": scope_id, "project": project_id, "generation": generation, "target": target})
    return scope_id


def _insert_upload(connection, project_id: int, scope_id=None):
    upload_id, job_id = uuid4(), uuid4()
    connection.execute(text("""
        INSERT INTO repository_uploads
            (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
             expanded_size_bytes,finding_scope_id,lineage_policy)
        VALUES (:id,:project,'fixture.zip',:path,:sha,1,1,:scope,:lineage)
    """), {
        "id": upload_id,
        "project": project_id,
        "path": f"/{upload_id}.zip",
        "sha": "e" * 64,
        "scope": scope_id,
        "lineage": "declared" if scope_id is not None else None,
    })
    connection.execute(text("""
        INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
        VALUES (:id,:project,:upload,'completed',1)
    """), {"id": job_id, "project": project_id, "upload": upload_id})
    return upload_id, job_id


def _insert_scan(connection, upload_id, job_id, scope_id=None, sequence_number=None, scan_id=None):
    scan_id = scan_id or uuid4()
    connection.execute(text("""
        INSERT INTO scan_executions
            (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
        VALUES (:id,:upload,:job,'failed',1,:scope,:sequence)
    """), {
        "id": scan_id,
        "upload": upload_id,
        "job": job_id,
        "scope": scope_id,
        "sequence": sequence_number,
    })
    return scan_id


def _expect_rejected(engine, sql: str, params: dict[str, object], message: str) -> None:
    with engine.connect() as connection:
        with pytest.raises(DBAPIError, match=message):
            with connection.begin():
                connection.execute(text(sql), params)


def test_direct_sql_scope_lineage_matrix_and_updates():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "head")
        project_id = _seed_project(engine)
        with engine.begin() as connection:
            scope_one = _insert_scope(connection, project_id, 1, "asset-one")
            scoped_upload, scoped_job = _insert_upload(connection, project_id, scope_one)
            # Retire the first scope so another generation can be created; the
            # old upload remains linked to its original generation.
            connection.execute(text("""
                UPDATE finding_scopes SET retired_at=now(),retirement_reason='explicit target change'
                WHERE id=:scope
            """), {"scope": scope_one})
            scope_two = _insert_scope(connection, project_id, 2, "asset-two")
            unscoped_upload, unscoped_job = _insert_upload(connection, project_id)

        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,NULL,NULL)
        """, {"id": uuid4(), "upload": scoped_upload, "job": scoped_job},
            "scan scope must match its upload scope")
        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,:scope,NULL)
        """, {"id": uuid4(), "upload": scoped_upload, "job": scoped_job, "scope": scope_one},
            "scope and sequence must both be NULL or both be populated")
        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,:scope,1)
        """, {"id": uuid4(), "upload": scoped_upload, "job": scoped_job, "scope": scope_two},
            "scan scope must match its upload scope")

        # A correctly paired scope update creates the allocation first, and
        # the matching retired-scope upload receives its original sequence.
        retired_scan_id = uuid4()
        with engine.begin() as connection:
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
            ), {"scope": scope_one})
            _insert_scan(connection, scoped_upload, scoped_job, scope_one, 1, retired_scan_id)

        # Legacy unscoped NULL/NULL scans continue to work.
        legacy_scan_id = uuid4()
        with engine.begin() as connection:
            _insert_scan(connection, unscoped_upload, unscoped_job, scan_id=legacy_scan_id)

        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,:scope,1)
        """, {"id": uuid4(), "upload": unscoped_upload, "job": unscoped_job, "scope": scope_two},
            "scan scope must match its upload scope")
        _expect_rejected(engine, """
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,NULL,1)
        """, {"id": uuid4(), "upload": unscoped_upload, "job": unscoped_job},
            "scope and sequence must both be NULL or both be populated")

        _expect_rejected(engine,
            "UPDATE scan_executions SET upload_id=:upload WHERE id=:scan",
            {"upload": scoped_upload, "scan": legacy_scan_id},
            "scan scope must match its upload scope")
        _expect_rejected(engine,
            "UPDATE scan_executions SET finding_scope_id=:scope WHERE id=:scan",
            {"scope": scope_two, "scan": retired_scan_id},
            "scan scope must match its upload scope")
        _expect_rejected(engine,
            "UPDATE scan_executions SET sequence_number=2 WHERE id=:scan",
            {"scan": retired_scan_id},
            "scan scope and sequence are immutable")

        with engine.connect() as connection:
            assert connection.scalar(text(
                "SELECT sequence_number FROM scan_executions WHERE id=:id"
            ), {"id": retired_scan_id}) == 1
            assert connection.scalar(text(
                "SELECT finding_scope_id FROM scan_executions WHERE id=:id"
            ), {"id": retired_scan_id}) == scope_one
    finally:
        engine.dispose()


def test_upgrade_preflight_rejects_bad_scoped_history_without_rewriting_rows():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0016_sequence_allocation_ledger")
        scan_id = uuid4()
        with engine.begin() as connection:
            project_id = _seed_project(engine)
            scope_id = _insert_scope(connection, project_id, 1, "bad-legacy-lineage")
            upload_id, job_id = _insert_upload(connection, project_id, scope_id)
            _insert_scan(connection, upload_id, job_id, scan_id=scan_id)

        failed = alembic("upgrade", "head", expected=1)
        diagnostic = failed.stdout + failed.stderr
        assert "existing scan lineage or sequence history is inconsistent" in diagnostic
        assert str(scan_id) in diagnostic
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0016_sequence_allocation_ledger"
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id"),
                                     {"id": scan_id}) == 1
            assert connection.scalar(text("SELECT finding_scope_id FROM scan_executions WHERE id=:id"),
                                     {"id": scan_id}) is None
    finally:
        engine.dispose()


def test_upgrade_preflight_preserves_valid_legacy_unscoped_history():
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0016_sequence_allocation_ledger")
        with engine.begin() as connection:
            project_id = _seed_project(engine)
            upload_id, job_id = _insert_upload(connection, project_id)
            scan_id = _insert_scan(connection, upload_id, job_id)
        alembic("upgrade", "0018_provenance_hardening")
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0018_provenance_hardening"
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id AND finding_scope_id IS NULL AND sequence_number IS NULL"),
                                     {"id": scan_id}) == 1
    finally:
        engine.dispose()


def test_0017_downgrade_guard_covers_allocation_and_pre_0016_scan_history():
    # New ledger history blocks the downgrade before the historical 0016
    # downgrade function can run.
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0018_provenance_hardening")
        with engine.begin() as connection:
            project_id = _seed_project(engine)
            scope_id = _insert_scope(connection, project_id, 1, "ledger-history")
            upload_id, job_id = _insert_upload(connection, project_id, scope_id)
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
            ), {"scope": scope_id})
            _insert_scan(connection, upload_id, job_id, scope_id, 1)
        failed = alembic("downgrade", "0016_sequence_allocation_ledger", expected=1)
        assert "Cannot downgrade 0018" in failed.stdout + failed.stderr
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM scope_sequence_allocations")) == 1
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0018_provenance_hardening"
    finally:
        engine.dispose()

    # Pre-0016 sequence history has no allocation row; 0017's downgrade guard
    # still stops Alembic before it can call 0016.downgrade().
    engine, alembic = _isolated_schema()
    try:
        alembic("upgrade", "0014_finding_scopes")
        with engine.begin() as connection:
            project_id = _seed_project(engine)
            scope_id = _insert_scope(connection, project_id, 1, "pre-0016-history")
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=2 WHERE id=:scope"
            ), {"scope": scope_id})
            upload_id, job_id = _insert_upload(connection, project_id, scope_id)
            scan_id = _insert_scan(connection, upload_id, job_id, scope_id, 1)
        alembic("upgrade", "0018_provenance_hardening", baselines={str(scope_id): {
            "through_sequence": 1,
            "approved_by": "synthetic-test-fixture",
            "evidence_reference": "fixture:pre-0016-sequence",
        }})
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM scope_sequence_allocations")) == 0
        failed = alembic("downgrade", "0015_scope_immutability", expected=1)
        assert "Cannot downgrade 0018" in failed.stdout + failed.stderr
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id"),
                                     {"id": scan_id}) == 1
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0018_provenance_hardening"
    finally:
        engine.dispose()

