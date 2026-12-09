"""PostgreSQL integration tests for immutable upload archive digests."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from app.core.database import engine as test_engine


def _isolated_schema(revision: str = "head"):
    schema = f"m5320_{uuid4().hex[:16]}"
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
            cwd=".", env=migration_env, capture_output=True, text=True, check=False,
        )
        assert result.returncode == expected, (
            f"Alembic {' '.join(args)} exit={result.returncode}, expected={expected}: "
            f"{result.stderr[-2500:]}"
        )
        return result

    alembic("upgrade", revision)
    return owner_engine, runtime_engine, alembic


def _seed_upload(engine, *, digest: str | None = "a" * 64):
    project_id, upload_id = int.from_bytes(uuid4().bytes[:4], "big") % 2_000_000_000 + 1, uuid4()
    with engine.begin() as connection:
        project = connection.execute(text(
            "INSERT INTO projects(id,name) VALUES (:id,'archive digest fixture') RETURNING id"
        ), {"id": project_id}).scalar_one()
        connection.execute(text("""
            INSERT INTO repository_uploads
                (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,expanded_size_bytes)
            VALUES (:id,:project,'fixture.zip',:path,:digest,1,1)
        """), {
            "id": upload_id, "project": project,
            "path": f"/tmp/{upload_id}.zip", "digest": digest,
        })
    return project, upload_id


def _migration_0019():
    path = Path("alembic/versions/0019_attestation_project_provenance.py")
    spec = importlib.util.spec_from_file_location("m5320_migration_0019", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _seed_attested_history(engine):
    project_id, scope_id, upload_id, job_id, scan_id = 905320, uuid4(), uuid4(), uuid4(), uuid4()
    with engine.begin() as connection:
        connection.execute(text("""
            INSERT INTO projects(id,name) VALUES (:id,'digest attestation fixture')
        """), {"id": project_id})
        connection.execute(text("""
            INSERT INTO finding_scopes
                (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
            VALUES (:id,:project,1,'fixture-target','declared','m5.3b.1',1)
        """), {"id": scope_id, "project": project_id})
        connection.execute(text("""
            INSERT INTO repository_uploads
                (id,project_id,finding_scope_id,lineage_policy,original_filename,archive_path,
                 archive_sha256,archive_size_bytes,expanded_size_bytes)
            VALUES (:id,:project,:scope,'declared','fixture.zip',:path,:sha,1,1)
        """), {
            "id": upload_id, "project": project_id, "scope": scope_id,
            "path": f"/tmp/{upload_id}.zip", "sha": "b" * 64,
        })
        connection.execute(text("""
            INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
            VALUES (:id,:project,:upload,'failed',1)
        """), {"id": job_id, "project": project_id, "upload": upload_id})
        connection.execute(text("UPDATE finding_scopes SET next_sequence=2 WHERE id=:id"), {"id": scope_id})
        connection.execute(text("""
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,finding_scope_id,sequence_number,status,attempt_count)
            VALUES (:id,:upload,:job,:scope,1,'failed',1)
        """), {"id": scan_id, "upload": upload_id, "job": job_id, "scope": scope_id})
    with engine.connect() as connection:
        digest = _migration_0019().canonical_history_digest(connection, str(scope_id), 1)
    with engine.begin() as connection:
        connection.execute(text("""
            INSERT INTO scope_sequence_cutovers
                (scope_id,legacy_through_sequence,baseline_source,attested_by,evidence_reference,
                 history_sha256,digest_confirmed_by,digest_confirmed_at)
            VALUES (:scope,1,'operator_attested_legacy_prefix','synthetic-approver',
                    'test:archive-digest-attestation',:digest,'synthetic-confirmer',clock_timestamp())
        """), {"scope": scope_id, "digest": digest})
    return scope_id, upload_id, digest


def test_runtime_cannot_change_digest_and_attestation_history_stays_identical():
    owner, runtime, _alembic = _isolated_schema()
    try:
        scope_id, upload_id, before = _seed_attested_history(owner)
        with runtime.connect() as connection:
            for value in ("c" * 64, None):
                with pytest.raises(DBAPIError) as failure:
                    with connection.begin():
                        connection.execute(text(
                            "UPDATE repository_uploads SET archive_sha256=:digest WHERE id=:id"
                        ), {"digest": value, "id": upload_id})
                assert failure.value.orig.sqlstate == "P0001"
            with connection.begin():
                connection.execute(text("""
                    UPDATE repository_uploads
                    SET archive_sha256=archive_sha256, original_filename='renamed.zip'
                    WHERE id=:id
                """), {"id": upload_id})
        with owner.connect() as connection:
            assert connection.scalar(text(
                "SELECT archive_sha256 FROM repository_uploads WHERE id=:id"
            ), {"id": upload_id}) == "b" * 64
            after = _migration_0019().canonical_history_digest(connection, str(scope_id), 1)
            assert after == before
    finally:
        runtime.dispose()
        owner.dispose()


def test_legacy_null_digest_remains_readable_and_cannot_be_filled():
    owner, runtime, alembic = _isolated_schema("0019_project_attestation")
    try:
        with owner.begin() as connection:
            connection.execute(text("ALTER TABLE repository_uploads ALTER COLUMN archive_sha256 DROP NOT NULL"))
        project_id, upload_id = _seed_upload(owner, digest=None)
        alembic("upgrade", "head")
        with runtime.connect() as connection:
            assert connection.scalar(text(
                "SELECT archive_sha256 IS NULL FROM repository_uploads WHERE id=:id"
            ), {"id": upload_id})
            with pytest.raises(DBAPIError) as failure:
                with connection.begin_nested():
                    connection.execute(text(
                        "UPDATE repository_uploads SET archive_sha256=:digest WHERE id=:id"
                    ), {"digest": "d" * 64, "id": upload_id})
            assert failure.value.orig.sqlstate == "P0001"
        assert project_id is not None
    finally:
        runtime.dispose()
        owner.dispose()


def test_runtime_can_create_upload_with_digest_and_downgrade_is_guarded():
    owner, runtime, alembic = _isolated_schema()
    try:
        project_id, upload_id = _seed_upload(runtime)
        with runtime.connect() as connection:
            assert connection.scalar(text(
                "SELECT archive_sha256 FROM repository_uploads WHERE id=:id"
            ), {"id": upload_id}) == "a" * 64
        refused = alembic("downgrade", "0019_project_attestation", expected=1)
        assert "Cannot downgrade 0020 while upload records exist" in refused.stderr + refused.stdout
        with owner.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM repository_uploads WHERE id=:id"),
                                     {"id": upload_id}) == 1
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0021_lifecycle_persistence"
        assert project_id is not None
    finally:
        runtime.dispose()
        owner.dispose()


def test_empty_downgrade_and_reupgrade_are_safe():
    owner, runtime, alembic = _isolated_schema()
    try:
        alembic("downgrade", "base")
        with owner.connect() as connection:
            assert connection.scalar(text("SELECT to_regclass('repository_uploads') IS NULL"))
        alembic("upgrade", "head")
        with owner.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0021_lifecycle_persistence"
            triggers = connection.scalar(text("""
                SELECT count(*) FROM pg_trigger
                WHERE tgname='trg_upload_archive_sha256_immutable' AND NOT tgisinternal
                  AND tgrelid=to_regclass('repository_uploads')
            """))
            assert triggers == 1
    finally:
        runtime.dispose()
        owner.dispose()
