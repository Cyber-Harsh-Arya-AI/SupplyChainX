"""PostgreSQL integration tests for M5.3B.4 database hardening."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from app.core.database import engine as test_engine


def _isolated_schema():
    schema = f"m5318_{uuid4().hex[:16]}"
    with test_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    base_url = make_url(os.environ["TEST_DATABASE_URL"])
    schema_url = base_url.set(query={**base_url.query, "options": f"-csearch_path={schema}"})
    env = os.environ.copy()
    env["DATABASE_URL"] = schema_url.render_as_string(hide_password=False)
    engine = create_engine(schema_url)

    def alembic(
        *args: str,
        expected: int = 0,
        baselines: dict | None = None,
        confirmations: dict | None = None,
    ):
        migration_env = env.copy()
        if baselines is None:
            migration_env.pop("SUPPLYCHAINX_LEGACY_SEQUENCE_BASELINES", None)
        else:
            migration_env["SUPPLYCHAINX_LEGACY_SEQUENCE_BASELINES"] = json.dumps(baselines)
        if confirmations is None:
            migration_env.pop("SUPPLYCHAINX_LEGACY_SEQUENCE_HISTORY_CONFIRMATIONS", None)
        else:
            migration_env["SUPPLYCHAINX_LEGACY_SEQUENCE_HISTORY_CONFIRMATIONS"] = json.dumps(confirmations)
        result = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=".", env=migration_env, capture_output=True, text=True, check=False,
        )
        assert result.returncode == expected, (
            f"Alembic {' '.join(args)} exit={result.returncode}, expected={expected}: "
            f"{result.stderr[-2500:]}"
        )
        return result

    def runtime_engine():
        runtime_url = make_url(os.environ["TEST_RUNTIME_DATABASE_URL"])
        runtime_url = runtime_url.set(query={
            **runtime_url.query, "options": f"-csearch_path={schema}"
        })
        return create_engine(runtime_url)

    return engine, alembic, schema, runtime_engine


def _seed_project(engine) -> int:
    with engine.begin() as connection:
        return connection.execute(
            text("INSERT INTO projects(name) VALUES ('m53b4 fixture') RETURNING id")
        ).scalar_one()


def _seed_scope_upload(engine, project_id: int, generation: int = 1, target: str = "asset"):
    scope_id, upload_id, job_id = uuid4(), uuid4(), uuid4()
    with engine.begin() as connection:
        connection.execute(text("""
            INSERT INTO finding_scopes
                (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
            VALUES (:id,:project,:generation,:target,'declared','m5.3b.1',1)
        """), {"id": scope_id, "project": project_id, "generation": generation, "target": target})
        connection.execute(text("""
            INSERT INTO repository_uploads
                (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                 expanded_size_bytes,finding_scope_id,lineage_policy)
            VALUES (:id,:project,'fixture.zip',:path,:sha,1,1,:scope,'declared')
        """), {"id": upload_id, "project": project_id, "path": f"/{upload_id}.zip",
                "sha": "a" * 64, "scope": scope_id})
        connection.execute(text("""
            INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
            VALUES (:id,:project,:upload,'completed',1)
        """), {"id": job_id, "project": project_id, "upload": upload_id})
    return scope_id, upload_id, job_id


def _create_sequenced_scan(engine, scope_id, upload_id, job_id, sequence: int = 1):
    scan_id = uuid4()
    with engine.begin() as connection:
        connection.execute(text(
            "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
        ), {"scope": scope_id})
        connection.execute(text("""
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,:scope,:sequence)
        """), {"id": scan_id, "upload": upload_id, "job": job_id,
                "scope": scope_id, "sequence": sequence})
    return scan_id


def _create_legacy_scan_before_0016(engine, alembic):
    alembic("upgrade", "0014_finding_scopes")
    project_id = _seed_project(engine)
    scope_id, upload_id, job_id = _seed_scope_upload(engine, project_id)
    with engine.begin() as connection:
        connection.execute(text("UPDATE finding_scopes SET next_sequence=2 WHERE id=:id"), {"id": scope_id})
        scan_id = uuid4()
        connection.execute(text("""
            INSERT INTO scan_executions
                (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
            VALUES (:id,:upload,:job,'failed',1,:scope,1)
        """), {"id": scan_id, "upload": upload_id, "job": job_id, "scope": scope_id})
    alembic("upgrade", "0017_scan_scope_lineage")
    return project_id, scope_id, upload_id, job_id, scan_id


def test_runtime_role_cannot_truncate_but_can_allocate_and_insert_scan():
    engine, alembic, _schema, runtime_engine = _isolated_schema()
    role_engine = None
    try:
        alembic("upgrade", "head")
        project_id = _seed_project(engine)
        scope_id, upload_id, job_id = _seed_scope_upload(engine, project_id)
        role_engine = runtime_engine()
        with role_engine.connect() as connection:
            assert connection.scalar(text("SELECT NOT rolsuper FROM pg_roles WHERE rolname=current_user"))
            assert not connection.scalar(text(
                "SELECT has_table_privilege(current_user, 'scope_sequence_allocations', 'TRUNCATE')"
            ))
            connection.rollback()
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("TRUNCATE TABLE scope_sequence_allocations"))

        scan_id = uuid4()
        with role_engine.begin() as connection:
            connection.execute(text(
                "UPDATE finding_scopes SET next_sequence=next_sequence+1 WHERE id=:scope"
            ), {"scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_executions
                    (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                VALUES (:id,:upload,:job,'failed',1,:scope,1)
            """), {"id": scan_id, "upload": upload_id, "job": job_id, "scope": scope_id})
        with engine.connect() as connection:
            assert connection.scalar(text(
                "SELECT count(*) FROM scope_sequence_allocations WHERE scope_id=:scope AND sequence_number=1 AND consumed_at IS NOT NULL"
            ), {"scope": scope_id}) == 1
            assert connection.scalar(text(
                "SELECT count(*) FROM scan_executions WHERE id=:scan AND sequence_number=1"
            ), {"scan": scan_id}) == 1
    finally:
        if role_engine is not None:
            role_engine.dispose()
        engine.dispose()


def test_provenance_reassignment_and_upload_job_mismatch_rejected_by_postgres():
    engine, alembic, _schema, runtime_engine = _isolated_schema()
    role_engine = None
    try:
        alembic("upgrade", "head")
        project_id = _seed_project(engine)
        scope_id, upload_one, job_one = _seed_scope_upload(engine, project_id, target="same-asset")
        upload_two, job_two = uuid4(), uuid4()
        with engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                     expanded_size_bytes,finding_scope_id,lineage_policy)
                VALUES (:id,:project,'second.zip',:path,:sha,1,1,:scope,'declared')
            """), {"id": upload_two, "project": project_id, "path": f"/{upload_two}.zip",
                    "sha": "b" * 64, "scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": job_two, "project": project_id, "upload": upload_two})
        scan_id = _create_sequenced_scan(engine, scope_id, upload_one, job_one)
        role_engine = runtime_engine()
        with role_engine.connect() as connection:
            with pytest.raises(DBAPIError, match="scan upload and ingestion job provenance are immutable"):
                with connection.begin():
                    connection.execute(text(
                        "UPDATE scan_executions SET upload_id=:upload WHERE id=:scan"
                    ), {"upload": upload_two, "scan": scan_id})
            with pytest.raises(DBAPIError, match="scan upload and ingestion job provenance are immutable"):
                with connection.begin():
                    connection.execute(text(
                        "UPDATE scan_executions SET ingestion_job_id=:job WHERE id=:scan"
                    ), {"job": job_two, "scan": scan_id})
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("""
                        INSERT INTO scan_executions
                            (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                        VALUES (:id,:upload,:job,'failed',1,:scope,2)
                    """), {"id": uuid4(), "upload": upload_one, "job": job_two, "scope": scope_id})
        with engine.connect() as connection:
            row = connection.execute(text(
                "SELECT upload_id,ingestion_job_id,sequence_number FROM scan_executions WHERE id=:id"
            ), {"id": scan_id}).one()
            assert row.upload_id == upload_one and row.ingestion_job_id == job_one and row.sequence_number == 1
    finally:
        if role_engine is not None:
            role_engine.dispose()
        engine.dispose()


def test_pre0016_history_requires_exact_operator_attestation_and_is_recorded():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        _project, scope_id, _upload, _job, scan_id = _create_legacy_scan_before_0016(engine, alembic)
        failed = alembic("upgrade", "head", expected=1)
        assert "cannot prove whether these are pre-0016 history" in (failed.stdout + failed.stderr)
        baseline = {str(scope_id): {
            "through_sequence": 1,
            "approved_by": "synthetic-operator",
            "evidence_reference": "fixture:legacy-sequence-ledger",
        }}
        migration_path = Path("alembic/versions/0019_attestation_project_provenance.py")
        spec = importlib.util.spec_from_file_location("m5319_digest", migration_path)
        migration = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(migration)
        with engine.connect() as connection:
            expected_digest = migration.canonical_history_digest(connection, str(scope_id), 1)
        accepted = alembic("upgrade", "head", baselines=baseline, confirmations={str(scope_id): {
            "history_sha256": expected_digest,
            "confirmed_by": "synthetic-operator",
        }})
        assert accepted.returncode == 0
        with engine.connect() as connection:
            row = connection.execute(text("""
                SELECT legacy_through_sequence, baseline_source, attested_by, evidence_reference
                FROM scope_sequence_cutovers WHERE scope_id=:scope
            """), {"scope": scope_id}).one()
            assert row == (1, "operator_attested_legacy_prefix", "synthetic-operator", "fixture:legacy-sequence-ledger")
            digest_row = connection.execute(text("""
                SELECT history_sha256, digest_confirmed_by, digest_confirmed_at
                FROM scope_sequence_cutovers WHERE scope_id=:scope
            """), {"scope": scope_id}).one()
            assert digest_row.history_sha256 == expected_digest
            assert digest_row.digest_confirmed_by == "synthetic-operator"
            assert digest_row.digest_confirmed_at is not None
            assert connection.scalar(text(
                "SELECT count(*) FROM scan_executions WHERE id=:scan"
            ), {"scan": scan_id}) == 1
    finally:
        engine.dispose()


def test_0016_allocation_history_is_verified_without_legacy_attestation():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "0017_scan_scope_lineage")
        project_id = _seed_project(engine)
        scope_id, upload_id, job_id = _seed_scope_upload(engine, project_id)
        scan_id = _create_sequenced_scan(engine, scope_id, upload_id, job_id)
        alembic("upgrade", "head")
        with engine.connect() as connection:
            assert connection.scalar(text(
                "SELECT count(*) FROM scope_sequence_cutovers WHERE scope_id=:scope AND legacy_through_sequence=0 AND baseline_source='ledger_verified'"
            ), {"scope": scope_id}) == 1
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id=:id"), {"id": scan_id}) == 1
    finally:
        engine.dispose()


def test_missing_or_partial_ledger_and_bad_counter_fail_closed():
    # Fully missing post-0016 ledger is ambiguous with legacy history and must
    # fail without operator evidence.
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "0017_scan_scope_lineage")
        project_id = _seed_project(engine)
        scope_id, upload_id, job_id = _seed_scope_upload(engine, project_id)
        _create_sequenced_scan(engine, scope_id, upload_id, job_id)
        with engine.begin() as connection:
            connection.execute(text("TRUNCATE scope_sequence_allocations"))
        failed = alembic("upgrade", "head", expected=1)
        assert "cannot prove whether these are pre-0016 history" in (failed.stdout + failed.stderr)
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0017_scan_scope_lineage"
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE sequence_number IS NOT NULL")) == 1
    finally:
        engine.dispose()

    # A missing suffix/interior allocation cannot be classified as a legacy prefix.
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "0017_scan_scope_lineage")
        project_id = _seed_project(engine)
        scope_id, upload_one, job_one = _seed_scope_upload(engine, project_id)
        upload_two, job_two = uuid4(), uuid4()
        with engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                     expanded_size_bytes,finding_scope_id,lineage_policy)
                VALUES (:id,:project,'second.zip',:path,:sha,1,1,:scope,'declared')
            """), {"id": upload_two, "project": project_id, "path": f"/{upload_two}.zip",
                    "sha": "d" * 64, "scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": job_two, "project": project_id, "upload": upload_two})
        first = _create_sequenced_scan(engine, scope_id, upload_one, job_one, 1)
        second = _create_sequenced_scan(engine, scope_id, upload_two, job_two, 2)
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE scope_sequence_allocations DISABLE TRIGGER ALL"))
            connection.execute(text(
                "DELETE FROM scope_sequence_allocations WHERE scope_id=:scope AND sequence_number=2"
            ), {"scope": scope_id})
            connection.execute(text("ALTER TABLE scope_sequence_allocations ENABLE TRIGGER ALL"))
        failed = alembic("upgrade", "head", expected=1)
        assert "missing ledger entries outside a legacy prefix" in (failed.stdout + failed.stderr)
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0017_scan_scope_lineage"
            assert connection.scalar(text("SELECT count(*) FROM scan_executions WHERE id IN (:a,:b)"),
                                     {"a": first, "b": second}) == 2
    finally:
        engine.dispose()

    # Counter/sequence disagreement fails even if an operator baseline is supplied.
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        _project, scope_id, _upload, _job, _scan = _create_legacy_scan_before_0016(engine, alembic)
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE finding_scopes DISABLE TRIGGER ALL"))
            connection.execute(text("UPDATE finding_scopes SET next_sequence=3 WHERE id=:scope"), {"scope": scope_id})
            connection.execute(text("ALTER TABLE finding_scopes ENABLE TRIGGER ALL"))
        failed = alembic("upgrade", "head", expected=1, baselines={str(scope_id): {
            "through_sequence": 1, "approved_by": "synthetic-operator", "evidence_reference": "fixture:external-ledger"
        }})
        assert "non-contiguous scans or a counter mismatch" in (failed.stdout + failed.stderr)
    finally:
        engine.dispose()


def test_preflight_table_locks_block_competing_writer_until_transaction_finishes():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    blocker = None
    writer = None
    try:
        alembic("upgrade", "0017_scan_scope_lineage")
        project_id = _seed_project(engine)
        # A valid legacy NULL/NULL insert is used so it succeeds after lock release.
        upload_id, job_id = uuid4(), uuid4()
        with engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,expanded_size_bytes)
                VALUES (:id,:project,'legacy.zip',:path,:sha,1,1)
            """), {"id": upload_id, "project": project_id, "path": f"/{upload_id}.zip", "sha": "c" * 64})
            connection.execute(text("""
                INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": job_id, "project": project_id, "upload": upload_id})

        migration_path = Path("alembic/versions/0018_scan_provenance_ledger_hardening.py")
        spec = importlib.util.spec_from_file_location("m5318_migration", migration_path)
        migration = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(migration)
        blocker = engine.connect()
        blocker_tx = blocker.begin()
        migration._acquire_preflight_locks(blocker)

        started = threading.Event()
        completed = threading.Event()
        result: list[str] = []
        writer = engine.connect()
        writer_pid = writer.scalar(text("SELECT pg_backend_pid()"))
        writer.rollback()

        def insert_scan():
            try:
                started.set()
                with writer.begin():
                    writer.execute(text("""
                        INSERT INTO scan_executions
                            (id,upload_id,ingestion_job_id,status,attempt_count)
                        VALUES (:id,:upload,:job,'failed',1)
                    """), {"id": uuid4(), "upload": upload_id, "job": job_id})
                result.append("inserted")
            except Exception as exc:  # pragma: no cover - diagnostic assertion
                result.append(type(exc).__name__)
            finally:
                completed.set()

        thread = threading.Thread(target=insert_scan, daemon=True)
        thread.start()
        assert started.wait(3)
        deadline = time.monotonic() + 5
        blocked = False
        while time.monotonic() < deadline:
            with engine.connect() as observer:
                blocked = bool(observer.scalar(text(
                    "SELECT cardinality(pg_blocking_pids(:pid)) > 0"
                ), {"pid": writer_pid}))
            if blocked:
                break
            time.sleep(0.05)
        assert blocked, "competing writer was not blocked by preflight table locks"
        assert not completed.is_set()
        blocker_tx.commit()
        thread.join(timeout=5)
        assert completed.is_set() and result == ["inserted"]
    finally:
        if blocker is not None:
            blocker.close()
        if writer is not None:
            writer.close()
        engine.dispose()


def test_0018_downgrade_requires_no_scan_or_sequence_provenance_and_roundtrips_empty_schema():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "head")
        # With no scope, allocation, scan, or cutover history, downgrade and
        # re-upgrade are safe and preserve the prior migration chain.
        alembic("downgrade", "0017_scan_scope_lineage")
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0017_scan_scope_lineage"
            assert connection.scalar(text("""
                SELECT to_regclass('scope_sequence_cutovers') IS NULL
            """))
        alembic("upgrade", "head")
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0021_lifecycle_persistence"
    finally:
        engine.dispose()


def _insert_unscoped_upload_and_job(connection, project_id: int, marker: str):
    upload_id, job_id = uuid4(), uuid4()
    connection.execute(text(""" 
        INSERT INTO repository_uploads
            (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,expanded_size_bytes)
        VALUES (:id,:project,:name,:path,:sha,1,1)
    """), {"id": upload_id, "project": project_id, "name": f"{marker}.zip",
            "path": f"/{upload_id}.zip", "sha": hashlib.sha256(marker.encode()).hexdigest()})
    connection.execute(text("""
        INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
        VALUES (:id,:project,:upload,'completed',1)
    """), {"id": job_id, "project": project_id, "upload": upload_id})
    return upload_id, job_id


def _legacy_prefix_fixture(engine, alembic, prefix_sizes: tuple[int, ...]):
    alembic("upgrade", "0014_finding_scopes")
    project_id = _seed_project(engine)
    histories = []
    with engine.begin() as connection:
        for generation, prefix_size in enumerate(prefix_sizes, start=1):
            if generation > 1:
                previous_scope_id = histories[-1][0]
                connection.execute(text("""
                    UPDATE finding_scopes
                    SET retired_at=clock_timestamp(), retirement_reason='test generation rollover'
                    WHERE id=:scope
                """), {"scope": previous_scope_id})
            scope_id = uuid4()
            connection.execute(text("""
                INSERT INTO finding_scopes
                    (id,project_id,generation,target_identity,lineage_policy,lifecycle_policy_version,next_sequence)
                VALUES (:id,:project,:generation,:target,'declared','m5.3b.1',1)
            """), {"id": scope_id, "project": project_id, "generation": generation,
                    "target": f"legacy-target-{generation}"})
            assets = []
            for index in range(prefix_size):
                upload_id, job_id = uuid4(), uuid4()
                connection.execute(text("""
                    INSERT INTO repository_uploads
                        (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                         expanded_size_bytes,finding_scope_id,lineage_policy)
                    VALUES (:id,:project,:name,:path,:sha,1,1,:scope,'declared')
                """), {"id": upload_id, "project": project_id, "name": f"legacy-{generation}-{index}.zip",
                        "path": f"/{upload_id}.zip", "sha": (hex(generation)[-1] * 64), "scope": scope_id})
                connection.execute(text("""
                    INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
                    VALUES (:id,:project,:upload,'completed',1)
                """), {"id": job_id, "project": project_id, "upload": upload_id})
                assets.append((upload_id, job_id))
            scan_ids = []
            for sequence, (upload_id, job_id) in enumerate(assets, start=1):
                connection.execute(text("UPDATE finding_scopes SET next_sequence=:next WHERE id=:id"),
                                   {"next": sequence + 1, "id": scope_id})
                scan_id = uuid4()
                connection.execute(text("""
                    INSERT INTO scan_executions
                        (id,upload_id,ingestion_job_id,status,attempt_count,finding_scope_id,sequence_number)
                    VALUES (:id,:upload,:job,'failed',1,:scope,:sequence)
                """), {"id": scan_id, "upload": upload_id, "job": job_id,
                        "scope": scope_id, "sequence": sequence})
                scan_ids.append(scan_id)
            histories.append((scope_id, assets, scan_ids))
    alembic("upgrade", "0017_scan_scope_lineage")
    return project_id, histories


def _migration_0019():
    path = Path("alembic/versions/0019_attestation_project_provenance.py")
    spec = importlib.util.spec_from_file_location("m5319_migration", path)
    migration = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(migration)
    return migration


def _confirmation(engine, migration, scope_id, through: int, confirmed_by="synthetic-operator"):
    with engine.connect() as connection:
        digest = migration.canonical_history_digest(connection, str(scope_id), through)
    return {"history_sha256": digest, "confirmed_by": confirmed_by}


@pytest.mark.parametrize("prefixes", [(1, 1), (1, 2)])
def test_0019_rejects_evidence_reference_reuse_across_scopes_or_prefixes(prefixes):
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        _project, histories = _legacy_prefix_fixture(engine, alembic, prefixes)
        migration = _migration_0019()
        baselines = {}
        confirmations = {}
        for scope_id, _assets, _scans in histories:
            through = prefixes[len(baselines)]
            baselines[str(scope_id)] = {
                "through_sequence": through,
                "approved_by": "synthetic-operator",
                "evidence_reference": "fixture:reused-evidence-reference",
            }
            confirmations[str(scope_id)] = _confirmation(engine, migration, scope_id, through)
        failed = alembic("upgrade", "head", expected=1,
                         baselines=baselines, confirmations=confirmations)
        assert "one operator evidence reference is associated with multiple cutovers" in (failed.stdout + failed.stderr)
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0017_scan_scope_lineage"
            assert connection.scalar(text("SELECT to_regclass('scope_sequence_cutovers') IS NULL"))
    finally:
        engine.dispose()


def test_0019_rejects_digest_for_changed_scan_or_upload_identity():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        _project, histories = _legacy_prefix_fixture(engine, alembic, (1,))
        scope_id, assets, scan_ids = histories[0]
        migration = _migration_0019()
        stale_confirmation = _confirmation(engine, migration, scope_id, 1)
        second_upload, second_job = uuid4(), uuid4()
        with engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,original_filename,archive_path,archive_sha256,archive_size_bytes,
                     expanded_size_bytes,finding_scope_id,lineage_policy)
                VALUES (:id,:project,'replacement.zip',:path,:sha,1,1,:scope,'declared')
            """), {"id": second_upload, "project": _project, "path": f"/{second_upload}.zip",
                    "sha": "e" * 64, "scope": scope_id})
            connection.execute(text("""
                INSERT INTO scan_jobs(id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": second_job, "project": _project, "upload": second_upload})
            connection.execute(text("""
                UPDATE scan_executions SET upload_id=:upload, ingestion_job_id=:job WHERE id=:scan
            """), {"upload": second_upload, "job": second_job, "scan": scan_ids[0]})
        confirmation = {str(scope_id): stale_confirmation}
        baselines = {str(scope_id): {
            "through_sequence": 1,
            "approved_by": "synthetic-operator",
            "evidence_reference": "fixture:changed-history",
        }}
        failed = alembic("upgrade", "head", expected=1, baselines=baselines,
                         confirmations=confirmation)
        assert "does not match the exact stored prefix" in (failed.stdout + failed.stderr)
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0017_scan_scope_lineage"
            assert connection.scalar(text("SELECT upload_id FROM scan_executions WHERE id=:id"),
                                     {"id": scan_ids[0]}) == second_upload
    finally:
        engine.dispose()


def test_0019_project_composite_foreign_key_blocks_parent_identity_mutations():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "head")
        first_project, second_project = _seed_project(engine), _seed_project(engine)
        scan_id = uuid4()
        with engine.begin() as connection:
            upload_id, job_id = _insert_unscoped_upload_and_job(connection, first_project, "project-one")
            connection.execute(text("""
                INSERT INTO scan_executions(id,upload_id,ingestion_job_id,status,attempt_count)
                VALUES (:scan,:upload,:job,'failed',1)
            """), {"scan": scan_id, "upload": upload_id, "job": job_id})
            other_upload, _other_job = _insert_unscoped_upload_and_job(connection, second_project, "project-two")

        with engine.connect() as connection:
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("UPDATE scan_jobs SET project_id=:project WHERE upload_id=:upload"),
                                       {"project": second_project, "upload": upload_id})
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("UPDATE repository_uploads SET project_id=:project WHERE id=:upload"),
                                       {"project": second_project, "upload": upload_id})
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("UPDATE scan_jobs SET upload_id=:other WHERE upload_id=:upload"),
                                       {"other": other_upload, "upload": upload_id})
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT project_id FROM scan_jobs WHERE upload_id=:id"),
                                     {"id": upload_id}) == first_project
            assert connection.scalar(text("SELECT upload_id FROM scan_executions WHERE id=:id"),
                                     {"id": scan_id}) == upload_id
    finally:
        engine.dispose()


def test_0019_cutover_digest_mismatch_and_history_mutation_are_rejected():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        _project, histories = _legacy_prefix_fixture(engine, alembic, (1,))
        scope_id, _assets, scan_ids = histories[0]
        migration = _migration_0019()
        expected = _confirmation(engine, migration, scope_id, 1)
        wrong_confirmation = {str(scope_id): {**expected, "history_sha256": "0" * 64}}
        baseline = {str(scope_id): {
            "through_sequence": 1,
            "approved_by": "synthetic-operator",
            "evidence_reference": "fixture:digest-mismatch",
        }}
        failed = alembic("upgrade", "head", expected=1, baselines=baseline,
                         confirmations=wrong_confirmation)
        assert "does not match the exact stored prefix" in (failed.stdout + failed.stderr)
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0017_scan_scope_lineage"

        valid = alembic("upgrade", "head", baselines=baseline,
                        confirmations={str(scope_id): expected})
        assert valid.returncode == 0
        with engine.connect() as connection:
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("UPDATE scan_executions SET id=:new WHERE id=:old"),
                                       {"new": uuid4(), "old": scan_ids[0]})
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("UPDATE scope_sequence_cutovers SET history_sha256=:digest WHERE scope_id=:scope"),
                                       {"digest": "a" * 64, "scope": scope_id})
            with pytest.raises(DBAPIError):
                with connection.begin():
                    connection.execute(text("DELETE FROM scope_sequence_cutovers WHERE scope_id=:scope"),
                                       {"scope": scope_id})
            assert connection.scalar(text("SELECT count(*) FROM scope_sequence_cutovers WHERE scope_id=:scope"),
                                     {"scope": scope_id}) == 1
        downgrade = alembic("downgrade", "0018_provenance_hardening", expected=1)
        assert "Cannot downgrade 0020" in downgrade.stdout + downgrade.stderr
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0021_lifecycle_persistence"
            assert connection.scalar(text("SELECT count(*) FROM scope_sequence_cutovers WHERE scope_id=:scope"),
                                     {"scope": scope_id}) == 1
    finally:
        engine.dispose()


def test_0019_concurrent_evidence_reference_reuse_is_rejected_by_unique_index():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "head")
        project_one, project_two = _seed_project(engine), _seed_project(engine)
        scope_one, scope_two = uuid4(), uuid4()
        with engine.begin() as connection:
            for scope_id, project_id in ((scope_one, project_one), (scope_two, project_two)):
                connection.execute(text("""
                    INSERT INTO finding_scopes
                        (id,project_id,generation,target_identity,lineage_policy,
                         lifecycle_policy_version,next_sequence)
                    VALUES (:id,:project,1,'attested-target','declared','m5.3b.1',1)
                """), {"id": scope_id, "project": project_id})

        insert_attestation = text("""
            INSERT INTO scope_sequence_cutovers
                (scope_id,legacy_through_sequence,baseline_source,attested_by,
                 evidence_reference,history_sha256,digest_confirmed_by,digest_confirmed_at)
            VALUES (:scope,1,'operator_attested_legacy_prefix','synthetic-approver',
                    'fixture:concurrent-evidence',:digest,'synthetic-confirmer',clock_timestamp())
        """)
        first = engine.connect()
        first_tx = first.begin()
        first.execute(insert_attestation, {"scope": scope_one, "digest": "a" * 64})

        attempted = threading.Event()
        finished = threading.Event()
        failure: list[Exception] = []
        competing_pid: list[int] = []

        def competing_insert() -> None:
            try:
                with engine.begin() as connection:
                    competing_pid.append(connection.scalar(text("SELECT pg_backend_pid()")))
                    attempted.set()
                    connection.execute(
                        insert_attestation, {"scope": scope_two, "digest": "b" * 64}
                    )
            except Exception as exc:  # captured for assertion in the owning thread
                failure.append(exc)
            finally:
                finished.set()

        thread = threading.Thread(target=competing_insert)
        thread.start()
        assert attempted.wait(timeout=2)

        blocked = False
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with engine.connect() as observer:
                wait_type = observer.scalar(text("""
                    SELECT wait_event_type
                    FROM pg_stat_activity
                    WHERE pid=:pid
                """), {"pid": competing_pid[0]})
            if wait_type == "Lock":
                blocked = True
                break
            if finished.is_set():
                break
            time.sleep(0.025)
        try:
            assert blocked, "the conflicting insert did not wait on PostgreSQL uniqueness enforcement"
        finally:
            if first_tx.is_active:
                if blocked:
                    first_tx.commit()
                else:
                    first_tx.rollback()
            first.close()
            thread.join(timeout=5)
        assert not thread.is_alive(), "conflicting insert remained blocked after the winner committed"
        assert len(failure) == 1 and isinstance(failure[0], DBAPIError)
        assert "uq_scope_sequence_cutovers_evidence_reference" in str(failure[0])
        with engine.connect() as connection:
            assert connection.scalar(text("""
                SELECT count(*) FROM scope_sequence_cutovers
                WHERE evidence_reference='fixture:concurrent-evidence'
            """)) == 1
    finally:
        engine.dispose()


def test_0019_empty_chain_downgrade_upgrade_and_ledger_verified_digest():
    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "head")
        alembic("downgrade", "base")
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT to_regclass('scope_sequence_cutovers') IS NULL"))
        alembic("upgrade", "head")
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0021_lifecycle_persistence"
    finally:
        engine.dispose()

    engine, alembic, _schema, _runtime_engine = _isolated_schema()
    try:
        alembic("upgrade", "0017_scan_scope_lineage")
        project_id = _seed_project(engine)
        scope_id, _upload, _job = _seed_scope_upload(engine, project_id)
        alembic("upgrade", "head")
        with engine.connect() as connection:
            row = connection.execute(text("""
                SELECT baseline_source, legacy_through_sequence, history_sha256,
                       digest_confirmed_by, digest_confirmed_at
                FROM scope_sequence_cutovers WHERE scope_id=:scope
            """), {"scope": scope_id}).one()
            assert row.baseline_source == "ledger_verified"
            assert row.legacy_through_sequence == 0
            assert len(row.history_sha256) == 64
            assert row.digest_confirmed_by is None and row.digest_confirmed_at is None
    finally:
        engine.dispose()
