from __future__ import annotations

import io
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError

from app.core.database import SessionLocal
from app.models.finding_scope import FindingScope
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.scanning import ScanExecution
from app.models.user import User
from app.services.finding_scopes import (
    allocate_scan_sequence,
    enroll_scope,
    lock_project_scope_for_upload,
    rollover_scope,
)


def _login(client, email: str) -> None:
    password = "scope-test-secure-passphrase-92!"
    assert client.post("/api/v1/auth/register", json={"email": email, "password": password}).status_code == 201
    assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 200


def _zip_bytes() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("manifest.txt", "synthetic fixture")
    return output.getvalue()


def _upload(client, project_id: int, filename: str = "fixture.zip"):
    return client.post(
        f"/api/v1/projects/{project_id}/uploads",
        files={"archive": (filename, _zip_bytes(), "application/zip")},
    )


def test_scope_enrollment_is_explicit_idempotent_and_owner_scoped(client):
    _login(client, "scope-enroll@example.com")
    project = client.post("/api/v1/projects", json={"name": "unenrolled"}).json()
    response = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "inventory-service:production"},
    )
    assert response.status_code == 200
    first = response.json()
    assert first["generation"] == 1
    assert first["lineage_policy"] == "declared"
    assert first["next_sequence"] == 1
    same = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "inventory-service:production"},
    )
    assert same.status_code == 200
    assert same.json()["id"] == first["id"]
    assert client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "different-target"},
    ).status_code == 409
    assert client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "  "},
    ).status_code == 422

    client.post("/api/v1/auth/logout")
    _login(client, "scope-other@example.com")
    assert client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "inventory-service:production"},
    ).status_code == 404


def test_scope_rollover_preserves_old_upload_generation_and_url_edit_is_not_rollover(
    client, monkeypatch, tmp_path
):
    from app.api import ingestion

    _login(client, "scope-rollover@example.com")
    monkeypatch.setattr(ingestion, "enqueue_queued_job", lambda *_args, **_kwargs: True)
    project = client.post("/api/v1/projects", json={"name": "rollover"}).json()
    assert client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "asset-a"},
    ).status_code == 200
    old_upload = _upload(client, project["id"], "old.zip").json()["upload"]
    assert old_upload["finding_scope_id"]
    assert old_upload["lineage_policy"] == "declared"

    rollover = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope/rollover",
        json={"target_identity": "asset-b", "retirement_reason": "Target asset changed"},
    )
    assert rollover.status_code == 200
    new_scope = rollover.json()
    assert new_scope["generation"] == 2
    assert new_scope["id"] != old_upload["finding_scope_id"]
    assert client.post(
        f"/api/v1/projects/{project['id']}/finding-scope/rollover",
        json={"target_identity": "asset-b", "retirement_reason": "No change"},
    ).status_code == 409

    changed = client.patch(
        f"/api/v1/projects/{project['id']}",
        json={"repository_url": "https://github.com/example/updated"},
    )
    assert changed.status_code == 200
    second_upload = _upload(client, project["id"], "new.zip").json()["upload"]
    assert second_upload["finding_scope_id"] == new_scope["id"]
    assert second_upload["lineage_policy"] == "declared"
    with SessionLocal() as db:
        old = db.get(RepositoryUpload, old_upload["id"])
        assert old.finding_scope_id == UUID(old_upload["finding_scope_id"])
        retired = db.get(FindingScope, old.finding_scope_id)
        assert retired.retired_at is not None
        assert retired.retirement_reason == "Target asset changed"


def test_retired_scope_upload_remains_scannable_in_its_original_generation(
    client, monkeypatch
):
    from app.api import ingestion, scanning

    _login(client, "scope-retired-scan@example.com")
    monkeypatch.setattr(ingestion, "enqueue_queued_job", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(scanning, "enqueue_scan_execution", lambda *_args, **_kwargs: True)
    project = client.post("/api/v1/projects", json={"name": "retired scan"}).json()
    first_scope = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope", json={"target_identity": "generation-one"}
    ).json()
    old_upload_response = _upload(client, project["id"], "generation-one.zip").json()
    old_upload_id = UUID(old_upload_response["upload"]["id"])
    second_scope = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope/rollover",
        json={"target_identity": "generation-two", "retirement_reason": "Explicit target change"},
    ).json()
    with SessionLocal.begin() as db:
        job = db.get(ScanJob, UUID(old_upload_response["job"]["id"]))
        job.status = "completed"
        job.workspace_path = "/tmp/retired-scope-workspace"
        job.workspace_deleted_at = None
    scan = client.post(f"/api/v1/uploads/{old_upload_id}/scans")
    assert scan.status_code == 202
    assert scan.json()["finding_scope_id"] == first_scope["id"]
    assert scan.json()["sequence_number"] == 1
    with SessionLocal() as db:
        old = db.get(FindingScope, UUID(first_scope["id"]))
        active = db.get(FindingScope, UUID(second_scope["id"]))
        assert old.retired_at is not None
        assert active.retired_at is None
        assert db.get(ScanExecution, UUID(scan.json()["id"])).finding_scope_id == old.id


def test_upload_and_rollover_serialize_in_both_postgresql_interleavings(client):
    """Use independent connections and observed PostgreSQL lock waits in both orders."""
    _login(client, "scope-upload-rollover-race@example.com")
    project = client.post("/api/v1/projects", json={"name": "upload rollover race"}).json()
    initial_scope = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope", json={"target_identity": "race-v1"}
    ).json()
    with SessionLocal() as db:
        owner_id = db.scalar(select(Project.owner_id).where(Project.id == project["id"]))

    def assert_waiting(pid: int) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with SessionLocal() as db:
                is_blocked = db.scalar(
                    text("SELECT cardinality(pg_blocking_pids(:pid)) > 0"), {"pid": pid}
                )
            if is_blocked:
                return
            time.sleep(0.02)
        raise AssertionError("Expected transaction did not wait on the project row lock")

    def add_upload(db, scope, label: str) -> UUID:
        upload_id = uuid4()
        db.add(RepositoryUpload(
            id=upload_id,
            project_id=project["id"],
            uploaded_by=owner_id,
            original_filename=f"{label}.zip",
            archive_path=f"/tmp/{uuid4()}.zip",
            archive_sha256="e" * 64,
            archive_size_bytes=1,
            expanded_size_bytes=1,
            finding_scope_id=scope.id if scope else None,
            lineage_policy=scope.lineage_policy if scope else None,
        ))
        db.flush()
        return upload_id

    # A: upload owns project lock and scope snapshot; rollover is observed
    # blocked until upload commits, then retires the old scope.
    upload_holds_lock = threading.Event()
    allow_upload_commit = threading.Event()
    rollover_attempting = threading.Event()
    rollover_pid_holder: list[int] = []

    def upload_first():
        with SessionLocal() as db:
            scope = lock_project_scope_for_upload(db, project["id"], owner_id)
            upload_id = add_upload(db, scope, "upload-first")
            upload_holds_lock.set()
            assert allow_upload_commit.wait(10)
            db.commit()
            return upload_id, scope.id

    def rollover_after_upload():
        with SessionLocal() as db:
            pid = db.scalar(text("SELECT pg_backend_pid()"))
            rollover_pid_holder.append(pid)
            rollover_attempting.set()
            scope = rollover_scope(db, project["id"], "race-v2a", "Race ordering A")
            db.commit()
            return pid, scope.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        upload_future = pool.submit(upload_first)
        assert upload_holds_lock.wait(10)
        rollover_future = pool.submit(rollover_after_upload)
        assert rollover_attempting.wait(10)
        assert_waiting(rollover_pid_holder[0])
        allow_upload_commit.set()
        upload_id_a, old_scope_id = upload_future.result(timeout=15)
        _pid_a, new_scope_a = rollover_future.result(timeout=15)

    # B: rollover owns the project lock; upload is observed blocked and then
    # reads the new scope after rollover commits.
    rollover_holds_lock = threading.Event()
    allow_rollover_commit = threading.Event()
    upload_attempting = threading.Event()
    upload_pid_holder: list[int] = []

    def rollover_first():
        with SessionLocal() as db:
            scope = rollover_scope(db, project["id"], "race-v3", "Race ordering B")
            rollover_holds_lock.set()
            assert allow_rollover_commit.wait(10)
            db.commit()
            return scope.id

    def upload_after_rollover():
        with SessionLocal() as db:
            pid = db.scalar(text("SELECT pg_backend_pid()"))
            upload_pid_holder.append(pid)
            upload_attempting.set()
            scope = lock_project_scope_for_upload(db, project["id"], owner_id)
            upload_id = add_upload(db, scope, "rollover-first")
            db.commit()
            return pid, upload_id, scope.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        rollover_future = pool.submit(rollover_first)
        assert rollover_holds_lock.wait(10)
        upload_future = pool.submit(upload_after_rollover)
        assert upload_attempting.wait(10)
        assert_waiting(upload_pid_holder[0])
        allow_rollover_commit.set()
        new_scope_b = rollover_future.result(timeout=15)
        _pid_b, upload_id_b, upload_scope_b = upload_future.result(timeout=15)

    with SessionLocal() as db:
        upload_a = db.get(RepositoryUpload, upload_id_a)
        upload_b = db.get(RepositoryUpload, upload_id_b)
        assert upload_a.finding_scope_id == UUID(initial_scope["id"])
        assert upload_a.finding_scope_id == old_scope_id
        assert upload_b.finding_scope_id == new_scope_b == upload_scope_b
        assert upload_b.finding_scope_id != new_scope_a
        active = list(db.scalars(select(FindingScope).where(
            FindingScope.project_id == project["id"], FindingScope.retired_at.is_(None)
        )).all())
        assert len(active) == 1
        assert active[0].id == new_scope_b
        assert db.get(FindingScope, old_scope_id).retired_at is not None


def test_legacy_upload_is_unenrolled_and_new_upload_inherits_active_scope(client, monkeypatch):
    from app.api import ingestion

    _login(client, "scope-legacy@example.com")
    monkeypatch.setattr(ingestion, "enqueue_queued_job", lambda *_args, **_kwargs: True)
    project = client.post("/api/v1/projects", json={"name": "legacy"}).json()
    legacy_response = _upload(client, project["id"], "legacy.zip").json()
    legacy = legacy_response["upload"]
    assert legacy["finding_scope_id"] is None
    assert legacy["lineage_policy"] is None
    with SessionLocal.begin() as db:
        legacy_scan = ScanExecution(
            upload_id=UUID(legacy["id"]),
            ingestion_job_id=UUID(legacy_response["job"]["id"]),
            status="failed",
        )
        db.add(legacy_scan)
        db.flush()
        assert legacy_scan.finding_scope_id is None
        assert legacy_scan.sequence_number is None
    client.post(
        f"/api/v1/projects/{project['id']}/finding-scope",
        json={"target_identity": "declared-asset"},
    )
    enrolled = _upload(client, project["id"], "enrolled.zip").json()["upload"]
    assert enrolled["finding_scope_id"] is not None
    assert enrolled["lineage_policy"] == "declared"


def test_concurrent_enrollment_creates_one_active_scope(client):
    _login(client, "scope-concurrent-enroll@example.com")
    project = client.post("/api/v1/projects", json={"name": "concurrent enrollment"}).json()
    barrier = threading.Barrier(4)

    def enroll():
        barrier.wait(timeout=10)
        with SessionLocal() as db:
            scope, created = enroll_scope(db, project["id"], "same-target")
            scope_id = scope.id
            db.commit()
            return scope_id, created

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _index: enroll(), range(4)))
    assert len({scope_id for scope_id, _created in results}) == 1
    assert sum(created for _scope_id, created in results) == 1
    with SessionLocal() as db:
        assert db.scalar(
            select(FindingScope.id).where(
                FindingScope.project_id == project["id"], FindingScope.retired_at.is_(None)
            )
        ) is not None


def test_scope_upload_composite_foreign_key_blocks_cross_project_association(client):
    _login(client, "scope-project-fk@example.com")
    first = client.post("/api/v1/projects", json={"name": "scope owner"}).json()
    second = client.post("/api/v1/projects", json={"name": "other project"}).json()
    scope = client.post(
        f"/api/v1/projects/{first['id']}/finding-scope", json={"target_identity": "first-asset"}
    ).json()
    with SessionLocal() as db:
        user_id = db.scalar(select(Project.owner_id).where(Project.id == first["id"]))
        invalid = RepositoryUpload(
            project_id=second["id"],
            uploaded_by=user_id,
            original_filename="invalid.zip",
            archive_path=f"/tmp/{uuid4()}.zip",
            archive_sha256="b" * 64,
            archive_size_bytes=1,
            expanded_size_bytes=1,
            finding_scope_id=UUID(scope["id"]),
            lineage_policy="declared",
        )
        db.add(invalid)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def _make_scoped_uploads(project_id: int, owner_id, scope_id, count: int) -> list[tuple[object, object]]:
    pairs = []
    with SessionLocal.begin() as db:
        for index in range(count):
            upload_id, job_id = uuid4(), uuid4()
            db.add(RepositoryUpload(
                id=upload_id,
                project_id=project_id,
                uploaded_by=owner_id,
                original_filename=f"fixture-{index}.zip",
                archive_path=f"/tmp/{uuid4()}.zip",
                archive_sha256="a" * 64,
                archive_size_bytes=1,
                expanded_size_bytes=1,
                finding_scope_id=scope_id,
                lineage_policy="declared",
            ))
            db.add(ScanJob(
                id=job_id,
                project_id=project_id,
                upload_id=upload_id,
                status="completed",
                attempt_count=1,
                workspace_path=f"/tmp/workspace-{uuid4()}",
            ))
            pairs.append((upload_id, job_id))
    return pairs


def test_concurrent_scan_sequence_allocation_is_unique_monotonic(client):
    _login(client, "scope-concurrent-scans@example.com")
    project = client.post("/api/v1/projects", json={"name": "concurrent scans"}).json()
    scope_response = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope", json={"target_identity": "asset"}
    )
    scope_id = UUID(scope_response.json()["id"])
    with SessionLocal() as db:
        owner_id = db.scalar(select(Project.owner_id).where(Project.id == project["id"]))
    uploads = _make_scoped_uploads(project["id"], owner_id, scope_id, 4)
    barrier = threading.Barrier(len(uploads))

    def schedule(pair):
        upload_id, job_id = pair
        barrier.wait(timeout=10)
        with SessionLocal() as db:
            upload = db.get(RepositoryUpload, upload_id)
            scope, sequence = allocate_scan_sequence(db, upload)
            scan = ScanExecution(
                upload_id=upload_id,
                ingestion_job_id=job_id,
                finding_scope_id=scope.id,
                sequence_number=sequence,
                status="queued",
            )
            db.add(scan)
            db.commit()
            return scan.id, sequence

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(schedule, uploads))
    assert sorted(sequence for _scan_id, sequence in results) == [1, 2, 3, 4]
    with SessionLocal() as db:
        scope = db.get(FindingScope, scope_id)
        assert scope.next_sequence == 5


def test_sequence_increment_rolls_back_with_failed_scan_creation(client):
    _login(client, "scope-rollback@example.com")
    project = client.post("/api/v1/projects", json={"name": "rollback"}).json()
    scope_payload = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope", json={"target_identity": "asset"}
    ).json()
    scope_id = UUID(scope_payload["id"])
    with SessionLocal() as db:
        owner_id = db.scalar(select(Project.owner_id).where(Project.id == project["id"]))
    upload_id, job_id = _make_scoped_uploads(project["id"], owner_id, scope_id, 1)[0]
    with SessionLocal() as db:
        upload = db.get(RepositoryUpload, upload_id)
        scope, sequence = allocate_scan_sequence(db, upload)
        db.add(ScanExecution(
            upload_id=upload_id,
            ingestion_job_id=uuid4(),  # Deliberately invalid FK forces transaction rollback.
            finding_scope_id=scope.id,
            sequence_number=sequence,
            status="queued",
        ))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    with SessionLocal() as db:
        assert db.get(FindingScope, scope_id).next_sequence == 1
        assert db.scalar(select(ScanExecution.id).where(ScanExecution.upload_id == upload_id)) is None


def test_scan_creation_retry_reconciler_and_stale_recovery_preserve_sequence(
    client, monkeypatch, tmp_path
):
    from app.api import ingestion, scanning
    from app.workers import maintenance

    _login(client, "scope-recovery@example.com")
    monkeypatch.setattr(ingestion, "enqueue_queued_job", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(scanning, "enqueue_scan_execution", lambda *_args, **_kwargs: True)
    project = client.post("/api/v1/projects", json={"name": "recovery"}).json()
    scope = client.post(
        f"/api/v1/projects/{project['id']}/finding-scope", json={"target_identity": "asset"}
    ).json()
    upload = _upload(client, project["id"]).json()["upload"]
    upload_id = UUID(upload["id"])
    with SessionLocal.begin() as db:
        job = db.scalar(select(ScanJob).where(ScanJob.upload_id == upload_id))
        job.status = "completed"
        job.workspace_path = str(tmp_path / "workspace")
        job.workspace_deleted_at = None
    created = client.post(f"/api/v1/uploads/{upload_id}/scans")
    assert created.status_code == 202
    scan_id = UUID(created.json()["id"])
    initial_sequence = created.json()["sequence_number"]
    assert initial_sequence == 1
    with SessionLocal.begin() as db:
        execution = db.get(ScanExecution, scan_id)
        execution.status = "running"
        execution.attempt_count = 1
        execution.active_attempt_id = uuid4()
        stale = datetime.now(UTC) - timedelta(minutes=20)
        execution.updated_at = stale
        execution.started_at = stale
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "stale_scan_timeout_seconds", 1)
    monkeypatch.setattr(settings, "max_scan_attempts", 3)
    assert maintenance.recover_stale_scan_executions() == 1
    with SessionLocal() as db:
        recovered = db.get(ScanExecution, scan_id)
        assert recovered.status == "queued"
        assert recovered.finding_scope_id == UUID(scope["id"])
        assert recovered.sequence_number == initial_sequence
    monkeypatch.setattr(maintenance, "get_ingestion_queue", lambda: object())
    monkeypatch.setattr(maintenance, "enqueue_scan_execution", lambda _db, _scan_id, queue=None: True)
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanExecution)
            .where(ScanExecution.id == scan_id)
            .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert maintenance.reconcile_queued_scans() >= 1
    with SessionLocal() as db:
        assert db.get(ScanExecution, scan_id).sequence_number == initial_sequence

    with SessionLocal.begin() as db:
        execution = db.get(ScanExecution, scan_id)
        execution.status = "failed"
        execution.finished_at = datetime.now(UTC)
    second = client.post(f"/api/v1/uploads/{upload_id}/scans")
    assert second.status_code == 202
    assert second.json()["sequence_number"] == 2
    with SessionLocal.begin() as db:
        failed = db.get(ScanExecution, scan_id)
        assert failed.sequence_number == initial_sequence
        assert failed.finding_scope_id == UUID(scope["id"])
