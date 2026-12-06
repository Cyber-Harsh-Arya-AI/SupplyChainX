import io
import asyncio
import zipfile
from datetime import UTC, datetime, timedelta
from uuid import UUID

import anyio
import pytest
from sqlalchemy import select, update
from redis import Redis
from rq import Queue, SimpleWorker
from rq.serializers import JSONSerializer
from starlette.datastructures import UploadFile

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.ingestion import RepositoryUpload, ScanJob
from app.models.project import Project
from app.models.user import User
from app.services.archive import upload_path, workspace_attempt_path


def _zip_bytes(entries=(('src/main.py', b'print("not executed")'),)):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return buffer.getvalue()


def _register_and_login(client, email):
    password = "secure-project-passphrase-73!"
    assert client.post("/api/v1/auth/register", json={"email": email, "password": password}).status_code == 201
    assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 200


def test_upload_is_queued_processed_and_visible_to_owner(client, tmp_path, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    _register_and_login(client, "ingestion-owner@example.com")
    project = client.post("/api/v1/projects", json={"name": "upload test"}).json()
    response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("../../unsafe-name.zip", _zip_bytes(), "application/zip")},
    )
    assert response.status_code == 202
    payload = response.json()
    assert payload["upload"]["original_filename"] == "unsafe-name.zip"
    assert payload["job"]["status"] == "queued"
    assert "archive_path" not in payload["upload"]

    connection = Redis.from_url(settings.redis_url.get_secret_value())
    queue = Queue("ingestion", connection=connection, serializer=JSONSerializer)
    original_queue_ids = list(queue.job_ids)
    from app.workers.maintenance import reconcile_queued_jobs

    assert reconcile_queued_jobs() == 0
    assert list(queue.job_ids) == original_queue_ids
    SimpleWorker([queue], connection=connection, serializer=JSONSerializer).work(burst=True)

    status_response = client.get(f"/api/v1/jobs/{payload['job']['id']}")
    assert status_response.status_code == 200
    assert status_response.json()["status"] == "completed"
    workspace = workspace_attempt_path(str(tmp_path), UUID(payload["job"]["id"]), 1)
    assert (workspace / "src/main.py").read_text() == 'print("not executed")'


def test_upload_rejects_traversal_archive_and_cross_owner_access(client):
    _register_and_login(client, "archive-owner@example.com")
    project = client.post("/api/v1/projects", json={"name": "safe project"}).json()
    response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("traversal.zip", _zip_bytes((('../escaped.txt', b'no'),)), "application/zip")},
    )
    assert response.status_code == 422
    assert client.get(f"/api/v1/projects/{project['id']}/jobs").json() == []

    job_response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("valid.zip", _zip_bytes(), "application/zip")},
    )
    job_id = job_response.json()["job"]["id"]
    client.post("/api/v1/auth/logout")
    _register_and_login(client, "different-owner@example.com")
    assert client.get(f"/api/v1/jobs/{job_id}").status_code == 404
    assert client.get(f"/api/v1/projects/{project['id']}/jobs").status_code == 404


def test_upload_rejects_per_user_expanded_storage_over_quota(client, tmp_path, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    monkeypatch.setattr(settings, "max_user_expanded_bytes", 5)
    _register_and_login(client, "expanded-quota@example.com")
    project = client.post("/api/v1/projects", json={"name": "quota project"}).json()

    response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("large-expanded.zip", _zip_bytes((("data.txt", b"more than five bytes"),)), "application/zip")},
    )

    assert response.status_code == 413
    assert "expanded repository storage quota" in response.json()["detail"].lower()
    assert client.get(f"/api/v1/projects/{project['id']}/jobs").json() == []


def test_upload_records_enqueue_failure_and_reconciles(client, monkeypatch, tmp_path):
    from app.services import queue as queue_service
    from app.workers.maintenance import reconcile_queued_jobs

    _register_and_login(client, "queue-error@example.com")
    project = client.post("/api/v1/projects", json={"name": "queue failure"}).json()

    def unavailable_queue():
        raise OSError("simulated Redis write rejection")

    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    original_get_queue = queue_service.get_ingestion_queue
    monkeypatch.setattr(queue_service, "get_ingestion_queue", unavailable_queue)
    response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("valid.zip", _zip_bytes(), "application/zip")},
    )

    assert response.status_code == 202
    jobs = client.get(f"/api/v1/projects/{project['id']}/jobs").json()
    assert len(jobs) == 1
    assert jobs[0]["status"] == "queued"
    assert jobs[0]["error_code"] == "queue_retry"
    job_id = UUID(jobs[0]["id"])

    monkeypatch.setattr(queue_service, "get_ingestion_queue", original_get_queue)
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.id == job_id)
            .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert reconcile_queued_jobs() == 1
    connection = Redis.from_url(settings.redis_url.get_secret_value())
    queue = Queue("ingestion", connection=connection, serializer=JSONSerializer)
    SimpleWorker([queue], connection=connection, serializer=JSONSerializer).work(burst=True)
    assert client.get(f"/api/v1/jobs/{job_id}").json()["status"] == "completed"

    upload_id = UUID(jobs[0]["upload_id"])
    assert upload_path(str(tmp_path), upload_id).exists()


def test_worker_rejects_checksum_tampering(client, monkeypatch, tmp_path):
    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    _register_and_login(client, "checksum@example.com")
    project = client.post("/api/v1/projects", json={"name": "checksum"}).json()
    accepted = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("source.zip", _zip_bytes(), "application/zip")},
    ).json()
    archive_file = upload_path(str(tmp_path), UUID(accepted["upload"]["id"]))
    archive_file.write_bytes(archive_file.read_bytes() + b"tampered")

    connection = Redis.from_url(settings.redis_url.get_secret_value())
    queue = Queue("ingestion", connection=connection, serializer=JSONSerializer)
    SimpleWorker([queue], connection=connection, serializer=JSONSerializer).work(burst=True)

    response = client.get(f"/api/v1/jobs/{accepted['job']['id']}")
    assert response.status_code == 200
    assert response.json()["status"] == "failed"
    assert response.json()["error_code"] == "archive_rejected"


@pytest.mark.parametrize(("attempt", "max_attempts", "expected_status"), [(1, 3, "queued"), (3, 3, "failed")])
def test_stale_worker_recovery_is_bounded_and_cleans_attempt(
    client, monkeypatch, tmp_path, attempt, max_attempts, expected_status
):
    from app.workers.maintenance import recover_stale_jobs

    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    monkeypatch.setattr(settings, "stale_job_timeout_seconds", 240)
    monkeypatch.setattr(settings, "max_ingestion_attempts", max_attempts)
    _register_and_login(client, f"stale-{attempt}-{max_attempts}@example.com")
    project_data = client.post("/api/v1/projects", json={"name": "stale"}).json()
    accepted = client.post(
        f"/api/v1/projects/{project_data['id']}/uploads",
        files={"archive": ("stale.zip", _zip_bytes(), "application/zip")},
    ).json()
    job_id = UUID(accepted["job"]["id"])
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.id == job_id)
            .values(status="running", attempt_count=attempt, started_at=datetime.now(UTC), updated_at=datetime.now(UTC))
        )
    assert recover_stale_jobs() == 0

    stale_at = datetime.now(UTC) - timedelta(seconds=600)
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.id == job_id)
            .values(status="running", attempt_count=attempt, started_at=stale_at, updated_at=stale_at)
        )
    partial = workspace_attempt_path(str(tmp_path), job_id, attempt)
    partial.mkdir(parents=True, mode=0o700)
    (partial / "partial.bin").write_bytes(b"partial")

    assert recover_stale_jobs() == 1
    with SessionLocal() as db:
        job = db.get(ScanJob, job_id)
        assert job.status == expected_status
        assert job.error_code == ("stale_worker_retry" if expected_status == "queued" else "stale_worker_timeout")
        if expected_status == "queued":
            assert job.next_attempt_at is not None
    assert not partial.exists()


def test_upload_cancellation_removes_partial_file(client, monkeypatch, tmp_path):
    from app.api.ingestion import upload_repository

    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    _register_and_login(client, "cancel-upload@example.com")
    project_data = client.post("/api/v1/projects", json={"name": "cancel"}).json()

    class CancelledUpload(UploadFile):
        async def read(self, size: int = -1) -> bytes:
            raise asyncio.CancelledError

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == "cancel-upload@example.com"))
        project = db.get(Project, project_data["id"])
        upload = CancelledUpload(file=io.BytesIO(b"data"), filename="cancel.zip")
        with pytest.raises(asyncio.CancelledError):
            anyio.run(upload_repository, project.id, upload, user, db)

    archives = tmp_path / "archives"
    assert archives.exists()
    assert list(archives.glob("*.part")) == []


def test_storage_retention_removes_terminal_files_but_preserves_active_jobs(
    client, monkeypatch, tmp_path
):
    from app.workers.maintenance import cleanup_storage

    settings = get_settings()
    monkeypatch.setattr(settings, "ingestion_storage_dir", str(tmp_path))
    monkeypatch.setattr(settings, "completed_archive_retention_days", 1)
    monkeypatch.setattr(settings, "completed_workspace_retention_days", 1)
    _register_and_login(client, "retention@example.com")
    project = client.post("/api/v1/projects", json={"name": "retention"}).json()

    completed_response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("completed.zip", _zip_bytes(), "application/zip")},
    ).json()
    connection = Redis.from_url(settings.redis_url.get_secret_value())
    queue = Queue("ingestion", connection=connection, serializer=JSONSerializer)
    SimpleWorker([queue], connection=connection, serializer=JSONSerializer).work(burst=True)

    active_response = client.post(
        f"/api/v1/projects/{project['id']}/uploads",
        files={"archive": ("active.zip", _zip_bytes(), "application/zip")},
    ).json()
    completed_upload_id = UUID(completed_response["upload"]["id"])
    completed_job_id = UUID(completed_response["job"]["id"])
    active_upload_id = UUID(active_response["upload"]["id"])
    old = datetime.now(UTC) - timedelta(days=2)
    with SessionLocal.begin() as db:
        db.execute(
            update(ScanJob)
            .where(ScanJob.id == completed_job_id)
            .values(finished_at=old, updated_at=old)
        )

    removed = cleanup_storage(now=datetime.now(UTC))

    assert removed == {"archives_removed": 1, "workspaces_removed": 1}
    assert not upload_path(str(tmp_path), completed_upload_id).exists()
    assert not workspace_attempt_path(str(tmp_path), completed_job_id, 1).exists()
    assert upload_path(str(tmp_path), active_upload_id).exists()
    with SessionLocal() as db:
        completed_upload = db.get(RepositoryUpload, completed_upload_id)
        completed_job = db.get(ScanJob, completed_job_id)
        active_job = db.get(ScanJob, UUID(active_response["job"]["id"]))
        assert completed_upload.archive_deleted_at is not None
        assert completed_job.workspace_deleted_at is not None
        assert completed_job.status == "completed"
        assert active_job.status == "queued"
        assert active_job.workspace_deleted_at is None
