import io
import zipfile

from redis import Redis
from rq import Queue, SimpleWorker
from rq.serializers import JSONSerializer

from app.core.config import get_settings
from app.services.archive import workspace_path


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
    SimpleWorker([queue], connection=connection, serializer=JSONSerializer).work(burst=True)

    status_response = client.get(f"/api/v1/jobs/{payload['job']['id']}")
    assert status_response.status_code == 200
    assert status_response.json()["status"] == "completed"
    workspace = workspace_path(str(tmp_path), __import__("uuid").UUID(payload["job"]["id"]))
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
