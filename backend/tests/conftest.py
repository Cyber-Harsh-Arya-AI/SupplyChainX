import os
import secrets
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

test_database_url = os.environ.get("TEST_DATABASE_URL", "")
if not test_database_url:
    raise RuntimeError(
        "TEST_DATABASE_URL is required. Run tests with the isolated Compose test profile."
    )

parsed_test_url = make_url(test_database_url)
if (
    parsed_test_url.drivername != "postgresql+psycopg"
    or parsed_test_url.database != "supplychainx_test"
    or parsed_test_url.host not in {"test-db", "localhost", "127.0.0.1"}
):
    raise RuntimeError("Tests may connect only to the isolated PostgreSQL supplychainx_test database")

os.environ["DATABASE_URL"] = test_database_url
os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(48)
os.environ["COOKIE_SECURE"] = "false"
os.environ.setdefault("REDIS_URL", "redis://test-redis:6379/0")
os.environ.setdefault("INGESTION_STORAGE_DIR", "/tmp/supplychainx-tests")
os.environ.setdefault("CORS_ORIGINS", "http://localhost:5173")
os.environ.setdefault("ENVIRONMENT", "test")

from app.core.database import Base, SessionLocal, engine, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.user import User  # noqa: E402
from app.models.project import Project  # noqa: E402
from app.models.ingestion import RepositoryUpload, ScanJob  # noqa: E402
from redis import Redis  # noqa: E402

TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _clear_users() -> None:
    with TestingSessionLocal() as db:
        # The migrated schema intentionally rejects TRUNCATE CASCADE through
        # protected scope-history tables. This fixture connects as the isolated
        # test database owner (never the application runtime role), so it may
        # temporarily disable only those statement triggers while resetting
        # test data. Direct SQL/runtime privilege behavior is covered in the
        # migration integration tests.
        protected_triggers = (
            ("scope_sequence_allocations", "trg_protect_scope_sequence_allocation_truncate"),
            ("scope_sequence_cutovers", "trg_protect_scope_cutover_truncate"),
            ("scope_sequence_cutover_state", "trg_scope_sequence_cutover_state_truncate"),
        )
        try:
            for table, trigger in protected_triggers:
                db.execute(text(f'ALTER TABLE "{table}" DISABLE TRIGGER "{trigger}"'))
            db.execute(text("TRUNCATE TABLE users RESTART IDENTITY CASCADE"))
        finally:
            for table, trigger in protected_triggers:
                db.execute(text(f'ALTER TABLE "{table}" ENABLE TRIGGER "{trigger}"'))
        db.commit()


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    Base.metadata.create_all(bind=engine)
    _clear_users()
    Redis.from_url(os.environ["REDIS_URL"]).flushdb()

    def override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        _clear_users()
        Redis.from_url(os.environ["REDIS_URL"]).flushdb()
