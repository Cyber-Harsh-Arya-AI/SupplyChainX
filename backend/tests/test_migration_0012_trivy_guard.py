"""PostgreSQL-backed tests for the Trivy-stage migration downgrade guard.

Only transaction-scoped temporary tables are used; the shared isolated test
schema and its migration revision are never changed by these tests.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, text


_MIGRATION_FILE = Path(__file__).parents[1] / "alembic" / "versions" / "0012_trivy_stage.py"
_SPEC = importlib.util.spec_from_file_location("migration_0012_trivy_stage", _MIGRATION_FILE)
assert _SPEC is not None and _SPEC.loader is not None
_MIGRATION = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MIGRATION)


@pytest.fixture
def migration_connection():
    import os

    engine = create_engine(os.environ["TEST_DATABASE_URL"])
    with engine.connect() as connection:
        transaction = connection.begin()
        connection.execute(text("""
            CREATE TEMP TABLE scanner_stages (
                stage_name VARCHAR(24) NOT NULL,
                CONSTRAINT ck_scanner_stages_name CHECK (
                    stage_name IN ('sbom', 'vulnerability', 'gitleaks', 'trivy', 'semgrep')
                )
            )
        """))
        connection.execute(text("CREATE TEMP TABLE security_findings (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)"))
        try:
            yield connection
        finally:
            transaction.rollback()
    engine.dispose()


def _run_revision_function(connection, function) -> None:
    context = MigrationContext.configure(connection)
    with Operations.context(context):
        function()


def _stage_constraint(connection) -> str:
    return connection.scalar(text("""
        SELECT pg_get_constraintdef(oid)
        FROM pg_constraint
        WHERE conname = 'ck_scanner_stages_name'
          AND conrelid = 'pg_temp.scanner_stages'::regclass
    """))


def test_trivy_migration_downgrade_succeeds_without_trivy_rows(migration_connection) -> None:
    _run_revision_function(migration_connection, _MIGRATION.downgrade)

    assert "trivy" not in _stage_constraint(migration_connection)
    migration_connection.execute(text("INSERT INTO scanner_stages (stage_name) VALUES ('semgrep')"))


def test_trivy_migration_downgrade_refuses_without_deleting_rows(migration_connection) -> None:
    migration_connection.execute(text("INSERT INTO scanner_stages (stage_name) VALUES ('trivy')"))
    migration_connection.execute(text("INSERT INTO security_findings (id, marker) VALUES (1, 'preserve')"))

    with pytest.raises(RuntimeError, match="Trivy scanner-stage records exist"):
        _run_revision_function(migration_connection, _MIGRATION.downgrade)

    assert migration_connection.scalar(text("SELECT count(*) FROM scanner_stages WHERE stage_name='trivy'")) == 1
    assert migration_connection.scalar(text("SELECT marker FROM security_findings WHERE id=1")) == "preserve"
    assert "trivy" in _stage_constraint(migration_connection)


def test_trivy_migration_upgrade_after_safe_downgrade(migration_connection) -> None:
    _run_revision_function(migration_connection, _MIGRATION.downgrade)
    _run_revision_function(migration_connection, _MIGRATION.upgrade)

    assert "trivy" in _stage_constraint(migration_connection)
    migration_connection.execute(text("INSERT INTO scanner_stages (stage_name) VALUES ('trivy')"))
