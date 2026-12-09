"""Exercise 0013 backfill and reversible DDL in a private PostgreSQL schema."""

from __future__ import annotations

import os
import subprocess
import sys
from uuid import uuid4

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from app.core.database import engine as test_engine


def test_identity_migration_backfill_downgrade_and_upgrade_again():
    schema = f"m51b_{uuid4().hex[:16]}"
    with test_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))

    base_url = make_url(os.environ["TEST_DATABASE_URL"])
    schema_url = base_url.set(query={**base_url.query, "options": f"-csearch_path={schema}"})
    migration_env = os.environ.copy()
    migration_env["DATABASE_URL"] = schema_url.render_as_string(hide_password=False)

    def alembic(*args: str, expected: int = 0) -> str:
        completed = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=".",
            env=migration_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == expected, (
            f"Alembic {' '.join(args)} failed with exit {completed.returncode}, expected {expected}: "
            f"{completed.stderr[-1500:]}"
        )
        return completed.stdout + completed.stderr

    alembic("upgrade", "0012_trivy_stage")
    scoped_engine = create_engine(schema_url)
    try:
        project_id = 918273
        owner_id = uuid4()
        upload_id = uuid4()
        job_id = uuid4()
        scan_ids = [uuid4(), uuid4()]
        vuln_ids = [uuid4(), uuid4()]
        security_ids = [uuid4(), uuid4()]
        semgrep_ids = [uuid4(), uuid4()]
        stage_ids = [uuid4(), uuid4()]
        with scoped_engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO users (id,email,password_hash) VALUES (:id,:email,:password)"
            ), {"id": owner_id, "email": f"{schema}@example.invalid", "password": "synthetic-hash"})
            connection.execute(text(
                "INSERT INTO projects (id,owner_id,name) VALUES (:id,:owner,:name)"
            ), {"id": project_id, "owner": owner_id, "name": "synthetic migration fixture"})
            connection.execute(text("""
                INSERT INTO repository_uploads
                    (id,project_id,uploaded_by,original_filename,archive_path,archive_sha256,archive_size_bytes)
                VALUES (:id,:project,:owner,'fixture.zip',:path,:sha,1)
            """), {"id": upload_id, "project": project_id, "owner": owner_id,
                    "path": f"/{schema}/fixture.zip", "sha": "a" * 64})
            connection.execute(text("""
                INSERT INTO scan_jobs (id,project_id,upload_id,status,attempt_count)
                VALUES (:id,:project,:upload,'completed',1)
            """), {"id": job_id, "project": project_id, "upload": upload_id})
            for scan_id in scan_ids:
                connection.execute(text("""
                    INSERT INTO scan_executions
                        (id,upload_id,ingestion_job_id,status,attempt_count)
                    VALUES (:id,:upload,:job,'completed',1)
                """), {"id": scan_id, "upload": upload_id, "job": job_id})
            for index, scan_id in enumerate(scan_ids):
                connection.execute(text("""
                    INSERT INTO scanner_stages
                        (id,scan_execution_id,attempt_id,stage_name,scanner_name,status)
                    VALUES (:id,:scan,:attempt,'vulnerability','osv-scanner','completed')
                """), {"id": stage_ids[index], "scan": scan_id, "attempt": uuid4()})
                connection.execute(text("""
                    INSERT INTO vulnerability_findings
                        (id,scan_execution_id,stage_id,scanner_version,fingerprint,vulnerability_id,
                         aliases,package_name,affected_ranges,fixed_versions,"references",raw_evidence)
                    VALUES (:id,:scan,:stage,'2.7.1',:fp,'OSV-SYNTHETIC','[]','demo','[]','[]','[]','{}')
                """), {"id": vuln_ids[index], "scan": scan_id, "stage": stage_ids[index], "fp": "b" * 64})
                connection.execute(text("""
                    INSERT INTO security_findings
                        (id,scan_execution_id,source_scanner,category,rule_id,title,file_path,
                         fingerprint,sanitized_evidence)
                    VALUES (:id,:scan,'gitleaks','secret','synthetic.rule','Fixture finding',
                            'src/config.py',:fp,'{}')
                """), {"id": security_ids[index], "scan": scan_id, "fp": "c" * 64})
                connection.execute(text("""
                    INSERT INTO security_findings
                        (id,scan_execution_id,source_scanner,category,rule_id,title,file_path,
                         start_line,start_column,fingerprint,sanitized_evidence)
                    VALUES (:id,:scan,'semgrep','sast','python.eval','Fixture finding',
                            'src/app.py',8,2,:fp,'{}')
                """), {"id": semgrep_ids[index], "scan": scan_id, "fp": "d" * 64})

        upgrade_output = alembic("upgrade", "head")
        assert "cases_created=3, observations_linked=6" in upgrade_output
        assert "ambiguous_identities=0, invalid_identities=0" in upgrade_output
        with scoped_engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM canonical_finding_cases")) == 3
            assert connection.scalar(text("SELECT count(*) FROM finding_observations")) == 6
            assert connection.scalar(text(
                "SELECT count(*) FROM finding_case_keys WHERE source='semgrep'"
            )) == 0
            assert connection.scalar(text(
                "SELECT count(*) FROM finding_observations WHERE match_outcome='exact_match'"
            )) == 3

        downgrade_output = alembic("downgrade", "0012_trivy_stage", expected=1)
        assert "Cannot downgrade 0020" in downgrade_output
        with scoped_engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM vulnerability_findings")) == 2
            assert connection.scalar(text("SELECT count(*) FROM security_findings")) == 4
            table_names = set(inspect(connection).get_table_names())
            assert "canonical_finding_cases" in table_names
            assert "finding_observations" in table_names
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0021_lifecycle_persistence"

        second_upgrade = alembic("upgrade", "head")
        assert "cases_created=3, observations_linked=6" not in second_upgrade
        with scoped_engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM vulnerability_findings")) == 2
            assert connection.scalar(text("SELECT count(*) FROM security_findings")) == 4
            assert connection.scalar(text("SELECT count(*) FROM finding_observations")) == 6
    finally:
        scoped_engine.dispose()
