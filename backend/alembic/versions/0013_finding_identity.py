"""Add project-scoped canonical finding identities and observation links.

Revision ID: 0013_finding_identity
Revises: 0012_trivy_stage
"""

from alembic import op
import sqlalchemy as sa


revision = "0013_finding_identity"
down_revision = "0012_trivy_stage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Composite unique constraints let observations prove that their project,
    # upload, scan and finding all belong to the same ownership chain.
    op.create_unique_constraint(
        "uq_repository_uploads_id_project", "repository_uploads", ["id", "project_id"]
    )
    op.create_unique_constraint(
        "uq_security_findings_scan_id", "security_findings", ["scan_execution_id", "id"]
    )
    op.create_unique_constraint(
        "uq_vulnerability_findings_scan_id", "vulnerability_findings", ["scan_execution_id", "id"]
    )

    op.create_table(
        "canonical_finding_cases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("identity_policy_version", sa.String(length=32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_finding_cases_source",
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "project_id", name="uq_finding_cases_id_project"),
    )
    op.create_index(
        "ix_finding_cases_project_source_last_seen",
        "canonical_finding_cases",
        ["project_id", "source", "last_seen_at"],
    )

    op.create_table(
        "finding_case_keys",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("key_type", sa.String(length=40), nullable=False),
        sa.Column("key_version", sa.String(length=32), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_finding_case_keys_source",
        ),
        sa.CheckConstraint("length(key_hash) = 64", name="ck_finding_case_keys_hash_length"),
        sa.ForeignKeyConstraint(
            ["case_id", "project_id"],
            ["canonical_finding_cases.id", "canonical_finding_cases.project_id"],
            ondelete="CASCADE",
            name="fk_finding_case_keys_case_project",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "project_id", "source", "key_type", "key_version", "key_hash",
            name="uq_finding_case_keys_identity",
        ),
    )
    op.create_index("ix_finding_case_keys_case", "finding_case_keys", ["case_id"])
    op.create_index(
        "ix_finding_case_keys_lookup",
        "finding_case_keys",
        ["project_id", "source", "key_type", "key_hash"],
    )

    op.create_table(
        "finding_observations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("upload_id", sa.Uuid(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("security_finding_id", sa.Uuid(), nullable=True),
        sa.Column("vulnerability_finding_id", sa.Uuid(), nullable=True),
        sa.Column("match_outcome", sa.String(length=24), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(security_finding_id IS NOT NULL) <> (vulnerability_finding_id IS NOT NULL)",
            name="ck_finding_observations_exactly_one_finding",
        ),
        sa.CheckConstraint(
            "match_outcome IN ('exact_match', 'conservative_match', 'new_case', 'ambiguous', 'unresolved')",
            name="ck_finding_observations_match_outcome",
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "project_id"],
            ["canonical_finding_cases.id", "canonical_finding_cases.project_id"],
            ondelete="CASCADE",
            name="fk_finding_observations_case_project",
        ),
        sa.ForeignKeyConstraint(
            ["scan_execution_id", "upload_id"],
            ["scan_executions.id", "scan_executions.upload_id"],
            ondelete="CASCADE",
            name="fk_finding_observations_scan_upload",
        ),
        sa.ForeignKeyConstraint(
            ["upload_id", "project_id"],
            ["repository_uploads.id", "repository_uploads.project_id"],
            ondelete="CASCADE",
            name="fk_finding_observations_upload_project",
        ),
        sa.ForeignKeyConstraint(
            ["scan_execution_id", "security_finding_id"],
            ["security_findings.scan_execution_id", "security_findings.id"],
            ondelete="CASCADE",
            name="fk_finding_observations_security_finding_scan",
        ),
        sa.ForeignKeyConstraint(
            ["scan_execution_id", "vulnerability_finding_id"],
            ["vulnerability_findings.scan_execution_id", "vulnerability_findings.id"],
            ondelete="CASCADE",
            name="fk_finding_observations_vulnerability_finding_scan",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_finding_observations_project_case",
        "finding_observations",
        ["project_id", "case_id", "observed_at"],
    )
    op.create_index(
        "ix_finding_observations_scan", "finding_observations", ["scan_execution_id", "id"]
    )
    op.create_index(
        "ix_finding_observations_case", "finding_observations", ["case_id", "observed_at", "id"]
    )
    op.create_index(
        "uq_finding_observations_security_finding",
        "finding_observations",
        ["security_finding_id"],
        unique=True,
        postgresql_where=sa.text("security_finding_id IS NOT NULL"),
    )
    op.create_index(
        "uq_finding_observations_vulnerability_finding",
        "finding_observations",
        ["vulnerability_finding_id"],
        unique=True,
        postgresql_where=sa.text("vulnerability_finding_id IS NOT NULL"),
    )

    # Backfill only exact project/source/fingerprint groups. Invalid rows remain
    # untouched and unlinked. No title, path, severity, alias or source content
    # is used to form a legacy identity.
    op.execute(sa.text("""
        CREATE TEMP TABLE _finding_case_backfill ON COMMIT DROP AS
        WITH all_rows AS (
            SELECT ru.project_id, se.upload_id, se.id AS scan_execution_id,
                   'osv-scanner'::text AS source, vf.fingerprint,
                   vf.id AS finding_id, NULL::uuid AS security_finding_id,
                   vf.id AS vulnerability_finding_id, vf.created_at
            FROM vulnerability_findings vf
            JOIN scan_executions se ON se.id = vf.scan_execution_id
            JOIN repository_uploads ru ON ru.id = se.upload_id
            UNION ALL
            SELECT ru.project_id, se.upload_id, se.id AS scan_execution_id,
                   sf.source_scanner AS source, sf.fingerprint,
                   sf.id AS finding_id, sf.id AS security_finding_id,
                   NULL::uuid AS vulnerability_finding_id, sf.created_at
            FROM security_findings sf
            JOIN scan_executions se ON se.id = sf.scan_execution_id
            JOIN repository_uploads ru ON ru.id = se.upload_id
        ), valid_rows AS (
            SELECT * FROM all_rows
            WHERE source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')
              AND fingerprint ~ '^[0-9a-fA-F]{64}$'
        )
        SELECT project_id, source, lower(fingerprint) AS fingerprint,
               gen_random_uuid() AS case_id,
               min(created_at) AS first_seen_at,
               max(created_at) AS last_seen_at
        FROM valid_rows
        GROUP BY project_id, source, lower(fingerprint)
    """))

    op.execute(sa.text("""
        INSERT INTO canonical_finding_cases
            (id, project_id, source, identity_policy_version, first_seen_at, last_seen_at)
        SELECT case_id, project_id, source, 'legacy-fingerprint-v1', first_seen_at, last_seen_at
        FROM _finding_case_backfill
    """))
    op.execute(sa.text("""
        INSERT INTO finding_case_keys
            (case_id, project_id, source, key_type, key_version, key_hash)
        SELECT case_id, project_id, source, 'scanner_fingerprint', 'legacy-v1', fingerprint
        FROM _finding_case_backfill
        -- Semgrep's historical fingerprint includes sanitized code context.
        -- Do not copy it into the new identity-key table; exact matching for
        -- those backfilled observations compares existing rows in place.
        WHERE source <> 'semgrep'
    """))
    op.execute(sa.text("""
        WITH all_rows AS (
            SELECT ru.project_id, se.upload_id, se.id AS scan_execution_id,
                   'osv-scanner'::text AS source, vf.fingerprint,
                   NULL::uuid AS security_finding_id, vf.id AS vulnerability_finding_id,
                   vf.created_at
            FROM vulnerability_findings vf
            JOIN scan_executions se ON se.id = vf.scan_execution_id
            JOIN repository_uploads ru ON ru.id = se.upload_id
            UNION ALL
            SELECT ru.project_id, se.upload_id, se.id AS scan_execution_id,
                   sf.source_scanner AS source, sf.fingerprint,
                   sf.id AS security_finding_id, NULL::uuid AS vulnerability_finding_id,
                   sf.created_at
            FROM security_findings sf
            JOIN scan_executions se ON se.id = sf.scan_execution_id
            JOIN repository_uploads ru ON ru.id = se.upload_id
        ), valid_rows AS (
            SELECT * FROM all_rows
            WHERE source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')
              AND fingerprint ~ '^[0-9a-fA-F]{64}$'
        ), numbered AS (
            SELECT valid_rows.*,
                   row_number() OVER (
                       PARTITION BY project_id, source, lower(fingerprint)
                       ORDER BY created_at, COALESCE(security_finding_id, vulnerability_finding_id)
                   ) AS observation_order
            FROM valid_rows
        )
        INSERT INTO finding_observations
            (case_id, project_id, upload_id, scan_execution_id,
             security_finding_id, vulnerability_finding_id, match_outcome, observed_at)
        SELECT cases.case_id, numbered.project_id, numbered.upload_id,
               numbered.scan_execution_id, numbered.security_finding_id,
               numbered.vulnerability_finding_id,
               CASE WHEN numbered.observation_order = 1 THEN 'new_case' ELSE 'exact_match' END,
               numbered.created_at
        FROM numbered
        JOIN _finding_case_backfill cases
          ON cases.project_id = numbered.project_id
         AND cases.source = numbered.source
         AND cases.fingerprint = lower(numbered.fingerprint)
    """))

    case_count = op.get_bind().scalar(sa.text("SELECT count(*) FROM _finding_case_backfill")) or 0
    observation_count = op.get_bind().scalar(sa.text("SELECT count(*) FROM finding_observations")) or 0
    total_findings = op.get_bind().scalar(sa.text(
        "SELECT (SELECT count(*) FROM security_findings) + (SELECT count(*) FROM vulnerability_findings)"
    )) or 0
    invalid_count = total_findings - observation_count
    print(
        "Finding identity backfill: "
        f"cases_created={case_count}, observations_linked={observation_count}, "
        f"findings_left_unlinked={invalid_count}, ambiguous_identities=0, "
        f"invalid_identities={invalid_count}"
    )


def downgrade() -> None:
    op.drop_index("uq_finding_observations_vulnerability_finding", table_name="finding_observations")
    op.drop_index("uq_finding_observations_security_finding", table_name="finding_observations")
    op.drop_index("ix_finding_observations_case", table_name="finding_observations")
    op.drop_index("ix_finding_observations_scan", table_name="finding_observations")
    op.drop_index("ix_finding_observations_project_case", table_name="finding_observations")
    op.drop_table("finding_observations")
    op.drop_index("ix_finding_case_keys_lookup", table_name="finding_case_keys")
    op.drop_index("ix_finding_case_keys_case", table_name="finding_case_keys")
    op.drop_table("finding_case_keys")
    op.drop_index("ix_finding_cases_project_source_last_seen", table_name="canonical_finding_cases")
    op.drop_table("canonical_finding_cases")
    op.drop_constraint("uq_vulnerability_findings_scan_id", "vulnerability_findings", type_="unique")
    op.drop_constraint("uq_security_findings_scan_id", "security_findings", type_="unique")
    op.drop_constraint("uq_repository_uploads_id_project", "repository_uploads", type_="unique")
