"""Add immutable lifecycle persistence tables and ordered scope watermarks.

Revision ID: 0021_lifecycle_persistence
Revises: 0020_archive_sha256
"""

from __future__ import annotations

import os
import re

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0021_lifecycle_persistence"
down_revision = "0020_archive_sha256"
branch_labels = None
depends_on = None

RUNTIME_ROLE_ENV = "SUPPLYCHAINX_RUNTIME_DB_ROLE"


def _grant_runtime_privileges(bind: sa.Connection) -> None:
    role_name = os.environ.get(RUNTIME_ROLE_ENV, "supplychainx_runtime").strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", role_name):
        return
    exists = bind.scalar(sa.text("SELECT 1 FROM pg_roles WHERE rolname=:role"), {"role": role_name})
    if not exists:
        return
    preparer = bind.dialect.identifier_preparer
    quoted_role = preparer.quote(role_name)
    quoted_schema = preparer.quote(str(bind.scalar(sa.text("SELECT current_schema()"))))
    for table_name in (
        "lifecycle_scan_evaluations",
        "lifecycle_stage_evaluations",
        "lifecycle_case_evaluations",
        "lifecycle_case_evidence_refs",
    ):
        bind.execute(sa.text(
            f"GRANT SELECT, INSERT ON TABLE {quoted_schema}.{preparer.quote(table_name)} TO {quoted_role}"
        ))
    bind.execute(sa.text(
        f"GRANT SELECT, INSERT, UPDATE ON TABLE {quoted_schema}.scope_lifecycle_watermarks TO {quoted_role}"
    ))


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")

    op.create_unique_constraint(
        "uq_finding_scopes_id_generation", "finding_scopes", ["id", "generation"]
    )
    op.create_unique_constraint(
        "uq_scan_executions_id_scope_sequence",
        "scan_executions",
        ["id", "finding_scope_id", "sequence_number"],
    )
    op.create_unique_constraint(
        "uq_finding_observations_id_project_scan",
        "finding_observations",
        ["id", "project_id", "scan_execution_id"],
    )

    op.create_table(
        "scope_lifecycle_watermarks",
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("scope_generation", sa.Integer(), nullable=False),
        sa.Column("last_evaluated_sequence", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_evaluated_scan_id", sa.Uuid(), nullable=True),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "last_evaluated_sequence >= 0",
            name="ck_scope_lifecycle_watermarks_seq_nonnegative",
        ),
        sa.CheckConstraint(
            "(last_evaluated_sequence = 0 AND last_evaluated_scan_id IS NULL) OR "
            "(last_evaluated_sequence > 0 AND last_evaluated_scan_id IS NOT NULL)",
            name="ck_scope_lifecycle_watermarks_scan_pair",
        ),
        sa.ForeignKeyConstraint(["scope_id"], ["finding_scopes.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["scope_id", "project_id"],
            ["finding_scopes.id", "finding_scopes.project_id"],
            ondelete="RESTRICT",
            name="fk_scope_lifecycle_watermarks_scope_project",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id", "scope_generation"],
            ["finding_scopes.id", "finding_scopes.generation"],
            ondelete="RESTRICT",
            name="fk_scope_lifecycle_watermarks_scope_generation",
        ),
        sa.ForeignKeyConstraint(
            ["last_evaluated_scan_id", "scope_id", "last_evaluated_sequence"],
            ["scan_executions.id", "scan_executions.finding_scope_id", "scan_executions.sequence_number"],
            ondelete="RESTRICT",
            name="fk_scope_lifecycle_watermarks_last_scan",
        ),
        sa.PrimaryKeyConstraint("scope_id"),
    )

    op.create_table(
        "lifecycle_scan_evaluations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("scope_generation", sa.Integer(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("attempt_id", sa.Uuid(), nullable=True),
        sa.Column("overall_scan_status", sa.String(length=24), nullable=False),
        sa.Column("ingestion_succeeded", sa.Boolean(), nullable=False),
        sa.Column("workspace_valid", sa.Boolean(), nullable=False),
        sa.Column("scan_eligible", sa.Boolean(), nullable=False),
        sa.Column("reason_codes", json_type, nullable=False),
        sa.Column("limitations", json_type, nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("sequence_number > 0", name="ck_lifecycle_scan_eval_seq_positive"),
        sa.CheckConstraint(
            "overall_scan_status IN ('completed', 'partial', 'failed')",
            name="ck_lifecycle_scan_eval_status",
        ),
        sa.CheckConstraint(
            "length(btrim(policy_version)) > 0",
            name="ck_lifecycle_scan_eval_policy_nonempty",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id", "project_id"],
            ["finding_scopes.id", "finding_scopes.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_scan_eval_scope_project",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id", "scope_generation"],
            ["finding_scopes.id", "finding_scopes.generation"],
            ondelete="RESTRICT",
            name="fk_lifecycle_scan_eval_scope_generation",
        ),
        sa.ForeignKeyConstraint(
            ["scan_execution_id", "scope_id", "sequence_number"],
            ["scan_executions.id", "scan_executions.finding_scope_id", "scan_executions.sequence_number"],
            ondelete="RESTRICT",
            name="fk_lifecycle_scan_eval_scan_scope_seq",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_execution_id", name="uq_lifecycle_scan_eval_scan"),
        sa.UniqueConstraint("scope_id", "sequence_number", name="uq_lifecycle_scan_eval_scope_seq"),
        sa.UniqueConstraint("id", "scope_id", "sequence_number", name="uq_lifecycle_scan_eval_id_scope_seq"),
        sa.UniqueConstraint("id", "project_id", name="uq_lifecycle_scan_eval_id_project"),
    )
    op.create_index(
        "ix_lifecycle_scan_eval_project_scope",
        "lifecycle_scan_evaluations",
        ["project_id", "scope_id", "sequence_number"],
    )

    op.create_table(
        "lifecycle_stage_evaluations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_evaluation_id", sa.Uuid(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("stage_name", sa.String(length=24), nullable=False),
        sa.Column("scanner_stage_id", sa.Uuid(), nullable=True),
        sa.Column("stage_status", sa.String(length=32), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=True),
        sa.Column("compatibility_key", sa.String(length=512), nullable=True),
        sa.Column("coverage_decision", sa.String(length=32), nullable=False),
        sa.Column("absence_eligible", sa.Boolean(), nullable=False),
        sa.Column("reason_codes", json_type, nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_lifecycle_stage_eval_source",
        ),
        sa.CheckConstraint(
            "stage_name IN ('vulnerability', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_lifecycle_stage_eval_stage_name",
        ),
        sa.CheckConstraint(
            "coverage_decision IN ('eligible_with_findings', 'eligible_empty', 'ineligible')",
            name="ck_lifecycle_stage_eval_coverage",
        ),
        sa.CheckConstraint(
            "finding_count IS NULL OR finding_count >= 0",
            name="ck_lifecycle_stage_eval_count_nonnegative",
        ),
        sa.ForeignKeyConstraint(["scan_execution_id"], ["scan_executions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["scanner_stage_id"], ["scanner_stages.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["scan_evaluation_id", "scope_id", "sequence_number"],
            [
                "lifecycle_scan_evaluations.id",
                "lifecycle_scan_evaluations.scope_id",
                "lifecycle_scan_evaluations.sequence_number",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_stage_eval_scan_eval",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_evaluation_id", "stage_name", name="uq_lifecycle_stage_eval_scan_stage"),
    )
    op.create_index(
        "ix_lifecycle_stage_eval_scope_seq",
        "lifecycle_stage_evaluations",
        ["scope_id", "sequence_number", "stage_name"],
    )

    op.create_table(
        "lifecycle_case_evaluations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_evaluation_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("scope_generation", sa.Integer(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("classification", sa.String(length=24), nullable=True),
        sa.Column("coverage_decision", sa.String(length=32), nullable=False),
        sa.Column("reason_codes", json_type, nullable=False),
        sa.Column("limitations", json_type, nullable=False),
        sa.Column("prior_evaluation_id", sa.Uuid(), nullable=True),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "source IN ('osv-scanner', 'gitleaks', 'semgrep', 'trivy')",
            name="ck_lifecycle_case_eval_source",
        ),
        sa.CheckConstraint(
            "classification IS NULL OR classification IN ('new', 'persistent', 'not_observed', 'recurring')",
            name="ck_lifecycle_case_eval_classification",
        ),
        sa.CheckConstraint(
            "coverage_decision IN ('eligible_with_findings', 'eligible_empty', 'ineligible')",
            name="ck_lifecycle_case_eval_coverage",
        ),
        sa.ForeignKeyConstraint(
            ["prior_evaluation_id"], ["lifecycle_case_evaluations.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["scan_evaluation_id", "scope_id", "sequence_number"],
            [
                "lifecycle_scan_evaluations.id",
                "lifecycle_scan_evaluations.scope_id",
                "lifecycle_scan_evaluations.sequence_number",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_scan_eval",
        ),
        sa.ForeignKeyConstraint(
            ["scan_evaluation_id", "project_id"],
            ["lifecycle_scan_evaluations.id", "lifecycle_scan_evaluations.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_scan_project",
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "project_id"],
            ["canonical_finding_cases.id", "canonical_finding_cases.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_case_project",
        ),
        sa.ForeignKeyConstraint(
            ["prior_evaluation_id", "scope_id", "case_id"],
            [
                "lifecycle_case_evaluations.id",
                "lifecycle_case_evaluations.scope_id",
                "lifecycle_case_evaluations.case_id",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_case_eval_prior_scope_case",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_evaluation_id", "case_id", name="uq_lifecycle_case_eval_scan_case"),
        sa.UniqueConstraint("scope_id", "sequence_number", "case_id", name="uq_lifecycle_case_eval_scope_seq_case"),
        sa.UniqueConstraint("id", "project_id", name="uq_lifecycle_case_eval_id_project"),
        sa.UniqueConstraint("id", "scope_id", "case_id", name="uq_lifecycle_case_eval_id_scope_case"),
    )
    op.create_index(
        "ix_lifecycle_case_eval_case_seq",
        "lifecycle_case_evaluations",
        ["case_id", "scope_id", "sequence_number"],
    )

    op.create_table(
        "lifecycle_case_evidence_refs",
        sa.Column("case_evaluation_id", sa.Uuid(), nullable=False),
        sa.Column("observation_id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_evaluation_id", "project_id"],
            ["lifecycle_case_evaluations.id", "lifecycle_case_evaluations.project_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_evidence_case_eval_project",
        ),
        sa.ForeignKeyConstraint(
            ["observation_id", "project_id", "scan_execution_id"],
            ["finding_observations.id", "finding_observations.project_id", "finding_observations.scan_execution_id"],
            ondelete="RESTRICT",
            name="fk_lifecycle_evidence_observation_project_scan",
        ),
        sa.PrimaryKeyConstraint("case_evaluation_id", "observation_id"),
    )
    op.create_index(
        "ix_lifecycle_evidence_observation",
        "lifecycle_case_evidence_refs",
        ["observation_id"],
    )

    op.execute(sa.text("""
        CREATE FUNCTION prevent_lifecycle_evaluation_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'lifecycle evaluation records are immutable';
        END;
        $$ LANGUAGE plpgsql
    """))
    for table_name in (
        "lifecycle_scan_evaluations",
        "lifecycle_stage_evaluations",
        "lifecycle_case_evaluations",
        "lifecycle_case_evidence_refs",
    ):
        op.execute(sa.text(f"""
            CREATE TRIGGER trg_{table_name}_immutable
            BEFORE UPDATE OR DELETE ON {table_name}
            FOR EACH ROW EXECUTE FUNCTION prevent_lifecycle_evaluation_mutation()
        """))

    op.execute(sa.text("""
        CREATE FUNCTION validate_scope_lifecycle_watermark_mutation() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.last_evaluated_sequence <> 0 OR NEW.last_evaluated_scan_id IS NOT NULL THEN
                    RAISE EXCEPTION 'scope lifecycle watermark must initialize at sequence zero';
                END IF;
                RETURN NEW;
            END IF;
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'scope lifecycle watermarks cannot be deleted';
            END IF;
            IF OLD.scope_id IS DISTINCT FROM NEW.scope_id
               OR OLD.project_id IS DISTINCT FROM NEW.project_id
               OR OLD.scope_generation IS DISTINCT FROM NEW.scope_generation THEN
                RAISE EXCEPTION 'scope lifecycle watermark identity is immutable';
            END IF;
            IF NEW.last_evaluated_sequence IS DISTINCT FROM OLD.last_evaluated_sequence THEN
                IF NEW.last_evaluated_sequence <> OLD.last_evaluated_sequence + 1 THEN
                    RAISE EXCEPTION 'scope lifecycle watermark must advance sequentially by one';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM lifecycle_scan_evaluations
                    WHERE scope_id = NEW.scope_id
                      AND sequence_number = NEW.last_evaluated_sequence
                      AND scan_execution_id = NEW.last_evaluated_scan_id
                ) THEN
                    RAISE EXCEPTION 'scope lifecycle watermark requires a matching scan evaluation';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scope_lifecycle_watermark_guard
        BEFORE INSERT OR UPDATE OR DELETE ON scope_lifecycle_watermarks
        FOR EACH ROW EXECUTE FUNCTION validate_scope_lifecycle_watermark_mutation()
    """))

    op.execute(sa.text("""
        CREATE FUNCTION validate_lifecycle_scan_eval_insert() RETURNS trigger AS $$
        DECLARE
            scan_status text;
            current_seq integer;
        BEGIN
            SELECT status INTO scan_status
            FROM scan_executions
            WHERE id = NEW.scan_execution_id;
            IF scan_status IS NULL OR scan_status NOT IN ('completed', 'partial', 'failed') THEN
                RAISE EXCEPTION 'cannot persist lifecycle evaluation for non-terminal scan';
            END IF;

            INSERT INTO scope_lifecycle_watermarks
                (scope_id, project_id, scope_generation, last_evaluated_sequence,
                 last_evaluated_scan_id, policy_version)
            VALUES
                (NEW.scope_id, NEW.project_id, NEW.scope_generation, 0, NULL, NEW.policy_version)
            ON CONFLICT (scope_id) DO NOTHING;

            SELECT last_evaluated_sequence INTO current_seq
            FROM scope_lifecycle_watermarks
            WHERE scope_id = NEW.scope_id
            FOR UPDATE;

            IF NEW.sequence_number <> COALESCE(current_seq, 0) + 1 THEN
                RAISE EXCEPTION 'lifecycle evaluation sequence % does not match expected sequence %',
                    NEW.sequence_number, COALESCE(current_seq, 0) + 1;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_lifecycle_scan_eval_ordered_insert
        BEFORE INSERT ON lifecycle_scan_evaluations
        FOR EACH ROW EXECUTE FUNCTION validate_lifecycle_scan_eval_insert()
    """))

    op.execute(sa.text("""
        CREATE FUNCTION advance_scope_lifecycle_watermark() RETURNS trigger AS $$
        BEGIN
            UPDATE scope_lifecycle_watermarks
            SET last_evaluated_sequence = NEW.sequence_number,
                last_evaluated_scan_id = NEW.scan_execution_id,
                policy_version = NEW.policy_version,
                updated_at = NEW.evaluated_at
            WHERE scope_id = NEW.scope_id;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_lifecycle_scan_eval_advance_watermark
        AFTER INSERT ON lifecycle_scan_evaluations
        FOR EACH ROW EXECUTE FUNCTION advance_scope_lifecycle_watermark()
    """))

    _grant_runtime_privileges(op.get_bind())


def downgrade() -> None:
    bind = op.get_bind()
    has_history = any(
        bind.scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table_name})"))
        for table_name in (
            "lifecycle_case_evidence_refs",
            "lifecycle_case_evaluations",
            "lifecycle_stage_evaluations",
            "lifecycle_scan_evaluations",
            "scope_lifecycle_watermarks",
        )
    )
    if has_history:
        raise RuntimeError(
            "Cannot downgrade 0021_lifecycle_persistence while lifecycle evaluation history exists."
        )

    op.execute(sa.text(
        "DROP TRIGGER trg_lifecycle_scan_eval_advance_watermark ON lifecycle_scan_evaluations"
    ))
    op.execute(sa.text("DROP FUNCTION advance_scope_lifecycle_watermark()"))
    op.execute(sa.text(
        "DROP TRIGGER trg_lifecycle_scan_eval_ordered_insert ON lifecycle_scan_evaluations"
    ))
    op.execute(sa.text("DROP FUNCTION validate_lifecycle_scan_eval_insert()"))
    op.execute(sa.text(
        "DROP TRIGGER trg_scope_lifecycle_watermark_guard ON scope_lifecycle_watermarks"
    ))
    op.execute(sa.text("DROP FUNCTION validate_scope_lifecycle_watermark_mutation()"))
    for table_name in (
        "lifecycle_case_evidence_refs",
        "lifecycle_case_evaluations",
        "lifecycle_stage_evaluations",
        "lifecycle_scan_evaluations",
    ):
        op.execute(sa.text(f"DROP TRIGGER trg_{table_name}_immutable ON {table_name}"))
    op.execute(sa.text("DROP FUNCTION prevent_lifecycle_evaluation_mutation()"))

    op.drop_index("ix_lifecycle_evidence_observation", table_name="lifecycle_case_evidence_refs")
    op.drop_table("lifecycle_case_evidence_refs")
    op.drop_index("ix_lifecycle_case_eval_case_seq", table_name="lifecycle_case_evaluations")
    op.drop_table("lifecycle_case_evaluations")
    op.drop_index("ix_lifecycle_stage_eval_scope_seq", table_name="lifecycle_stage_evaluations")
    op.drop_table("lifecycle_stage_evaluations")
    op.drop_index("ix_lifecycle_scan_eval_project_scope", table_name="lifecycle_scan_evaluations")
    op.drop_table("lifecycle_scan_evaluations")
    op.drop_table("scope_lifecycle_watermarks")

    op.drop_constraint(
        "uq_finding_observations_id_project_scan", "finding_observations", type_="unique"
    )
    op.drop_constraint(
        "uq_scan_executions_id_scope_sequence", "scan_executions", type_="unique"
    )
    op.drop_constraint(
        "uq_finding_scopes_id_generation", "finding_scopes", type_="unique"
    )
