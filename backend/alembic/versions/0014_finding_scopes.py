"""Add explicit project asset scopes and monotonic scan sequence numbers.

Revision ID: 0014_finding_scopes
Revises: 0013_finding_identity
"""

from alembic import op
import sqlalchemy as sa


revision = "0014_finding_scopes"
down_revision = "0013_finding_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_scopes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("target_identity", sa.String(length=512), nullable=False),
        sa.Column("lineage_policy", sa.String(length=24), server_default="declared", nullable=False),
        sa.Column(
            "lifecycle_policy_version", sa.String(length=32), server_default="m5.3b.1", nullable=False
        ),
        sa.Column("next_sequence", sa.Integer(), server_default="1", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retirement_reason", sa.String(length=512), nullable=True),
        sa.CheckConstraint("generation > 0", name="ck_finding_scopes_generation_positive"),
        sa.CheckConstraint("next_sequence > 0", name="ck_finding_scopes_next_sequence_positive"),
        sa.CheckConstraint("lineage_policy = 'declared'", name="ck_finding_scopes_lineage_declared"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "project_id", name="uq_finding_scopes_id_project"),
        sa.UniqueConstraint("project_id", "generation", name="uq_finding_scopes_project_generation"),
    )
    op.create_index(
        "uq_finding_scopes_active_project",
        "finding_scopes",
        ["project_id"],
        unique=True,
        postgresql_where=sa.text("retired_at IS NULL"),
    )
    op.create_index(
        "ix_finding_scopes_project_generation",
        "finding_scopes",
        ["project_id", "generation"],
    )

    op.add_column("repository_uploads", sa.Column("finding_scope_id", sa.Uuid(), nullable=True))
    op.add_column("repository_uploads", sa.Column("lineage_policy", sa.String(length=24), nullable=True))
    op.create_unique_constraint(
        "uq_repository_uploads_id_scope", "repository_uploads", ["id", "finding_scope_id"]
    )
    op.create_check_constraint(
        "ck_repository_uploads_scope_lineage_pair",
        "repository_uploads",
        "(finding_scope_id IS NULL) = (lineage_policy IS NULL)",
    )
    op.create_check_constraint(
        "ck_repository_uploads_lineage_declared",
        "repository_uploads",
        "lineage_policy IS NULL OR lineage_policy = 'declared'",
    )
    op.create_foreign_key(
        "fk_repository_uploads_scope_project",
        "repository_uploads",
        "finding_scopes",
        ["finding_scope_id", "project_id"],
        ["id", "project_id"],
        ondelete="RESTRICT",
    )

    op.add_column("scan_executions", sa.Column("finding_scope_id", sa.Uuid(), nullable=True))
    op.add_column("scan_executions", sa.Column("sequence_number", sa.Integer(), nullable=True))
    op.create_check_constraint(
        "ck_scan_executions_scope_sequence_pair",
        "scan_executions",
        "(finding_scope_id IS NULL) = (sequence_number IS NULL)",
    )
    op.create_check_constraint(
        "ck_scan_executions_sequence_positive",
        "scan_executions",
        "sequence_number IS NULL OR sequence_number > 0",
    )
    op.create_unique_constraint(
        "uq_scan_executions_scope_sequence",
        "scan_executions",
        ["finding_scope_id", "sequence_number"],
    )
    op.create_foreign_key(
        "fk_scan_executions_upload_scope",
        "scan_executions",
        "repository_uploads",
        ["upload_id", "finding_scope_id"],
        ["id", "finding_scope_id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_scan_executions_scope_sequence", "scan_executions", ["finding_scope_id", "sequence_number"])

    # Preserve scope identity once a scan is sequenced. The composite foreign
    # key also prevents changing an upload's scope while sequenced scans refer
    # to its original upload/scope pair.
    op.execute(sa.text("""
        CREATE FUNCTION prevent_sequenced_scan_scope_change() RETURNS trigger AS $$
        BEGIN
            IF OLD.finding_scope_id IS DISTINCT FROM NEW.finding_scope_id
               OR OLD.sequence_number IS DISTINCT FROM NEW.sequence_number THEN
                RAISE EXCEPTION 'scan scope and sequence are immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scan_scope_sequence_immutable
        BEFORE UPDATE OF finding_scope_id, sequence_number ON scan_executions
        FOR EACH ROW EXECUTE FUNCTION prevent_sequenced_scan_scope_change()
    """))
    op.execute(sa.text("""
        CREATE FUNCTION prevent_scoped_upload_change_after_scan() RETURNS trigger AS $$
        BEGIN
            IF OLD.finding_scope_id IS DISTINCT FROM NEW.finding_scope_id
               OR OLD.lineage_policy IS DISTINCT FROM NEW.lineage_policy THEN
                IF EXISTS (
                    SELECT 1 FROM scan_executions
                    WHERE upload_id = OLD.id AND sequence_number IS NOT NULL
                ) THEN
                    RAISE EXCEPTION 'upload scope is immutable after scan sequencing';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_upload_scope_immutable_after_scan
        BEFORE UPDATE OF finding_scope_id, lineage_policy ON repository_uploads
        FOR EACH ROW EXECUTE FUNCTION prevent_scoped_upload_change_after_scan()
    """))


def downgrade() -> None:
    bind = op.get_bind()
    scope_count = bind.scalar(sa.text("SELECT count(*) FROM finding_scopes")) or 0
    upload_count = bind.scalar(
        sa.text("SELECT count(*) FROM repository_uploads WHERE finding_scope_id IS NOT NULL")
    ) or 0
    scan_count = bind.scalar(
        sa.text("SELECT count(*) FROM scan_executions WHERE sequence_number IS NOT NULL")
    ) or 0
    if scope_count or upload_count or scan_count:
        raise RuntimeError(
            "Cannot downgrade 0014_finding_scopes while scope or sequence history exists; "
            "export or explicitly retire this lifecycle metadata before retrying."
        )

    op.execute(sa.text("DROP TRIGGER trg_upload_scope_immutable_after_scan ON repository_uploads"))
    op.execute(sa.text("DROP FUNCTION prevent_scoped_upload_change_after_scan()"))
    op.execute(sa.text("DROP TRIGGER trg_scan_scope_sequence_immutable ON scan_executions"))
    op.execute(sa.text("DROP FUNCTION prevent_sequenced_scan_scope_change()"))
    op.drop_index("ix_scan_executions_scope_sequence", table_name="scan_executions")
    op.drop_constraint("fk_scan_executions_upload_scope", "scan_executions", type_="foreignkey")
    op.drop_constraint("uq_scan_executions_scope_sequence", "scan_executions", type_="unique")
    op.drop_constraint("ck_scan_executions_sequence_positive", "scan_executions", type_="check")
    op.drop_constraint("ck_scan_executions_scope_sequence_pair", "scan_executions", type_="check")
    op.drop_column("scan_executions", "sequence_number")
    op.drop_column("scan_executions", "finding_scope_id")
    op.drop_constraint("fk_repository_uploads_scope_project", "repository_uploads", type_="foreignkey")
    op.drop_constraint("ck_repository_uploads_lineage_declared", "repository_uploads", type_="check")
    op.drop_constraint("ck_repository_uploads_scope_lineage_pair", "repository_uploads", type_="check")
    op.drop_constraint("uq_repository_uploads_id_scope", "repository_uploads", type_="unique")
    op.drop_column("repository_uploads", "lineage_policy")
    op.drop_column("repository_uploads", "finding_scope_id")
    op.drop_index("ix_finding_scopes_project_generation", table_name="finding_scopes")
    op.drop_index("uq_finding_scopes_active_project", table_name="finding_scopes")
    op.drop_table("finding_scopes")
