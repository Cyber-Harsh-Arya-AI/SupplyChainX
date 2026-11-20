"""Add project ownership and repository ingestion records."""

from alembic import op
import sqlalchemy as sa


revision = "0003_ingestion"
down_revision = "0002_users"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=True))
    op.create_foreign_key(
        "fk_projects_owner_id_users",
        "projects",
        "users",
        ["owner_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_projects_owner_id", "projects", ["owner_id"], unique=False)
    op.add_column(
        "projects",
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.add_column(
        "projects",
        sa.Column("is_archived", sa.Boolean(), server_default=sa.false(), nullable=False),
    )

    op.create_table(
        "repository_uploads",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("uploaded_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("archive_path", sa.String(length=512), nullable=False),
        sa.Column("archive_sha256", sa.String(length=64), nullable=False),
        sa.Column("archive_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("archive_path", name="uq_repository_uploads_archive_path"),
    )
    op.create_index("ix_repository_uploads_project_id", "repository_uploads", ["project_id"])

    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("upload_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("workspace_path", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_scan_jobs_status",
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["upload_id"], ["repository_uploads.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("upload_id", name="uq_scan_jobs_upload_id"),
    )
    op.create_index("ix_scan_jobs_project_created", "scan_jobs", ["project_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_project_created", table_name="scan_jobs")
    op.drop_table("scan_jobs")
    op.drop_index("ix_repository_uploads_project_id", table_name="repository_uploads")
    op.drop_table("repository_uploads")
    op.drop_column("projects", "is_archived")
    op.drop_column("projects", "updated_at")
    op.drop_index("ix_projects_owner_id", table_name="projects")
    op.drop_constraint("fk_projects_owner_id_users", "projects", type_="foreignkey")
    op.drop_column("projects", "owner_id")
