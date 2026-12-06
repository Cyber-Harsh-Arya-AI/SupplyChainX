"""Bind sequence cutovers to exact history and preserve project provenance.

Revision ID: 0019_project_attestation
Revises: 0018_provenance_hardening

For operator-attested prefixes, operators must confirm the canonical digest
computed here through SUPPLYCHAINX_LEGACY_SEQUENCE_HISTORY_CONFIRMATIONS.
Canonical bytes are UTF-8 JSON with sorted keys, compact separators, and no
ASCII escaping; SHA-256 is lowercase hexadecimal. The document contains the
policy tag, immutable scope identity, prefix bounds, and each sequence's scan,
upload, ingestion-job, project, lineage, and archive digest identifiers.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

from alembic import op
import sqlalchemy as sa


revision = "0019_project_attestation"
down_revision = "0018_provenance_hardening"
branch_labels = None
depends_on = None

CONFIRMATIONS_ENV = "SUPPLYCHAINX_LEGACY_SEQUENCE_HISTORY_CONFIRMATIONS"
_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def canonical_history_digest(bind: sa.Connection, scope_id: str, through: int) -> str:
    """Return the reproducible digest for one exact legacy sequence prefix."""
    scope = bind.execute(sa.text("""
        SELECT id::text, project_id, generation, target_identity,
               lineage_policy, lifecycle_policy_version
        FROM finding_scopes WHERE id=:scope
    """), {"scope": scope_id}).mappings().one_or_none()
    if scope is None:
        raise RuntimeError(f"Cannot digest unknown finding scope {scope_id}")

    rows = bind.execute(sa.text("""
        SELECT scan.sequence_number, scan.id::text AS scan_id,
               scan.upload_id::text AS upload_id,
               scan.ingestion_job_id::text AS ingestion_job_id,
               upload.project_id AS upload_project_id,
               job.project_id AS job_project_id,
               upload.finding_scope_id::text AS upload_scope_id,
               upload.lineage_policy, upload.archive_sha256
        FROM scan_executions AS scan
        JOIN repository_uploads AS upload ON upload.id=scan.upload_id
        JOIN scan_jobs AS job ON job.id=scan.ingestion_job_id
        WHERE scan.finding_scope_id=:scope
          AND scan.sequence_number BETWEEN 1 AND :through
        ORDER BY scan.sequence_number
    """), {"scope": scope_id, "through": through}).mappings().all()
    sequences = [int(row["sequence_number"]) for row in rows]
    expected = list(range(1, through + 1))
    if sequences != expected:
        raise RuntimeError(
            f"Cannot bind cutover digest for scope {scope_id}: expected exact prefix "
            f"1..{through}, found {sequences[:20]}"
        )

    document = {
        "policy": "supplychainx-sequence-history-v1",
        "scope": {
            "id": str(scope["id"]).lower(),
            "project_id": int(scope["project_id"]),
            "generation": int(scope["generation"]),
            "target_identity": scope["target_identity"],
            "lineage_policy": scope["lineage_policy"],
            "lifecycle_policy_version": scope["lifecycle_policy_version"],
        },
        "sequence_range": {"first": 1 if through else None, "last": through},
        "observations": [
            {
                "sequence_number": int(row["sequence_number"]),
                "scan_id": str(row["scan_id"]).lower(),
                "upload_id": str(row["upload_id"]).lower(),
                "ingestion_job_id": str(row["ingestion_job_id"]).lower(),
                "upload_project_id": int(row["upload_project_id"]),
                "job_project_id": int(row["job_project_id"]),
                "upload_scope_id": str(row["upload_scope_id"]).lower(),
                "lineage_policy": row["lineage_policy"],
                "archive_sha256": row["archive_sha256"],
            }
            for row in rows
        ],
    }
    return hashlib.sha256(_canonical_json(document)).hexdigest()


def _confirmations() -> dict[str, dict[str, Any]]:
    raw = os.environ.get(CONFIRMATIONS_ENV, "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{CONFIRMATIONS_ENV} must be a JSON object keyed by scope UUID") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"{CONFIRMATIONS_ENV} must be a JSON object keyed by scope UUID")
    if any(not isinstance(entry, dict) for entry in value.values()):
        raise RuntimeError(f"Every {CONFIRMATIONS_ENV} value must be an object")
    return {str(scope).lower(): entry for scope, entry in value.items()}


def _lock_and_validate(bind: sa.Connection) -> None:
    bind.execute(sa.text("""
        LOCK TABLE projects, finding_scopes, scope_sequence_allocations,
                   repository_uploads, scan_jobs, scan_executions,
                   scope_sequence_cutover_state, scope_sequence_cutovers
        IN SHARE ROW EXCLUSIVE MODE
    """))
    mismatch = bind.execute(sa.text("""
        SELECT job.id::text, job.upload_id::text, job.project_id, upload.project_id
        FROM scan_jobs AS job
        JOIN repository_uploads AS upload ON upload.id=job.upload_id
        WHERE job.project_id IS DISTINCT FROM upload.project_id
        ORDER BY job.id LIMIT 20
    """)).all()
    if mismatch:
        raise RuntimeError(
            "Cannot install 0019: ingestion jobs and uploads have inconsistent project identities; "
            "no records were changed: " + "; ".join(map(str, mismatch))
        )
    reused_reference = bind.execute(sa.text("""
        SELECT evidence_reference, array_agg(scope_id::text ORDER BY scope_id)
        FROM scope_sequence_cutovers
        WHERE evidence_reference IS NOT NULL
        GROUP BY evidence_reference HAVING count(*) > 1
        ORDER BY evidence_reference LIMIT 20
    """)).all()
    if reused_reference:
        raise RuntimeError(
            "Cannot install 0019: one operator evidence reference is associated with multiple cutovers; "
            "provide scope-specific evidence references: " + "; ".join(map(str, reused_reference))
        )


def upgrade() -> None:
    bind = op.get_bind()
    _lock_and_validate(bind)
    confirmations = _confirmations()
    rows = bind.execute(sa.text("""
        SELECT cutover.scope_id::text, cutover.legacy_through_sequence,
               cutover.baseline_source, cutover.attested_by,
               cutover.evidence_reference
        FROM scope_sequence_cutovers AS cutover ORDER BY cutover.scope_id
    """)).mappings().all()
    known = {str(row["scope_id"]).lower() for row in rows}
    unknown = set(confirmations) - known
    if unknown:
        raise RuntimeError(
            f"{CONFIRMATIONS_ENV} references unknown cutover scopes: "
            + ", ".join(sorted(unknown)[:20])
        )

    digests: list[dict[str, Any]] = []
    for row in rows:
        scope_id = str(row["scope_id"])
        through = int(row["legacy_through_sequence"])
        digest = canonical_history_digest(bind, scope_id, through)
        confirmed_by = None
        if row["baseline_source"] == "operator_attested_legacy_prefix":
            confirmation = confirmations.get(scope_id.lower())
            if confirmation is None:
                raise RuntimeError(
                    f"Cannot install 0019: operator-attested scope {scope_id} requires an explicit "
                    f"history digest confirmation in {CONFIRMATIONS_ENV}. Expected SHA-256: {digest}"
                )
            supplied_digest = str(confirmation.get("history_sha256", "")).lower()
            confirmed_by = str(confirmation.get("confirmed_by", "")).strip()
            if supplied_digest != digest or not confirmed_by:
                raise RuntimeError(
                    f"Cannot install 0019: history digest confirmation for scope {scope_id} "
                    "does not match the exact stored prefix or has no confirmed_by value. "
                    f"Expected SHA-256: {digest}"
                )
            confirmed_by = confirmed_by[:128]
        elif scope_id.lower() in confirmations:
            raise RuntimeError(
                f"{CONFIRMATIONS_ENV} contains an unnecessary confirmation for ledger-verified scope {scope_id}"
            )
        digests.append({
            "scope_id": scope_id,
            "history_sha256": digest,
            "digest_confirmed_by": confirmed_by,
        })

    op.add_column(
        "scope_sequence_cutovers",
        sa.Column("history_sha256", sa.String(64), nullable=True),
    )
    op.add_column(
        "scope_sequence_cutovers",
        sa.Column("digest_confirmed_by", sa.String(128), nullable=True),
    )
    op.add_column(
        "scope_sequence_cutovers",
        sa.Column("digest_confirmed_at", sa.DateTime(timezone=True), nullable=True),
    )
    for digest_row in digests:
        if digest_row["digest_confirmed_by"] is None:
            bind.execute(sa.text("""
                UPDATE scope_sequence_cutovers
                SET history_sha256=:history_sha256,
                    digest_confirmed_by=NULL,
                    digest_confirmed_at=NULL
                WHERE scope_id=:scope_id
            """), digest_row)
        else:
            bind.execute(sa.text("""
                UPDATE scope_sequence_cutovers
                SET history_sha256=:history_sha256,
                    digest_confirmed_by=:digest_confirmed_by,
                    digest_confirmed_at=clock_timestamp()
                WHERE scope_id=:scope_id
            """), digest_row)
    op.alter_column("scope_sequence_cutovers", "history_sha256", nullable=False)
    op.create_check_constraint(
        "ck_scope_cutover_history_sha256",
        "scope_sequence_cutovers",
        "history_sha256 ~ '^[0-9a-f]{64}$'",
    )
    op.create_check_constraint(
        "ck_scope_cutover_digest_confirmation",
        "scope_sequence_cutovers",
        "(baseline_source = 'ledger_verified' AND digest_confirmed_by IS NULL AND digest_confirmed_at IS NULL) OR "
        "(baseline_source = 'operator_attested_legacy_prefix' AND length(btrim(digest_confirmed_by)) > 0 "
        "AND digest_confirmed_at IS NOT NULL AND isfinite(digest_confirmed_at))",
    )
    op.create_index(
        "uq_scope_sequence_cutovers_evidence_reference",
        "scope_sequence_cutovers",
        ["evidence_reference"],
        unique=True,
        postgresql_where=sa.text("evidence_reference IS NOT NULL"),
    )

    op.create_foreign_key(
        "fk_scan_jobs_upload_project",
        "scan_jobs",
        "repository_uploads",
        ["upload_id", "project_id"],
        ["id", "project_id"],
        ondelete="CASCADE",
    )

    op.execute(sa.text("""
        CREATE FUNCTION prevent_scan_id_reassignment() RETURNS trigger AS $$
        BEGIN
            IF OLD.id IS DISTINCT FROM NEW.id THEN
                RAISE EXCEPTION 'scan identity is immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scan_id_immutable
        BEFORE UPDATE OF id ON scan_executions
        FOR EACH ROW EXECUTE FUNCTION prevent_scan_id_reassignment()
    """))
    op.execute(sa.text("""
        CREATE FUNCTION prevent_sequence_cutover_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'sequence cutover audit records are immutable';
        END;
        $$ LANGUAGE plpgsql
    """))
    for table in ("scope_sequence_cutovers", "scope_sequence_cutover_state"):
        quoted = bind.dialect.identifier_preparer.quote(table)
        bind.execute(sa.text(f"""
            CREATE TRIGGER trg_{table}_immutable
            BEFORE UPDATE OR DELETE ON {quoted}
            FOR EACH ROW EXECUTE FUNCTION prevent_sequence_cutover_mutation()
        """))
    bind.execute(sa.text("""
        CREATE TRIGGER trg_scope_sequence_cutover_state_truncate
        BEFORE TRUNCATE ON scope_sequence_cutover_state
        FOR EACH STATEMENT EXECUTE FUNCTION prevent_protected_ledger_truncate()
    """))


def downgrade() -> None:
    bind = op.get_bind()
    protected = bind.scalar(sa.text("""
        SELECT EXISTS (SELECT 1 FROM scan_executions)
            OR EXISTS (SELECT 1 FROM scope_sequence_cutovers)
            OR EXISTS (SELECT 1 FROM scan_jobs)
    """))
    if protected:
        raise RuntimeError(
            "Cannot downgrade 0019 while scan, job, or cutover history exists; preserve provenance and remain at head."
        )
    bind.execute(sa.text("DROP TRIGGER trg_scope_sequence_cutover_state_truncate ON scope_sequence_cutover_state"))
    bind.execute(sa.text("DROP TRIGGER trg_scope_sequence_cutovers_immutable ON scope_sequence_cutovers"))
    bind.execute(sa.text("DROP TRIGGER trg_scope_sequence_cutover_state_immutable ON scope_sequence_cutover_state"))
    bind.execute(sa.text("DROP TRIGGER trg_scan_id_immutable ON scan_executions"))
    bind.execute(sa.text("DROP FUNCTION prevent_sequence_cutover_mutation()"))
    bind.execute(sa.text("DROP FUNCTION prevent_scan_id_reassignment()"))
    op.drop_constraint("fk_scan_jobs_upload_project", "scan_jobs", type_="foreignkey")
    op.drop_index("uq_scope_sequence_cutovers_evidence_reference", table_name="scope_sequence_cutovers")
    op.drop_constraint("ck_scope_cutover_digest_confirmation", "scope_sequence_cutovers", type_="check")
    op.drop_constraint("ck_scope_cutover_history_sha256", "scope_sequence_cutovers", type_="check")
    op.drop_column("scope_sequence_cutovers", "digest_confirmed_at")
    op.drop_column("scope_sequence_cutovers", "digest_confirmed_by")
    op.drop_column("scope_sequence_cutovers", "history_sha256")
