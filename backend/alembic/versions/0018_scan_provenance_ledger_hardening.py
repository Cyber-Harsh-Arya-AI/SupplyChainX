"""Harden scan provenance and establish an explicit sequence-ledger cutover.

Revision ID: 0018_provenance_hardening
Revises: 0017_scan_scope_lineage

Legacy sequence prefixes cannot be distinguished from deleted ledger rows using
the existing schema alone. Operators must attest each such prefix through
SUPPLYCHAINX_LEGACY_SEQUENCE_BASELINES using independently verified evidence.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from alembic import op
import sqlalchemy as sa


revision = "0018_provenance_hardening"
down_revision = "0017_scan_scope_lineage"
branch_labels = None
depends_on = None

BASELINES_ENV = "SUPPLYCHAINX_LEGACY_SEQUENCE_BASELINES"
RUNTIME_ROLE_ENV = "SUPPLYCHAINX_RUNTIME_DB_ROLE"
RUNTIME_PASSWORD_ENV = "SUPPLYCHAINX_RUNTIME_DB_PASSWORD"


def _quote_identifier(bind: sa.Connection, value: str) -> str:
    return bind.dialect.identifier_preparer.quote(value)


def _operator_baselines() -> dict[str, dict[str, Any]]:
    raw = os.environ.get(BASELINES_ENV, "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{BASELINES_ENV} must contain a JSON object keyed by scope UUID") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"{BASELINES_ENV} must contain a JSON object keyed by scope UUID")
    normalized: dict[str, dict[str, Any]] = {}
    for scope_id, evidence in parsed.items():
        if not isinstance(evidence, dict):
            raise RuntimeError(f"Legacy baseline for scope {scope_id} must be an object")
        normalized[str(scope_id).lower()] = evidence
    return normalized


def _acquire_preflight_locks(bind: sa.Connection) -> None:
    # SHARE ROW EXCLUSIVE conflicts with application INSERT/UPDATE/DELETE locks.
    # The order follows the write path: project/scope, allocation, upload/job,
    # then scan. PostgreSQL holds these locks until the Alembic transaction ends.
    bind.execute(sa.text("""
        LOCK TABLE projects, finding_scopes, scope_sequence_allocations,
                   repository_uploads, scan_jobs, scan_executions
        IN SHARE ROW EXCLUSIVE MODE
    """))


def _validate_scan_provenance(bind: sa.Connection) -> None:
    mismatches = bind.execute(sa.text("""
        SELECT scan.id::text, scan.upload_id::text, scan.ingestion_job_id::text,
               job.upload_id::text AS job_upload_id
        FROM scan_executions AS scan
        JOIN repository_uploads AS upload ON upload.id = scan.upload_id
        LEFT JOIN scan_jobs AS job ON job.id = scan.ingestion_job_id
        WHERE job.id IS NULL
           OR job.upload_id IS DISTINCT FROM scan.upload_id
           OR job.project_id IS DISTINCT FROM upload.project_id
        ORDER BY scan.id
        LIMIT 20
    """)).all()
    if mismatches:
        details = "; ".join(
            f"scan={row[0]} upload={row[1]} job={row[2]} job_upload={row[3]}"
            for row in mismatches
        )
        raise RuntimeError(
            "Cannot install 0018: existing scan/upload/ingestion-job provenance is inconsistent. "
            "No records were changed; reconcile these rows explicitly: " + details
        )


def _validate_and_record_cutover(bind: sa.Connection) -> None:
    operator_baselines = _operator_baselines()
    scopes = bind.execute(sa.text(
        "SELECT id::text, next_sequence FROM finding_scopes ORDER BY id"
    )).all()
    known_scope_ids = {str(row[0]).lower() for row in scopes}
    unknown_attestations = set(operator_baselines) - known_scope_ids
    if unknown_attestations:
        raise RuntimeError(
            f"{BASELINES_ENV} references unknown scopes: "
            + ", ".join(sorted(unknown_attestations)[:20])
        )

    cutovers: list[dict[str, Any]] = []
    for scope_id_value, next_sequence in scopes:
        scope_id = str(scope_id_value)
        scan_sequences = [int(row[0]) for row in bind.execute(sa.text("""
            SELECT sequence_number FROM scan_executions
            WHERE finding_scope_id=:scope ORDER BY sequence_number
        """), {"scope": scope_id}).all()]
        allocation_rows = bind.execute(sa.text("""
            SELECT allocation.sequence_number, allocation.consumed_at,
                   scan.id IS NOT NULL AS has_scan
            FROM scope_sequence_allocations AS allocation
            LEFT JOIN scan_executions AS scan
              ON scan.finding_scope_id=allocation.scope_id
             AND scan.sequence_number=allocation.sequence_number
            WHERE allocation.scope_id=:scope ORDER BY allocation.sequence_number
        """), {"scope": scope_id}).all()
        allocation_sequences = [int(row[0]) for row in allocation_rows]

        max_scan = max(scan_sequences, default=0)
        if scan_sequences != list(range(1, max_scan + 1)) or int(next_sequence) != max_scan + 1:
            raise RuntimeError(
                f"Cannot install 0018: scope {scope_id} has non-contiguous scans or a counter mismatch. "
                "No records were changed; investigate the scope history."
            )
        if any(row[1] is None or not row[2] for row in allocation_rows):
            raise RuntimeError(
                f"Cannot install 0018: scope {scope_id} has an unconsumed or orphan allocation. "
                "No records were changed."
            )
        if len(allocation_sequences) != len(set(allocation_sequences)):
            raise RuntimeError(f"Cannot install 0018: scope {scope_id} has duplicate allocation history")

        scan_set = set(scan_sequences)
        allocation_set = set(allocation_sequences)
        if not allocation_set.issubset(scan_set):
            raise RuntimeError(f"Cannot install 0018: scope {scope_id} has an allocation without a scan")
        missing = sorted(scan_set - allocation_set)
        evidence = operator_baselines.get(scope_id.lower())
        if not missing:
            if evidence is not None:
                raise RuntimeError(
                    f"{BASELINES_ENV} contains an unnecessary attestation for scope {scope_id}; "
                    "remove it and retry."
                )
            baseline = 0
            cutovers.append({
                "scope_id": scope_id,
                "legacy_through_sequence": baseline,
                "baseline_source": "ledger_verified",
                "attested_by": None,
                "evidence_reference": None,
            })
            continue

        # Only a missing prefix can be grandfathered, and only with an explicit
        # human attestation. Missing interior/suffix allocations are corruption.
        baseline = max(missing)
        if missing != list(range(1, baseline + 1)):
            raise RuntimeError(
                f"Cannot install 0018: scope {scope_id} has missing ledger entries outside a legacy prefix: "
                f"{missing[:20]}. No records were changed."
            )
        if any(sequence <= baseline for sequence in allocation_set):
            raise RuntimeError(
                f"Cannot install 0018: scope {scope_id} has ledger allocations inside its proposed legacy prefix."
            )
        if evidence is None:
            raise RuntimeError(
                f"Cannot install 0018: scope {scope_id} has scans without ledger rows through sequence "
                f"{baseline}. Existing schema cannot prove whether these are pre-0016 history or missing "
                f"post-0016 allocations. Verify external records and provide an explicit "
                f"{BASELINES_ENV} attestation; no allocation rows were fabricated."
            )
        try:
            attested_through = int(evidence.get("through_sequence"))
        except (TypeError, ValueError):
            attested_through = -1
        approved_by = str(evidence.get("approved_by", "")).strip()
        evidence_reference = str(evidence.get("evidence_reference", "")).strip()
        if attested_through != baseline or not approved_by or not evidence_reference:
            raise RuntimeError(
                f"Legacy baseline attestation for scope {scope_id} must exactly match through_sequence="
                f"{baseline} and include non-empty approved_by and evidence_reference fields."
            )
        cutovers.append({
            "scope_id": scope_id,
            "legacy_through_sequence": baseline,
            "baseline_source": "operator_attested_legacy_prefix",
            "attested_by": approved_by[:128],
            "evidence_reference": evidence_reference[:512],
        })

    op.create_table(
        "scope_sequence_cutover_state",
        sa.Column("id", sa.SmallInteger(), primary_key=True),
        sa.Column("policy_version", sa.String(32), nullable=False),
        sa.Column("established_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_scope_sequence_cutover_singleton"),
    )
    op.create_table(
        "scope_sequence_cutovers",
        sa.Column("scope_id", sa.Uuid(), primary_key=True),
        sa.Column("legacy_through_sequence", sa.Integer(), nullable=False),
        sa.Column("baseline_source", sa.String(40), nullable=False),
        sa.Column("attested_by", sa.String(128), nullable=True),
        sa.Column("evidence_reference", sa.String(512), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("legacy_through_sequence >= 0", name="ck_scope_cutover_sequence_nonnegative"),
        sa.CheckConstraint(
            "baseline_source IN ('ledger_verified', 'operator_attested_legacy_prefix')",
            name="ck_scope_cutover_source",
        ),
        sa.CheckConstraint(
            "(baseline_source = 'ledger_verified' AND legacy_through_sequence = 0 "
            "AND attested_by IS NULL AND evidence_reference IS NULL) OR "
            "(baseline_source = 'operator_attested_legacy_prefix' AND legacy_through_sequence > 0 "
            "AND length(btrim(attested_by)) > 0 AND length(btrim(evidence_reference)) > 0)",
            name="ck_scope_cutover_attestation_shape",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"], ["finding_scopes.id"], ondelete="RESTRICT",
            name="fk_scope_sequence_cutovers_scope",
        ),
    )
    op.execute(sa.text("""
        INSERT INTO scope_sequence_cutover_state(id, policy_version)
        VALUES (1, 'm5.3b.4')
    """))
    if cutovers:
        bind.execute(sa.text("""
            INSERT INTO scope_sequence_cutovers
                (scope_id, legacy_through_sequence, baseline_source, attested_by, evidence_reference)
            VALUES (:scope_id, :legacy_through_sequence, :baseline_source, :attested_by, :evidence_reference)
        """), cutovers)


def _install_runtime_role_and_privileges(bind: sa.Connection) -> None:
    role_name = os.environ.get(RUNTIME_ROLE_ENV, "supplychainx_runtime").strip()
    password = os.environ.get(RUNTIME_PASSWORD_ENV, "")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", role_name):
        raise RuntimeError(f"{RUNTIME_ROLE_ENV} must be a simple PostgreSQL role name")
    if not password:
        raise RuntimeError(f"{RUNTIME_PASSWORD_ENV} is required to create the least-privilege runtime role")
    current_role = str(bind.scalar(sa.text("SELECT current_user")))
    if role_name == current_role:
        raise RuntimeError("Runtime database role must be distinct from the migration/owner role")
    preparer = bind.dialect.identifier_preparer
    quoted_role = preparer.quote(role_name)
    quoted_schema = preparer.quote(str(bind.scalar(sa.text("SELECT current_schema()"))))
    quoted_password = str(bind.scalar(sa.text("SELECT quote_literal(:value)"), {"value": password}))
    exists = bind.scalar(sa.text("SELECT 1 FROM pg_roles WHERE rolname=:role"), {"role": role_name})
    if exists:
        unsafe_membership = bind.scalar(sa.text("""
            SELECT EXISTS (
                SELECT 1 FROM pg_auth_members
                WHERE member=(SELECT oid FROM pg_roles WHERE rolname=:role)
            )
        """), {"role": role_name})
        unsafe_ownership = bind.scalar(sa.text("""
            SELECT EXISTS (
                SELECT 1 FROM pg_class
                WHERE relnamespace=current_schema()::regnamespace
                  AND relowner=(SELECT oid FROM pg_roles WHERE rolname=:role)
                  AND relkind IN ('r', 'p', 'S')
            ) OR EXISTS (
                SELECT 1 FROM pg_namespace
                WHERE nspname=current_schema()
                  AND nspowner=(SELECT oid FROM pg_roles WHERE rolname=:role)
            ) OR EXISTS (
                SELECT 1 FROM pg_database
                WHERE datname=current_database()
                  AND datdba=(SELECT oid FROM pg_roles WHERE rolname=:role)
            )
        """), {"role": role_name})
        if unsafe_membership or unsafe_ownership:
            raise RuntimeError(
                "Runtime database role must have no role memberships and must not own "
                "application objects, the application schema, or the database"
            )
    role_attributes = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
    if exists:
        bind.execute(sa.text(f"ALTER ROLE {quoted_role} WITH {role_attributes} PASSWORD {quoted_password}"))
    else:
        bind.execute(sa.text(f"CREATE ROLE {quoted_role} WITH {role_attributes} PASSWORD {quoted_password}"))

    database_name = preparer.quote(str(bind.scalar(sa.text("SELECT current_database()"))))
    bind.execute(sa.text(f"GRANT CONNECT ON DATABASE {database_name} TO {quoted_role}"))
    bind.execute(sa.text(f"GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_role}"))
    tables = bind.execute(sa.text("""
        SELECT tablename FROM pg_tables
        WHERE schemaname=current_schema()
          AND tablename NOT IN (
              'alembic_version', 'scope_sequence_allocations',
              'scope_sequence_cutover_state', 'scope_sequence_cutovers'
          )
    """)).scalars().all()
    for table_name in tables:
        bind.execute(sa.text(
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {quoted_schema}.{preparer.quote(table_name)} TO {quoted_role}"
        ))
    sequences = bind.execute(sa.text("""
        SELECT sequencename FROM pg_sequences WHERE schemaname=current_schema()
    """)).scalars().all()
    for sequence_name in sequences:
        bind.execute(sa.text(
            f"GRANT USAGE, SELECT ON SEQUENCE {quoted_schema}.{preparer.quote(sequence_name)} TO {quoted_role}"
        ))
    bind.execute(sa.text(f"REVOKE ALL ON TABLE {quoted_schema}.scope_sequence_allocations FROM {quoted_role}"))
    bind.execute(sa.text(f"REVOKE ALL ON TABLE {quoted_schema}.scope_sequence_cutover_state FROM {quoted_role}"))
    bind.execute(sa.text(f"REVOKE ALL ON TABLE {quoted_schema}.scope_sequence_cutovers FROM {quoted_role}"))
    bind.execute(sa.text(f"REVOKE ALL ON TABLE {quoted_schema}.alembic_version FROM {quoted_role}"))
    # Future tables are not granted to the runtime role implicitly. Their
    # migrations must grant only the DML permissions the API actually needs.

    # These trigger functions need ledger access while runtime DML does not.
    # Use a fixed schema-first search_path to prevent object shadowing.
    for function in (
        "record_scope_sequence_allocation",
        "guard_scope_sequence_allocation",
        "consume_scope_sequence_allocation",
        "validate_consumed_scope_sequence_allocation",
    ):
        bind.execute(sa.text(
            f"ALTER FUNCTION {quoted_schema}.{preparer.quote(function)}() SECURITY DEFINER"
        ))
        bind.execute(sa.text(
            f"ALTER FUNCTION {quoted_schema}.{preparer.quote(function)}() "
            f"SET search_path = {quoted_schema}, pg_catalog"
        ))


def upgrade() -> None:
    bind = op.get_bind()
    _acquire_preflight_locks(bind)
    _validate_scan_provenance(bind)
    _validate_and_record_cutover(bind)

    op.create_unique_constraint(
        "uq_scan_jobs_id_upload", "scan_jobs", ["id", "upload_id"]
    )
    op.create_foreign_key(
        "fk_scan_executions_ingestion_job_upload",
        "scan_executions",
        "scan_jobs",
        ["ingestion_job_id", "upload_id"],
        ["id", "upload_id"],
        ondelete="CASCADE",
    )
    op.execute(sa.text("""
        CREATE FUNCTION prevent_scan_provenance_reassignment() RETURNS trigger AS $$
        BEGIN
            IF OLD.upload_id IS DISTINCT FROM NEW.upload_id
               OR OLD.ingestion_job_id IS DISTINCT FROM NEW.ingestion_job_id THEN
                RAISE EXCEPTION 'scan upload and ingestion job provenance are immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scan_provenance_immutable
        BEFORE UPDATE OF upload_id, ingestion_job_id ON scan_executions
        FOR EACH ROW EXECUTE FUNCTION prevent_scan_provenance_reassignment()
    """))
    op.execute(sa.text("""
        CREATE FUNCTION prevent_protected_ledger_truncate() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'protected scope sequence history cannot be truncated';
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_protect_scope_sequence_allocation_truncate
        BEFORE TRUNCATE ON scope_sequence_allocations
        FOR EACH STATEMENT EXECUTE FUNCTION prevent_protected_ledger_truncate()
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_protect_scope_cutover_truncate
        BEFORE TRUNCATE ON scope_sequence_cutovers
        FOR EACH STATEMENT EXECUTE FUNCTION prevent_protected_ledger_truncate()
    """))
    _install_runtime_role_and_privileges(bind)


def downgrade() -> None:
    bind = op.get_bind()
    protected = bind.scalar(sa.text("""
        SELECT EXISTS (SELECT 1 FROM scan_executions)
            OR EXISTS (SELECT 1 FROM scope_sequence_allocations)
            OR EXISTS (SELECT 1 FROM scope_sequence_cutovers)
            OR EXISTS (SELECT 1 FROM finding_scopes WHERE next_sequence > 1)
    """))
    if protected:
        raise RuntimeError(
            "Cannot downgrade 0018 while scan provenance or sequence cutover history exists; "
            "preserve history and remain at head."
        )
    op.execute(sa.text("DROP TRIGGER trg_protect_scope_cutover_truncate ON scope_sequence_cutovers"))
    op.execute(sa.text("DROP TRIGGER trg_protect_scope_sequence_allocation_truncate ON scope_sequence_allocations"))
    op.execute(sa.text("DROP FUNCTION prevent_protected_ledger_truncate()"))
    op.execute(sa.text("DROP TRIGGER trg_scan_provenance_immutable ON scan_executions"))
    op.execute(sa.text("DROP FUNCTION prevent_scan_provenance_reassignment()"))
    op.drop_constraint("fk_scan_executions_ingestion_job_upload", "scan_executions", type_="foreignkey")
    op.drop_constraint("uq_scan_jobs_id_upload", "scan_jobs", type_="unique")
    op.drop_table("scope_sequence_cutovers")
    op.drop_table("scope_sequence_cutover_state")
