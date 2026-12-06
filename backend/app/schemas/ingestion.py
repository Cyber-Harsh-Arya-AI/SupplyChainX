from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ScanJobRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: int
    upload_id: UUID
    status: str
    error_code: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class RepositoryUploadRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: int
    finding_scope_id: UUID | None = None
    lineage_policy: str | None = None
    original_filename: str
    archive_sha256: str
    archive_size_bytes: int
    created_at: datetime


class UploadAccepted(BaseModel):
    upload: RepositoryUploadRead
    job: ScanJobRead
