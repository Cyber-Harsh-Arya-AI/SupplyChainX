from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _clean_identity(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError("Target identity must be 1-512 printable characters")
    return cleaned


class FindingScopeEnroll(BaseModel):
    target_identity: str = Field(min_length=1, max_length=512)

    validate_identity = field_validator("target_identity")(_clean_identity)


class FindingScopeRollover(FindingScopeEnroll):
    retirement_reason: str = Field(min_length=1, max_length=512)

    @field_validator("retirement_reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
            raise ValueError("Retirement reason must be printable and non-empty")
        return cleaned


class FindingScopeRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: int
    generation: int
    target_identity: str
    lineage_policy: str
    lifecycle_policy_version: str
    next_sequence: int
    created_at: datetime
    updated_at: datetime
    retired_at: datetime | None
    retirement_reason: str | None
