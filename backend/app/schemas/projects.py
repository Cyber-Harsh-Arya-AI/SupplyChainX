from datetime import datetime
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _normalize_name(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value:
        raise ValueError("Project name cannot be blank")
    return value


def _validate_repository_url(value: str | None) -> str | None:
    if value is None:
        return value
    if len(value) > 2048:
        raise ValueError("Repository URL is too long")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
    except ValueError as exc:
        raise ValueError("Repository URL is invalid") from exc
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Repository URL must be HTTPS and must not contain credentials or query data")
    return value


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    repository_url: str | None = Field(default=None, max_length=2048)

    normalize_name = field_validator("name")(_normalize_name)
    validate_repository_url = field_validator("repository_url")(_validate_repository_url)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    repository_url: str | None = Field(default=None, max_length=2048)

    normalize_name = field_validator("name")(_normalize_name)
    validate_repository_url = field_validator("repository_url")(_validate_repository_url)


class ProjectRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    repository_url: str | None
    created_at: datetime
    updated_at: datetime
