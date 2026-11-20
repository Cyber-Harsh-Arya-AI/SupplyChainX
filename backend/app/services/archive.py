"""Bounded ZIP validation and extraction. Uploaded files are data only."""

from __future__ import annotations

import os
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath
from uuid import UUID

from app.core.config import Settings


class ArchiveValidationError(ValueError):
    """An archive violates ingestion safety or resource limits."""


def _safe_member_name(raw_name: str) -> tuple[str, bool]:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ArchiveValidationError("Archive contains an invalid path")
    if raw_name.startswith("/") or (len(raw_name) >= 2 and raw_name[1] == ":"):
        raise ArchiveValidationError("Archive contains an absolute path")
    is_directory = raw_name.endswith("/")
    trimmed_name = raw_name[:-1] if raw_name.endswith("/") else raw_name
    parts = trimmed_name.split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ArchiveValidationError("Archive contains an unsafe path")
    if ":" in parts[0]:
        raise ArchiveValidationError("Archive contains a drive-qualified path")
    if len(parts) > 32 or any(len(part) > 255 for part in parts):
        raise ArchiveValidationError("Archive path exceeds limits")
    return "/".join(parts), is_directory


def validate_zip_archive(archive_path: Path, settings: Settings) -> None:
    if archive_path.stat().st_size > settings.max_upload_bytes:
        raise ArchiveValidationError("Archive exceeds the upload size limit")
    try:
        with zipfile.ZipFile(archive_path) as archive:
            entries = archive.infolist()
            if not entries:
                raise ArchiveValidationError("Archive is empty")
            if len(entries) > settings.max_archive_files:
                raise ArchiveValidationError("Archive contains too many files")
            total_size = 0
            seen: set[str] = set()
            for entry in entries:
                normalized, is_directory = _safe_member_name(entry.filename)
                key = normalized.casefold()
                if key in seen:
                    raise ArchiveValidationError("Archive contains duplicate paths")
                seen.add(key)
                mode = (entry.external_attr >> 16) & 0xFFFF
                kind = stat.S_IFMT(mode)
                allowed_kinds = {0, stat.S_IFREG, stat.S_IFDIR}
                if kind not in allowed_kinds or (is_directory and kind == stat.S_IFREG):
                    raise ArchiveValidationError("Archive contains a link or special file")
                if entry.flag_bits & 0x1:
                    raise ArchiveValidationError("Encrypted archives are not supported")
                if entry.file_size < 0 or entry.file_size > settings.max_archive_file_bytes:
                    raise ArchiveValidationError("Archive member exceeds the file size limit")
                total_size += entry.file_size
                if total_size > settings.max_archive_expanded_bytes:
                    raise ArchiveValidationError("Archive exceeds the expanded size limit")
                if entry.file_size and entry.compress_size == 0:
                    raise ArchiveValidationError("Archive compression ratio exceeds limits")
                if entry.compress_size and entry.file_size > entry.compress_size * settings.max_archive_compression_ratio:
                    raise ArchiveValidationError("Archive compression ratio exceeds limits")
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise ArchiveValidationError("File is not a valid, readable ZIP archive") from exc


def extract_zip_archive(archive_path: Path, destination: Path, settings: Settings) -> None:
    """Extract to a newly-created private directory, with actual byte accounting."""
    validate_zip_archive(archive_path, settings)
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    total_written = 0
    try:
        with zipfile.ZipFile(archive_path) as archive:
            for entry in archive.infolist():
                relative_name, is_directory = _safe_member_name(entry.filename)
                target = destination.joinpath(*PurePosixPath(relative_name).parts)
                if not target.resolve().is_relative_to(destination.resolve()):
                    raise ArchiveValidationError("Archive path escapes extraction directory")
                if is_directory:
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                descriptor = os.open(target, flags, 0o600)
                member_written = 0
                try:
                    with os.fdopen(descriptor, "wb") as output, archive.open(entry) as source:
                        while chunk := source.read(64 * 1024):
                            member_written += len(chunk)
                            total_written += len(chunk)
                            if member_written > settings.max_archive_file_bytes:
                                raise ArchiveValidationError("Archive member exceeds the file size limit")
                            if total_written > settings.max_archive_expanded_bytes:
                                raise ArchiveValidationError("Archive exceeds the expanded size limit")
                            output.write(chunk)
                except Exception:
                    # fdopen owns the descriptor once created; unlink only our generated target.
                    target.unlink(missing_ok=True)
                    raise
                if member_written != entry.file_size:
                    raise ArchiveValidationError("Archive member size does not match its metadata")
    except Exception:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def upload_path(storage_dir: str, upload_id: UUID) -> Path:
    return Path(storage_dir).resolve() / "archives" / f"{upload_id}.zip"


def workspace_path(storage_dir: str, job_id: UUID) -> Path:
    return Path(storage_dir).resolve() / "workspaces" / str(job_id)
