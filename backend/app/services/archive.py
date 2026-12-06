"""Bounded ZIP validation and extraction. Uploaded files are data only."""

from __future__ import annotations

import os
import shutil
import stat
import struct
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from uuid import UUID

from app.core.config import Settings


class ArchiveValidationError(ValueError):
    """An archive violates ingestion safety or resource limits."""


def _preflight_entry_count(archive_path: Path, max_entries: int) -> None:
    """Count central-directory records before ZipFile materializes ZipInfo objects."""
    file_size = archive_path.stat().st_size
    tail_size = min(file_size, 22 + 65535)
    with archive_path.open("rb") as archive_file:
        archive_file.seek(file_size - tail_size)
        tail = archive_file.read(tail_size)

        eocd_offset = -1
        eocd: tuple[bytes, int, int, int, int, int, int, int] | None = None
        search_at = len(tail)
        while True:
            candidate = tail.rfind(b"PK\x05\x06", 0, search_at)
            if candidate < 0:
                break
            search_at = candidate
            if candidate + 22 > len(tail):
                continue
            parsed = struct.unpack_from("<4s4H2LH", tail, candidate)
            comment_length = parsed[-1]
            if candidate + 22 + comment_length == len(tail):
                eocd_offset = file_size - tail_size + candidate
                eocd = parsed
                break
        if eocd is None:
            raise ArchiveValidationError("File is not a valid, readable ZIP archive")

        _, disk_number, directory_disk, disk_entries, total_entries, directory_size, _directory_offset, _comment = eocd
        if disk_number != 0 or directory_disk != 0 or disk_entries != total_entries:
            raise ArchiveValidationError("Multi-disk ZIP archives are not supported")
        if total_entries == 0xFFFF:
            raise ArchiveValidationError("Archive contains too many files")
        if directory_size == 0xFFFFFFFF:
            raise ArchiveValidationError("ZIP64 central directories are not supported")
        if total_entries > max_entries:
            raise ArchiveValidationError("Archive contains too many files")

        directory_start = eocd_offset - directory_size
        if directory_start < 0:
            raise ArchiveValidationError("File is not a valid, readable ZIP archive")
        if eocd_offset >= 20:
            archive_file.seek(eocd_offset - 20)
            if archive_file.read(4) == b"PK\x06\x07":
                raise ArchiveValidationError("ZIP64 archives are not supported")

        archive_file.seek(directory_start)
        consumed = 0
        actual_entries = 0
        while consumed < directory_size:
            fixed_header = archive_file.read(46)
            if len(fixed_header) != 46 or fixed_header[:4] != b"PK\x01\x02":
                raise ArchiveValidationError("File is not a valid, readable ZIP archive")
            name_length, extra_length, comment_length = struct.unpack_from("<HHH", fixed_header, 28)
            record_size = 46 + name_length + extra_length + comment_length
            if record_size > directory_size - consumed:
                raise ArchiveValidationError("File is not a valid, readable ZIP archive")
            archive_file.seek(name_length + extra_length + comment_length, os.SEEK_CUR)
            consumed += record_size
            actual_entries += 1
            if actual_entries > max_entries:
                raise ArchiveValidationError("Archive contains too many files")
        if consumed != directory_size or actual_entries != total_entries:
            raise ArchiveValidationError("File is not a valid, readable ZIP archive")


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
    if any(":" in part for part in parts):
        raise ArchiveValidationError("Archive contains a drive-qualified path")
    if len(parts) > 32 or any(len(part) > 255 for part in parts):
        raise ArchiveValidationError("Archive path exceeds limits")
    return "/".join(parts), is_directory


def validate_zip_archive(
    archive_path: Path,
    settings: Settings,
    progress_callback: Callable[[], None] | None = None,
) -> int:
    if archive_path.stat().st_size > settings.max_upload_bytes:
        raise ArchiveValidationError("Archive exceeds the upload size limit")
    try:
        _preflight_entry_count(archive_path, settings.max_archive_files)
        with zipfile.ZipFile(archive_path) as archive:
            entries = archive.infolist()
            if not entries:
                raise ArchiveValidationError("Archive is empty")
            if len(entries) > settings.max_archive_files:
                raise ArchiveValidationError("Archive contains too many files")
            total_size = 0
            seen: set[str] = set()
            files: set[str] = set()
            for entry in entries:
                if progress_callback is not None:
                    progress_callback()
                normalized, is_directory = _safe_member_name(entry.filename)
                key = normalized.casefold()
                if key in seen:
                    raise ArchiveValidationError("Archive contains duplicate paths")
                seen.add(key)
                if not is_directory:
                    parent_parts = key.split("/")[:-1]
                    if any("/".join(parent_parts[:index]) in files for index in range(1, len(parent_parts) + 1)):
                        raise ArchiveValidationError("Archive contains a file/child path conflict")
                    if any(existing.startswith(f"{key}/") for existing in files):
                        raise ArchiveValidationError("Archive contains a file/child path conflict")
                    files.add(key)
                mode = (entry.external_attr >> 16) & 0xFFFF
                kind = stat.S_IFMT(mode)
                allowed_kinds = {0, stat.S_IFREG, stat.S_IFDIR}
                if (
                    kind not in allowed_kinds
                    or (is_directory and kind == stat.S_IFREG)
                    or (not is_directory and kind == stat.S_IFDIR)
                ):
                    raise ArchiveValidationError("Archive contains a link or special file")
                if entry.flag_bits & 0x1:
                    raise ArchiveValidationError("Encrypted archives are not supported")
                if entry.file_size < 0 or entry.file_size > settings.max_archive_file_bytes:
                    raise ArchiveValidationError("Archive member exceeds the file size limit")
                supported_compression = {
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                    zipfile.ZIP_BZIP2,
                    zipfile.ZIP_LZMA,
                }
                if entry.compress_type not in supported_compression:
                    raise ArchiveValidationError("Archive uses an unsupported compression method")
                total_size += entry.file_size
                if total_size > settings.max_archive_expanded_bytes:
                    raise ArchiveValidationError("Archive exceeds the expanded size limit")
                if entry.file_size and entry.compress_size == 0:
                    raise ArchiveValidationError("Archive compression ratio exceeds limits")
                if entry.compress_size and entry.file_size > entry.compress_size * settings.max_archive_compression_ratio:
                    raise ArchiveValidationError("Archive compression ratio exceeds limits")
            return total_size
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise ArchiveValidationError("File is not a valid, readable ZIP archive") from exc


def extract_zip_archive(
    archive_path: Path,
    destination: Path,
    settings: Settings,
    progress_callback: Callable[[], None] | None = None,
) -> int:
    """Extract to a newly-created private directory, with actual byte accounting."""
    validate_zip_archive(archive_path, settings, progress_callback)
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    total_written = 0
    try:
        with zipfile.ZipFile(archive_path) as archive:
            for entry in archive.infolist():
                if progress_callback is not None:
                    progress_callback()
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
                            if progress_callback is not None:
                                progress_callback()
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
        return total_written
    except Exception:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def upload_path(storage_dir: str, upload_id: UUID) -> Path:
    return Path(storage_dir).resolve() / "archives" / f"{upload_id}.zip"


def workspace_path(storage_dir: str, job_id: UUID) -> Path:
    return Path(storage_dir).resolve() / "workspaces" / str(job_id)


def workspace_attempt_path(storage_dir: str, job_id: UUID, attempt: int) -> Path:
    return workspace_path(storage_dir, job_id) / f"attempt-{attempt}"


def remove_workspace_attempt(storage_dir: str, job_id: UUID, attempt: int) -> None:
    root = Path(storage_dir).resolve() / "workspaces"
    target = workspace_attempt_path(storage_dir, job_id, attempt)
    if not target.parent.resolve(strict=False).is_relative_to(root):
        raise ValueError("Workspace path escaped configured storage")
    if target.is_symlink():
        target.unlink(missing_ok=True)
    else:
        if not target.resolve(strict=False).is_relative_to(root):
            raise ValueError("Workspace path escaped configured storage")
        shutil.rmtree(target, ignore_errors=True)
