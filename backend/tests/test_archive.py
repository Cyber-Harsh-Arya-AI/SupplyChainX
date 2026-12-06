import stat
import zipfile

import pytest

from app.core.config import get_settings
from app.services.archive import ArchiveValidationError, extract_zip_archive, validate_zip_archive


def _settings(**updates):
    return get_settings().model_copy(update=updates)


def _archive(path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, contents in entries:
            archive.writestr(name, contents)


def test_valid_archive_extracts_with_private_permissions(tmp_path):
    source = tmp_path / "source.zip"
    destination = tmp_path / "workspace"
    _archive(source, [("package/readme.txt", b"safe data")])

    extract_zip_archive(source, destination, _settings())

    assert (destination / "package/readme.txt").read_bytes() == b"safe data"
    assert destination.stat().st_mode & 0o777 == 0o700
    assert (destination / "package/readme.txt").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("name", ["../escape.txt", "/absolute.txt", "C:/drive.txt", "folder\\escape.txt", "a/./b.txt"])
def test_archive_rejects_unsafe_paths(tmp_path, name):
    source = tmp_path / "bad.zip"
    _archive(source, [(name, b"data")])
    with pytest.raises(ArchiveValidationError):
        validate_zip_archive(source, _settings())


@pytest.mark.parametrize(
    "names",
    [
        [("same.txt", b"one"), ("same.txt", b"two")],
        [("Readme.txt", b"one"), ("README.TXT", b"two")],
        [("parent", b"file"), ("parent/child.txt", b"child")],
        [("parent/child.txt", b"child"), ("parent", b"file")],
    ],
)
def test_archive_rejects_duplicate_and_conflicting_paths(tmp_path, names):
    source = tmp_path / "conflict.zip"
    _archive(source, names)
    with pytest.raises(ArchiveValidationError):
        validate_zip_archive(source, _settings())


@pytest.mark.parametrize("name", ["//server/share/file", "C:relative.txt", "folder/C:relative.txt"])
def test_archive_rejects_unc_and_drive_relative_paths(tmp_path, name):
    source = tmp_path / "qualified.zip"
    _archive(source, [(name, b"data")])
    with pytest.raises(ArchiveValidationError):
        validate_zip_archive(source, _settings())


def test_archive_rejects_symlink_and_resource_excess(tmp_path):
    source = tmp_path / "link.zip"
    info = zipfile.ZipInfo("link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr(info, "target")
    with pytest.raises(ArchiveValidationError, match="link or special"):
        validate_zip_archive(source, _settings())

    _archive(source, [("a", b"1234"), ("b", b"1234")])
    with pytest.raises(ArchiveValidationError, match="expanded size"):
        validate_zip_archive(source, _settings(max_archive_expanded_bytes=6))


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFSOCK])
def test_archive_rejects_link_and_special_file_types(tmp_path, kind):
    source = tmp_path / "special.zip"
    info = zipfile.ZipInfo("special")
    info.external_attr = (kind | 0o600) << 16
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr(info, "target")
    with pytest.raises(ArchiveValidationError, match="link or special"):
        validate_zip_archive(source, _settings())


def test_archive_limits_compressed_size_file_count_member_size_and_ratio(tmp_path):
    source = tmp_path / "limits.zip"
    _archive(source, [("repeat.txt", b"x" * 1024), ("two.txt", b"small")])
    with pytest.raises(ArchiveValidationError, match="upload size"):
        validate_zip_archive(source, _settings(max_upload_bytes=64))
    with pytest.raises(ArchiveValidationError, match="too many files"):
        validate_zip_archive(source, _settings(max_archive_files=1))
    with pytest.raises(ArchiveValidationError, match="file size"):
        validate_zip_archive(source, _settings(max_archive_file_bytes=512))
    with pytest.raises(ArchiveValidationError, match="compression ratio"):
        validate_zip_archive(source, _settings(max_archive_compression_ratio=2))


def test_archive_rejects_encrypted_flag_and_corrupt_central_directory(tmp_path):
    source = tmp_path / "encrypted.zip"
    _archive(source, [("file.txt", b"data")])
    data = bytearray(source.read_bytes())
    local_offset = data.index(b"PK\x03\x04")
    central_offset = data.index(b"PK\x01\x02")
    data[local_offset + 6] |= 0x01
    data[central_offset + 8] |= 0x01
    source.write_bytes(data)
    with pytest.raises(ArchiveValidationError, match="Encrypted"):
        validate_zip_archive(source, _settings())

    _archive(source, [("file.txt", b"data")])
    data = bytearray(source.read_bytes())
    eocd_offset = data.rfind(b"PK\x05\x06")
    data[eocd_offset] = 0
    source.write_bytes(data)
    with pytest.raises(ArchiveValidationError, match="valid, readable ZIP"):
        validate_zip_archive(source, _settings())


def test_failed_extraction_removes_partial_workspace(tmp_path):
    source = tmp_path / "corrupt.zip"
    destination = tmp_path / "workspace"
    _archive(source, [("file", b"payload")])
    with zipfile.ZipFile(source) as archive:
        data = bytearray(source.read_bytes())
        entry = archive.infolist()[0]
    # Corrupt the payload after central-directory metadata has passed preflight.
    offset = entry.header_offset + 30 + len(entry.filename.encode()) + len(entry.extra)
    data[offset] ^= 0xFF
    source.write_bytes(data)

    with pytest.raises(Exception):
        extract_zip_archive(source, destination, _settings())
    assert not destination.exists()
