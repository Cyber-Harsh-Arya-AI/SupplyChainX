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
