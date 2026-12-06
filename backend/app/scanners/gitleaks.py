"""Gitleaks directory scanning with a strict secret-redaction boundary."""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from app.scanners.base import ScannerExecutionError, run_scanner, require_success


@dataclass(frozen=True)
class GitleaksFinding:
    rule_id: str
    title: str
    file_path: str
    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None
    fingerprint: str
    sanitized_evidence: dict[str, object]


@dataclass(frozen=True)
class GitleaksScanResult:
    findings: tuple[GitleaksFinding, ...]
    duration_seconds: float
    stdout_sha256: str
    stderr_sha256: str


def scanner_version(
    executable: str,
    work_dir: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
) -> str:
    result = require_success(
        run_scanner(
            executable,
            ["version"],
            cwd=work_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            progress_callback=progress_callback,
        )
    )
    version = result.stdout.decode("utf-8", errors="replace").strip()
    if not version or len(version) > 64 or any(char not in "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-+" for char in version):
        raise ScannerExecutionError("scanner_version_invalid", "Gitleaks returned an invalid version string")
    return version.removeprefix("v")


def _safe_text(value: Any, secrets: tuple[str, ...], *, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    safe = value
    for secret in secrets:
        safe = safe.replace(secret, "[REDACTED]")
    return safe[:limit]


def _coordinate(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2_147_483_647:
        return value
    return None


def _relative_file_path(value: Any, repository: Path, secrets: tuple[str, ...]) -> str:
    raw = _safe_text(value, secrets, limit=4096).replace("\\", "/")
    if not raw or "\x00" in raw:
        raise ScannerExecutionError("gitleaks_invalid_document", "Gitleaks finding had an invalid file path")
    root = repository.resolve(strict=True)
    path = Path(raw)
    try:
        if path.is_absolute():
            resolved = path.resolve(strict=False)
            if not resolved.is_relative_to(root):
                raise ValueError
            relative = resolved.relative_to(root)
        else:
            relative = Path(PurePosixPath(raw))
            if ".." in relative.parts:
                raise ValueError
    except (OSError, ValueError) as exc:
        raise ScannerExecutionError("gitleaks_invalid_document", "Gitleaks finding path escaped the repository") from None
    rendered = relative.as_posix()
    if rendered in {"", "."} or len(rendered) > 2048:
        raise ScannerExecutionError("gitleaks_invalid_document", "Gitleaks finding path was empty or too long")
    return rendered


def _parse_report(document: Any, repository: Path) -> tuple[GitleaksFinding, ...]:
    if not isinstance(document, list):
        raise ScannerExecutionError("gitleaks_invalid_document", "Gitleaks JSON report must be an array")
    secrets = tuple(
        value
        for item in document
        if isinstance(item, dict)
        for value in (item.get("Secret"),)
        if isinstance(value, str) and value and value.casefold() != "redacted"
    )
    findings: list[GitleaksFinding] = []
    seen: set[str] = set()
    for item in document:
        if not isinstance(item, dict):
            raise ScannerExecutionError("gitleaks_invalid_document", "Gitleaks finding was malformed")
        rule_id = _safe_text(item.get("RuleID"), secrets, limit=255)
        title = _safe_text(item.get("Description"), secrets, limit=1024)
        if not rule_id:
            raise ScannerExecutionError("gitleaks_invalid_document", "Gitleaks finding did not include a rule ID")
        file_path = _relative_file_path(item.get("File"), repository, secrets)
        start_line = _coordinate(item.get("StartLine"))
        end_line = _coordinate(item.get("EndLine"))
        start_column = _coordinate(item.get("StartColumn"))
        end_column = _coordinate(item.get("EndColumn"))
        identity = {
            "source": "gitleaks",
            "rule_id": rule_id,
            "file_path": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "start_column": start_column,
            "end_column": end_column,
        }
        fingerprint = hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        tags = item.get("Tags", [])
        safe_tags = [
            _safe_text(tag, secrets, limit=64)
            for tag in tags[:32]
            if isinstance(tag, str)
        ] if isinstance(tags, list) else []
        entropy = item.get("Entropy")
        safe_entropy = float(entropy) if isinstance(entropy, (int, float)) and math.isfinite(entropy) else None
        evidence: dict[str, object] = {"redacted": True, "excerpt": "[REDACTED]", "tags": safe_tags}
        if safe_entropy is not None:
            evidence["entropy"] = safe_entropy
        findings.append(
            GitleaksFinding(
                rule_id=rule_id,
                title=title or rule_id,
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                start_column=start_column,
                end_column=end_column,
                fingerprint=fingerprint,
                sanitized_evidence=evidence,
            )
        )
    return tuple(findings)


def scan_repository(
    executable: str,
    repository: Path,
    work_dir: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
) -> GitleaksScanResult:
    repository = repository.resolve(strict=True)
    work_dir = work_dir.resolve(strict=True)
    if not repository.is_dir() or not work_dir.is_dir() or repository.is_symlink() or work_dir.is_symlink():
        raise ScannerExecutionError("gitleaks_input_invalid", "Gitleaks input directory failed validation")

    trusted_config = work_dir / "gitleaks-defaults.toml"
    descriptor = os.open(trusted_config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as config_file:
        config_file.write('title = "SupplyChainX managed Gitleaks rules"\n[extend]\nuseDefault = true\n')

    result = run_scanner(
        executable,
        [
            "dir",
            "--config", str(trusted_config),
            "--report-format", "json",
            "--report-path", "-",
            "--redact=100",
            "--no-banner",
            "--no-color",
            "--log-level", "fatal",
            "--max-archive-depth", "0",
            str(repository),
        ],
        cwd=work_dir,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        progress_callback=progress_callback,
    )
    try:
        document = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScannerExecutionError(
            "gitleaks_invalid_json", "Gitleaks returned malformed JSON", duration_seconds=result.duration_seconds
        ) from None
    findings = _parse_report(document, repository)
    if result.exit_code != 0 and not (result.exit_code == 1 and findings):
        raise ScannerExecutionError(
            "scanner_nonzero_exit",
            f"Gitleaks exited with code {result.exit_code} without valid findings",
            duration_seconds=result.duration_seconds,
        )
    return GitleaksScanResult(
        findings=findings,
        duration_seconds=result.duration_seconds,
        stdout_sha256=hashlib.sha256(result.stdout).hexdigest(),
        stderr_sha256=hashlib.sha256(result.stderr).hexdigest(),
    )
