"""Semgrep runner with trusted rules and bounded, redacted evidence."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from app.scanners.base import ScannerExecutionError, require_success, run_scanner

MAX_EVIDENCE_CHARS = 2000
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b[A-Z0-9_-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_-]*\b\s*[:=]\s*)(['\"]?)[^\s,;)'\"]{4,}"
)
_KNOWN_TOKEN = re.compile(
    r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16})\b"
)
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.DOTALL,
)


@dataclass(frozen=True)
class SemgrepFinding:
    rule_id: str
    title: str
    severity: str | None
    confidence: str | None
    file_path: str
    start_line: int | None
    end_line: int | None
    start_column: int | None
    end_column: int | None
    fingerprint: str
    sanitized_evidence: dict[str, object]


@dataclass(frozen=True)
class SemgrepScanResult:
    findings: tuple[SemgrepFinding, ...]
    duration_seconds: float
    stdout_sha256: str
    stderr_sha256: str
    ruleset_sha256: str


def _safe_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", "")[:limit]


def _redact_code(value: Any) -> tuple[str, bool]:
    text = _safe_text(value, MAX_EVIDENCE_CHARS * 2)
    original = text
    text = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)
    text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _BEARER.sub(r"\1 [REDACTED]", text)
    text = _KNOWN_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _JWT.sub("[REDACTED TOKEN]", text)
    return text[:MAX_EVIDENCE_CHARS], text != original


def _coordinate(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2_147_483_647:
        return value
    return None


def _safe_path(value: Any, repository: Path) -> str:
    raw = _safe_text(value, 4096).replace("\\", "/")
    if not raw or "\x00" in raw:
        raise ScannerExecutionError("semgrep_invalid_document", "Semgrep result had an invalid file path")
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
    except (OSError, ValueError):
        raise ScannerExecutionError("semgrep_invalid_document", "Semgrep result path escaped the repository") from None
    rendered = relative.as_posix()
    if rendered in {"", "."} or len(rendered) > 2048:
        raise ScannerExecutionError("semgrep_invalid_document", "Semgrep result path was empty or too long")
    return rendered


def _normalize_string_metadata(value: Any) -> list[str]:
    if isinstance(value, str):
        return [_safe_text(value, 256)]
    if isinstance(value, list):
        return [_safe_text(item, 256) for item in value[:32] if isinstance(item, str)]
    return []


def _parse_results(document: Any, repository: Path, ruleset_sha256: str) -> tuple[SemgrepFinding, ...]:
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise ScannerExecutionError("semgrep_invalid_document", "Semgrep JSON report must contain a results array")
    errors = document.get("errors", [])
    if not isinstance(errors, list):
        raise ScannerExecutionError("semgrep_invalid_document", "Semgrep JSON errors field was malformed")
    if errors:
        # Error text may include repository source; never include it in the exception.
        raise ScannerExecutionError("semgrep_scan_errors", "Semgrep reported one or more scan errors")

    findings: list[SemgrepFinding] = []
    seen: set[str] = set()
    for result in document["results"]:
        if not isinstance(result, dict):
            raise ScannerExecutionError("semgrep_invalid_document", "Semgrep finding was malformed")
        extra = result.get("extra")
        if not isinstance(extra, dict):
            raise ScannerExecutionError("semgrep_invalid_document", "Semgrep finding metadata was malformed")
        rule_id = _safe_text(result.get("check_id"), 255)
        if not rule_id:
            raise ScannerExecutionError("semgrep_invalid_document", "Semgrep finding did not include a rule ID")
        file_path = _safe_path(result.get("path"), repository)
        start = result.get("start") if isinstance(result.get("start"), dict) else {}
        end = result.get("end") if isinstance(result.get("end"), dict) else {}
        start_line = _coordinate(start.get("line"))
        end_line = _coordinate(end.get("line"))
        start_column = _coordinate(start.get("col"))
        end_column = _coordinate(end.get("col"))
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        message, message_redacted = _redact_code(extra.get("message"))
        excerpt, excerpt_redacted = _redact_code(extra.get("lines"))
        severity_value = extra.get("severity")
        confidence_value = metadata.get("confidence")
        severity = _safe_text(severity_value, 32).casefold() if isinstance(severity_value, str) else None
        confidence = _safe_text(confidence_value, 32).casefold() if isinstance(confidence_value, str) else None
        cwe = _normalize_string_metadata(metadata.get("cwe"))
        owasp = _normalize_string_metadata(metadata.get("owasp"))
        technology = _normalize_string_metadata(metadata.get("technology"))
        rule_name = _safe_text(metadata.get("rule_name"), 256) or rule_id
        identity = {
            "rule_id": rule_id,
            "path": file_path,
            "start_line": start_line,
            "start_column": start_column,
            "excerpt": " ".join(excerpt.split()),
        }
        fingerprint = hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        evidence: dict[str, object] = {
            "excerpt": excerpt,
            "redacted": message_redacted or excerpt_redacted,
            "ruleset_sha256": ruleset_sha256,
            "rule_name": rule_name,
        }
        if cwe:
            evidence["cwe"] = cwe
        if owasp:
            evidence["owasp"] = owasp
        if technology:
            evidence["technology"] = technology
        findings.append(
            SemgrepFinding(
                rule_id=rule_id,
                title=message or rule_name,
                severity=severity,
                confidence=confidence,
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
            ["--version"],
            cwd=work_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            progress_callback=progress_callback,
        )
    )
    version = result.stdout.decode("utf-8", errors="replace").strip()
    if not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+(?:[.+-][0-9A-Za-z.-]+)?", version):
        raise ScannerExecutionError("scanner_version_invalid", "Semgrep returned an invalid version string")
    return version.removeprefix("v")


def scan_repository(
    executable: str,
    rules_path: Path,
    repository: Path,
    work_dir: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
) -> SemgrepScanResult:
    if repository.is_symlink() or work_dir.is_symlink() or rules_path.is_symlink():
        raise ScannerExecutionError("semgrep_input_invalid", "Semgrep input or trusted rules failed validation")
    try:
        repository = repository.resolve(strict=True)
        work_dir = work_dir.resolve(strict=True)
        rules_path = rules_path.resolve(strict=True)
        if not repository.is_dir() or not work_dir.is_dir() or not rules_path.is_file():
            raise OSError
        rules_bytes = rules_path.read_bytes()
    except OSError:
        raise ScannerExecutionError("semgrep_input_invalid", "Semgrep input or trusted rules failed validation") from None
    if len(rules_bytes) > 1024 * 1024:
        raise ScannerExecutionError("semgrep_input_invalid", "Trusted Semgrep rules exceed the size limit")
    ruleset_sha256 = hashlib.sha256(rules_bytes).hexdigest()
    result = run_scanner(
        executable,
        [
            "scan",
            "--config", str(rules_path),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--jobs=1",
            "--max-memory=512",
            "--timeout=5",
            "--timeout-threshold=3",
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
            "semgrep_invalid_json", "Semgrep returned malformed JSON", duration_seconds=result.duration_seconds
        ) from None
    if result.exit_code != 0:
        raise ScannerExecutionError(
            "scanner_nonzero_exit",
            f"Semgrep exited with code {result.exit_code}",
            duration_seconds=result.duration_seconds,
        )
    findings = _parse_results(document, repository, ruleset_sha256)
    return SemgrepScanResult(
        findings=findings,
        duration_seconds=result.duration_seconds,
        stdout_sha256=hashlib.sha256(result.stdout).hexdigest(),
        stderr_sha256=hashlib.sha256(result.stderr).hexdigest(),
        ruleset_sha256=ruleset_sha256,
    )
