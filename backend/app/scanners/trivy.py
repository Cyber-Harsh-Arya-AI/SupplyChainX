"""Offline, misconfiguration-only Trivy integration for extracted repositories."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from pathlib import PureWindowsPath
from typing import Any

from app.scanners.base import ScannerExecutionError, require_success, run_scanner

TRIVY_VERSION = "0.76.2"
SUPPORTED_MISCONFIG_SCANNERS = frozenset({
    "azure-arm", "cloudformation", "dockerfile", "helm", "kubernetes", "terraform",
    "terraformplan-json", "terraformplan-snapshot", "ansible",
})
MAX_TEXT_CHARS = 1024
MAX_EVIDENCE_CHARS = 4096
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b[A-Z0-9_-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_-]*\b\s*[:=]\s*)[^\s,;)]+"
)
_KNOWN_TOKEN = re.compile(
    r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16})\b"
)
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.DOTALL
)


@dataclass(frozen=True)
class TrivyFinding:
    rule_id: str
    title: str
    severity: str | None
    file_path: str
    start_line: int | None
    end_line: int | None
    fingerprint: str
    sanitized_evidence: dict[str, object]


@dataclass(frozen=True)
class TrivyScanResult:
    findings: tuple[TrivyFinding, ...]
    duration_seconds: float
    stdout_sha256: str
    stderr_sha256: str
    stdout_bytes: int
    stderr_bytes: int


def _safe_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str):
        return ""
    text = value.replace("\x00", "")
    text = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)
    text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _BEARER.sub(r"\1 [REDACTED]", text)
    text = _KNOWN_TOKEN.sub("[REDACTED TOKEN]", text)
    text = _JWT.sub("[REDACTED TOKEN]", text)
    return text[:limit]


def _coordinate(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 2_147_483_647:
        return value
    return None


def _safe_path(value: Any, repository: Path) -> str:
    raw = _safe_text(value, 4096).replace("\\", "/")
    if not raw or "\x00" in raw or raw.startswith("//") or PureWindowsPath(raw).drive:
        raise ScannerExecutionError("trivy_invalid_document", "Trivy finding had an invalid file path")
    root = repository.resolve(strict=True)
    try:
        path = Path(raw)
        if path.is_absolute():
            resolved = path.resolve(strict=False)
            if not resolved.is_relative_to(root):
                raise ValueError
            relative = resolved.relative_to(root)
        else:
            relative = Path(PurePosixPath(raw))
            if ".." in relative.parts or relative.is_absolute():
                raise ValueError
            resolved = (root / relative).resolve(strict=False)
            if not resolved.is_relative_to(root):
                raise ValueError
            relative = resolved.relative_to(root)
    except (OSError, ValueError):
        raise ScannerExecutionError("trivy_invalid_document", "Trivy finding path escaped the repository") from None
    rendered = relative.as_posix()
    if rendered in {"", "."} or len(rendered) > 2048:
        raise ScannerExecutionError("trivy_invalid_document", "Trivy finding path was empty or too long")
    return rendered


def _parse_findings(document: Any, repository: Path) -> tuple[TrivyFinding, ...]:
    if (
        not isinstance(document, dict)
        or "Results" not in document
        or (document["Results"] is not None and not isinstance(document["Results"], list))
    ):
        raise ScannerExecutionError("trivy_invalid_document", "Trivy JSON report must contain a Results array")
    findings: list[TrivyFinding] = []
    seen: set[str] = set()
    for result in document.get("Results") or []:
        if not isinstance(result, dict):
            raise ScannerExecutionError("trivy_invalid_document", "Trivy result entry was malformed")
        misconfigurations = result.get("Misconfigurations") or []
        if not isinstance(misconfigurations, list):
            raise ScannerExecutionError("trivy_invalid_document", "Trivy misconfiguration results were malformed")
        for item in misconfigurations:
            if not isinstance(item, dict):
                raise ScannerExecutionError("trivy_invalid_document", "Trivy finding was malformed")
            rule_id = _safe_text(item.get("AVDID") or item.get("ID"), 255)
            if not rule_id:
                raise ScannerExecutionError("trivy_invalid_document", "Trivy finding did not include a check ID")
            metadata = item.get("CauseMetadata") if isinstance(item.get("CauseMetadata"), dict) else {}
            target = result.get("Target")
            file_path = _safe_path(target, repository)
            start_line = _coordinate(metadata.get("StartLine"))
            end_line = _coordinate(metadata.get("EndLine"))
            severity_value = item.get("Severity")
            severity = severity_value.casefold() if isinstance(severity_value, str) and severity_value.casefold() in {
                "critical", "high", "medium", "low"
            } else None
            title = _safe_text(item.get("Title") or item.get("Message") or rule_id)
            description = _safe_text(item.get("Message") or item.get("Description"), MAX_EVIDENCE_CHARS)
            resolution = _safe_text(item.get("Resolution"), MAX_TEXT_CHARS)
            code = metadata.get("Code") if isinstance(metadata.get("Code"), dict) else {}
            lines = code.get("Lines") if isinstance(code.get("Lines"), list) else []
            excerpt: list[str] = []
            for line in lines[:20]:
                if isinstance(line, dict):
                    content = _safe_text(line.get("Content"), 256)
                    if content:
                        excerpt.append(content)
            references = item.get("References") if isinstance(item.get("References"), list) else []
            safe_references = [_safe_text(url, 512) for url in references[:10] if isinstance(url, str)]
            evidence = {
                "message": description[:MAX_EVIDENCE_CHARS],
                "resolution": resolution,
                "excerpt": "\n".join(excerpt)[:MAX_EVIDENCE_CHARS],
                "references": safe_references,
                "redacted": True,
            }
            evidence = json.loads(json.dumps(evidence, ensure_ascii=True))
            evidence_size = len(json.dumps(evidence, ensure_ascii=True).encode("utf-8"))
            if evidence_size > MAX_EVIDENCE_CHARS:
                evidence["message"] = str(evidence["message"])[:1024]
                evidence["excerpt"] = str(evidence["excerpt"])[:1024]
                evidence["references"] = []
            identity = {
                "source": "trivy", "rule_id": rule_id, "path": file_path,
                "start_line": start_line, "end_line": end_line,
            }
            fingerprint = hashlib.sha256(
                json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            findings.append(TrivyFinding(
                rule_id=rule_id, title=title[:1024], severity=severity, file_path=file_path,
                start_line=start_line, end_line=end_line, fingerprint=fingerprint,
                sanitized_evidence=evidence,
            ))
    return tuple(findings)


def scanner_version(
    executable: str, work_dir: Path, timeout_seconds: int, max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
) -> str:
    result = require_success(run_scanner(
        executable, ["--version"], cwd=work_dir, timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes, progress_callback=progress_callback,
    ))
    output = result.stdout.decode("utf-8", errors="replace")
    match = re.search(r"(?m)^Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)\s*$", output)
    if not match or match.group(1) != TRIVY_VERSION:
        raise ScannerExecutionError("scanner_version_invalid", "Trivy version did not match the pinned release")
    return match.group(1)


def scan_repository(
    executable: str, repository: Path, work_dir: Path, timeout_seconds: int, max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
    *, misconfig_scanners: tuple[str, ...] = tuple(sorted(SUPPORTED_MISCONFIG_SCANNERS)),
) -> TrivyScanResult:
    if not misconfig_scanners or any(scanner not in SUPPORTED_MISCONFIG_SCANNERS for scanner in misconfig_scanners):
        raise ScannerExecutionError("trivy_unsupported_scanner", "Trivy scanner identifier is not supported")
    if repository.is_symlink() or work_dir.is_symlink():
        raise ScannerExecutionError("trivy_input_invalid", "Trivy input directory failed validation")
    try:
        repository = repository.resolve(strict=True)
        work_dir = work_dir.resolve(strict=True)
        if not repository.is_dir() or not work_dir.is_dir():
            raise OSError
    except OSError:
        raise ScannerExecutionError("trivy_input_invalid", "Trivy input directory failed validation") from None

    arguments = [
        "fs", "--scanners", "misconfig", "--misconfig-scanners", ",".join(misconfig_scanners),
        "--config=", "--ignorefile=", "--secret-config=", "--skip-db-update", "--skip-check-update",
        "--skip-version-check", "--disable-telemetry", "--offline-scan", "--parallel", "1", "--no-progress",
        "--format", "json", "--exit-code", "0", str(repository),
    ]
    result = require_success(run_scanner(
        executable, arguments, cwd=work_dir, timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes, progress_callback=progress_callback,
    ))
    try:
        document = json.loads(result.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ScannerExecutionError("trivy_invalid_json", "Trivy returned malformed JSON") from None
    return TrivyScanResult(
        findings=_parse_findings(document, repository), duration_seconds=result.duration_seconds,
        stdout_sha256=hashlib.sha256(result.stdout).hexdigest(),
        stderr_sha256=hashlib.sha256(result.stderr).hexdigest(),
        stdout_bytes=len(result.stdout), stderr_bytes=len(result.stderr),
    )
