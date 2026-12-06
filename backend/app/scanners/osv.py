"""OSV-Scanner SBOM vulnerability matching."""

from __future__ import annotations

import json
from pathlib import Path
from collections.abc import Callable
from typing import Any

from app.scanners.base import ScannerExecutionError, ScannerResult, require_success, run_scanner


def scanner_version(
    executable: str, work_dir: Path, timeout_seconds: int, max_output_bytes: int,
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
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        if line.strip().startswith("osv-scanner version:"):
            return line.split(":", 1)[1].strip()
    raise ScannerExecutionError(
        "scanner_version_invalid",
        "OSV-Scanner did not return a recognizable version",
        duration_seconds=result.duration_seconds,
        execution_metadata=result.execution_metadata,
    )


def scan_sbom(
    executable: str,
    sbom_path: Path,
    work_dir: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
) -> tuple[dict[str, Any], ScannerResult]:
    sbom_path = sbom_path.resolve(strict=True)
    work_dir = work_dir.resolve(strict=True)
    if not sbom_path.is_file() or not sbom_path.is_relative_to(work_dir):
        raise ValueError("OSV-Scanner SBOM input is outside its assigned workspace")
    result = run_scanner(
        executable,
        ["scan", "source", "--sbom", str(sbom_path), "--format", "json"],
        cwd=work_dir,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        progress_callback=progress_callback,
    )
    try:
        document = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScannerExecutionError(
            "osv_invalid_json",
            "OSV-Scanner did not produce valid JSON",
            duration_seconds=result.duration_seconds,
            execution_metadata=result.execution_metadata,
        ) from exc
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise ScannerExecutionError(
            "osv_invalid_document",
            "OSV-Scanner output has an invalid structure",
            duration_seconds=result.duration_seconds,
            execution_metadata=result.execution_metadata,
        )
    has_vulnerabilities = False
    for result_group in document["results"]:
        if not isinstance(result_group, dict) or not isinstance(result_group.get("packages", []), list):
            continue
        has_vulnerabilities = has_vulnerabilities or any(
            isinstance(package, dict) and bool(package.get("vulnerabilities"))
            for package in result_group.get("packages", [])
        )
    # OSV-Scanner documents exit code 1 when it successfully finds vulnerabilities.
    # The JSON must parse and contain vulnerability evidence before treating 1 as success.
    if result.exit_code != 0 and not (result.exit_code == 1 and has_vulnerabilities):
        raise ScannerExecutionError(
            "scanner_nonzero_exit",
            f"OSV-Scanner exited with code {result.exit_code} without valid findings",
            duration_seconds=result.duration_seconds,
            execution_metadata=result.execution_metadata,
        )
    return document, result
