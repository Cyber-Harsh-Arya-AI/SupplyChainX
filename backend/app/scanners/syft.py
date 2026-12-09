"""Syft CycloneDX SBOM generation."""

from __future__ import annotations

import json
import os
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
            ["version"],
            cwd=work_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            progress_callback=progress_callback,
            syft_child=True,
        )
    )
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        if line.strip().startswith("Version:"):
            return line.split(":", 1)[1].strip()
    raise ScannerExecutionError("scanner_version_invalid", "Syft did not return a recognizable version")


def generate_cyclonedx(
    executable: str,
    workspace: Path,
    output_path: Path,
    work_dir: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
) -> tuple[dict[str, Any], ScannerResult]:
    workspace = workspace.resolve(strict=True)
    output_path = output_path.resolve(strict=False)
    work_dir = work_dir.resolve(strict=True)
    if not workspace.is_dir() or not output_path.parent.resolve().is_relative_to(work_dir):
        raise ValueError("Syft input/output path is outside its assigned workspace")
    result = require_success(
        run_scanner(
            executable,
            ["scan", f"dir:{workspace}", "--output", "cyclonedx-json"],
            cwd=work_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            progress_callback=progress_callback,
            syft_child=True,
        )
    )
    try:
        document = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScannerExecutionError(
            "sbom_invalid_json", "Syft did not produce a valid CycloneDX JSON document", duration_seconds=result.duration_seconds
        ) from exc
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ScannerExecutionError("sbom_invalid_document", "Syft output is not a CycloneDX document")
    if not isinstance(document.get("components", []), list):
        raise ScannerExecutionError("sbom_invalid_document", "CycloneDX components field is invalid")
    # The captured JSON is bounded by run_scanner; write it only after validation.
    descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(result.stdout)
    return document, result
