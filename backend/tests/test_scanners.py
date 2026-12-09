from __future__ import annotations

import json
import hashlib
import sys
import textwrap
import time
from pathlib import Path
import hashlib

import pytest

from app.scanners.base import ScannerExecutionError, require_success, run_scanner
from app.scanners.gitleaks import scan_repository, scanner_version as gitleaks_version
from app.scanners.osv import scan_sbom, scanner_version as osv_scanner_version
from app.scanners.semgrep import scan_repository as scan_with_semgrep, scanner_version as semgrep_version
from app.scanners.syft import generate_cyclonedx
from app.scanners.trivy import (
    SUPPORTED_MISCONFIG_SCANNERS,
    scan_repository as scan_with_trivy,
    scanner_version as trivy_version,
)


def _executable(path: Path, script: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
    path.chmod(0o700)
    return path


def test_scanner_path_must_be_absolute_and_executable(tmp_path: Path) -> None:
    with pytest.raises(ScannerExecutionError, match="absolute"):
        run_scanner("syft", [], cwd=tmp_path, timeout_seconds=2, max_output_bytes=1024)

    with pytest.raises(ScannerExecutionError) as issue:
        run_scanner(str(tmp_path / "missing"), [], cwd=tmp_path, timeout_seconds=2, max_output_bytes=1024)
    assert issue.value.category == "scanner_unavailable"


def test_scanner_nonzero_exit_is_explicit(tmp_path: Path) -> None:
    executable = _executable(tmp_path / "scanner", "import sys\nsys.exit(7)\n")
    result = run_scanner(str(executable), [], cwd=tmp_path, timeout_seconds=2, max_output_bytes=1024)
    with pytest.raises(ScannerExecutionError) as issue:
        require_success(result)
    assert issue.value.category == "scanner_nonzero_exit"


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_scanner_output_is_bounded_during_capture(tmp_path: Path, stream: str) -> None:
    executable = _executable(
        tmp_path / "scanner",
        f"import sys\nsys.{stream}.write('X' * 100_000_000)\nsys.{stream}.flush()\n",
    )
    with pytest.raises(ScannerExecutionError) as issue:
        run_scanner(str(executable), [], cwd=tmp_path, timeout_seconds=3, max_output_bytes=1024)
    assert issue.value.category == "scanner_output_limit"
    assert issue.value.duration_seconds < 3


def test_timeout_kills_scanner_process_group_and_child(tmp_path: Path) -> None:
    marker = tmp_path / "child-finished"
    executable = _executable(
        tmp_path / "scanner",
        "import subprocess,sys,time\n"
        f"subprocess.Popen([sys.executable, '-c', \"import time; time.sleep(1); open({str(marker)!r}, 'w').close()\"])\n"
        "time.sleep(10)\n",
    )
    with pytest.raises(ScannerExecutionError) as issue:
        run_scanner(str(executable), [], cwd=tmp_path, timeout_seconds=1, max_output_bytes=1024)
    assert issue.value.category == "scanner_timeout"
    time.sleep(1.2)
    assert not marker.exists()


def test_cancellation_kills_scanner_process_group_and_child(tmp_path: Path) -> None:
    started = tmp_path / "child-started"
    marker = tmp_path / "child-finished"
    executable = _executable(
        tmp_path / "scanner",
        "import subprocess,sys,time\n"
        f"subprocess.Popen([sys.executable, '-c', \"import time; open({str(started)!r}, 'w').close(); time.sleep(0.5); open({str(marker)!r}, 'w').close()\"])\n"
        "time.sleep(10)\n",
    )

    def cancel_after_child_starts() -> None:
        if started.exists():
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_scanner(
            str(executable), [], cwd=tmp_path, timeout_seconds=3, max_output_bytes=1024,
            progress_callback=cancel_after_child_starts,
        )
    time.sleep(0.7)
    assert not marker.exists()


def test_syft_child_disables_update_even_with_conflicting_parent_env(tmp_path, monkeypatch):
    from app.scanners.syft import scanner_version

    monkeypatch.setenv("SYFT_CHECK_FOR_APP_UPDATE", "true")
    monkeypatch.setenv("N1_PRIVATE_SENTINEL", "private")
    executable = _executable(
        tmp_path / "custom-syft",
        "import os, sys\n"
        "assert os.environ['SYFT_CHECK_FOR_APP_UPDATE'] == 'false'\n"
        "assert 'N1_PRIVATE_SENTINEL' not in os.environ\n"
        "print('Version: test' if sys.argv[1] == 'version' else "
        """'{"bomFormat":"CycloneDX","components":[]}')""",
    )
    assert scanner_version(str(executable), tmp_path, 3, 1024) == "test"
    _, result = generate_cyclonedx(str(executable), tmp_path, tmp_path / "sbom.json", tmp_path, 3, 1024)
    assert result.exit_code == 0


def test_syft_malformed_json_is_rejected(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    output = tmp_path / "attempt" / "sbom.cdx.json"
    output.parent.mkdir()
    executable = _executable(tmp_path / "syft", "print('not json')\n")
    with pytest.raises(ScannerExecutionError) as issue:
        generate_cyclonedx(str(executable), repo, output, tmp_path, 3, 1024)
    assert issue.value.category == "sbom_invalid_json"
    assert not output.exists()


def test_syft_accepts_empty_cyclonedx_document(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    output_dir = tmp_path / "attempt"
    output_dir.mkdir()
    output = output_dir / "sbom.cdx.json"
    document = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}
    executable = _executable(tmp_path / "syft", f"print({json.dumps(json.dumps(document))})\n")
    parsed, result = generate_cyclonedx(str(executable), repo, output, tmp_path, 3, 1024)
    assert parsed["components"] == []
    assert output.read_text(encoding="utf-8").strip() == json.dumps(document)
    assert result.exit_code == 0


def test_repository_path_metacharacters_are_passed_as_single_arguments(tmp_path: Path) -> None:
    repo = tmp_path / "repo ; touch should-not-exist"
    repo.mkdir()
    (repo / "$(touch should-not-exist).txt").write_text("untrusted data", encoding="utf-8")
    output_dir = tmp_path / "attempt"
    output_dir.mkdir()
    output = output_dir / "sbom.cdx.json"
    marker = tmp_path / "should-not-exist"
    document = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}
    executable = _executable(tmp_path / "syft", f"print({json.dumps(json.dumps(document))})\n")
    parsed, _result = generate_cyclonedx(str(executable), repo, output, tmp_path, 3, 1024)
    assert parsed["bomFormat"] == "CycloneDX"
    assert not marker.exists()


def test_osv_malformed_json_is_rejected(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    executable = _executable(tmp_path / "osv", "print('not json')\n")
    with pytest.raises(ScannerExecutionError) as issue:
        scan_sbom(str(executable), sbom, tmp_path, 3, 1024)
    assert issue.value.category == "osv_invalid_json"
    assert issue.value.execution_metadata is not None
    assert issue.value.execution_metadata.execution_status == "completed"
    assert issue.value.execution_metadata.exit_code == 0
    assert issue.value.execution_metadata.stdout_bytes == len(b"not json\n")
    assert issue.value.execution_metadata.stdout_sha256 == hashlib.sha256(b"not json\n").hexdigest()
    assert issue.value.execution_metadata.timed_out is False
    assert issue.value.execution_metadata.output_limited is False


def test_osv_empty_stdout_and_stderr_only_diagnostics_have_safe_metadata(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    secret = "synthetic-service-token-value"
    stderr = f"service diagnostic {secret}"
    executable = _executable(tmp_path / "osv", f"import sys\nsys.stderr.write({stderr!r})\n")
    with pytest.raises(ScannerExecutionError) as issue:
        scan_sbom(str(executable), sbom, tmp_path, 3, 1024)
    metadata = issue.value.execution_metadata
    assert issue.value.category == "osv_invalid_json"
    assert metadata is not None and metadata.execution_status == "completed"
    assert metadata.stdout_bytes == 0
    assert metadata.stderr_bytes == len(stderr.encode())
    assert metadata.stderr_sha256 == hashlib.sha256(stderr.encode()).hexdigest()
    assert secret not in str(issue.value)


def test_osv_malformed_stdout_with_nonzero_exit_keeps_existing_classification_and_exit_code(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    executable = _executable(tmp_path / "osv", "import sys\nsys.stdout.write('malformed')\nsys.exit(9)\n")
    with pytest.raises(ScannerExecutionError) as issue:
        scan_sbom(str(executable), sbom, tmp_path, 3, 1024)
    assert issue.value.category == "osv_invalid_json"
    assert issue.value.execution_metadata is not None
    assert issue.value.execution_metadata.exit_code == 9


@pytest.mark.parametrize(
    ("script", "category", "status"),
    [
        ("import sys\nsys.stdout.write('X' * 5000)\n", "scanner_output_limit", "output_limited"),
        ("import time\ntime.sleep(3)\n", "scanner_timeout", "timed_out"),
    ],
)
def test_osv_output_limit_and_timeout_metadata(tmp_path: Path, script: str, category: str, status: str) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    executable = _executable(tmp_path / "osv", script)
    with pytest.raises(ScannerExecutionError) as issue:
        scan_sbom(str(executable), sbom, tmp_path, 1, 1024)
    metadata = issue.value.execution_metadata
    assert issue.value.category == category
    assert metadata is not None and metadata.execution_status == status
    assert metadata.stdout_bytes is not None
    assert metadata.stdout_sha256 is not None
    assert metadata.timed_out is (status == "timed_out")
    assert metadata.output_limited is (status == "output_limited")


def test_osv_missing_binary_and_verified_version_metadata(tmp_path: Path) -> None:
    with pytest.raises(ScannerExecutionError) as missing:
        osv_scanner_version(str(tmp_path / "missing"), tmp_path, 2, 1024)
    assert missing.value.category == "scanner_unavailable"
    assert missing.value.execution_metadata is not None
    assert missing.value.execution_metadata.execution_status == "unavailable"

    executable = _executable(tmp_path / "osv", "print('osv-scanner version: 2.7.1')\n")
    assert osv_scanner_version(str(executable), tmp_path, 2, 1024) == "2.7.1"


def test_osv_requires_results_array(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    executable = _executable(tmp_path / "osv", "print('{\"unexpected\": []}')\n")
    with pytest.raises(ScannerExecutionError) as issue:
        scan_sbom(str(executable), sbom, tmp_path, 3, 1024)
    assert issue.value.category == "osv_invalid_document"


def test_osv_exit_one_with_valid_findings_is_success(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    output = {"results": [{"packages": [{"vulnerabilities": [{"id": "GHSA-test"}]}]}]}
    executable = _executable(
        tmp_path / "osv",
        f"import json,sys\nprint({json.dumps(json.dumps(output))})\nsys.exit(1)\n",
    )
    parsed, result = scan_sbom(str(executable), sbom, tmp_path, 3, 2048)
    assert result.exit_code == 1
    assert parsed["results"][0]["packages"][0]["vulnerabilities"][0]["id"] == "GHSA-test"
    assert result.execution_metadata.execution_status == "completed"
    assert result.execution_metadata.exit_code == 1
    assert result.execution_metadata.stdout_bytes == len(result.stdout)
    assert result.execution_metadata.stdout_sha256 == hashlib.sha256(result.stdout).hexdigest()


def test_osv_valid_empty_json_has_complete_process_metadata(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    executable = _executable(tmp_path / "osv", "print('{\"results\": []}')\n")
    document, result = scan_sbom(str(executable), sbom, tmp_path, 3, 2048)
    assert document == {"results": []}
    assert result.execution_metadata.execution_status == "completed"
    assert result.execution_metadata.exit_code == 0
    assert result.execution_metadata.stdout_bytes == len(result.stdout)
    assert result.execution_metadata.stderr_bytes == 0


def test_osv_exit_one_without_findings_is_failure(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    executable = _executable(tmp_path / "osv", "print('{\"results\": []}')\nimport sys\nsys.exit(1)\n")
    with pytest.raises(ScannerExecutionError) as issue:
        scan_sbom(str(executable), sbom, tmp_path, 3, 1024)
    assert issue.value.category == "scanner_nonzero_exit"


def _fake_gitleaks(path: Path, *, report: str = "[]", exit_code: int = 0, delay: str = "") -> Path:
    return _executable(
        path,
        "import json,sys,time\n"
        "if len(sys.argv)>1 and sys.argv[1]=='version': print('8.30.1')\n"
        f"else:\n {delay}\n print({json.dumps(report)})\n sys.exit({exit_code})\n",
    )


def test_gitleaks_version_and_clean_repository_are_reported(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir(); work.mkdir()
    (repo / "readme.txt").write_text("no credential data", encoding="utf-8")
    executable = _fake_gitleaks(tmp_path / "gitleaks")
    assert gitleaks_version(str(executable), work, 2, 4096) == "8.30.1"
    result = scan_repository(str(executable), repo, work, 2, 4096)
    assert result.findings == ()
    assert len(result.stdout_sha256) == 64


def test_gitleaks_finding_metadata_is_safe_and_duplicate_is_deduplicated(tmp_path: Path) -> None:
    token = "ghp_SyntheticTestValueNotARealCredential000000000000"
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir(); work.mkdir()
    (repo / "config.txt").write_text("synthetic fixture", encoding="utf-8")
    finding = {
        "RuleID": "github-pat",
        "Description": f"GitHub token rule {token}",
        "File": str(repo / "config.txt"),
        "StartLine": 2,
        "EndLine": 2,
        "StartColumn": 5,
        "EndColumn": 45,
        "Fingerprint": "ignored-cli-fingerprint",
        "Secret": token,
        "Match": f"TOKEN={token}",
        "Tags": ["key", "token"],
        "Entropy": 4.2,
    }
    executable = _fake_gitleaks(tmp_path / "gitleaks", report=json.dumps([finding, finding]), exit_code=1)
    result = scan_repository(str(executable), repo, work, 2, 16_384)
    assert len(result.findings) == 1
    safe = result.findings[0]
    assert safe.file_path == "config.txt" and safe.start_line == 2
    if token in json.dumps(safe.__dict__):
        pytest.fail("synthetic secret escaped the Gitleaks redaction boundary")
    assert safe.sanitized_evidence == {
        "redacted": True,
        "excerpt": "[REDACTED]",
        "tags": ["key", "token"],
        "entropy": 4.2,
    }
    assert len(safe.fingerprint) == 64


@pytest.mark.parametrize(
    ("report", "exit_code", "category"),
    [("not-json", 0, "gitleaks_invalid_json"), ('{"unexpected":[]}', 0, "gitleaks_invalid_document"), ("[]", 7, "scanner_nonzero_exit")],
)
def test_gitleaks_invalid_reports_and_nonzero_exit_fail_safely(
    tmp_path: Path, report: str, exit_code: int, category: str
) -> None:
    repo = tmp_path / "repo"; work = tmp_path / "attempt"
    repo.mkdir(); work.mkdir()
    executable = _fake_gitleaks(tmp_path / "gitleaks", report=report, exit_code=exit_code)
    with pytest.raises(ScannerExecutionError) as issue:
        scan_repository(str(executable), repo, work, 2, 4096)
    assert issue.value.category == category
    if "SyntheticTestValue" in str(issue.value):
        pytest.fail("scanner error leaked fixture content")


def test_gitleaks_timeout_uses_shared_bounded_runner(tmp_path: Path) -> None:
    repo = tmp_path / "repo"; work = tmp_path / "attempt"
    repo.mkdir(); work.mkdir()
    executable = _fake_gitleaks(tmp_path / "gitleaks", delay="time.sleep(10)")
    with pytest.raises(ScannerExecutionError) as issue:
        scan_repository(str(executable), repo, work, 1, 4096)
    assert issue.value.category == "scanner_timeout"


def test_gitleaks_unavailable_binary_is_explicit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"; work = tmp_path / "attempt"
    repo.mkdir(); work.mkdir()
    with pytest.raises(ScannerExecutionError) as issue:
        scan_repository(str(tmp_path / "missing-gitleaks"), repo, work, 2, 4096)
    assert issue.value.category == "scanner_unavailable"


def _fake_semgrep(
    path: Path,
    *,
    output: dict[str, object] | str | None = None,
    exit_code: int = 0,
    delay: str = "",
) -> Path:
    if output is None:
        output = {"results": [], "errors": []}
    rendered = output if isinstance(output, str) else json.dumps(output)
    return _executable(
        path,
        "import json,sys,time\n"
        "if '--version' in sys.argv: print('1.187.0')\n"
        f"else:\n {delay}\n sys.stdout.write({json.dumps(rendered)})\n sys.exit({exit_code})\n",
    )


def _semgrep_report(repo: Path, line: str) -> dict[str, object]:
    return {
        "results": [
            {
                "check_id": "supplychainx.python.dynamic-eval",
                "path": str(repo / "app.py"),
                "start": {"line": 8, "col": 1},
                "end": {"line": 8, "col": 23},
                "extra": {
                    "message": "Avoid dynamic evaluation",
                    "severity": "ERROR",
                    "lines": line,
                    "metadata": {
                        "rule_name": "Dynamic evaluation",
                        "confidence": "HIGH",
                        "cwe": ["CWE-95"],
                        "owasp": ["A03:2021 - Injection"],
                        "technology": ["python"],
                    },
                },
            }
        ],
        "errors": [],
    }


def test_semgrep_version_clean_scan_and_cli_configuration(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    (repo / "app.py").write_text("print('clean')\n", encoding="utf-8")
    rules = tmp_path / "trusted-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    executable = _fake_semgrep(tmp_path / "semgrep")
    assert semgrep_version(str(executable), work, 3, 4096) == "1.187.0"
    result = scan_with_semgrep(str(executable), rules, repo, work, 3, 4096)
    assert result.findings == ()
    assert result.ruleset_sha256 == hashlib.sha256(rules.read_bytes()).hexdigest()
    assert len(result.stdout_sha256) == 64


def test_semgrep_normalizes_rule_metadata_and_redacts_code_evidence(tmp_path: Path) -> None:
    token = "ghp_SyntheticSemgrepFixtureToken000000000000"
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    (repo / "app.py").write_text("eval(user_input)\n", encoding="utf-8")
    rules = tmp_path / "trusted-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    executable = _fake_semgrep(
        tmp_path / "semgrep",
        output=_semgrep_report(repo, f'API_TOKEN = "{token}"; eval(user_input)'),
    )
    result = scan_with_semgrep(str(executable), rules, repo, work, 3, 4096)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "supplychainx.python.dynamic-eval"
    assert finding.severity == "error" and finding.confidence == "high"
    assert finding.file_path == "app.py" and finding.start_line == 8
    assert finding.sanitized_evidence["cwe"] == ["CWE-95"]
    assert finding.sanitized_evidence["owasp"] == ["A03:2021 - Injection"]
    assert finding.sanitized_evidence["redacted"] is True
    assert token not in json.dumps(finding.sanitized_evidence)
    assert len(finding.fingerprint) == 64


def test_semgrep_missing_rule_metadata_stays_unknown(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    (repo / "app.py").write_text("eval(user_input)\n", encoding="utf-8")
    rules = tmp_path / "trusted-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    document = {
        "results": [
            {
                "check_id": "custom.rule",
                "path": str(repo / "app.py"),
                "start": {"line": 1, "col": 1},
                "end": {"line": 1, "col": 17},
                "extra": {"message": "Rule matched", "lines": "eval(user_input)"},
            }
        ],
        "errors": [],
    }
    executable = _fake_semgrep(tmp_path / "semgrep", output=document)
    result = scan_with_semgrep(str(executable), rules, repo, work, 3, 4096)
    assert result.findings[0].severity is None
    assert result.findings[0].confidence is None
    assert "cwe" not in result.findings[0].sanitized_evidence
    assert "owasp" not in result.findings[0].sanitized_evidence


@pytest.mark.parametrize(
    ("output", "exit_code", "category"),
    [
        ("not-json", 0, "semgrep_invalid_json"),
        ({"unexpected": []}, 0, "semgrep_invalid_document"),
        ({"results": [], "errors": [{"message": "untrusted code excerpt"}]}, 0, "semgrep_scan_errors"),
        ({"results": [], "errors": []}, 7, "scanner_nonzero_exit"),
    ],
)
def test_semgrep_malformed_report_and_nonzero_exit_fail_safely(
    tmp_path: Path, output: dict[str, object] | str, exit_code: int, category: str
) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    rules = tmp_path / "trusted-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    executable = _fake_semgrep(tmp_path / "semgrep", output=output, exit_code=exit_code)
    with pytest.raises(ScannerExecutionError) as issue:
        scan_with_semgrep(str(executable), rules, repo, work, 3, 4096)
    assert issue.value.category == category
    assert "untrusted code excerpt" not in str(issue.value)


def test_semgrep_timeout_and_output_cap_use_shared_runner(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    rules = tmp_path / "trusted-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    sleeping = _fake_semgrep(tmp_path / "semgrep-sleep", delay="time.sleep(10)")
    with pytest.raises(ScannerExecutionError) as timeout:
        scan_with_semgrep(str(sleeping), rules, repo, work, 1, 4096)
    assert timeout.value.category == "scanner_timeout"
    oversized = _executable(
        tmp_path / "semgrep-output",
        "import sys\nsys.stdout.write('X' * 100_000_000)\nsys.stdout.flush()\n",
    )
    with pytest.raises(ScannerExecutionError) as output_limit:
        scan_with_semgrep(str(oversized), rules, repo, work, 3, 1024)
    assert output_limit.value.category == "scanner_output_limit"


def test_semgrep_unavailable_binary_and_escaping_path_fail(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    rules = tmp_path / "trusted-rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    with pytest.raises(ScannerExecutionError) as unavailable:
        scan_with_semgrep(str(tmp_path / "missing-semgrep"), rules, repo, work, 3, 4096)
    assert unavailable.value.category == "scanner_unavailable"
    invalid_path = {
        "results": [
            {
                "check_id": "custom.rule",
                "path": "../outside.py",
                "start": {},
                "end": {},
                "extra": {"message": "unsafe path", "lines": ""},
            }
        ],
        "errors": [],
    }
    executable = _fake_semgrep(tmp_path / "semgrep", output=invalid_path)
    with pytest.raises(ScannerExecutionError) as escaped:
        scan_with_semgrep(str(executable), rules, repo, work, 3, 4096)
    assert escaped.value.category == "semgrep_invalid_document"


def _fake_trivy(
    path: Path, *, output: dict[str, object] | str = '{"Results": []}', exit_code: int = 0,
    delay: str = "", argv_file: Path | None = None,
) -> Path:
    rendered = output if isinstance(output, str) else json.dumps(output)
    capture = f"open({str(argv_file)!r}, 'w').write(json.dumps(sys.argv[1:]))" if argv_file else ""
    body = "\n".join(part for part in (capture, textwrap.indent(delay, "    ").lstrip(), f"sys.stdout.write({rendered!r})", f"sys.exit({exit_code})") if part)
    return _executable(
        path,
        "import json,sys,time\n"
        "if '--version' in sys.argv:\n    print('Version: 0.76.2')\n"
        f"else:\n{textwrap.indent(body, '    ')}\n",
    )


def _trivy_output(path: str = "Dockerfile", severity: str = "HIGH") -> dict[str, object]:
    return {
        "SchemaVersion": 2,
        "Results": [{
            "Target": path,
            "Misconfigurations": [{
                "Type": "dockerfile", "ID": "DS002", "AVDID": "AVD-DS-0002",
                "Title": "Use a non-root user", "Message": "USER root PASSWORD=super-secret-fixture",
                "Resolution": "Set an unprivileged USER", "Severity": severity,
                "References": ["https://example.invalid/check"],
                "CauseMetadata": {"StartLine": 8, "EndLine": 8, "Code": {"Lines": [
                    {"Number": 8, "Content": "ARG API_TOKEN=ghp_0123456789abcdefghijklmnop"},
                ]}},
            }],
        }],
    }


def test_trivy_pinned_version_and_misconfiguration_only_arguments(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    (repo / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    argv_file = tmp_path / "argv.json"
    executable = _fake_trivy(tmp_path / "trivy", argv_file=argv_file)
    assert trivy_version(str(executable), work, 2, 8192) == "0.76.2"
    result = scan_with_trivy(str(executable), repo, work, 2, 8192)
    assert result.findings == ()
    assert result.stdout_bytes > 0
    arguments = json.loads(argv_file.read_text(encoding="utf-8"))
    assert arguments[0:2] == ["fs", "--scanners"]
    assert arguments[2] == "misconfig"
    assert "--parallel" in arguments and arguments[arguments.index("--parallel") + 1] == "1"
    assert "--config=" in arguments and "--ignorefile=" in arguments and "--secret-config=" in arguments
    assert "--offline-scan" in arguments and "--skip-db-update" in arguments
    assert set(arguments[arguments.index("--misconfig-scanners") + 1].split(",")) == SUPPORTED_MISCONFIG_SCANNERS
    assert "vuln" not in arguments and "secret" not in arguments and "license" not in arguments


def test_trivy_normalizes_deduplicates_and_redacts_credentials(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    (repo / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    report = _trivy_output()
    report["Results"] = [{
        "Target": "Dockerfile",
        "Misconfigurations": [report["Results"][0]["Misconfigurations"][0]] * 2,
    }]
    executable = _fake_trivy(tmp_path / "trivy", output=report)
    result = scan_with_trivy(str(executable), repo, work, 2, 8192)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "AVD-DS-0002"
    assert finding.severity == "high"
    assert finding.file_path == "Dockerfile" and finding.start_line == 8
    evidence = json.dumps(finding.sanitized_evidence)
    assert "super-secret-fixture" not in evidence
    assert "ghp_0123456789abcdefghijklmnop" not in evidence
    assert "[REDACTED]" in evidence
    assert len(finding.fingerprint) == 64
    assert finding.fingerprint == scan_with_trivy(str(executable), repo, work, 2, 8192).findings[0].fingerprint


def test_trivy_unknown_severity_and_unsafe_path_are_handled(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    unknown = _fake_trivy(tmp_path / "trivy-unknown", output=_trivy_output(severity="unrecognized"))
    assert scan_with_trivy(str(unknown), repo, work, 2, 8192).findings[0].severity is None
    escaped = _fake_trivy(tmp_path / "trivy-escaped", output=_trivy_output(path="../outside/Dockerfile"))
    with pytest.raises(ScannerExecutionError) as invalid:
        scan_with_trivy(str(escaped), repo, work, 2, 8192)
    assert invalid.value.category == "trivy_invalid_document"

    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "escape").symlink_to(outside, target_is_directory=True)
    escaped_symlink = _fake_trivy(
        tmp_path / "trivy-symlink",
        output=_trivy_output(path="escape/Dockerfile"),
    )
    with pytest.raises(ScannerExecutionError) as symlink_issue:
        scan_with_trivy(str(escaped_symlink), repo, work, 2, 8192)
    assert symlink_issue.value.category == "trivy_invalid_document"


def test_trivy_evidence_is_bounded(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    report = _trivy_output()
    item = report["Results"][0]["Misconfigurations"][0]
    item["Message"] = "safe detail " * 20_000
    item["Resolution"] = "safe resolution " * 1_000
    item["CauseMetadata"]["Code"]["Lines"] = [{"Number": i + 1, "Content": "safe source line " * 50} for i in range(20)]
    executable = _fake_trivy(tmp_path / "trivy", output=report)
    result = scan_with_trivy(str(executable), repo, work, 2, 1_000_000)
    evidence = json.dumps(result.findings[0].sanitized_evidence).encode("utf-8")
    assert len(evidence) <= 4096


@pytest.mark.parametrize(
    ("output", "exit_code", "delay", "cap", "category"),
    [
        ("not-json", 0, "", 8192, "trivy_invalid_json"),
        ('{"unexpected": []}', 0, "", 8192, "trivy_invalid_document"),
        ('{"Results": []}', 7, "", 8192, "scanner_nonzero_exit"),
        ('{"Results": []}', 0, "time.sleep(3)", 8192, "scanner_timeout"),
        ("'X' * 100000000", 0, "sys.stdout.write('X' * 100000000)", 1024, "scanner_output_limit"),
    ],
)
def test_trivy_malformed_nonzero_timeout_and_output_limit(
    tmp_path: Path, output: str, exit_code: int, delay: str, cap: int, category: str
) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    executable = _fake_trivy(tmp_path / f"trivy-{category}", output=output, exit_code=exit_code, delay=delay)
    with pytest.raises(ScannerExecutionError) as issue:
        scan_with_trivy(str(executable), repo, work, 1, cap)
    assert issue.value.category == category


def test_trivy_unavailable_binary_and_unsupported_scanner_are_rejected(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "attempt"
    repo.mkdir()
    work.mkdir()
    with pytest.raises(ScannerExecutionError) as unavailable:
        trivy_version(str(tmp_path / "missing-trivy"), work, 2, 8192)
    assert unavailable.value.category == "scanner_unavailable"
    executable = _fake_trivy(tmp_path / "trivy")
    with pytest.raises(ScannerExecutionError) as unsupported:
        scan_with_trivy(str(executable), repo, work, 2, 8192, misconfig_scanners=("vuln",))
    assert unsupported.value.category == "trivy_unsupported_scanner"
