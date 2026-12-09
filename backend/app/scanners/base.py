"""Bounded, shell-free subprocess execution for scanner binaries."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ScannerExecutionMetadata:
    """Safe process diagnostics; scanner output bytes are never retained here."""

    execution_status: str
    exit_code: int | None = None
    duration_seconds: float | None = None
    stdout_bytes: int | None = None
    stderr_bytes: int | None = None
    stdout_sha256: str | None = None
    stderr_sha256: str | None = None
    timed_out: bool | None = None
    output_limited: bool | None = None


@dataclass(frozen=True)
class ScannerResult:
    argv: tuple[str, ...]
    exit_code: int
    stdout: bytes
    stderr: bytes
    duration_seconds: float

    @property
    def execution_metadata(self) -> ScannerExecutionMetadata:
        return ScannerExecutionMetadata(
            execution_status="completed",
            exit_code=self.exit_code,
            duration_seconds=self.duration_seconds,
            stdout_bytes=len(self.stdout),
            stderr_bytes=len(self.stderr),
            stdout_sha256=hashlib.sha256(self.stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(self.stderr).hexdigest(),
            timed_out=False,
            output_limited=False,
        )


class ScannerExecutionError(RuntimeError):
    def __init__(
        self,
        category: str,
        message: str,
        *,
        duration_seconds: float = 0.0,
        execution_metadata: ScannerExecutionMetadata | None = None,
    ):
        super().__init__(message)
        self.category = category
        self.duration_seconds = duration_seconds
        self.execution_metadata = execution_metadata


def _validated_executable(executable: str) -> str:
    if not executable or not Path(executable).is_absolute():
        raise ScannerExecutionError("scanner_unavailable", "Scanner executable path must be absolute")
    candidate = Path(executable)
    if candidate.is_symlink():
        raise ScannerExecutionError("scanner_unavailable", "Scanner executable cannot be a symbolic link")
    path = candidate.resolve(strict=False)
    try:
        metadata = path.stat()
    except OSError as exc:
        raise ScannerExecutionError("scanner_unavailable", "Scanner executable is unavailable") from exc
    if not path.is_file() or not os.access(path, os.X_OK) or metadata.st_mode & 0o002:
        raise ScannerExecutionError("scanner_unavailable", "Scanner executable failed validation")
    return str(path)


def _terminate_process_group(process: subprocess.Popen[bytes], grace_seconds: float = 1.0) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.02)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    if process.poll() is None:
        process.wait()


def run_scanner(
    executable: str,
    arguments: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    progress_callback: Callable[[], None] | None = None,
    syft_child: bool = False,
) -> ScannerResult:
    """Run one trusted scanner with bounded pipe buffers and process-tree cleanup."""
    if not 1 <= timeout_seconds <= 1800 or not 1024 <= max_output_bytes <= 64 * 1024 * 1024:
        raise ValueError("Scanner timeout or output cap is outside supported limits")
    if cwd.is_symlink():
        raise ValueError("Scanner working directory cannot be a symbolic link")
    working_directory = cwd.resolve(strict=True)
    if not working_directory.is_dir():
        raise ValueError("Scanner working directory must be a real directory")
    try:
        binary = _validated_executable(executable)
    except ScannerExecutionError as exc:
        exc.execution_metadata = ScannerExecutionMetadata(execution_status="unavailable")
        raise
    if any(not isinstance(argument, str) or "\x00" in argument for argument in arguments):
        raise ValueError("Scanner arguments contain invalid values")

    argv = [binary, *arguments]
    environment = {
        "HOME": str(working_directory),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": str(working_directory),
        "NO_COLOR": "1",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    if syft_child:
        environment["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=working_directory,
            env=environment,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise ScannerExecutionError(
            "scanner_unavailable",
            "Scanner process could not be started",
            execution_metadata=ScannerExecutionMetadata(execution_status="unavailable"),
        ) from exc

    assert process.stdout is not None and process.stderr is not None
    selector = selectors.DefaultSelector()
    output = {process.stdout: bytearray(), process.stderr: bytearray()}
    error_status: str | None = None
    try:
        for stream in output:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map() or process.poll() is None:
            elapsed = time.monotonic() - started
            if progress_callback is not None:
                progress_callback()
            if elapsed >= timeout_seconds:
                error_status = "timed_out"
                raise ScannerExecutionError("scanner_timeout", "Scanner exceeded its time limit", duration_seconds=elapsed)
            for key, _ in selector.select(min(0.1, timeout_seconds - elapsed)):
                stream = key.fileobj
                chunk = os.read(stream.fileno(), min(65536, max_output_bytes + 1 - len(output[stream])))
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    continue
                output[stream].extend(chunk)
                if len(output[stream]) > max_output_bytes:
                    error_status = "output_limited"
                    raise ScannerExecutionError(
                        "scanner_output_limit",
                        "Scanner output exceeded its per-stream limit",
                        duration_seconds=time.monotonic() - started,
                    )
        if progress_callback is not None:
            progress_callback()
        exit_code = process.wait(timeout=0.1)
        return ScannerResult(
            argv=tuple(argv),
            exit_code=exit_code,
            stdout=bytes(output[process.stdout]),
            stderr=bytes(output[process.stderr]),
            duration_seconds=time.monotonic() - started,
        )
    except BaseException as exc:
        _terminate_process_group(process)
        if isinstance(exc, ScannerExecutionError) and error_status is not None:
            stdout = bytes(output[process.stdout])
            stderr = bytes(output[process.stderr])
            duration = time.monotonic() - started
            exc.duration_seconds = duration
            exc.execution_metadata = ScannerExecutionMetadata(
                execution_status=error_status,
                exit_code=process.returncode,
                duration_seconds=duration,
                stdout_bytes=len(stdout),
                stderr_bytes=len(stderr),
                stdout_sha256=hashlib.sha256(stdout).hexdigest(),
                stderr_sha256=hashlib.sha256(stderr).hexdigest(),
                timed_out=error_status == "timed_out",
                output_limited=error_status == "output_limited",
            )
        if isinstance(exc, ScannerExecutionError):
            raise
        raise
    finally:
        selector.close()
        for stream in output:
            if not stream.closed:
                stream.close()
        if process.poll() is None:
            _terminate_process_group(process)


def require_success(result: ScannerResult) -> ScannerResult:
    if result.exit_code != 0:
        raise ScannerExecutionError(
            "scanner_nonzero_exit",
            f"Scanner exited with code {result.exit_code}",
            duration_seconds=result.duration_seconds,
            execution_metadata=result.execution_metadata,
        )
    return result
