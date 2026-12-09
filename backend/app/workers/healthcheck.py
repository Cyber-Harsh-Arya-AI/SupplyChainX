"""Bounded, read-only health probes for SupplyChainX background services."""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
import time
from glob import glob
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

HEARTBEAT_PATH = Path("/tmp/supplychainx-reconciler-health.json")
WORKER_HEARTBEAT_GRACE_SECONDS = 60
RECONCILER_MIN_CYCLE_BUDGET_SECONDS = 300
RECONCILER_MAX_CYCLE_BUDGET_SECONDS = 1800


class HealthCheckError(RuntimeError):
    """A non-sensitive health-check failure category."""


def _proc_identity(pid: int) -> tuple[int, str]:
    """Return Linux process start ticks and command line without exposing arguments."""
    try:
        stat_line = Path(f"/proc/{pid}/stat").read_text()
        # comm is parenthesized and may itself contain spaces or ')' characters.
        tail = stat_line[stat_line.rfind(")") + 2 :].split()
        start_ticks = int(tail[19])  # field 22, after pid and comm
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except (OSError, ValueError, IndexError) as exc:
        raise HealthCheckError("process_unavailable") from exc
    return start_ticks, cmdline


def reconciler_cycle_budget(interval_seconds: int) -> int:
    return min(
        RECONCILER_MAX_CYCLE_BUDGET_SECONDS,
        max(RECONCILER_MIN_CYCLE_BUDGET_SECONDS, interval_seconds * 10),
    )


def write_reconciler_heartbeat(
    state: dict[str, Any], path: Path = HEARTBEAT_PATH
) -> None:
    """Atomically replace a private health record; it contains no exception text or secrets."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    payload = json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def validate_reconciler_heartbeat(
    record: dict[str, Any],
    *,
    hostname: str,
    process_start_ticks: int,
    command_line: str,
    now_monotonic: float,
    interval_seconds: int,
) -> None:
    """Reject stale, failed, foreign-process, or stalled reconciler records."""
    required = {
        "version", "pid", "hostname", "process_start_ticks", "cycle_status",
        "cycle_started_monotonic", "cycle_completed_monotonic",
        "last_successful_monotonic", "last_completed_success",
    }
    if not required.issubset(record) or record.get("version") != 1:
        raise HealthCheckError("heartbeat_invalid")
    if (
        record.get("pid") != 1
        or record.get("hostname") != hostname
        or record.get("process_start_ticks") != process_start_ticks
        or "app.workers.maintenance" not in command_line
    ):
        raise HealthCheckError("process_identity_mismatch")

    budget = reconciler_cycle_budget(interval_seconds)
    status = record.get("cycle_status")
    last_success = record.get("last_successful_monotonic")
    completed = record.get("cycle_completed_monotonic")
    started = record.get("cycle_started_monotonic")
    if status == "running":
        if not isinstance(started, (int, float)) or now_monotonic - started > budget:
            raise HealthCheckError("reconciliation_stalled")
        if record.get("last_completed_success") is not True:
            raise HealthCheckError("no_recent_successful_cycle")
    elif status == "failed":
        raise HealthCheckError("last_cycle_failed")
    elif status != "succeeded":
        raise HealthCheckError("heartbeat_invalid")
    elif record.get("last_completed_success") is not True:
        raise HealthCheckError("last_cycle_failed")
    elif not isinstance(completed, (int, float)) or now_monotonic - completed > budget + interval_seconds * 2:
        raise HealthCheckError("heartbeat_stale")

    if not isinstance(last_success, (int, float)) or now_monotonic - last_success > budget + interval_seconds * 2:
        raise HealthCheckError("successful_cycle_stale")


def _postgresql_conninfo(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    if parsed.scheme != "postgresql+psycopg":
        raise HealthCheckError("database_configuration_invalid")
    # Keep credentials and TLS query parameters intact while translating
    # SQLAlchemy's driver-qualified URL to libpq's PostgreSQL URI scheme.
    query = parse_qsl(parsed.query, keep_blank_values=True)
    return urlunsplit(("postgresql", parsed.netloc, parsed.path, urlencode(query), parsed.fragment))


def _check_database() -> None:
    """Use one bounded psycopg connection instead of initializing an ORM engine."""
    connection = None
    try:
        import psycopg

        connection = psycopg.connect(
            _postgresql_conninfo(os.environ["DATABASE_URL"]),
            connect_timeout=1,
            options="-c statement_timeout=1000",
            autocommit=True,
        )
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            if cursor.fetchone() != (1,):
                raise HealthCheckError("database_unavailable")
    except HealthCheckError:
        raise
    except Exception as exc:
        raise HealthCheckError("database_unavailable") from exc
    finally:
        if connection is not None:
            connection.close()


def _new_redis_client() -> Any:
    """Import Redis only for a probe mode that actually checks Redis."""
    from redis import Redis

    return Redis.from_url(
        os.environ["REDIS_URL"], socket_connect_timeout=1,
        socket_timeout=1, health_check_interval=0,
    )


def _registered_workers(client: Any) -> list[Any]:
    """Keep RQ and its import graph out of the reconciler's cold path."""
    from rq import Worker

    return Worker.all(connection=client)


def _check_dependencies() -> None:
    client: Any | None = None
    try:
        client = _new_redis_client()
        if not client.ping():
            raise HealthCheckError("redis_unavailable")
        _check_database()
    finally:
        if client is not None:
            client.close()


def _check_reconciler_database() -> None:
    """Authenticate and SELECT 1 through the already installed libpq, without ORM imports."""
    import ctypes

    library_dir = f"{sys.prefix}/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages/psycopg_binary.libs"
    paths = glob(f"{library_dir}/libpq-*.so*")
    if len(paths) != 1:
        raise HealthCheckError("database_library_unavailable")
    connection = result = None
    try:
        lib = ctypes.CDLL(paths[0])
        lib.PQconnectdb.argtypes = [ctypes.c_char_p]
        lib.PQconnectdb.restype = ctypes.c_void_p
        lib.PQstatus.argtypes = [ctypes.c_void_p]
        lib.PQstatus.restype = ctypes.c_int
        lib.PQexec.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.PQexec.restype = ctypes.c_void_p
        lib.PQresultStatus.argtypes = [ctypes.c_void_p]
        lib.PQresultStatus.restype = ctypes.c_int
        lib.PQntuples.argtypes = [ctypes.c_void_p]
        lib.PQntuples.restype = ctypes.c_int
        lib.PQgetvalue.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
        lib.PQgetvalue.restype = ctypes.c_char_p
        lib.PQclear.argtypes = [ctypes.c_void_p]
        lib.PQfinish.argtypes = [ctypes.c_void_p]
        parsed = urlsplit(_postgresql_conninfo(os.environ["DATABASE_URL"]))
        params = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)
                  if key not in {"connect_timeout", "options"}]
        params.extend((('connect_timeout', '1'), ('options', '-c statement_timeout=1000')))
        # libpq's URI parser does not treat '+' as a space in query values.
        uri = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(params, quote_via=quote), parsed.fragment))
        connection = lib.PQconnectdb(uri.encode())
        if not connection or lib.PQstatus(connection) != 0:
            raise HealthCheckError("database_unavailable")
        result = lib.PQexec(connection, b"SELECT 1")
        if not result or lib.PQresultStatus(result) != 2 or lib.PQntuples(result) != 1 or lib.PQgetvalue(result, 0, 0) != b"1":
            raise HealthCheckError("database_unavailable")
    except HealthCheckError:
        raise
    except Exception as exc:
        raise HealthCheckError("database_unavailable") from exc
    finally:
        if result:
            lib.PQclear(result)
        if connection:
            lib.PQfinish(connection)


def _check_reconciler_redis() -> None:
    """Bounded authenticated Redis PING using RESP, without importing the RQ stack."""
    import ssl

    parsed = urlsplit(os.environ["REDIS_URL"])
    if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
        raise HealthCheckError("redis_configuration_invalid")
    options = dict(parse_qsl(parsed.query))
    allowed = {"db"} | ({"ssl_ca_certs", "ssl_cert_reqs"} if parsed.scheme == "rediss" else set())
    if set(options) - allowed or (parsed.username and parsed.password is None):
        raise HealthCheckError("redis_configuration_invalid")
    if parsed.scheme == "rediss" and options.get("ssl_cert_reqs", "required") not in {"required", "CERT_REQUIRED"}:
        raise HealthCheckError("redis_tls_verification_required")
    selected_db = options.get("db", parsed.path.lstrip("/") or "0")
    if not selected_db.isdecimal() or "/" in parsed.path.lstrip("/"):
        raise HealthCheckError("redis_configuration_invalid")
    deadline = time.monotonic() + 2

    def command(*parts: str) -> bytes:
        encoded = [part.encode() for part in parts]
        return (f"*{len(encoded)}\r\n".encode() + b"".join(
            f"${len(part)}\r\n".encode() + part + b"\r\n" for part in encoded
        ))

    try:
        with socket.create_connection((parsed.hostname, parsed.port or 6379), timeout=1) as raw:
            raw.settimeout(1)
            if parsed.scheme == "rediss":
                context = ssl.create_default_context(cafile=options.get("ssl_ca_certs"))
                stream = context.wrap_socket(raw, server_hostname=parsed.hostname)
            else:
                stream = raw
            with stream:
                if parsed.password is not None:
                    args = ("AUTH", unquote(parsed.username), unquote(parsed.password)) if parsed.username else ("AUTH", unquote(parsed.password))
                    stream.sendall(command(*args))
                    if _read_redis_reply(stream, deadline) != b"+OK\r\n":
                        raise HealthCheckError("redis_unavailable")
                if int(selected_db) != 0:
                    stream.sendall(command("SELECT", selected_db))
                    if _read_redis_reply(stream, deadline) != b"+OK\r\n":
                        raise HealthCheckError("redis_unavailable")
                stream.sendall(command("PING"))
                if _read_redis_reply(stream, deadline) != b"+PONG\r\n":
                    raise HealthCheckError("redis_unavailable")
    except HealthCheckError:
        raise
    except Exception as exc:
        raise HealthCheckError("redis_unavailable") from exc


def _read_redis_reply(stream: socket.socket, deadline: float | None = None) -> bytes:
    reply = bytearray()
    deadline = deadline if deadline is not None else time.monotonic() + 2
    while len(reply) < 128:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HealthCheckError("redis_unavailable")
        if hasattr(stream, "settimeout"):
            stream.settimeout(min(1, remaining))
        char = stream.recv(1)
        if not char:
            break
        reply.extend(char)
        if reply.endswith(b"\r\n"):
            break
    return bytes(reply)


def validate_worker_registration(
    workers: list[Any], *, hostname: str, process_start_ticks: int, command_line: str,
    now: datetime | None = None,
) -> None:
    now = now or datetime.now(UTC)
    matches = [w for w in workers if getattr(w, "hostname", None) == hostname and getattr(w, "pid", None) == 1]
    if len(matches) != 1:
        raise HealthCheckError("worker_identity_mismatch")
    worker = matches[0]
    if "app.workers.runner" not in command_line:
        raise HealthCheckError("worker_process_mismatch")
    proc_ticks, _ = _proc_identity(1)
    if proc_ticks != process_start_ticks:
        raise HealthCheckError("worker_process_replaced")
    if sorted(q.name for q in worker.queues) != ["ingestion"]:
        raise HealthCheckError("worker_queue_mismatch")
    if str(worker.state).lower() not in {"idle", "busy"}:
        raise HealthCheckError("worker_state_invalid")
    heartbeat = getattr(worker, "last_heartbeat", None)
    if heartbeat is None:
        raise HealthCheckError("worker_heartbeat_missing")
    if heartbeat.tzinfo is None:
        heartbeat = heartbeat.replace(tzinfo=UTC)
    ttl = int(getattr(worker, "worker_ttl", 420))
    age = (now - heartbeat).total_seconds()
    if age < -5 or age > ttl + WORKER_HEARTBEAT_GRACE_SECONDS:
        raise HealthCheckError("worker_heartbeat_stale")


def worker_probe() -> None:
    client: Any | None = None
    try:
        client = _new_redis_client()
        if not client.ping():
            raise HealthCheckError("redis_unavailable")
        _check_database()
        hostname = socket.gethostname()
        start_ticks, cmdline = _proc_identity(1)
        validate_worker_registration(
            _registered_workers(client), hostname=hostname,
            process_start_ticks=start_ticks, command_line=cmdline,
        )
    except HealthCheckError:
        raise
    except Exception as exc:
        raise HealthCheckError("worker_probe_failed") from exc
    finally:
        if client is not None:
            client.close()


def reconciler_probe(path: Path = HEARTBEAT_PATH) -> None:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise HealthCheckError("heartbeat_permissions_invalid")
        start_ticks, command_line = _proc_identity(1)
        interval_seconds = int(os.environ.get("RECONCILIATION_INTERVAL_SECONDS", "10"))
        if not 2 <= interval_seconds <= 300:
            raise HealthCheckError("reconciliation_interval_invalid")
        validate_reconciler_heartbeat(
            record, hostname=socket.gethostname(), process_start_ticks=start_ticks,
            command_line=command_line, now_monotonic=time.monotonic(),
            interval_seconds=interval_seconds,
        )
        _check_reconciler_redis()
        _check_reconciler_database()
    except HealthCheckError:
        raise
    except Exception as exc:
        raise HealthCheckError("reconciler_probe_failed") from exc


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"worker", "reconciler"}:
        print("healthcheck_mode_invalid", file=sys.stderr)
        return 2
    try:
        worker_probe() if sys.argv[1] == "worker" else reconciler_probe()
    except HealthCheckError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def new_reconciler_heartbeat() -> dict[str, Any]:
    start_ticks, _ = _proc_identity(os.getpid())
    return {
        "version": 1,
        "pid": os.getpid(),
        "hostname": socket.gethostname(),
        "process_start_ticks": start_ticks,
        "cycle_status": "starting",
        "cycle_started_monotonic": None,
        "cycle_completed_monotonic": None,
        "last_successful_monotonic": None,
        "last_completed_success": None,
    }


def begin_reconciliation_cycle(state: dict[str, Any], *, now_monotonic: float, now_utc: str) -> None:
    state.update(
        cycle_status="running",
        cycle_started_monotonic=now_monotonic,
        cycle_started_at=now_utc,
    )


def finish_reconciliation_cycle(
    state: dict[str, Any], *, succeeded: bool, now_monotonic: float, now_utc: str
) -> None:
    state.update(
        cycle_status="succeeded" if succeeded else "failed",
        cycle_completed_monotonic=now_monotonic,
        cycle_completed_at=now_utc,
        last_completed_success=succeeded,
    )
    if succeeded:
        state["last_successful_monotonic"] = now_monotonic
        state["last_successful_at"] = now_utc


if __name__ == "__main__":
    raise SystemExit(main())
