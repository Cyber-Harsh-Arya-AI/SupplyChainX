from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.workers import healthcheck as hc


def worker(*, state="idle", hostname="container-a", pid=1, queue="ingestion", heartbeat=None, ttl=420):
    return SimpleNamespace(
        state=state,
        hostname=hostname,
        pid=pid,
        queues=[SimpleNamespace(name=queue)],
        last_heartbeat=heartbeat or datetime.now(UTC),
        worker_ttl=ttl,
    )


def test_worker_accepts_expected_idle_and_busy_workers(monkeypatch):
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, "python -m app.workers.runner"))
    for state in ("idle", "busy"):
        hc.validate_worker_registration(
            [worker(state=state)], hostname="container-a", process_start_ticks=77,
            command_line="python -m app.workers.runner",
        )


@pytest.mark.parametrize(
    "record,host,ticks,cmd,reason",
    [
        (worker(hostname="other"), "container-a", 77, "python -m app.workers.runner", "worker_identity_mismatch"),
        (worker(pid=8), "container-a", 77, "python -m app.workers.runner", "worker_identity_mismatch"),
        (worker(queue="default"), "container-a", 77, "python -m app.workers.runner", "worker_queue_mismatch"),
        (worker(state="suspended"), "container-a", 77, "python -m app.workers.runner", "worker_state_invalid"),
        (worker(), "container-a", 77, "python -m app.workers.other", "worker_process_mismatch"),
    ],
)
def test_worker_rejects_invalid_identity_queue_or_state(monkeypatch, record, host, ticks, cmd, reason):
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, cmd))
    with pytest.raises(hc.HealthCheckError, match=reason):
        hc.validate_worker_registration([record], hostname=host, process_start_ticks=ticks, command_line=cmd)


def test_worker_accepts_fresh_rq_heartbeat_during_long_busy_job(monkeypatch):
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, "python -m app.workers.runner"))
    now = datetime.now(UTC)
    busy = worker(state="busy", heartbeat=now - timedelta(seconds=479))
    hc.validate_worker_registration(
        [busy], hostname="container-a", process_start_ticks=77,
        command_line="python -m app.workers.runner", now=now,
    )


def test_worker_rejects_stale_heartbeat(monkeypatch):
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, "python -m app.workers.runner"))
    now = datetime.now(UTC)
    stale = worker(heartbeat=now - timedelta(seconds=481))
    with pytest.raises(hc.HealthCheckError, match="worker_heartbeat_stale"):
        hc.validate_worker_registration(
            [stale], hostname="container-a", process_start_ticks=77,
            command_line="python -m app.workers.runner", now=now,
        )


def test_worker_rejects_duplicate_and_missing_registrations(monkeypatch):
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, "python -m app.workers.runner"))
    args = dict(hostname="container-a", process_start_ticks=77, command_line="python -m app.workers.runner")
    with pytest.raises(hc.HealthCheckError, match="worker_identity_mismatch"):
        hc.validate_worker_registration([], **args)
    with pytest.raises(hc.HealthCheckError, match="worker_identity_mismatch"):
        hc.validate_worker_registration([worker(), worker()], **args)


def test_worker_rejects_reused_process_identity_and_missing_heartbeat(monkeypatch):
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (78, "python -m app.workers.runner"))
    args = dict(hostname="container-a", process_start_ticks=77,
                command_line="python -m app.workers.runner")
    with pytest.raises(hc.HealthCheckError, match="worker_process_replaced"):
        hc.validate_worker_registration([worker()], **args)
    record = worker()
    record.last_heartbeat = None
    with pytest.raises(hc.HealthCheckError, match="worker_heartbeat_missing"):
        hc.validate_worker_registration([record], hostname="container-a", process_start_ticks=78,
                                        command_line="python -m app.workers.runner")


def _heartbeat(**overrides):
    data = {
        "version": 1, "pid": 1, "hostname": "container-a", "process_start_ticks": 77,
        "cycle_status": "succeeded", "cycle_started_monotonic": 90.0,
        "cycle_completed_monotonic": 100.0, "last_successful_monotonic": 100.0,
        "last_completed_success": True,
    }
    data.update(overrides)
    return data


def _validate(record, now=110.0, **overrides):
    args = dict(hostname="container-a", process_start_ticks=77,
                command_line="python -m app.workers.maintenance", now_monotonic=now,
                interval_seconds=10)
    args.update(overrides)
    hc.validate_reconciler_heartbeat(record, **args)


def test_reconciler_accepts_fresh_success_and_recovery_after_failure():
    _validate(_heartbeat())
    with pytest.raises(hc.HealthCheckError, match="last_cycle_failed"):
        _validate(_heartbeat(cycle_status="failed", last_completed_success=False))
    _validate(_heartbeat(cycle_status="succeeded", last_completed_success=True,
                         cycle_completed_monotonic=105.0, last_successful_monotonic=105.0))


@pytest.mark.parametrize(
    "record,reason",
    [
        ({}, "heartbeat_invalid"),
        (_heartbeat(cycle_status="failed", last_completed_success=False), "last_cycle_failed"),
        (_heartbeat(cycle_completed_monotonic=0, last_successful_monotonic=0), "heartbeat_stale"),
        (_heartbeat(hostname="old-container"), "process_identity_mismatch"),
        (_heartbeat(process_start_ticks=76), "process_identity_mismatch"),
        (_heartbeat(pid=2), "process_identity_mismatch"),
    ],
)
def test_reconciler_rejects_invalid_stale_or_failed_record(record, reason):
    with pytest.raises(hc.HealthCheckError, match=reason):
        _validate(record, now=500.0 if reason == "heartbeat_stale" else 110.0)


def test_reconciler_allows_bounded_in_progress_cycle_but_rejects_stall():
    running = _heartbeat(cycle_status="running", cycle_started_monotonic=50.0,
                         last_completed_success=True)
    _validate(running, now=349.0)
    with pytest.raises(hc.HealthCheckError, match="reconciliation_stalled"):
        _validate(running, now=351.0)
    with pytest.raises(hc.HealthCheckError, match="no_recent_successful_cycle"):
        _validate(_heartbeat(cycle_status="running", last_completed_success=False))


def test_reconciler_requires_real_process_command_identity():
    with pytest.raises(hc.HealthCheckError, match="process_identity_mismatch"):
        _validate(_heartbeat(), command_line="python unrelated.py")


def test_reconciler_heartbeat_atomic_write_is_private_and_replaces(tmp_path):
    path = tmp_path / "heartbeat.json"
    hc.write_reconciler_heartbeat(_heartbeat(), path)
    first = path.read_bytes()
    hc.write_reconciler_heartbeat(_heartbeat(cycle_completed_monotonic=101.0), path)
    assert path.read_bytes() != first
    assert json.loads(path.read_text())["cycle_completed_monotonic"] == 101.0
    assert path.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.iterdir()) == [path]


def test_reconciliation_cycle_failure_is_not_success_and_later_success_recovers():
    state = hc.new_reconciler_heartbeat()
    hc.begin_reconciliation_cycle(state, now_monotonic=10.0, now_utc="synthetic-start")
    hc.finish_reconciliation_cycle(state, succeeded=False, now_monotonic=11.0, now_utc="synthetic-fail")
    assert state["cycle_status"] == "failed"
    assert state["last_completed_success"] is False
    assert state["last_successful_monotonic"] is None

    hc.begin_reconciliation_cycle(state, now_monotonic=20.0, now_utc="synthetic-retry")
    assert state["last_completed_success"] is False
    hc.finish_reconciliation_cycle(state, succeeded=True, now_monotonic=21.0, now_utc="synthetic-ok")
    assert state["cycle_status"] == "succeeded"
    assert state["last_completed_success"] is True
    assert state["last_successful_monotonic"] == 21.0


def test_reconciler_probe_rejects_missing_or_malformed_marker(tmp_path, monkeypatch):
    missing = tmp_path / "missing.json"
    with pytest.raises(hc.HealthCheckError, match="reconciler_probe_failed"):
        hc.reconciler_probe(missing)
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    bad.chmod(0o600)
    with pytest.raises(hc.HealthCheckError, match="reconciler_probe_failed"):
        hc.reconciler_probe(bad)


def test_worker_probe_dependency_failure_is_read_only_and_bounded(monkeypatch):
    calls = {}
    monkeypatch.setenv("REDIS_URL", "redis://local/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://healthcheck@localhost/db")

    class FakeRedis:
        def ping(self):
            calls["ping"] = calls.get("ping", 0) + 1
            return True
        def close(self):
            calls["closed"] = True

    def from_url(url, **kwargs):
        calls["redis_args"] = kwargs
        return FakeRedis()

    monkeypatch.setattr(hc, "_new_redis_client", lambda: from_url("redis://local/0", socket_connect_timeout=1, socket_timeout=1, health_check_interval=0))
    monkeypatch.setattr(hc, "_check_database", lambda: calls.setdefault("database_select_only", True))
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, "python -m app.workers.runner"))
    monkeypatch.setattr(hc.socket, "gethostname", lambda: "container-a")
    monkeypatch.setattr(hc.socket, "gethostname", lambda: "container-a")
    monkeypatch.setattr(hc, "_registered_workers", lambda _client: [worker()])
    hc.worker_probe()
    assert calls["redis_args"]["socket_connect_timeout"] == 1
    assert calls["redis_args"]["socket_timeout"] == 1
    assert calls["database_select_only"] and calls["closed"]


def test_worker_probe_redis_failure_closes_connection(monkeypatch):
    class FakeRedis:
        closed = False
        def ping(self): raise OSError("synthetic")
        def close(self): self.closed = True
    client = FakeRedis()
    monkeypatch.setenv("REDIS_URL", "redis://local/0")
    monkeypatch.setattr(hc, "_new_redis_client", lambda: client)
    with pytest.raises(hc.HealthCheckError, match="worker_probe_failed|redis_unavailable"):
        hc.worker_probe()
    assert client.closed


def test_database_probe_uses_bounded_authenticated_read_only_select_and_closes(monkeypatch):
    calls = {}

    class Cursor:
        def __enter__(self): return self
        def __exit__(self, *_args): pass
        def execute(self, statement): calls["statement"] = statement
        def fetchone(self): return (1,)

    class Connection:
        def cursor(self): return Cursor()
        def close(self): calls["closed"] = True

    def connect(conninfo, **kwargs):
        calls["conninfo"] = conninfo
        calls["kwargs"] = kwargs
        return Connection()

    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://healthcheck:synthetic@localhost/db?sslmode=verify-full&sslrootcert=%2Ftmp%2Fca.pem")
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=connect))
    hc._check_database()
    assert calls["statement"] == "SELECT 1"
    assert calls["conninfo"].startswith("postgresql://healthcheck:synthetic@localhost/db?")
    assert "sslmode=verify-full" in calls["conninfo"]
    assert "sslrootcert=%2Ftmp%2Fca.pem" in calls["conninfo"]
    assert calls["kwargs"] == {"connect_timeout": 1, "options": "-c statement_timeout=1000", "autocommit": True}
    assert calls["closed"]


def test_database_probe_reports_unavailable(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://healthcheck@localhost/db")
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *_a, **_k: (_ for _ in ()).throw(OSError("synthetic database failure"))))
    with pytest.raises(hc.HealthCheckError, match="database_unavailable"):
        hc._check_database()


def test_healthcheck_import_keeps_role_specific_dependencies_lazy():
    result = subprocess.run(
        [sys.executable, "-c", "import sys; import app.workers.healthcheck; print(','.join(sorted({'rq','sqlalchemy','redis','psycopg'} & sys.modules.keys())))"],
        cwd=Path(__file__).parents[1], capture_output=True, text=True, check=True,
    )
    assert result.stdout.strip() == ""


def test_reconciler_probe_checks_dependencies_after_valid_marker(tmp_path, monkeypatch):
    path = tmp_path / "heartbeat.json"
    path.write_text(json.dumps(_heartbeat()))
    path.chmod(0o600)
    monkeypatch.setenv("RECONCILIATION_INTERVAL_SECONDS", "10")
    monkeypatch.setattr(hc, "_proc_identity", lambda _pid: (77, "python -m app.workers.maintenance"))
    monkeypatch.setattr(hc.socket, "gethostname", lambda: "container-a")
    monkeypatch.setattr(hc, "_check_reconciler_redis", lambda: None)
    monkeypatch.setattr(hc, "_check_reconciler_database", lambda: None)
    monkeypatch.setattr(hc.time, "monotonic", lambda: 110.0)
    hc.reconciler_probe(path)


def test_lightweight_redis_reply_is_bounded():
    class Stream:
        def __init__(self, data): self.data = iter(bytes((value,)) for value in data)
        def recv(self, _size): return next(self.data, b"")

    assert hc._read_redis_reply(Stream(b"+PONG\r\n")) == b"+PONG\r\n"
    assert len(hc._read_redis_reply(Stream(b"x" * 200))) == 128


def test_lightweight_reconciler_rejects_invalid_redis_url(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "http://example.invalid")
    with pytest.raises(hc.HealthCheckError, match="redis_configuration_invalid"):
        hc._check_reconciler_redis()


def test_lightweight_reconciler_rejects_tls_verification_bypass(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "rediss://example.invalid?ssl_cert_reqs=none")
    with pytest.raises(hc.HealthCheckError, match="redis_tls_verification_required"):
        hc._check_reconciler_redis()


@pytest.mark.parametrize("url", [
    "redis://operator@localhost:6379/0",
    "rediss://localhost:6379/0?ssl_check_hostname=false",
    "redis://localhost:6379/not-a-db",
])
def test_lightweight_reconciler_rejects_unsupported_redis_configuration(monkeypatch, url):
    monkeypatch.setenv("REDIS_URL", url)
    with pytest.raises(hc.HealthCheckError, match="redis_configuration_invalid"):
        hc._check_reconciler_redis()


def test_lightweight_reconciler_selects_configured_redis_database(monkeypatch):
    sent = []

    class Socket:
        def __enter__(self): return self
        def __exit__(self, *_args): pass
        def settimeout(self, _value): pass
        def sendall(self, payload): sent.append(payload)
        def recv(self, _size):
            if not hasattr(self, "reply") or not self.reply:
                self.reply = list(b"+OK\r\n" if len(sent) == 1 else b"+PONG\r\n")
            return bytes((self.reply.pop(0),))

    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/2")
    monkeypatch.setattr(hc.socket, "create_connection", lambda *_a, **_k: Socket())
    hc._check_reconciler_redis()
    assert b"SELECT" in sent[0] and b"2" in sent[0]
    assert b"PING" in sent[1]
