import os
import signal

import pytest

from app.workers import maintenance


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_shutdown_finishes_cycle_and_interrupts_interval(monkeypatch, tmp_path, sig):
    calls = []
    monkeypatch.setattr(maintenance, "HEARTBEAT_PATH", tmp_path / "health")
    monkeypatch.setattr(maintenance, "write_reconciler_heartbeat", lambda record: None)
    monkeypatch.setattr(maintenance, "recover_stale_scan_executions", lambda: os.kill(os.getpid(), sig))
    for name in (
        "recover_stale_jobs", "reconcile_lifecycle_evaluations", "reconcile_queued_scans",
        "reconcile_queued_jobs", "cleanup_scan_attempt_workspaces",
        "cleanup_superseded_attempt_workspaces", "cleanup_storage",
    ):
        monkeypatch.setattr(maintenance, name, lambda name=name: calls.append(name))
    previous = signal.getsignal(sig)
    maintenance.run_forever()
    assert calls[-1] == "cleanup_storage"
    assert calls.count("recover_stale_jobs") == 1
    assert signal.getsignal(sig) == previous
