from __future__ import annotations

import hashlib
import uuid

import psutil

from tecxe_agent import response_executor
from tecxe_agent.queue import EventQueue
from tecxe_agent.response_executor import execute_response_action


def test_process_action_requires_exact_live_identity(monkeypatch, tmp_path) -> None:
    class FakeProcess:
        terminated = False

        def __init__(self, pid: int) -> None:
            self.pid = pid

        def name(self) -> str:
            return "payload.exe"

        def create_time(self) -> float:
            return 1_700_000_000.0

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float) -> None:
            assert timeout == 3.0

    process = FakeProcess(4321)
    monkeypatch.setattr(response_executor.psutil, "Process", lambda pid: process)
    monkeypatch.setattr(response_executor.psutil, "pid_exists", lambda pid: False)
    action_id = str(uuid.uuid4())

    result = execute_response_action(
        action_id,
        "terminate_process",
        {"pid": 4321, "process_name": "payload.exe", "process_create_time": 1_700_000_000.0},
        tmp_path,
    )
    assert result[0] == "succeeded"
    assert result[1]["verified"] is True
    assert process.terminated is True

    changed = execute_response_action(
        str(uuid.uuid4()),
        "terminate_process",
        {"pid": 4321, "process_name": "other.exe", "process_create_time": 1_700_000_000.0},
        tmp_path,
    )
    assert changed[0] == "failed"
    assert changed[1]["reason"] == "process identity changed since approval"


def test_process_action_never_terminates_protected_process(monkeypatch, tmp_path) -> None:
    def fail_if_called(pid: int):
        raise AssertionError("protected process should not be opened")

    monkeypatch.setattr(response_executor.psutil, "Process", fail_if_called)
    result = execute_response_action(
        str(uuid.uuid4()),
        "terminate_process",
        {"pid": 5, "process_name": "wininit.exe", "process_create_time": 1.0},
        tmp_path,
    )
    assert result[0] == "failed"
    assert result[1]["reason"] == "protected process target"


def test_quarantine_hash_checks_and_is_idempotent(monkeypatch, tmp_path) -> None:
    root = tmp_path / "downloads"
    root.mkdir()
    source = root / "sample.bin"
    source.write_bytes(b"synthetic test bytes")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    monkeypatch.setattr(response_executor, "_allowed_quarantine_roots", lambda: (root,))
    action_id = str(uuid.uuid4())
    queue = EventQueue(tmp_path / "queue.db")

    mismatch = execute_response_action(
        str(uuid.uuid4()), "quarantine_file", {"path": str(source), "sha256": "0" * 64}, tmp_path
    )
    assert mismatch[0] == "failed"
    assert source.exists()

    result = execute_response_action(
        action_id, "quarantine_file", {"path": str(source), "sha256": digest}, tmp_path
    )
    assert result[0] == "succeeded"
    assert result[1]["verified"] is True
    quarantine_target = tmp_path / "quarantine" / result[1]["target"]
    assert not source.exists()
    assert hashlib.sha256(quarantine_target.read_bytes()).hexdigest() == digest

    # A retry after a lost HTTP response reports the already-quarantined file.
    again = execute_response_action(
        action_id, "quarantine_file", {"path": str(source), "sha256": digest}, tmp_path
    )
    assert again[0] == "succeeded"
    assert again[1]["verified"] is True

    stored = queue.store_response_action_result(action_id, str(uuid.uuid4()), result[0], result[1])
    repeated = queue.store_response_action_result(action_id, str(uuid.uuid4()), "failed", {"verified": False})
    assert repeated == stored
    assert queue.get_response_action_result(action_id) == stored


def test_executor_rejects_arbitrary_action_and_parameters(tmp_path) -> None:
    arbitrary = execute_response_action(str(uuid.uuid4()), "run_shell", {"command": "whoami"}, tmp_path)
    extra = execute_response_action(
        str(uuid.uuid4()), "terminate_process",
        {"pid": 100, "process_name": "x", "process_create_time": 1, "command": "whoami"},
        tmp_path,
    )
    assert arbitrary[0] == extra[0] == "failed"
    assert "allowlist" in arbitrary[1]["reason"]
    assert "parameters" in extra[1]["reason"]


def test_process_error_fails_closed(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        response_executor.psutil,
        "Process",
        lambda pid: (_ for _ in ()).throw(psutil.AccessDenied(pid=pid)),
    )
    result = execute_response_action(
        str(uuid.uuid4()),
        "terminate_process",
        {"pid": 4242, "process_name": "x.exe", "process_create_time": 1.0},
        tmp_path,
    )
    assert result[0] == "failed"
    assert result[1]["verified"] is False
