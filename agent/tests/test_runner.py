from __future__ import annotations

from typing import Any

import pytest

from tecxe_agent.config import AgentConfig
from tecxe_agent.platforms.base import Collector, build_event
from tecxe_agent.queue import EventQueue
from tecxe_agent.runner import AgentRunner
from tecxe_agent.transport import AuthError, TransportError


class FakeCollector(Collector):
    name = "fake"
    interval_seconds = 1.0

    def __init__(self):
        self.polls = 0
        self.events: list[dict[str, Any]] = []

    def capabilities(self) -> dict[str, Any]:
        return {"status": "ok"}

    def poll(self) -> list[dict[str, Any]]:
        self.polls += 1
        return list(self.events)


class FakeTransport:
    def __init__(self, *, mode: str = "ok"):
        self.mode = mode
        self.heartbeats: list[dict[str, Any]] = []
        self.event_batches: list[list[dict[str, Any]]] = []
        self.closed = False

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "auth_error":
            raise AuthError("revoked", status_code=401)
        if self.mode == "transport_error":
            raise TransportError("down", retryable=True)
        self.heartbeats.append(payload)
        return {"status": "ok", "server_time": "2026-01-01T00:00:00Z"}

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        self.event_batches.append(events)
        if self.mode == "auth_error":
            raise AuthError("revoked", status_code=401)
        if self.mode == "transport_error":
            raise TransportError("down", retryable=True)
        results = []
        accepted = duplicate = rejected = 0
        for idx, event in enumerate(events):
            if self.mode == "partial" and idx == 0:
                results.append({"event_id": event["event_id"], "status": "rejected", "reason": "bad payload"})
                rejected += 1
            elif self.mode == "partial" and idx == 1:
                results.append({"event_id": event["event_id"], "status": "duplicate"})
                duplicate += 1
            else:
                results.append({"event_id": event["event_id"], "status": "accepted"})
                accepted += 1
        return {"results": results, "accepted": accepted, "duplicate": duplicate, "rejected": rejected}

    def close(self) -> None:
        self.closed = True


def make_event(n: int) -> dict[str, Any]:
    return build_event(
        "process",
        "process",
        "process.started",
        {"pid": n, "name": f"proc{n}.exe"},
    )


def make_runner(tmp_path, transport: FakeTransport, collector: FakeCollector, **config_overrides):
    config = AgentConfig(**config_overrides)
    config.endpoint_id = "11111111-1111-4111-8111-111111111111"
    config.set_credential("secret")
    queue = EventQueue(tmp_path / "queue.db")
    runner = AgentRunner(
        config,
        transport=transport,
        event_queue=queue,
        collectors=[collector],
        base_backoff_seconds=1.0,
    )
    return runner


def test_run_once_collects_enqueues_syncs_acks_and_heartbeats(tmp_path):
    collector = FakeCollector()
    collector.events = [make_event(1), make_event(2)]
    transport = FakeTransport()
    runner = make_runner(tmp_path, transport, collector)

    result = runner.run_once()

    assert collector.polls == 1
    assert result["collected"] == 2
    assert result["heartbeat"]["sent"] is True
    assert len(transport.heartbeats) == 1
    hb = transport.heartbeats[0]
    assert hb["collectors"] == {"fake": "ok"}
    assert hb["queue_pending"] == 2  # heartbeat sent after collection, before sync ack
    assert hb["queue_dropped"] == 0
    assert hb["agent_version"] == runner.config.agent_version
    for key in ("cpu_percent", "memory_percent", "disk_percent", "uptime_seconds"):
        assert key in hb

    assert len(transport.event_batches) == 1
    assert len(transport.event_batches[0]) == 2
    assert result["sync"]["accepted"] == 2
    assert result["sync"]["rejected"] == 0
    assert result["queue"]["pending"] == 0
    assert runner.queue.pending_count() == 0
    assert runner.auth_failed is False


def test_run_once_rejected_and_duplicate_are_removed_and_counted(tmp_path):
    collector = FakeCollector()
    collector.events = [make_event(1), make_event(2), make_event(3)]
    transport = FakeTransport(mode="partial")
    runner = make_runner(tmp_path, transport, collector)

    result = runner.run_once()
    assert result["sync"]["accepted"] == 1
    assert result["sync"]["duplicate"] == 1
    assert result["sync"]["rejected"] == 1
    assert runner.rejected_total == 1
    assert runner.queue.pending_count() == 0


def test_run_once_transport_error_nacks_and_keeps_events(tmp_path):
    collector = FakeCollector()
    collector.events = [make_event(1)]
    transport = FakeTransport(mode="transport_error")
    runner = make_runner(tmp_path, transport, collector)

    result = runner.run_once()
    assert result["heartbeat"]["sent"] is False
    assert result["sync"]["error"] == "down"
    assert result["sync"]["accepted"] == 0
    assert runner.queue.pending_count() == 1
    # Nacked with backoff: not immediately fetchable.
    assert runner.queue.fetch_batch(10) == []


def test_auth_error_sets_flag_and_stops_sync(tmp_path):
    collector = FakeCollector()
    collector.events = [make_event(1)]
    transport = FakeTransport(mode="auth_error")
    runner = make_runner(tmp_path, transport, collector)

    result = runner.run_once()
    assert runner.auth_failed is True
    assert result["auth_failed"] is True
    assert result["heartbeat"]["auth_failed"] is True
    assert collector.polls == 1
    # Sync did not even attempt a batch because the heartbeat already failed auth,
    # or if it did, it stopped after the first 401.
    assert len(transport.heartbeats) == 0
    assert len(transport.event_batches) <= 1
    assert runner.queue.pending_count() == 1
    batches_after_first = len(transport.event_batches)

    # Second cycle performs no sync/heartbeat attempts.
    runner.collect_once()
    runner.heartbeat_once()
    runner.sync_once()
    assert len(transport.heartbeats) == 0
    assert len(transport.event_batches) == batches_after_first


def test_runner_does_not_start_when_auth_failed_mid_sync(tmp_path):
    collector = FakeCollector()
    collector.events = [make_event(1)]
    transport = FakeTransport(mode="auth_error")
    runner = make_runner(tmp_path, transport, collector)

    # Force sync to be the first call to hit auth failure.
    for event in collector.events:
        runner.queue.enqueue(event)
    result = runner.sync_once()
    assert result["auth_failed"] is True
    assert runner.auth_failed is True
    assert len(transport.event_batches) == 1
    assert runner.queue.pending_count() == 1


def test_collector_exception_does_not_crash(tmp_path):
    class BrokenCollector(FakeCollector):
        def poll(self):
            raise RuntimeError("boom")

    collector = BrokenCollector()
    transport = FakeTransport()
    runner = make_runner(tmp_path, transport, collector)
    result = runner.run_once()
    assert result["collected"] == 0
    assert result["heartbeat"]["sent"] is True


def test_start_stop_lifecycle(tmp_path):
    collector = FakeCollector()
    collector.events = [make_event(1)]
    transport = FakeTransport()
    runner = make_runner(
        tmp_path,
        transport,
        collector,
        process_interval_seconds=0.1,
        sync_interval_seconds=0.1,
        heartbeat_interval_seconds=0.1,
    )
    runner.start()
    try:
        import time

        deadline = time.time() + 3.0
        while time.time() < deadline and runner.queue.pending_count() > 0:
            time.sleep(0.05)
        # Give sync a beat to ack after the collector enqueues.
        time.sleep(0.3)
    finally:
        runner.stop()
    assert collector.polls >= 1
    assert len(transport.heartbeats) >= 1
    assert runner.queue.pending_count() == 0
