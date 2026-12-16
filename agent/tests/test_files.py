from __future__ import annotations

import os

from tecxe_agent.config import AgentConfig
from tecxe_agent.platforms.windows.files import (
    FileIntegrityCollector,
    diff_snapshots,
    sha256_file,
)


def test_sha256_file_known_vector(tmp_path):
    path = tmp_path / "abc.txt"
    path.write_bytes(b"abc")
    assert sha256_file(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_file_large(tmp_path):
    path = tmp_path / "chunked.bin"
    data = os.urandom(2 * 1024 * 1024 + 17)
    path.write_bytes(data)
    import hashlib

    assert sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_diff_snapshots_created_modified_deleted_unchanged():
    previous = {
        r"C:\w\same.txt": {"directory": r"C:\w", "size": 1, "mtime": 1.0, "sha256": "a"},
        r"C:\w\mod.txt": {"directory": r"C:\w", "size": 1, "mtime": 1.0, "sha256": "a"},
        r"C:\w\gone.txt": {"directory": r"C:\w", "size": 2, "mtime": 2.0, "sha256": "b"},
    }
    current = {
        r"C:\w\same.txt": {"directory": r"C:\w", "size": 1, "mtime": 1.0, "sha256": "a"},
        r"C:\w\mod.txt": {"directory": r"C:\w", "size": 3, "mtime": 1.0, "sha256": "c"},
        r"C:\w\new.txt": {"directory": r"C:\w", "size": 4, "mtime": 4.0, "sha256": "d"},
    }
    changes = {c["path"]: c for c in diff_snapshots(previous, current)}
    assert set(changes) == {r"C:\w\mod.txt", r"C:\w\new.txt", r"C:\w\gone.txt"}
    assert changes[r"C:\w\new.txt"]["change"] == "created"
    assert changes[r"C:\w\new.txt"]["size"] == 4
    assert changes[r"C:\w\new.txt"]["sha256"] == "d"
    assert changes[r"C:\w\new.txt"]["directory"] == r"C:\w"
    assert changes[r"C:\w\mod.txt"]["change"] == "modified"
    assert changes[r"C:\w\gone.txt"]["change"] == "deleted"


def test_diff_snapshots_empty_inputs():
    assert diff_snapshots(None, None) == []
    assert diff_snapshots({}, {}) == []


def test_collector_baseline_then_created_modified_deleted(tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    existing = watch / "existing.txt"
    existing.write_text("hello", encoding="utf-8")

    config = AgentConfig(file_watch_paths=[str(watch)])
    collector = FileIntegrityCollector(config)

    assert collector.poll() == []  # baseline, no events for pre-existing files
    caps = collector.capabilities()
    assert caps["status"] == "ok"
    assert caps["directories"][str(watch)]["status"] == "ok"

    new_file = watch / "new.txt"
    new_file.write_text("created", encoding="utf-8")
    events = collector.poll()
    assert len(events) == 1
    ev = events[0]
    assert ev["source"] == "file" and ev["category"] == "file"
    assert ev["event_type"] == "file.created"
    assert ev["payload"]["path"] == os.path.normpath(str(new_file))
    assert ev["payload"]["change"] == "created"
    assert ev["payload"]["size"] == len("created")

    # Modify the pre-existing file.
    existing.write_text("hello world, modified", encoding="utf-8")
    events = collector.poll()
    assert len(events) == 1
    assert events[0]["event_type"] == "file.modified"
    assert events[0]["payload"]["path"] == os.path.normpath(str(existing))
    assert events[0]["payload"]["sha256"] == sha256_file(existing)

    new_file.unlink()
    events = collector.poll()
    assert len(events) == 1
    assert events[0]["event_type"] == "file.deleted"
    assert events[0]["payload"]["change"] == "deleted"


def test_collector_missing_directory_degrades_without_crashing(tmp_path):
    missing = tmp_path / "does-not-exist"
    watch = tmp_path / "ok"
    watch.mkdir()
    config = AgentConfig(file_watch_paths=[str(missing), str(watch)])
    collector = FileIntegrityCollector(config)
    assert collector.poll() == []
    caps = collector.capabilities()
    assert caps["status"] == "degraded"
    assert caps["directories"][str(missing)]["status"] == "missing"
    assert caps["directories"][str(watch)]["status"] == "ok"

    all_missing = FileIntegrityCollector(AgentConfig(file_watch_paths=[str(tmp_path / "nope")]))
    all_missing.poll()
    assert all_missing.capabilities()["status"] == "unavailable"


def test_collector_no_watch_paths_is_unavailable(tmp_path):
    collector = FileIntegrityCollector(AgentConfig(file_watch_paths=[]))
    assert collector.poll() == []
    assert collector.capabilities()["status"] == "unavailable"
