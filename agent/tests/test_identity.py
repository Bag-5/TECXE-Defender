from __future__ import annotations

import uuid

from tecxe_agent.identity import get_device_id, get_hostname, get_os_info


def test_device_id_non_empty_and_stable(tmp_path):
    first = get_device_id(tmp_path)
    second = get_device_id(tmp_path)
    assert isinstance(first, str) and first.strip()
    assert first == second


def test_device_id_fallback_persists_random_uuid(monkeypatch, tmp_path):
    monkeypatch.setattr("tecxe_agent.identity._read_machine_guid", lambda: None)
    first = get_device_id(tmp_path)
    assert uuid.UUID(first)  # parseable UUID
    assert (tmp_path / "device_id").read_text(encoding="utf-8").strip() == first
    assert get_device_id(tmp_path) == first


def test_hostname_and_os_info():
    hostname = get_hostname()
    assert isinstance(hostname, str) and hostname
    info = get_os_info()
    assert set(info) == {"os_name", "os_version", "architecture"}
    assert info["os_name"]
    assert len(info["os_version"]) <= 100
    assert len(info["architecture"]) <= 64
