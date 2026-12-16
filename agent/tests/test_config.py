from __future__ import annotations

import json
import os
from pathlib import Path

from tecxe_agent.config import (
    CONFIG_FILENAME,
    DATA_DIR_ENV,
    AgentConfig,
    default_file_watch_paths,
    resolve_data_dir,
)
from tecxe_agent.secure_store import protection_kind


def test_defaults():
    config = AgentConfig()
    assert config.server_url == "http://127.0.0.1:8000"
    assert config.process_interval_seconds == 2.0
    assert config.file_interval_seconds == 5.0
    assert config.network_interval_seconds == 5.0
    assert config.system_interval_seconds == 15.0
    assert config.heartbeat_interval_seconds == 30.0
    assert config.sync_interval_seconds == 5.0
    assert config.queue_max_events == 10_000
    assert config.queue_max_age_hours == 72
    assert config.queue_max_bytes == 50_000_000
    assert config.verify_tls is True
    assert config.is_enrolled is False


def test_default_watch_paths_cover_temp_startup_etc():
    paths = [p.lower() for p in default_file_watch_paths()]
    assert any("temp" in p for p in paths)
    assert any("start menu" in p and "startup" in p for p in paths)
    assert any(p.endswith(os.path.join("system32", "drivers", "etc").lower()) for p in paths)


def test_env_override_data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv(DATA_DIR_ENV, str(tmp_path / "custom"))
    assert resolve_data_dir() == tmp_path / "custom"
    assert resolve_data_dir(tmp_path / "explicit") == tmp_path / "explicit"


def test_save_and_load_roundtrip(tmp_path):
    config = AgentConfig(server_url="https://api.example.test/", hostname="HOST1")
    config.file_watch_paths = [str(tmp_path)]
    config.set_credential("super-secret-cred")
    config.queue_max_events = 42
    path = config.save(tmp_path)
    assert path.name == CONFIG_FILENAME
    assert path.exists()
    raw = path.read_text(encoding="utf-8")
    assert "super-secret-cred" not in raw
    data = json.loads(raw)
    assert data["server_url"] == "https://api.example.test"
    assert data["credential_blob"] and data["credential_blob"] != "super-secret-cred"
    assert protection_kind(data["credential_blob"]) in ("dpapi", "base64")

    loaded = AgentConfig.load(tmp_path)
    assert loaded.server_url == "https://api.example.test"
    assert loaded.hostname == "HOST1"
    assert loaded.queue_max_events == 42
    assert loaded.file_watch_paths == [str(tmp_path)]
    assert loaded.get_credential() == "super-secret-cred"


def test_load_missing_or_corrupt_returns_defaults(tmp_path):
    assert AgentConfig.load(tmp_path).server_url == "http://127.0.0.1:8000"
    (tmp_path / CONFIG_FILENAME).write_text("{not json", encoding="utf-8")
    assert AgentConfig.load(tmp_path).server_url == "http://127.0.0.1:8000"
    (tmp_path / CONFIG_FILENAME).write_text("[]", encoding="utf-8")
    assert AgentConfig.load(tmp_path).queue_max_events == 10_000


def test_limits_are_enforced_on_normalize():
    config = AgentConfig(
        process_interval_seconds=0,
        heartbeat_interval_seconds=-5,
        queue_max_events=0,
        queue_max_bytes=1,
        queue_max_age_hours=0,
    ).normalize()
    assert config.process_interval_seconds >= 0.1
    assert config.heartbeat_interval_seconds >= 0.1
    assert config.queue_max_events >= 1
    assert config.queue_max_bytes >= 1024
    assert config.queue_max_age_hours > 0
    huge = AgentConfig(queue_max_events=10**12, queue_max_bytes=10**15).normalize()
    assert huge.queue_max_events <= 1_000_000
    assert huge.queue_max_bytes <= 5_000_000_000


def test_scale_intervals():
    config = AgentConfig()
    config.scale_intervals(0.5)
    assert config.process_interval_seconds == 1.0
    assert config.heartbeat_interval_seconds == 15.0
    config.scale_intervals(0.0001)
    assert config.process_interval_seconds >= 0.1


def test_masked_endpoint_and_unenrolled():
    config = AgentConfig()
    assert config.masked_endpoint_id() == "(none)"
    config.endpoint_id = "11111111-2222-3333-4444-555555555555"
    config.set_credential("x")
    assert config.is_enrolled
    masked = config.masked_endpoint_id()
    assert masked == "11111111...5555"
    assert "2222" not in masked


def test_config_path_respects_env(monkeypatch, tmp_path):
    monkeypatch.setenv(DATA_DIR_ENV, str(tmp_path))
    assert AgentConfig.config_path() == Path(tmp_path) / CONFIG_FILENAME
