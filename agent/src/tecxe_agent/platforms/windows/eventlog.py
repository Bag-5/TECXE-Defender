"""Phase 39: richer Windows telemetry from event-log channels.

Real-time ETW consumers need native code and run with high memory. Instead this
collector reads the same providers through their Operational channels with
`wevtutil` (built into Windows, nothing to install):

- PowerShell script block logging (Microsoft-Windows-PowerShell/Operational 4104)
- Sysmon, when installed (process create 1, network 3, image load 7,
  registry 12/13, DNS query 22)
- Windows DNS client (Microsoft-Windows-DNS-Client/Operational 3008)

Each channel keeps a high-water EventRecordID, so polling only returns new
records. A missing or disabled channel reports `unavailable` without errors.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from ...config import AgentConfig
from ..base import BaseCollector, build_event
from .user_system import _is_access_denied, _run_command

MAX_RECORDS_PER_POLL = 50
MAX_FIELD = 2048
SCRIPT_MAX = 8192

SUSPICIOUS_SCRIPT = re.compile(
    r"(invoke-expression|\biex\b|downloadstring|frombase64string|invoke-mimikatz|"
    r"net\.webclient|-enc\b|amsiutils|virtualalloc|reflection\.assembly)",
    re.IGNORECASE,
)

# channel -> (XPath filter, mapping of EventID -> (source, event_type))
CHANNELS: dict[str, tuple[str, dict[int, tuple[str, str]]]] = {
    "Microsoft-Windows-PowerShell/Operational": (
        "*[System[(EventID=4104)]]",
        {4104: ("process", "process.script_block")},
    ),
    "Microsoft-Windows-Sysmon/Operational": (
        "*[System[(EventID=1 or EventID=3 or EventID=7 or EventID=12 or EventID=13 or EventID=22)]]",
        {
            1: ("process", "process.started"),
            3: ("network", "network.connection_opened"),
            7: ("process", "process.image_loaded"),
            12: ("system", "system.registry_key_changed"),
            13: ("system", "system.registry_value_set"),
            22: ("network", "network.dns_query"),
        },
    ),
    "Microsoft-Windows-DNS-Client/Operational": (
        "*[System[(EventID=3008)]]",
        {3008: ("network", "network.dns_query")},
    ),
}

# Sysmon/ETW field names -> normalized payload keys used by the backend rules.
FIELD_MAP = {
    "Image": "exe",
    "CommandLine": "cmdline",
    "ParentImage": "parent_exe",
    "ProcessId": "pid",
    "ParentProcessId": "ppid",
    "User": "username",
    "Hashes": "hashes",
    "DestinationIp": "remote_ip",
    "DestinationPort": "remote_port",
    "SourceIp": "local_ip",
    "QueryName": "domain",
    "QueryResults": "answers",
    "TargetObject": "registry_path",
    "Details": "registry_value",
    "ImageLoaded": "loaded_image",
    "ScriptBlockText": "script",
    "Path": "script_path",
}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_events(text: str) -> list[dict[str, Any]]:
    """Parse wevtutil /f:xml output into {record_id, event_id, time, data}."""
    raw = (text or "").lstrip("﻿").strip()
    if "<Event" not in raw:
        return []
    try:
        root = ET.fromstring(f"<Events>{raw}</Events>")
    except ET.ParseError:
        return []
    out: list[dict[str, Any]] = []
    for ev in root:
        if _local(ev.tag) != "Event":
            continue
        rec: dict[str, Any] = {"record_id": 0, "event_id": 0, "time": None, "data": {}}
        for part in ev:
            tag = _local(part.tag)
            if tag == "System":
                for item in part:
                    t = _local(item.tag)
                    if t == "EventID" and (item.text or "").strip().isdigit():
                        rec["event_id"] = int(item.text.strip())
                    elif t == "EventRecordID" and (item.text or "").strip().isdigit():
                        rec["record_id"] = int(item.text.strip())
                    elif t == "TimeCreated":
                        rec["time"] = item.get("SystemTime")
            elif tag == "EventData":
                for item in part:
                    name = item.get("Name")
                    if name:
                        rec["data"][name] = (item.text or "")[:SCRIPT_MAX]
        out.append(rec)
    return out


def normalize(data: dict[str, str]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for key, value in data.items():
        mapped = FIELD_MAP.get(key)
        if mapped is None:
            continue
        if mapped in ("pid", "ppid", "remote_port") and value.strip().isdigit():
            payload[mapped] = int(value)
        else:
            payload[mapped] = value[: SCRIPT_MAX if mapped == "script" else MAX_FIELD]
    if "exe" in payload:
        payload["name"] = re.split(r"[\\/]", payload["exe"])[-1]
    hashes = payload.pop("hashes", "")
    for piece in str(hashes).split(","):
        algo, _, digest = piece.partition("=")
        if algo.strip().upper() in ("SHA256", "MD5", "SHA1") and digest:
            payload[algo.strip().lower()] = digest.strip().lower()
    indicators = []
    if "script" in payload and SUSPICIOUS_SCRIPT.search(payload["script"]):
        indicators.append("suspicious_script_block")
    if indicators:
        payload["indicators"] = indicators
    return payload


class WindowsEventChannelCollector(BaseCollector):
    name = "windows_event_channels"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.system_interval_seconds)
        self._high_water: dict[str, int] = {}
        self._channel_status: dict[str, str] = {}

    def capabilities(self) -> dict[str, Any]:
        caps = super().capabilities()
        caps["channels"] = dict(self._channel_status)
        return caps

    def poll(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            self._set_status("unavailable", "Windows only")
            return []
        events: list[dict[str, Any]] = []
        for channel, (query, mapping) in CHANNELS.items():
            result = _run_command(
                ["wevtutil", "qe", channel, f"/q:{query}", f"/c:{MAX_RECORDS_PER_POLL}", "/rd:true", "/f:xml"]
            )
            if not result["ok"]:
                # Disabled/missing channels (e.g. no Sysmon) and access denied are both "unavailable".
                self._channel_status[channel] = "unavailable" if _is_access_denied(result) else "missing"
                continue
            self._channel_status[channel] = "ok"
            records = parse_events(result["stdout"])
            if not records:
                continue
            newest = max(r["record_id"] for r in records)
            previous = self._high_water.get(channel)
            self._high_water[channel] = max(newest, previous or 0)
            if previous is None:
                continue  # first poll sets the baseline
            for rec in sorted(records, key=lambda r: r["record_id"]):
                if rec["record_id"] <= previous or rec["event_id"] not in mapping:
                    continue
                source, event_type = mapping[rec["event_id"]]
                payload = normalize(rec["data"])
                payload["channel"] = channel
                payload["win_event_id"] = rec["event_id"]
                try:
                    events.append(build_event(source, source, event_type, payload, rec["time"] or datetime.now(timezone.utc)))
                except ValueError:
                    continue
        ok = sum(1 for s in self._channel_status.values() if s == "ok")
        self._set_status("ok" if ok else "unavailable", "" if ok else "no readable event channels")
        return events
