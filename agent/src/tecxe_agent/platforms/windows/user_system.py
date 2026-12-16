"""User/account/system-state collectors with pure, testable parsers.

Sources:
- Registry Run/RunOnce autoruns (winreg)
- Windows services (psutil.win_service_iter)
- Scheduled tasks (schtasks CSV)
- Windows Security event log (wevtutil XML; requires administrator)
- Local users / Administrators group (net user / net localgroup)

Every source is guarded: failures degrade the relevant collector's capability
status instead of crashing the agent.
"""

from __future__ import annotations

import csv
import io
import locale
import logging
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone
from typing import Any

import psutil

from ...config import AgentConfig
from ..base import BaseCollector, build_event

log = logging.getLogger("tecxe_agent.collector.user_system")

SUBPROCESS_TIMEOUT_SECONDS = 15
MAX_TRACKED_ITEMS = 5000
MAX_SEEN_EVENT_RECORDS = 2000

_SUSPICIOUS_PATH_HINTS = ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\")
_SUSPICIOUS_COMMAND_HINTS = (
    "\\temp\\",
    "\\appdata\\",
    "\\downloads\\",
    "\\users\\public\\",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "cmd.exe /c",
    "cmd /c",
)

_SECURITY_EVENT_TYPES = {
    4624: "account.login_success",
    4625: "account.login_failed",
    4720: "account.created",
    4728: "account.added_to_group",
    4732: "account.added_to_group",
    4672: "account.privilege_activity",
}

_SECURITY_QUERY = (
    "*[System[(EventID=4624 or EventID=4625 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=4672)]]"
)


# ===========================================================================
# Pure parsing / classification helpers
# ===========================================================================


def autorun_indicators(value: str | None) -> list[str]:
    text = (value or "").lower()
    if any(hint in text for hint in _SUSPICIOUS_PATH_HINTS):
        return ["suspicious_autorun_path"]
    return []


def scheduled_task_indicators(command: str | None) -> list[str]:
    text = (command or "").lower()
    indicators: list[str] = []
    if any(hint in text for hint in _SUSPICIOUS_PATH_HINTS):
        indicators.append("suspicious_task_path")
    if any(hint in text for hint in ("powershell", "pwsh", "wscript", "cscript", "mshta", "cmd.exe /c", "cmd /c")):
        indicators.append("suspicious_task_command")
    return indicators


def parse_schtasks_csv(text: str) -> list[dict[str, str]]:
    """Parse ``schtasks /Query /FO CSV /V`` output into normalized task dicts.

    Column names vary between Windows versions; lookups are case-insensitive
    with fallbacks. Malformed rows are skipped, never raised.
    """
    if not text or not text.strip():
        return []
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except (csv.Error, ValueError):
        return []
    if len(rows) < 2:
        return []
    header = [col.strip().lower() for col in rows[0]]

    def find(*candidates: str) -> int | None:
        for candidate in candidates:
            if candidate in header:
                return header.index(candidate)
        return None

    idx_name = find("taskname", "task name")
    idx_status = find("status")
    idx_command = find("task to run", "task to run ...")
    idx_schedule = find("schedule type", "schedule")
    idx_next_run = find("next run time")
    if idx_name is None:
        return []

    def cell(row: list[str], idx: int | None) -> str:
        if idx is None or idx >= len(row):
            return ""
        return row[idx].strip()

    tasks: list[dict[str, str]] = []
    for row in rows[1:]:
        if not row or idx_name >= len(row):
            continue
        name = cell(row, idx_name)
        if not name:
            continue
        tasks.append(
            {
                "task_name": name,
                "status": cell(row, idx_status),
                "schedule": cell(row, idx_schedule),
                "command": cell(row, idx_command),
                "next_run": cell(row, idx_next_run),
            }
        )
    return tasks


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _parse_event_time(value: str | None) -> str:
    if not value:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")
    text = value.strip()
    # Windows timestamps can carry 7 fractional digits; normalize to 6.
    match = re.match(r"^(.*\.\d{6})\d+(Z|[+-]\d{2}:\d{2})?$", text)
    if match:
        text = match.group(1) + (match.group(2) or "")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_wevtutil_xml(text: str) -> list[dict[str, Any]]:
    """Parse ``wevtutil qe ... /f:xml`` output into normalized security events.

    Returns a list of ``{record_id, event_id, event_type, payload, occurred_at}``
    for the supported Security event IDs. Unknown event IDs are skipped.
    """
    if not text or not text.strip():
        return []
    raw = text.lstrip("\ufeff").strip()
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        # `wevtutil /f:xml` emits a bare sequence of <Event> elements with no
        # enclosing root, so wrap it and retry once.
        if "<Event" not in raw:
            return []
        try:
            root = ET.fromstring(f"<Events>{raw}</Events>")
        except ET.ParseError:
            return []

    event_elements: list[ET.Element] = []
    if _local_tag(root.tag) == "Event":
        event_elements = [root]
    else:
        for elem in root.iter():
            if _local_tag(elem.tag) == "Event":
                event_elements.append(elem)

    parsed: list[dict[str, Any]] = []
    seen_records: set[str] = set()
    for event_elem in event_elements:
        system: ET.Element | None = None
        event_data: ET.Element | None = None
        for child in list(event_elem):
            tag = _local_tag(child.tag)
            if tag == "System":
                system = child
            elif tag == "EventData":
                event_data = child
        if system is None or event_data is None:
            continue

        event_id_value: int | None = None
        record_id = ""
        time_created = ""
        for node in list(system):
            tag = _local_tag(node.tag)
            if tag == "EventID":
                event_id_value = _parse_int(node.text)
            elif tag == "EventRecordID":
                record_id = (node.text or "").strip()
            elif tag == "TimeCreated":
                time_created = node.attrib.get("SystemTime", "")

        if event_id_value is None or event_id_value not in _SECURITY_EVENT_TYPES:
            continue
        event_type = _SECURITY_EVENT_TYPES[event_id_value]

        data: dict[str, str] = {}
        for node in list(event_data):
            if _local_tag(node.tag) != "Data":
                continue
            name = node.attrib.get("Name") or ""
            if name:
                data[name] = (node.text or "").strip()

        occurred_at = _parse_event_time(time_created)
        payload: dict[str, Any] = {
            "event_id": event_id_value,
            "username": "",
            "domain": "",
            "time_created": occurred_at,
        }
        if event_id_value in (4624, 4625):
            payload["username"] = data.get("TargetUserName") or data.get("SubjectUserName") or ""
            payload["domain"] = data.get("TargetDomainName") or data.get("SubjectDomainName") or ""
            logon_type = data.get("LogonType") or data.get("TargetLogonType")
            if logon_type:
                try:
                    payload["logon_type"] = int(logon_type)
                except ValueError:
                    payload["logon_type"] = logon_type
        elif event_id_value == 4720:
            payload["username"] = data.get("TargetUserName") or data.get("SamAccountName") or ""
            payload["domain"] = data.get("TargetDomainName") or data.get("SubjectDomainName") or ""
        elif event_id_value in (4728, 4732):
            group_name = data.get("TargetUserName") or data.get("GroupName") or ""
            member = data.get("MemberName") or data.get("SubjectUserName") or ""
            payload["username"] = member
            payload["domain"] = data.get("TargetDomainName") or data.get("MemberDomain") or ""
            payload["group"] = data.get("GroupName") or group_name
            if member:
                payload["member"] = member
        elif event_id_value == 4672:
            payload["username"] = data.get("SubjectUserName") or ""
            payload["domain"] = data.get("SubjectDomainName") or ""

        if not record_id:
            record_id = f"{event_id_value}:{occurred_at}:{payload.get('username', '')}:{len(parsed)}"
        if record_id in seen_records:
            continue
        seen_records.add(record_id)

        parsed.append(
            {
                "record_id": record_id,
                "event_id": event_id_value,
                "event_type": event_type,
                "payload": payload,
                "occurred_at": occurred_at,
            }
        )
    return parsed


def _collect_after_dashes(text: str) -> list[str]:
    lines = (text or "").splitlines()
    start: int | None = None
    for i, line in enumerate(lines):
        if line.strip().startswith("---"):
            start = i + 1
            break
    if start is None:
        return []
    items: list[str] = []
    for line in lines[start:]:
        stripped = line.strip()
        if not stripped:
            if items:
                break
            continue
        lower = stripped.lower()
        if lower.startswith("the command completed"):
            break
        if lower.startswith("alias name") or lower.startswith("name "):
            continue
        items.append(stripped)
    return items


def parse_net_user(text: str) -> list[str]:
    """Parse the account list produced by ``net user``."""
    names: list[str] = []
    seen: set[str] = set()
    for line in _collect_after_dashes(text):
        lower = line.lower()
        if "command completed" in lower:
            continue
        for token in line.split():
            token = token.strip()
            if not token or token.lower().startswith("the"):
                continue
            for part in _split_net_columns(token):
                if part and part not in seen:
                    seen.add(part)
                    names.append(part)
    return names


def _split_net_columns(token: str) -> list[str]:
    # `net user` on Windows separates columns with multiple spaces; when lines
    # are split on whitespace this is a no-op, but keep the hook for clarity.
    return [t for t in token.split() if t]


def parse_local_group_members(text: str) -> list[str]:
    """Parse members from ``net localgroup <name>`` output."""
    members: list[str] = []
    for line in _collect_after_dashes(text):
        lower = line.lower()
        if "command completed" in lower:
            continue
        name = line.strip()
        if name.startswith("*"):
            name = name[1:].strip()
        # Lines with account annotations like "ACCOUNT\name" are kept verbatim.
        if name:
            members.append(name)
    return members


def diff_autoruns(
    previous: dict[str, dict[str, Any]] | None,
    current: dict[str, dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Diff two autorun maps keyed by ``hive|key|name``.

    Returns entries with ``change`` = ``"added"`` or ``"removed"`` plus the
    normalized autorun fields and indicators.
    """
    previous = previous or {}
    current = current or {}
    changes: list[dict[str, Any]] = []
    for key in sorted(set(current) - set(previous)):
        entry = dict(current[key])
        entry.setdefault("indicators", autorun_indicators(entry.get("value")))
        changes.append({"change": "added", **entry})
    for key in sorted(set(previous) - set(current)):
        entry = dict(previous[key])
        entry.setdefault("indicators", autorun_indicators(entry.get("value")))
        changes.append({"change": "removed", **entry})
    for key in sorted(set(previous) & set(current)):
        old, new = previous[key], current[key]
        if old.get("value") != new.get("value"):
            entry = dict(new)
            entry.setdefault("indicators", autorun_indicators(entry.get("value")))
            changes.append({"change": "added", **entry})
    return changes


# ===========================================================================
# Subprocess helper
# ===========================================================================


def _decode(data: bytes) -> str:
    try:
        return data.decode(locale.getpreferredencoding(False) or "utf-8", errors="replace")
    except Exception:
        return data.decode("utf-8", errors="replace")


def _run_command(args: list[str], timeout: float = SUBPROCESS_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Run a bounded OS command. Returns {ok, rc, stdout, stderr, error}."""
    if sys.platform != "win32":
        return {"ok": False, "rc": None, "stdout": "", "stderr": "", "error": "not windows"}
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=creationflags,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "rc": None, "stdout": "", "stderr": "", "error": "timeout"}
    except (FileNotFoundError, OSError) as exc:
        return {"ok": False, "rc": None, "stdout": "", "stderr": "", "error": type(exc).__name__}
    stdout = _decode(completed.stdout or b"")
    stderr = _decode(completed.stderr or b"")
    return {
        "ok": completed.returncode == 0,
        "rc": completed.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "error": "" if completed.returncode == 0 else (stderr.strip()[:200] or f"exit {completed.returncode}"),
    }


def _is_access_denied(result: dict[str, Any]) -> bool:
    text = f"{result.get('stderr', '')} {result.get('error', '')}".lower()
    return (
        "access is denied" in text
        or "access denied" in text
        or "0x5" in text
        or result.get("rc") in (5,)
    )


# ===========================================================================
# Collectors
# ===========================================================================

_AUTORUN_LOCATIONS: tuple[tuple[str, str, str], ...] = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
)


def _read_autoruns() -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    if sys.platform != "win32":
        return entries
    import winreg

    roots = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for hive, subkey in _AUTORUN_LOCATIONS:
        try:
            with winreg.OpenKey(roots[hive], subkey, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, _value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    value_text = str(value) if not isinstance(value, bytes) else value.hex()
                    key_id = f"{hive}\\{subkey}\\{name}"
                    entries[key_id] = {
                        "hive": hive,
                        "key": subkey,
                        "name": str(name),
                        "value": value_text[:2048],
                        "indicators": autorun_indicators(value_text),
                    }
        except OSError:
            continue
    return entries


class AutorunsCollector(BaseCollector):
    name = "autoruns"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.system_interval_seconds)
        self._baseline: dict[str, dict[str, Any]] | None = None
        if sys.platform != "win32":
            self._set_status("unavailable", "registry autoruns require Windows")

    def poll(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            self._set_status("unavailable", "registry autoruns require Windows")
            return []
        try:
            current = _read_autoruns()
        except Exception as exc:
            self._set_status("degraded", f"autorun read failed: {type(exc).__name__}")
            return []
        self._set_status("ok")
        if self._baseline is None:
            self._baseline = current
            return []
        if len(current) > MAX_TRACKED_ITEMS:
            current = dict(list(current.items())[:MAX_TRACKED_ITEMS])
        changes = diff_autoruns(self._baseline, current)
        self._baseline = current
        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []
        for change in changes:
            event_type = "system.autorun_added" if change["change"] == "added" else "system.autorun_removed"
            payload = {
                "hive": change.get("hive", ""),
                "key": change.get("key", ""),
                "name": change.get("name", ""),
                "value": change.get("value", ""),
                "indicators": list(change.get("indicators", [])),
            }
            try:
                events.append(build_event("system", "system", event_type, payload, occurred_at=now))
            except ValueError:
                continue
        return events


class ServicesCollector(BaseCollector):
    name = "services"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.system_interval_seconds)
        self._baseline: dict[str, dict[str, str]] | None = None
        if not hasattr(psutil, "win_service_iter"):
            self._set_status("unavailable", "Windows services unavailable on this platform")

    def _snapshot(self) -> dict[str, dict[str, str]]:
        services: dict[str, dict[str, str]] = {}
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
                name = str(info.get("name") or "")
                if not name:
                    continue
                services[name.lower()] = {
                    "name": name,
                    "display_name": str(info.get("display_name") or ""),
                    "status": str(info.get("status") or ""),
                    "start_type": str(info.get("start_type") or ""),
                    "binpath": str(info.get("binpath") or "")[:2048],
                }
                if len(services) >= MAX_TRACKED_ITEMS:
                    break
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                continue
            except Exception:
                continue
        return services

    def poll(self) -> list[dict[str, Any]]:
        if not hasattr(psutil, "win_service_iter"):
            self._set_status("unavailable", "Windows services unavailable on this platform")
            return []
        try:
            current = self._snapshot()
        except Exception as exc:
            self._set_status("degraded", f"service enumeration failed: {type(exc).__name__}")
            return []
        self._set_status("ok")
        if self._baseline is None:
            self._baseline = current
            return []
        previous = self._baseline
        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []
        for key, svc in current.items():
            if key not in previous:
                payload = {
                    "name": svc["name"],
                    "display_name": svc["display_name"],
                    "status": svc["status"],
                    "start_type": svc["start_type"],
                    "binpath": svc["binpath"],
                }
                try:
                    events.append(build_event("system", "system", "system.service_created", payload, occurred_at=now))
                except ValueError:
                    continue
            elif previous[key].get("status") != svc["status"]:
                payload = {
                    "name": svc["name"],
                    "display_name": svc["display_name"],
                    "old_status": previous[key].get("status", ""),
                    "new_status": svc["status"],
                    "start_type": svc["start_type"],
                }
                try:
                    events.append(
                        build_event("system", "system", "system.service_state_changed", payload, occurred_at=now)
                    )
                except ValueError:
                    continue
        self._baseline = current
        return events


class ScheduledTasksCollector(BaseCollector):
    name = "scheduled_tasks"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.system_interval_seconds)
        self._baseline: dict[str, dict[str, str]] | None = None
        if sys.platform != "win32":
            self._set_status("unavailable", "schtasks requires Windows")

    def poll(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            self._set_status("unavailable", "schtasks requires Windows")
            return []
        result = _run_command(["schtasks", "/Query", "/FO", "CSV", "/V"])
        if not result["ok"]:
            self._set_status("degraded", f"schtasks failed: {result['error']}")
            return []
        tasks = parse_schtasks_csv(result["stdout"])
        current: dict[str, dict[str, str]] = {}
        for task in tasks[:MAX_TRACKED_ITEMS]:
            current[task["task_name"].lower()] = task
        self._set_status("ok")
        if self._baseline is None:
            self._baseline = current
            return []
        previous = self._baseline
        self._baseline = current
        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []
        for key, task in current.items():
            if key in previous:
                continue
            payload = {
                "task_name": task["task_name"],
                "status": task["status"],
                "schedule": task["schedule"],
                "command": task["command"][:2048],
                "indicators": scheduled_task_indicators(task["command"]),
            }
            try:
                events.append(
                    build_event("system", "system", "system.scheduled_task_created", payload, occurred_at=now)
                )
            except ValueError:
                continue
        return events


class SecurityLogCollector(BaseCollector):
    name = "security_log"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.system_interval_seconds)
        self._baseline: bool = False
        self._seen_records: deque[str] = deque(maxlen=MAX_SEEN_EVENT_RECORDS)
        self._seen_set: set[str] = set()
        if sys.platform != "win32":
            self._set_status("unavailable", "wevtutil requires Windows")

    def _remember(self, record_id: str) -> None:
        if record_id in self._seen_set:
            return
        if len(self._seen_records) >= MAX_SEEN_EVENT_RECORDS:
            evicted = self._seen_records.popleft()
            self._seen_set.discard(evicted)
        self._seen_records.append(record_id)
        self._seen_set.add(record_id)

    def poll(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            self._set_status("unavailable", "wevtutil requires Windows")
            return []
        result = _run_command(
            [
                "wevtutil",
                "qe",
                "Security",
                f"/q:{_SECURITY_QUERY}",
                "/c:20",
                "/rd:true",
                "/f:xml",
            ]
        )
        if not result["ok"]:
            if _is_access_denied(result):
                self._set_status("unavailable", "Security event log requires administrator")
            else:
                self._set_status("degraded", f"wevtutil failed: {result['error']}")
            return []
        parsed = parse_wevtutil_xml(result["stdout"])
        if not parsed and result["stdout"].strip() and "<Event" in result["stdout"]:
            self._set_status("degraded", "unparseable Security event XML")
            return []
        self._set_status("ok")

        if not self._baseline:
            for item in parsed:
                self._remember(str(item["record_id"]))
            self._baseline = True
            return []

        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []
        for item in reversed(parsed):
            record_id = str(item["record_id"])
            if record_id in self._seen_set:
                continue
            self._remember(record_id)
            try:
                events.append(
                    build_event(
                        "account",
                        "account",
                        item["event_type"],
                        item["payload"],
                        occurred_at=item.get("occurred_at") or now,
                    )
                )
            except ValueError:
                continue
        return events


class LocalAccountsCollector(BaseCollector):
    name = "local_accounts"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = float(config.system_interval_seconds)
        self._baseline_users: set[str] | None = None
        self._baseline_admins: set[str] | None = None
        if sys.platform != "win32":
            self._set_status("unavailable", "net user requires Windows")

    def poll(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            self._set_status("unavailable", "net user requires Windows")
            return []
        users_result = _run_command(["net", "user"])
        admins_result = _run_command(["net", "localgroup", "administrators"])
        users_ok = users_result["ok"]
        admins_ok = admins_result["ok"]
        if not users_ok and not admins_ok:
            self._set_status("unavailable", "net user and net localgroup failed")
            return []
        if not users_ok or not admins_ok:
            self._set_status("degraded", "one account query failed")
        else:
            self._set_status("ok")

        users = set(parse_net_user(users_result["stdout"])) if users_ok else None
        admins = set(parse_local_group_members(admins_result["stdout"])) if admins_ok else None

        now = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []

        if users is not None:
            if self._baseline_users is None:
                self._baseline_users = set(users)
            else:
                for username in sorted(users - self._baseline_users):
                    try:
                        events.append(
                            build_event(
                                "account",
                                "account",
                                "account.local_user_added",
                                {"username": username, "indicators": []},
                                occurred_at=now,
                            )
                        )
                    except ValueError:
                        continue
                self._baseline_users = set(users)

        if admins is not None:
            if self._baseline_admins is None:
                self._baseline_admins = set(admins)
            else:
                added = admins - self._baseline_admins
                removed = self._baseline_admins - admins
                for member in sorted(added | removed):
                    change = "added" if member in added else "removed"
                    try:
                        events.append(
                            build_event(
                                "account",
                                "account",
                                "account.admin_group_changed",
                                {
                                    "group": "Administrators",
                                    "member": member,
                                    "change": change,
                                    "indicators": ["admin_group_membership_changed"],
                                },
                                occurred_at=now,
                            )
                        )
                    except ValueError:
                        continue
                self._baseline_admins = set(admins)
        return events
