"""Phase 40: event-driven Linux process telemetry via the kernel proc connector.

The roadmap named eBPF. Running eBPF from Python needs BCC plus LLVM/clang,
which costs hundreds of MB of RAM. Instead this collector subscribes to the
kernel's process-events connector (NETLINK_CONNECTOR / CN_IDX_PROC). It is
built into mainline kernels, costs almost no memory, and is event-driven, so
it catches short-lived processes that polling misses.

Requires root (CAP_NET_ADMIN). Without it, or on kernels without
CONFIG_PROC_EVENTS, it reports `unavailable` and the polling collector from
Phase 28 continues to run.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

from ...config import AgentConfig
from ...detection.process_rules import evaluate_process
from ..base import BaseCollector, build_event

NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
PROC_EVENT_EXEC = 0x00000002
NLMSG_DONE = 3
MAX_BUFFERED = 5000

_NLMSG_HDR = struct.Struct("=IHHII")
_CN_MSG = struct.Struct("=IIIIHH")
_PROC_EVENT_HDR = struct.Struct("=IIQ")
_EXEC_EVENT = struct.Struct("=II")


def build_subscribe_message(pid: int) -> bytes:
    op = struct.pack("=I", PROC_CN_MCAST_LISTEN)
    cn = _CN_MSG.pack(CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(op), 0) + op
    return _NLMSG_HDR.pack(_NLMSG_HDR.size + len(cn), NLMSG_DONE, 0, 0, pid) + cn


def parse_exec_pids(data: bytes) -> list[int]:
    """Extract exec'd PIDs from one netlink datagram (may hold several messages)."""
    pids: list[int] = []
    offset = 0
    while offset + _NLMSG_HDR.size <= len(data):
        length = _NLMSG_HDR.unpack_from(data, offset)[0]
        if length < _NLMSG_HDR.size:
            break
        body = offset + _NLMSG_HDR.size + _CN_MSG.size
        if body + _PROC_EVENT_HDR.size + _EXEC_EVENT.size <= offset + length:
            what = _PROC_EVENT_HDR.unpack_from(data, body)[0]
            if what == PROC_EVENT_EXEC:
                pid, _tgid = _EXEC_EVENT.unpack_from(data, body + _PROC_EVENT_HDR.size)
                pids.append(pid)
        offset += (length + 3) & ~3
    return pids


def _read_proc(pid: int) -> dict[str, Any] | None:
    base = f"/proc/{pid}"
    try:
        with open(f"{base}/cmdline", "rb") as fh:
            cmd = fh.read(4096).replace(b"\0", b" ").decode("utf-8", "replace").strip()
        exe = os.readlink(f"{base}/exe")
        with open(f"{base}/stat", "rb") as fh:
            stat = fh.read().decode("utf-8", "replace")
        ppid = int(stat.rsplit(")", 1)[1].split()[1])
        uid = os.stat(base).st_uid
    except (OSError, ValueError, IndexError):
        return None
    return {"pid": pid, "ppid": ppid, "exe": exe, "name": os.path.basename(exe), "cmdline": cmd[:2048], "uid": uid}


class LinuxExecEventCollector(BaseCollector):
    name = "linux_exec_events"

    def __init__(self, config: AgentConfig) -> None:
        super().__init__()
        self.interval_seconds = 1.0
        self._pending: deque[tuple[datetime, int]] = deque(maxlen=MAX_BUFFERED)
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._start()

    def _start(self) -> None:
        if not hasattr(socket, "AF_NETLINK"):
            self._set_status("unavailable", "netlink not supported on this platform")
            return
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
            sock.bind((os.getpid(), CN_IDX_PROC))
            sock.send(build_subscribe_message(os.getpid()))
        except OSError as exc:
            self._set_status("unavailable", f"proc connector unavailable: {exc.strerror or exc}")
            return
        self._sock = sock
        self._thread = threading.Thread(target=self._reader, name="tecxe-proc-cn", daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        assert self._sock is not None
        while True:
            try:
                data = self._sock.recv(65536)
            except OSError:
                self._set_status("degraded", "proc connector socket closed")
                return
            now = datetime.now(timezone.utc)
            for pid in parse_exec_pids(data):
                self._pending.append((now, pid))

    def poll(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        while self._pending:
            when, pid = self._pending.popleft()
            info = _read_proc(pid)
            if info is None:
                info = {"pid": pid, "short_lived": True}
            else:
                indicators = evaluate_process(info).get("indicators") or []
                if indicators:
                    info["indicators"] = list(indicators)
            info["collection"] = "proc_connector"
            events.append(build_event("process", "process", "process.started", info, when))
        return events
