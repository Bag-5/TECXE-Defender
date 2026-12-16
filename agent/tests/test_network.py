from __future__ import annotations

import socket

from tecxe_agent.config import AgentConfig
from tecxe_agent.platforms.windows import network as net_mod
from tecxe_agent.platforms.windows.network import NetworkCollector, classify_connection


class FakeAddr:
    def __init__(self, ip, port):
        self.ip = ip
        self.port = port


class FakeConn:
    def __init__(self, laddr, raddr, status, pid, sock_type=socket.SOCK_STREAM):
        self.laddr = laddr
        self.raddr = raddr
        self.status = status
        self.pid = pid
        self.type = sock_type
        self.fd = -1


class FakeProc:
    def __init__(self, pid):
        self.pid = pid

    def name(self):
        return "browser.exe"

    def exe(self):
        return r"C:\Program Files\Browser\browser.exe"


def test_classify_non_standard_remote_port():
    indicators = classify_connection(
        {"status": "ESTABLISHED", "remote_port": 4444, "local_port": 50000, "process_name": "x.exe", "process_exe": r"C:\Program Files\x.exe"}
    )
    assert "non_standard_remote_port" in indicators
    assert "process_in_user_writable_path" not in indicators


def test_classify_common_remote_port_clean():
    indicators = classify_connection(
        {"status": "ESTABLISHED", "remote_port": 443, "local_port": 50000, "process_name": "browser.exe", "process_exe": r"C:\Program Files\browser.exe"}
    )
    assert indicators == []


def test_classify_syn_sent():
    indicators = classify_connection({"status": "SYN_SENT", "remote_port": 8080, "process_name": "x"})
    assert "non_standard_remote_port" not in indicators
    indicators = classify_connection({"status": "SYN_SENT", "remote_port": 9001, "process_name": "x"})
    assert "non_standard_remote_port" in indicators


def test_classify_user_writable_process():
    indicators = classify_connection(
        {
            "status": "ESTABLISHED",
            "remote_port": 443,
            "process_name": "evil.exe",
            "process_exe": r"C:\Users\alice\AppData\Local\Temp\evil.exe",
        }
    )
    assert indicators == ["process_in_user_writable_path"]


def test_classify_listen_ports():
    assert "non_standard_listen_port" in classify_connection(
        {"status": "LISTEN", "local_port": 4444, "process_name": "x.exe"}
    )
    assert "non_standard_listen_port" not in classify_connection(
        {"status": "LISTEN", "local_port": 443, "process_name": "x.exe"}
    )


def test_classify_handles_garbage():
    assert classify_connection(None) == []
    assert classify_connection({}) == []


def test_collector_baseline_new_connection_and_listen(monkeypatch):
    state = {"conns": []}
    monkeypatch.setattr(net_mod.psutil, "net_connections", lambda kind="inet": state["conns"])
    monkeypatch.setattr(net_mod.psutil, "Process", FakeProc)

    config = AgentConfig(network_interval_seconds=5.0)
    collector = NetworkCollector(config)

    state["conns"] = [
        FakeConn(FakeAddr("10.0.0.5", 50000), FakeAddr("93.184.216.34", 443), "ESTABLISHED", 42),
    ]
    assert collector.poll() == []  # baseline
    assert collector.capabilities()["status"] == "ok"

    state["conns"] = [
        FakeConn(FakeAddr("10.0.0.5", 50000), FakeAddr("93.184.216.34", 443), "ESTABLISHED", 42),
        FakeConn(FakeAddr("10.0.0.5", 50001), FakeAddr("203.0.113.9", 4444), "ESTABLISHED", 42),
        FakeConn(FakeAddr("0.0.0.0", 4444), None, "LISTEN", 42),
        FakeConn(FakeAddr("127.0.0.1", 9000), FakeAddr("127.0.0.1", 1234), "ESTABLISHED", 42),
    ]
    events = collector.poll()
    types = sorted(e["event_type"] for e in events)
    assert types == ["network.connection_opened", "network.port_listening"]
    conn_ev = next(e for e in events if e["event_type"] == "network.connection_opened")
    assert conn_ev["payload"]["remote_ip"] == "203.0.113.9"
    assert conn_ev["payload"]["remote_port"] == 4444
    assert conn_ev["payload"]["process_name"] == "browser.exe"
    assert "non_standard_remote_port" in conn_ev["payload"]["indicators"]
    listen_ev = next(e for e in events if e["event_type"] == "network.port_listening")
    assert listen_ev["payload"]["local_port"] == 4444
    assert "non_standard_listen_port" in listen_ev["payload"]["indicators"]

    # No duplicate events while the same connections remain open.
    assert collector.poll() == []

    # Closed and reopened: key pruned then emitted again.
    state["conns"] = []
    assert collector.poll() == []
    state["conns"] = [FakeConn(FakeAddr("0.0.0.0", 4444), None, "LISTEN", 42)]
    events = collector.poll()
    assert [e["event_type"] for e in events] == ["network.port_listening"]


def test_collector_access_denied_degrades(monkeypatch):
    import psutil

    def deny(kind="inet"):
        raise psutil.AccessDenied()

    monkeypatch.setattr(net_mod.psutil, "net_connections", deny)
    collector = NetworkCollector(AgentConfig())
    assert collector.poll() == []
    assert collector.capabilities()["status"] == "degraded"
