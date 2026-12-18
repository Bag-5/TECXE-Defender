"""Command-line entry point for the TECXE-Defender endpoint agent."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Any, Sequence

from . import __version__
from .config import AgentConfig, resolve_data_dir
from .identity import get_device_id, get_hostname, get_os_info
from .logging_setup import setup_logging
from .queue import EventQueue
from .transport import AgentTransport, AgentTransportError, AuthError, TransportError

log = logging.getLogger("tecxe_agent.cli")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config-dir",
        default=None,
        help="Override the agent data directory (default: %%LOCALAPPDATA%%\\TECXE-Defender or TECXE_AGENT_DATA_DIR).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tecxe-agent",
        description="TECXE-Defender endpoint agent (defensive telemetry metadata only).",
    )
    parser.add_argument("--version", action="version", version=f"tecxe-agent {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="Register this endpoint with a single-use enrollment token.")
    _add_common(p_enroll)
    p_enroll.add_argument("--server", required=True, help="Backend base URL, e.g. http://127.0.0.1:8000")
    p_enroll.add_argument("--token", required=True, help="Single-use enrollment token")
    p_enroll.add_argument("--insecure", action="store_true", help="Disable TLS verification (not recommended)")

    p_run = sub.add_parser("run", help="Run the agent collection, sync, and heartbeat loops.")
    _add_common(p_run)
    p_run.add_argument("--server", default=None, help="Override backend base URL for this run")
    p_run.add_argument("--once", action="store_true", help="Run one collection + heartbeat + sync cycle and exit")
    p_run.add_argument(
        "--interval-scale",
        type=float,
        default=1.0,
        help="Multiply all configured intervals (e.g. 0.5 for faster polling).",
    )
    p_run.add_argument("--console-log", action="store_true", help="Also write JSON logs to stdout")
    p_run.add_argument("--log-level", default="INFO", help="Log level (default INFO)")

    p_status = sub.add_parser("status", help="Show configuration path, enrollment, and queue status.")
    _add_common(p_status)

    p_queue = sub.add_parser("queue", help="Show outbox statistics and pending event summary.")
    _add_common(p_queue)

    p_uninstall = sub.add_parser(
        "uninstall", help="Check a server-issued uninstall token (Phase 37). Exit 0 only when allowed."
    )
    p_uninstall.add_argument("--token", required=True, help="Single-use token from the dashboard.")
    _add_common(p_uninstall)

    return parser


def _mask_endpoint(endpoint_id: str) -> str:
    if not endpoint_id:
        return "(none)"
    if len(endpoint_id) <= 8:
        return endpoint_id[:2] + "..."
    return f"{endpoint_id[:8]}...{endpoint_id[-4:]}"


def cmd_enroll(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.config_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    config = AgentConfig.load(data_dir)
    config.server_url = args.server.strip().rstrip("/")
    if args.insecure:
        config.verify_tls = False
    config.normalize()

    hostname = get_hostname()
    device_id = get_device_id(data_dir)
    os_info = get_os_info()

    transport = AgentTransport(config)
    try:
        response = transport.enroll(
            token=args.token,
            hostname=hostname,
            device_id=device_id,
            os_name=os_info.get("os_name", ""),
            os_version=os_info.get("os_version", ""),
            architecture=os_info.get("architecture", ""),
            agent_version=config.agent_version,
        )
    except AuthError as exc:
        print(f"enrollment failed: {exc}", file=sys.stderr)
        return 2
    except TransportError as exc:
        print(f"enrollment failed: {exc}", file=sys.stderr)
        return 1
    except AgentTransportError as exc:
        print(f"enrollment failed: {exc}", file=sys.stderr)
        return 1
    finally:
        transport.close()

    config.endpoint_id = str(response.get("endpoint_id", ""))
    config.hostname = hostname
    config.device_id = device_id
    config.set_credential(str(response.get("credential", "")))
    path = config.save(data_dir)
    summary = {
        "status": "enrolled",
        "endpoint_id": _mask_endpoint(config.endpoint_id),
        "server_url": config.server_url,
        "hostname": hostname,
        "config_path": str(path),
        "server_time": response.get("server_time"),
    }
    print(json.dumps(summary, indent=2, default=str))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.config_dir)
    config = AgentConfig.load(data_dir)
    if args.server:
        config.server_url = args.server.strip().rstrip("/")
    scale = max(0.1, float(args.interval_scale))
    if scale != 1.0:
        config.scale_intervals(scale)
    config.normalize()

    if not config.is_enrolled:
        print(
            "agent is not enrolled; run `tecxe-agent enroll --server URL --token TOKEN` first",
            file=sys.stderr,
        )
        return 2

    level = getattr(logging, str(args.log_level).upper(), logging.INFO)
    setup_logging(data_dir, level, console=bool(args.console_log))

    from .runner import AgentRunner

    runner = AgentRunner(config, data_dir=data_dir)
    try:
        if args.once:
            result = runner.run_once()
            print(json.dumps(result, indent=2, default=str))
            return 0 if not result.get("auth_failed") else 3
        runner.run_forever()
        return 0
    except KeyboardInterrupt:
        runner.stop()
        return 0
    finally:
        runner.close()


def cmd_status(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.config_dir)
    config = AgentConfig.load(data_dir)
    queue = EventQueue.from_config(config, data_dir)
    stats = queue.stats()
    summary: dict[str, Any] = {
        "config_path": str(AgentConfig.config_path(data_dir)),
        "data_dir": str(data_dir),
        "server_url": config.server_url,
        "endpoint_id": _mask_endpoint(config.endpoint_id),
        "enrolled": config.is_enrolled,
        "hostname": config.hostname or get_hostname(),
        "agent_version": config.agent_version,
        "verify_tls": config.verify_tls,
        "queue": stats,
    }
    print(json.dumps(summary, indent=2))
    return 0


def cmd_queue(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.config_dir)
    config = AgentConfig.load(data_dir)
    queue = EventQueue.from_config(config, data_dir)
    stats = queue.stats()
    summary = {
        "queue_path": str(queue.db_path),
        "stats": stats,
        "pending_count": queue.pending_count(),
        "limits": {
            "max_events": config.queue_max_events,
            "max_age_hours": config.queue_max_age_hours,
            "max_bytes": config.queue_max_bytes,
        },
    }
    print(json.dumps(summary, indent=2))
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    """Ask the backend to consume an uninstall token. The installer removes the
    service only when this exits 0, so local admins cannot silently remove the agent."""
    from .transport import AgentTransport, TransportError

    data_dir = resolve_data_dir(args.config_dir)
    config = AgentConfig.load(data_dir)
    if not config.is_enrolled:
        print("Agent is not enrolled; nothing to protect.")
        return 0
    try:
        with AgentTransport(config) as transport:
            allowed = transport.verify_uninstall(args.token)
    except TransportError as exc:
        print(f"Cannot reach the server to verify the token: {exc}", file=sys.stderr)
        return 2
    print("Uninstall allowed." if allowed else "Uninstall token rejected.")
    return 0 if allowed else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "enroll": cmd_enroll,
        "run": cmd_run,
        "status": cmd_status,
        "queue": cmd_queue,
        "uninstall": cmd_uninstall,
    }
    handler = handlers[args.command]
    try:
        return int(handler(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
