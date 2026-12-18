"""Agent lifecycle runner: collectors -> outbox -> authenticated sync + heartbeat."""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import uuid
from datetime import datetime
from typing import Any

import psutil

from .config import AgentConfig, resolve_data_dir
from .governor import ResourceGovernor
from .integrity import IntegrityMonitor
from .platforms.base import Collector, build_event
from .policy import PolicyStore
from .queue import EventQueue
from .response_executor import execute_response_action
from .transport import AgentTransport, AuthError, TransportError
from .yara_scan import YaraScanner

log = logging.getLogger("tecxe_agent.runner")

DEFAULT_SYNC_BATCH_SIZE = 200
MAX_SYNC_BATCH_SIZE = 500
DEFAULT_BASE_BACKOFF_SECONDS = 2.0
COLLECTOR_LOOP_TICK_SECONDS = 0.2


POLICY_REFRESH_SECONDS = 300.0
UPDATE_CHECK_SECONDS = 6 * 3600.0


def _extra_collectors(config: AgentConfig, data_dir: Any) -> list[Collector]:
    """Cross-platform collectors added in Phases 42 and 57."""
    from .fim import CriticalFileMonitor
    from .inventory import SoftwareInventoryCollector

    try:
        state_dir = resolve_data_dir(data_dir)
    except Exception:
        state_dir = None
    return [CriticalFileMonitor(config.fim_paths, state_dir), SoftwareInventoryCollector()]


def _default_collectors(config: AgentConfig) -> list[Collector]:
    if sys.platform == "darwin":
        try:
            from .platforms.macos import collectors as mac_collectors

            return mac_collectors(config)
        except Exception as exc:  # pragma: no cover - defensive
            log.error("failed to initialize macOS collectors", extra={"error_type": type(exc).__name__})
            return []
    if sys.platform != "win32":
        if sys.platform.startswith("linux"):
            try:
                from .platforms.linux import collectors as linux_collectors

                return linux_collectors(config)
            except Exception as exc:  # pragma: no cover - defensive
                log.error("failed to initialize Linux collectors", extra={"error_type": type(exc).__name__})
        return []
    try:
        from .platforms.windows import collectors as windows_collectors

        return windows_collectors(config)
    except Exception as exc:  # pragma: no cover - defensive
        log.error("failed to initialize Windows collectors", extra={"error_type": type(exc).__name__})
        return []


class AgentRunner:
    def __init__(
        self,
        config: AgentConfig,
        *,
        transport: AgentTransport | None = None,
        event_queue: EventQueue | None = None,
        collectors: list[Collector] | None = None,
        data_dir: str | os.PathLike[str] | None = None,
        base_backoff_seconds: float = DEFAULT_BASE_BACKOFF_SECONDS,
    ) -> None:
        self.config = config
        self.data_dir = data_dir
        self.transport = transport if transport is not None else AgentTransport(config)
        self.queue = event_queue if event_queue is not None else EventQueue.from_config(config, data_dir)
        self.collectors: list[Collector] = (
            list(collectors)
            if collectors is not None
            else _default_collectors(config) + _extra_collectors(config, data_dir)
        )
        state_dir = self.queue.db_path.parent if hasattr(self.queue, "db_path") else None
        try:
            config_path = AgentConfig.config_path(data_dir)
        except Exception:
            config_path = None
        self.integrity = IntegrityMonitor(config_path)
        self.governor = ResourceGovernor(config.cpu_budget_percent, config.memory_budget_mb)
        self.policy = PolicyStore(state_dir) if state_dir is not None else None
        self._last_policy_fetch = 0.0
        self._last_update_check = 0.0
        self.local_blocks = 0
        self.yara = YaraScanner()
        if self.policy is not None:
            self.yara.load(self.policy.policy.get("yara_rules"))
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.chunk_size = DEFAULT_SYNC_BATCH_SIZE

        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._started_monotonic = time.monotonic()
        self._next_due: dict[str, float] = {}
        self._collector_lock = threading.Lock()
        self.auth_failed = False
        self._auth_logged = False
        self.rejected_total = 0
        self.last_sync_error: str = ""

        try:
            psutil.cpu_percent(interval=None)  # prime the non-blocking counter
        except Exception:
            pass

    # ------------------------------------------------------------- collection
    def _safe_poll(self, collector: Collector) -> list[dict[str, Any]]:
        try:
            events = collector.poll()
        except Exception as exc:
            log.warning(
                "collector poll failed",
                extra={"collector": getattr(collector, "name", "unknown"), "error_type": type(exc).__name__},
            )
            return []
        if not events:
            return []
        if len(events) > 10_000:
            events = events[:10_000]
        return self._apply_policy(events)

    # ------------------------------------------------ Phases 43-44 policy
    def _apply_policy(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if self.policy is None:
            return events
        if self.yara.active:
            for envelope in events:
                self.yara.annotate(envelope)
        extra: list[dict[str, Any]] = []
        for envelope in events:
            indicator = self.policy.enforcement_decision(envelope)
            if indicator is None:
                continue
            extra.append(self._local_block(envelope, indicator))
        return events + extra

    def _local_block(self, envelope: dict[str, Any], indicator: str) -> dict[str, Any]:
        payload = envelope.get("payload") or {}
        action_id = str(uuid.uuid4())
        params = {
            "pid": payload.get("pid"),
            "process_name": payload.get("name"),
            "process_create_time": payload.get("create_time"),
        }
        status, result = execute_response_action(action_id, "terminate_process", params, self.queue.db_path.parent)
        self.local_blocks += 1
        log.warning("local enforcement applied", extra={"indicator": indicator, "status": status})
        return build_event(
            "agent",
            "agent",
            "agent.local_enforcement",
            {
                "action_id": action_id,
                "indicator": indicator,
                "source_event_id": envelope.get("event_id"),
                "status": status,
                "result": result,
                "policy_version": self.policy.version if self.policy else 0,
            },
        )

    def maintenance_once(self, force: bool = False) -> dict[str, Any]:
        """Refresh cached policy and check for signed updates (both best-effort)."""
        out: dict[str, Any] = {"policy_updated": False, "update": None}
        now = time.monotonic()
        self.governor.sample()
        if self.auth_failed:
            return out
        if self.policy is not None and (force or now - self._last_policy_fetch >= POLICY_REFRESH_SECONDS):
            self._last_policy_fetch = now
            try:
                out["policy_updated"] = self.policy.update(self.transport.get_policy())
                self.yara.load(self.policy.policy.get("yara_rules"))
            except (TransportError, AuthError, AttributeError, ValueError):
                pass  # offline: keep the cached policy
        if self.config.update_public_key and (force or now - self._last_update_check >= UPDATE_CHECK_SECONDS):
            self._last_update_check = now
            try:
                from .updater import check_and_stage

                decision = check_and_stage(self.transport, self.config, self.queue.db_path.parent)
                out["update"] = decision.reason
            except Exception as exc:
                out["update"] = f"failed: {type(exc).__name__}"
        return out

    def collect_once(self) -> dict[str, int]:
        """Poll every collector once and enqueue any emitted envelopes."""
        enqueued = 0
        duplicates = 0
        for collector in self.collectors:
            with self._collector_lock:
                events = self._safe_poll(collector)
            for envelope in events:
                try:
                    if self.queue.enqueue(envelope):
                        enqueued += 1
                    else:
                        duplicates += 1
                except Exception as exc:
                    log.warning(
                        "enqueue failed",
                        extra={"collector": getattr(collector, "name", "unknown"), "error_type": type(exc).__name__},
                    )
        return {"collected": enqueued, "duplicates": duplicates}

    def _collector_capabilities(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for collector in self.collectors:
            name = getattr(collector, "name", "unknown")
            try:
                status = str(collector.capabilities().get("status", "ok"))
            except Exception:
                status = "degraded"
            if status not in ("ok", "degraded", "unavailable", "disabled"):
                status = "degraded"
            result[name] = status
        return result

    # -------------------------------------------------------------- heartbeat
    def build_heartbeat(self) -> dict[str, Any]:
        try:
            cpu = float(psutil.cpu_percent(interval=None))
            cpu = max(0.0, min(100.0, cpu))
        except Exception:
            cpu = None
        try:
            memory = float(psutil.virtual_memory().percent)
            memory = max(0.0, min(100.0, memory))
        except Exception:
            memory = None
        try:
            system_drive = os.environ.get("SystemDrive", "C:") + os.sep
            disk = float(psutil.disk_usage(system_drive).percent)
            disk = max(0.0, min(100.0, disk))
        except Exception:
            disk = None
        try:
            stats = self.queue.stats()
            pending = int(stats.get("pending", 0))
            dropped = int(stats.get("dropped", 0))
        except Exception:
            pending, dropped = 0, 0

        return {
            "agent_version": self.config.agent_version,
            "uptime_seconds": round(max(0.0, time.monotonic() - self._started_monotonic), 3),
            "cpu_percent": cpu,
            "memory_percent": memory,
            "disk_percent": disk,
            "queue_pending": pending,
            "queue_dropped": dropped,
            "collectors": {
                **self._collector_capabilities(),
                **({"yara": self.yara.status()} if self.yara.available else {}),
            },
            "integrity": self.integrity.check(),
            "resources": self.governor.status(),
            "policy_version": self.policy.version if self.policy else 0,
        }

    def heartbeat_once(self) -> dict[str, Any]:
        payload = self.build_heartbeat()
        if self.auth_failed:
            return {"sent": False, "auth_failed": True, "payload": payload}
        try:
            response = self.transport.heartbeat(payload)
            return {"sent": True, "response": response, "payload": payload}
        except AuthError:
            self._set_auth_failed("heartbeat")
            return {"sent": False, "auth_failed": True, "payload": payload}
        except TransportError as exc:
            self.last_sync_error = str(exc)
            log.warning(
                "heartbeat failed",
                extra={"error": str(exc), "retryable": bool(getattr(exc, "retryable", True))},
            )
            return {"sent": False, "error": str(exc), "payload": payload}

    def _set_auth_failed(self, operation: str) -> None:
        self.auth_failed = True
        if not self._auth_logged:
            self._auth_logged = True
            log.error(
                "agent authentication failed; stopping sync until re-enrolled",
                extra={"component": operation, "reason": "credential_invalid_or_revoked"},
            )

    # ------------------------------------------------------------------- sync
    def sync_once(self) -> dict[str, Any]:
        """Fetch due events, send bounded batches, ack/remove/nack per result."""
        summary: dict[str, Any] = {
            "sent": 0,
            "accepted": 0,
            "duplicate": 0,
            "rejected": 0,
            "batches": 0,
            "error": None,
            "auth_failed": False,
        }
        if self.auth_failed:
            summary["auth_failed"] = True
            summary["error"] = "auth_failed"
            return summary

        max_batches = 50
        while summary["batches"] < max_batches and not self.auth_failed:
            try:
                batch = self.queue.fetch_batch(self.chunk_size)
            except Exception as exc:
                summary["error"] = f"queue: {type(exc).__name__}"
                log.warning("queue fetch failed", extra={"error_type": type(exc).__name__})
                return summary
            if not batch:
                break
            batch_ids = [str(e.get("event_id")) for e in batch if e.get("event_id")]
            summary["batches"] += 1
            summary["sent"] += len(batch)
            try:
                response = self.transport.send_events(batch)
            except AuthError as exc:
                self._set_auth_failed("sync")
                summary["auth_failed"] = True
                summary["error"] = str(exc)
                return summary
            except TransportError as exc:
                self.last_sync_error = str(exc)
                summary["error"] = str(exc)
                backoff = self.base_backoff_seconds
                retry_after = getattr(exc, "retry_after", None)
                if retry_after:
                    backoff = max(backoff, min(300.0, float(retry_after)))
                try:
                    self.queue.nack(batch_ids, str(exc), backoff)
                except Exception:
                    pass
                log.warning(
                    "event sync failed; batch scheduled for retry",
                    extra={"count": len(batch_ids), "error": str(exc)},
                )
                return summary
            except Exception as exc:
                self.last_sync_error = str(exc)
                summary["error"] = str(exc)
                try:
                    self.queue.nack(batch_ids, str(exc), self.base_backoff_seconds)
                except Exception:
                    pass
                return summary

            ack_ids: list[str] = []
            handled: set[str] = set()
            results = response.get("results") if isinstance(response, dict) else None
            if isinstance(results, list):
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    event_id = str(item.get("event_id") or "")
                    status = str(item.get("status") or "")
                    if not event_id:
                        continue
                    if status in ("accepted", "duplicate"):
                        handled.add(event_id)
                        ack_ids.append(event_id)
                        if status == "accepted":
                            summary["accepted"] += 1
                        else:
                            summary["duplicate"] += 1
                    elif status == "rejected":
                        handled.add(event_id)
                        ack_ids.append(event_id)
                        summary["rejected"] += 1
                        self.rejected_total += 1
                        log.warning(
                            "event rejected by backend",
                            extra={
                                "event_id": event_id,
                                "reason": str(item.get("reason") or "unspecified"),
                                "event_type": str((batch_by_id(batch).get(event_id) or {}).get("event_type", "")),
                            },
                        )
            # Any event missing from the response is retried.
            unhandled = [eid for eid in batch_ids if eid not in handled]
            try:
                if ack_ids:
                    self.queue.ack(ack_ids)
                if unhandled:
                    self.queue.nack(unhandled, "missing from backend response", self.base_backoff_seconds)
            except Exception as exc:
                log.warning("queue update failed", extra={"error_type": type(exc).__name__})
        return summary

    def response_once(self) -> dict[str, Any]:
        """Fetch, safely execute, journal, and report approved typed actions."""
        summary: dict[str, Any] = {"received": 0, "reported": 0, "failed": 0, "error": None}
        if self.auth_failed:
            summary["error"] = "auth_failed"
            return summary
        try:
            response = self.transport.get_response_actions()
        except AuthError as exc:
            self._set_auth_failed("response_actions")
            summary["error"] = str(exc)
            return summary
        except (TransportError, AttributeError) as exc:
            summary["error"] = str(exc)
            return summary
        actions = response.get("actions") if isinstance(response, dict) else None
        if not isinstance(actions, list):
            return summary
        summary["received"] = len(actions)
        for action in actions[:25]:
            if not isinstance(action, dict):
                continue
            action_id = str(action.get("id") or "")
            try:
                uuid.UUID(action_id)
            except (ValueError, TypeError, AttributeError):
                continue
            saved = self.queue.get_response_action_result(action_id)
            if saved is None:
                server_time_text = response.get("server_time")
                lease_text = action.get("dispatch_expires_at")
                execution_text = action.get("execution_expires_at")
                try:
                    server_time = datetime.fromisoformat(str(server_time_text).replace("Z", "+00:00"))
                    lease_time = datetime.fromisoformat(str(lease_text).replace("Z", "+00:00"))
                    execution_time = datetime.fromisoformat(str(execution_text).replace("Z", "+00:00"))
                    if any(item.tzinfo is None for item in (server_time, lease_time, execution_time)):
                        continue
                    if min(lease_time, execution_time) <= server_time:
                        continue
                except (TypeError, ValueError):
                    continue
                action_type = action.get("action_type")
                parameters = action.get("parameters")
                if not isinstance(action_type, str) or not isinstance(parameters, dict):
                    continue
                status, result = execute_response_action(
                    action_id,
                    action_type,
                    parameters,
                    self.queue.db_path.parent,
                )
                try:
                    saved = self.queue.store_response_action_result(
                        action_id, str(uuid.uuid4()), status, result
                    )
                except Exception as exc:
                    log.error(
                        "response result journal failed",
                        extra={"action_id": action_id, "error_type": type(exc).__name__},
                    )
                    summary["failed"] += 1
                    continue
            try:
                self.transport.send_response_action_result(
                    action_id,
                    {
                        "result_id": saved["result_id"],
                        "status": saved["status"],
                        "result": saved["result"],
                    },
                )
                summary["reported"] += 1
            except AuthError as exc:
                self._set_auth_failed("response_result")
                summary["error"] = str(exc)
                break
            except (TransportError, AttributeError) as exc:
                summary["error"] = str(exc)
                break
            except Exception as exc:
                summary["error"] = type(exc).__name__
                break
        return summary

    # ------------------------------------------------ Phases 61-63 console/forensics
    def console_once(self) -> dict[str, Any]:
        summary: dict[str, Any] = {"received": 0, "reported": 0, "error": None}
        if self.auth_failed:
            summary["error"] = "auth_failed"
            return summary
        try:
            response = self.transport.lease_console_commands()
        except AuthError as exc:
            self._set_auth_failed("console")
            summary["error"] = str(exc)
            return summary
        except (TransportError, AttributeError) as exc:
            summary["error"] = str(exc)
            return summary
        from .console_ops import execute_console_command

        commands = response.get("commands") if isinstance(response, dict) else None
        if not isinstance(commands, list):
            return summary
        summary["received"] = len(commands)
        for item in commands[:10]:
            if not isinstance(item, dict):
                continue
            cmd_id = str(item.get("id") or "")
            command = item.get("command")
            args = item.get("args")
            if not isinstance(command, str) or not isinstance(args, dict):
                continue
            status, output = execute_console_command(command, args)
            payload = {
                "result_id": str(uuid.uuid4()),
                "status": status,
                "output": output[:65536],
                "error": None if status == "succeeded" else output[:512],
            }
            try:
                self.transport.send_console_command_result(cmd_id, payload)
                summary["reported"] += 1
            except AuthError as exc:
                self._set_auth_failed("console_result")
                summary["error"] = str(exc)
                break
            except (TransportError, AttributeError) as exc:
                summary["error"] = str(exc)
                break
        return summary

    def forensics_once(self) -> dict[str, Any]:
        summary: dict[str, Any] = {"collection_id": None, "uploaded": 0, "error": None}
        if self.auth_failed:
            summary["error"] = "auth_failed"
            return summary
        try:
            response = self.transport.lease_forensics_collection()
        except AuthError as exc:
            self._set_auth_failed("forensics")
            summary["error"] = str(exc)
            return summary
        except (TransportError, AttributeError) as exc:
            summary["error"] = str(exc)
            return summary
        collection = response.get("collection") if isinstance(response, dict) else None
        if not isinstance(collection, dict) or not collection.get("id"):
            return summary
        collection_id = str(collection["id"])
        summary["collection_id"] = collection_id
        artifacts = collection.get("artifacts") if isinstance(collection.get("artifacts"), list) else []
        from .forensics_collect import collect_artifact

        failures: list[str] = []
        for artifact_type in artifacts[:7]:
            if not isinstance(artifact_type, str):
                continue
            try:
                name, content = collect_artifact(artifact_type)
                

                import hashlib

                digest = hashlib.sha256(content).hexdigest()
                self.transport.upload_forensics_artifact(
                    collection_id, name=name, artifact_type=artifact_type, sha256=digest, content=content
                )
                summary["uploaded"] += 1
            except AuthError as exc:
                self._set_auth_failed("forensics_upload")
                summary["error"] = str(exc)
                return summary
            except Exception as exc:  # noqa: BLE001 - collection continues with remaining artifacts
                failures.append(f"{artifact_type}: {type(exc).__name__}: {str(exc)[:200]}")
        final_status = "completed" if not failures else ("completed" if summary["uploaded"] else "failed")
        try:
            self.transport.complete_forensics_collection(
                collection_id,
                status=final_status,
                failure_reason="; ".join(failures)[:1000] if failures else None,
            )
        except (AuthError, TransportError, AttributeError) as exc:
            summary["error"] = str(exc)
        return summary

    # ---------------------------------------------------------------- one-shot
    def run_once(self) -> dict[str, Any]:
        """Single collection cycle + heartbeat + sync attempt (for --once/tests)."""
        collect_result = self.collect_once()
        heartbeat_result = self.heartbeat_once()
        sync_result = self.sync_once()
        response_result = self.response_once()
        console_result = self.console_once()
        forensics_result = self.forensics_once()
        try:
            stats = self.queue.stats()
        except Exception:
            stats = {}
        return {
            "collected": collect_result["collected"],
            "duplicates": collect_result["duplicates"],
            "heartbeat": {
                "sent": bool(heartbeat_result.get("sent")),
                "auth_failed": bool(heartbeat_result.get("auth_failed", False)),
                "error": heartbeat_result.get("error"),
            },
            "sync": sync_result,
            "response": response_result,
            "console": console_result,
            "forensics": forensics_result,
            "queue": stats,
            "auth_failed": self.auth_failed,
        }

    # ------------------------------------------------------------- run loops
    def _collector_loop(self) -> None:
        default_interval = max(0.1, float(self.config.process_interval_seconds))
        while not self._stop.is_set():
            now = time.monotonic()
            for collector in self.collectors:
                if self._stop.is_set():
                    break
                name = getattr(collector, "name", "unknown")
                due = self._next_due.get(name)
                if due is not None and now < due:
                    continue
                if not self.governor.allows(name):
                    continue
                try:
                    interval = float(getattr(collector, "interval_seconds", default_interval))
                except (TypeError, ValueError):
                    interval = default_interval
                interval = max(0.1, interval) * self.governor.interval_multiplier()
                self._next_due[name] = now + interval
                with self._collector_lock:
                    events = self._safe_poll(collector)
                for envelope in events:
                    try:
                        self.queue.enqueue(envelope)
                    except Exception as exc:
                        log.warning(
                            "enqueue failed",
                            extra={"collector": name, "error_type": type(exc).__name__},
                        )
            self._stop.wait(COLLECTOR_LOOP_TICK_SECONDS)

    def _sync_loop(self) -> None:
        interval = max(0.1, float(self.config.sync_interval_seconds))
        while not self._stop.is_set():
            if not self.auth_failed:
                self.sync_once()
                self.response_once()
                self.console_once()
                self.forensics_once()
            self.maintenance_once()
            self._stop.wait(interval)

    def _heartbeat_loop(self) -> None:
        interval = max(0.1, float(self.config.heartbeat_interval_seconds))
        while not self._stop.is_set():
            if not self.auth_failed:
                self.heartbeat_once()
            self._stop.wait(interval)

    def start(self) -> None:
        """Start background daemon threads for collection, sync, and heartbeat."""
        if self._threads and any(t.is_alive() for t in self._threads):
            return
        self._stop.clear()
        self._started_monotonic = time.monotonic()
        self._next_due = {}
        targets = (
            ("collector", self._collector_loop),
            ("sync", self._sync_loop),
            ("heartbeat", self._heartbeat_loop),
        )
        for name, target in targets:
            thread = threading.Thread(target=target, name=f"tecxe-{name}", daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self, join_timeout: float = 5.0) -> None:
        self._stop.set()
        for thread in self._threads:
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=join_timeout)
        self._threads = []

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                self._stop.wait(0.5)
        except KeyboardInterrupt:
            log.info("interrupted; shutting down")
        finally:
            self.stop()
            self.close()

    def close(self) -> None:
        try:
            self.transport.close()
        except Exception:
            pass
        try:
            self.queue.close()
        except Exception:
            pass


def batch_by_id(batch: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(e.get("event_id")): e for e in batch if isinstance(e, dict) and e.get("event_id")}
