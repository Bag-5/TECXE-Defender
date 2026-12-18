"""Authenticated HTTPS transport for enrollment, heartbeat, and event ingestion."""

from __future__ import annotations

import logging
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from .config import AgentConfig

log = logging.getLogger("tecxe_agent.transport")

ENROLL_PATH = "/api/v1/agent/enroll"
HEARTBEAT_PATH = "/api/v1/agent/heartbeat"
EVENTS_PATH = "/api/v1/agent/events"
RESPONSE_ACTIONS_PATH = "/api/v1/agent/actions"
POLICY_PATH = "/api/v1/agent/policy"
UPDATE_MANIFEST_PATH = "/api/v1/agent/update"
UNINSTALL_VERIFY_PATH = "/api/v1/agent/uninstall/verify"
CONSOLE_PATH = "/api/v1/agent/console"
FORENSICS_PATH = "/api/v1/agent/forensics"

CONNECT_TIMEOUT_SECONDS = 5.0
READ_TIMEOUT_SECONDS = 15.0
MAX_EVENTS_PER_REQUEST = 500


class AgentTransportError(Exception):
    """Base class for transport failures."""


class TransportError(AgentTransportError):
    """Network error, 5xx, or 429. ``retryable`` is True for transient faults."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = True,
        retry_after: float | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.retry_after = retry_after
        self.status_code = status_code


class AuthError(AgentTransportError):
    """401/403: credential invalid or endpoint revoked. Never retried."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = False


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        seconds = float(text)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(text)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        delta = (when - __import__("datetime").datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


class AgentTransport:
    def __init__(
        self,
        config: AgentConfig,
        *,
        client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        self._owns_client = client is None
        if client is not None:
            self._client = client
        else:
            timeout = httpx.Timeout(
                READ_TIMEOUT_SECONDS,
                connect=CONNECT_TIMEOUT_SECONDS,
                read=READ_TIMEOUT_SECONDS,
                write=READ_TIMEOUT_SECONDS,
                pool=CONNECT_TIMEOUT_SECONDS,
            )
            self._client = httpx.Client(
                base_url=config.server_url.rstrip("/"),
                timeout=timeout,
                verify=config.verify_tls,
                transport=transport,
                follow_redirects=False,
            )

    def close(self) -> None:
        if self._owns_client:
            try:
                self._client.close()
            except Exception:
                pass

    def __enter__(self) -> "AgentTransport":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------------------------------------------------------------- helpers
    def _auth_headers(self) -> dict[str, str]:
        endpoint_id = self.config.endpoint_id
        credential = self.config.get_credential()
        if not endpoint_id or not credential:
            raise AuthError("agent is not enrolled")
        return {"Authorization": f"Bearer {endpoint_id}.{credential}"}

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        try:
            response = self._client.request(method, path, json=json_body, headers=headers or {})
        except httpx.TimeoutException:
            raise TransportError("request timed out", retryable=True) from None
        except httpx.HTTPError:
            raise TransportError("network error", retryable=True) from None

        status = response.status_code
        if status in (401, 403):
            raise AuthError(f"agent authentication failed (HTTP {status})", status_code=status)
        if status == 429:
            raise TransportError(
                "rate limited (HTTP 429)",
                retryable=True,
                retry_after=parse_retry_after(response.headers.get("Retry-After")),
                status_code=status,
            )
        if status >= 500:
            raise TransportError(
                f"server error (HTTP {status})",
                retryable=True,
                retry_after=parse_retry_after(response.headers.get("Retry-After")),
                status_code=status,
            )
        if status >= 400:
            raise TransportError(
                f"request rejected (HTTP {status})",
                retryable=False,
                status_code=status,
            )
        try:
            data = response.json()
        except ValueError:
            raise TransportError(
                f"invalid JSON response (HTTP {status})",
                retryable=True,
                status_code=status,
            ) from None
        if not isinstance(data, dict):
            raise TransportError(
                f"unexpected response shape (HTTP {status})",
                retryable=True,
                status_code=status,
            )
        return data

    # ------------------------------------------------------------------- API
    def enroll(
        self,
        *,
        token: str,
        hostname: str,
        device_id: str,
        os_name: str = "",
        os_version: str = "",
        architecture: str = "",
        agent_version: str = "",
    ) -> dict[str, Any]:
        body = {
            "token": token,
            "hostname": hostname,
            "device_id": device_id,
            "os_name": os_name,
            "os_version": os_version,
            "architecture": architecture,
            "agent_version": agent_version,
        }
        data = self._request("POST", ENROLL_PATH, json_body=body)
        if not data.get("endpoint_id") or not data.get("credential"):
            raise TransportError("enrollment response missing identity", retryable=False)
        return data

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        headers = self._auth_headers()
        return self._request("POST", HEARTBEAT_PATH, json_body=payload, headers=headers)

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        if not events:
            return {"results": [], "accepted": 0, "duplicate": 0, "rejected": 0}
        if len(events) > MAX_EVENTS_PER_REQUEST:
            raise ValueError(f"batch too large: {len(events)} > {MAX_EVENTS_PER_REQUEST}")
        headers = self._auth_headers()
        data = self._request("POST", EVENTS_PATH, json_body={"events": events}, headers=headers)
        if not isinstance(data.get("results"), list):
            data["results"] = []
        data.setdefault("accepted", 0)
        data.setdefault("duplicate", 0)
        data.setdefault("rejected", 0)
        return data

    def get_response_actions(self, limit: int = 10) -> dict[str, Any]:
        if not 1 <= int(limit) <= 25:
            raise ValueError("response action limit must be between 1 and 25")
        headers = self._auth_headers()
        data = self._request(
            "GET",
            f"{RESPONSE_ACTIONS_PATH}?limit={int(limit)}",
            headers=headers,
        )
        if not isinstance(data.get("actions"), list):
            data["actions"] = []
        return data

    def send_response_action_result(self, action_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        headers = self._auth_headers()
        return self._request(
            "POST",
            f"{RESPONSE_ACTIONS_PATH}/{action_id}/result",
            json_body=payload,
            headers=headers,
        )

    # ------------------------------------------------ Phases 37, 38, 44
    def get_policy(self) -> dict[str, Any]:
        return self._request("GET", POLICY_PATH, headers=self._auth_headers())

    def get_update_manifest(self) -> dict[str, Any]:
        data = self._request("GET", UPDATE_MANIFEST_PATH, headers=self._auth_headers())
        return data.get("manifest") or {}

    def download(self, url: str, max_bytes: int) -> bytes:
        """Download an update package from the configured server only."""
        if url.startswith(("http://", "https://")) and not url.startswith(self.config.server_url.rstrip("/") + "/"):
            raise TransportError("update URL is not on the configured server", retryable=False)
        try:
            with self._client.stream("GET", url, headers=self._auth_headers()) as response:
                if response.status_code != 200:
                    raise TransportError(f"download failed (HTTP {response.status_code})", retryable=True)
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise TransportError("download too large", retryable=False)
                    chunks.append(chunk)
                return b"".join(chunks)
        except httpx.HTTPError:
            raise TransportError("network error", retryable=True) from None

    def verify_uninstall(self, token: str) -> bool:
        data = self._request("POST", UNINSTALL_VERIFY_PATH, json_body={"token": token}, headers=self._auth_headers())
        return bool(data.get("allowed"))

    # ------------------------------------------------ Phases 61-63, 65
    def lease_console_commands(self) -> dict[str, Any]:
        data = self._request("GET", f"{CONSOLE_PATH}/commands", headers=self._auth_headers())
        if not isinstance(data.get("commands"), list):
            data["commands"] = []
        return data

    def send_console_command_result(self, command_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST",
            f"{CONSOLE_PATH}/commands/{command_id}/result",
            json_body=payload,
            headers=self._auth_headers(),
        )

    def lease_forensics_collection(self) -> dict[str, Any]:
        data = self._request("GET", f"{FORENSICS_PATH}/collections/lease", headers=self._auth_headers())
        if not isinstance(data.get("collection"), dict):
            data["collection"] = None
        return data

    def upload_forensics_artifact(
        self,
        collection_id: str,
        *,
        name: str,
        artifact_type: str,
        sha256: str,
        content: bytes,
    ) -> dict[str, Any]:
        try:
            response = self._client.request(
                "POST",
                f"{FORENSICS_PATH}/collections/{collection_id}/artifacts",
                content=content,
                headers={
                    **self._auth_headers(),
                    "Content-Type": "application/octet-stream",
                    "x-artifact-name": name,
                    "x-artifact-type": artifact_type,
                    "x-artifact-sha256": sha256,
                },
            )
        except httpx.TimeoutException:
            raise TransportError("request timed out", retryable=True) from None
        except httpx.HTTPError:
            raise TransportError("network error", retryable=True) from None
        status = response.status_code
        if status in (401, 403):
            raise AuthError(f"agent authentication failed (HTTP {status})", status_code=status)
        if status >= 400:
            raise TransportError(
                f"upload rejected (HTTP {status})",
                retryable=status >= 500,
                status_code=status,
            )
        try:
            data = response.json()
        except ValueError:
            raise TransportError("invalid JSON response", retryable=True) from None
        return data if isinstance(data, dict) else {}

    def complete_forensics_collection(
        self, collection_id: str, *, status: str, failure_reason: str | None = None
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"{FORENSICS_PATH}/collections/{collection_id}/complete",
            json_body={"status": status, "failure_reason": failure_reason},
            headers=self._auth_headers(),
        )

    def report_isolation_state(self, *, isolated: bool, reason: str = "") -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/agent/isolation/state",
            json_body={"isolated": isolated, "reason": reason[:500]},
            headers=self._auth_headers(),
        )

    def get_isolation_state(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/agent/isolation", headers=self._auth_headers())
