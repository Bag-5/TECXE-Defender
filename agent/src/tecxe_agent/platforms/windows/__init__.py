"""Windows platform adapter: builds the collector set for a given config."""

from __future__ import annotations

from ...config import AgentConfig
from ..base import Collector
from .eventlog import WindowsEventChannelCollector
from .files import FileIntegrityCollector
from .network import NetworkCollector
from .processes import ProcessCollector
from .user_system import (
    AutorunsCollector,
    LocalAccountsCollector,
    ScheduledTasksCollector,
    SecurityLogCollector,
    ServicesCollector,
)

__all__ = [
    "AutorunsCollector",
    "FileIntegrityCollector",
    "LocalAccountsCollector",
    "NetworkCollector",
    "ProcessCollector",
    "ScheduledTasksCollector",
    "SecurityLogCollector",
    "ServicesCollector",
    "WindowsEventChannelCollector",
    "collectors",
]


def collectors(config: AgentConfig) -> list[Collector]:
    """Return the Windows collector set. Order is stable for heartbeat maps."""
    return [
        ProcessCollector(config),
        FileIntegrityCollector(config),
        NetworkCollector(config),
        AutorunsCollector(config),
        ServicesCollector(config),
        ScheduledTasksCollector(config),
        SecurityLogCollector(config),
        LocalAccountsCollector(config),
        WindowsEventChannelCollector(config),
    ]
