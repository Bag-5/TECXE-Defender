"""Platform adapters. Shared lifecycle code lives outside this package."""

from __future__ import annotations

from .base import Collector, build_event, make_envelope

__all__ = ["Collector", "build_event", "make_envelope"]
