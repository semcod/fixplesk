"""Opt-in Python extensions. Installing/enabling a plugin is a trusted-code action."""
from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any, Callable

from .errors import ConfigurationError


def load_collector_plugins(names: list[str]) -> dict[str, Callable[..., Any]]:
    available = {ep.name: ep for ep in entry_points(group="fixplesk.collectors")}
    result = {}
    for name in names:
        if name not in available:
            raise ConfigurationError(f"Brak zainstalowanego kolektora: {name}")
        function = available[name].load()
        if not callable(function):
            raise ConfigurationError(f"Kolektor {name} nie jest funkcją")
        result[name] = function
    return result
