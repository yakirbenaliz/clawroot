"""Scanner backends.

A backend turns a checked-out plugin directory into a list of vulnerable
dependencies. The CLI is backend-agnostic; today it ships the Root.io backend,
and the interface is deliberately small so others (OSV, npm-audit, …) can be
added without touching the scanner core.
"""

from __future__ import annotations

from .base import ScannerBackend, VulnPackage
from .rootio import RootioBackend

#: Registry of available backends, keyed by the name used on the CLI.
BACKENDS: dict[str, type[ScannerBackend]] = {
    "rootio": RootioBackend,
}

DEFAULT_BACKEND = "rootio"


def get_backend(name: str) -> ScannerBackend:
    if name not in BACKENDS:
        raise SystemExit(
            f"unknown scanner backend {name!r}; available: {', '.join(BACKENDS)}"
        )
    return BACKENDS[name]()


__all__ = ["ScannerBackend", "VulnPackage", "get_backend", "BACKENDS", "DEFAULT_BACKEND"]
