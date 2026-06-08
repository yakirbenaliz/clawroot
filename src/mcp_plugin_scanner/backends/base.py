"""Scanner backend interface.

Implement `ScannerBackend` to plug a new vulnerability scanner into
mcp-plugin-scanner. A backend is responsible for one thing: given a directory
containing a checked-out plugin, return the vulnerable packages it found.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .. import stages as S


@dataclass
class VulnPackage:
    """A single vulnerable dependency."""

    name: str
    version: str
    cves: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    packages: list[VulnPackage] = field(default_factory=list)
    ran: bool = False              # did the backend actually execute?
    error: str | None = None       # why it didn't run / failed

    @property
    def cves(self) -> list[str]:
        seen: list[str] = []
        for p in self.packages:
            for c in p.cves:
                if c not in seen:
                    seen.append(c)
        return seen


class ScannerBackend:
    """Base class for vulnerability scanners.

    Subclasses implement `scan()` (detection) and optionally `remediate()`
    (apply fixes in place). `name` is the CLI identifier.
    """

    name: str = "base"

    async def scan(self, target_dir: Path, *, verbose: bool = False) -> ScanResult:
        """Return vulnerable packages found in `target_dir`."""
        raise NotImplementedError

    async def remediate(self, target_dir: Path, *, verbose: bool = False) -> ScanResult:
        """Apply available fixes in place; return what was patched.

        Default implementation reports remediation unsupported.
        """
        if verbose:
            S.vlog(f"backend {self.name!r} does not support remediation")
        return ScanResult(ran=False, error="remediation not supported by this backend")
