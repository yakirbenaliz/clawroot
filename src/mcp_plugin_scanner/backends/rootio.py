"""Root.io scanner backend.

Shells out to the Root.io patcher (`rootio_patcher npm remediate`) to detect
and optionally remediate vulnerable npm dependencies.

Requires:
  * the `rootio_patcher` binary on PATH (or ROOTIO_PATCHER_BIN pointing at it)
  * a ROOTIO_API_KEY (env var)

Get a key at https://root.io. This backend is intentionally pluggable — see
`backends/base.py` to add others (OSV, npm-audit, …).
"""

from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
from pathlib import Path

from .. import stages as S
from .base import ScanResult, ScannerBackend, VulnPackage


def _patcher_bin() -> str | None:
    explicit = os.environ.get("ROOTIO_PATCHER_BIN")
    if explicit and Path(explicit).exists():
        return explicit
    return shutil.which("rootio_patcher")


def _api_key() -> str:
    return os.environ.get("ROOTIO_API_KEY", "")


# The patcher prints per-package blocks like:
#   N. Package: js-yaml
#      Current version: 4.1.0
#      CVEs Fixed: [CVE-2025-64718 CVE-2026-...]
_PKG_RE = re.compile(r"Package:\s*(\S+)")
_VER_RE = re.compile(r"Current version:\s*(\S+)")
_CVES_RE = re.compile(r"CVEs?\s*Fixed:\s*\[([^\]]*)\]")
_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d+")


def _parse(text: str) -> list[VulnPackage]:
    packages: list[VulnPackage] = []
    current: VulnPackage | None = None
    for line in text.splitlines():
        m = _PKG_RE.search(line)
        if m:
            current = VulnPackage(name=m.group(1), version="?")
            packages.append(current)
            continue
        if current is None:
            continue
        mv = _VER_RE.search(line)
        if mv:
            current.version = mv.group(1)
        mc = _CVES_RE.search(line)
        if mc:
            current.cves = _CVE_ID_RE.findall(mc.group(1))
    return packages


async def _npm_lock(target_dir: Path, *, verbose: bool, note: str) -> bool:
    """Run `npm install --package-lock-only` to (re)generate the lockfile."""
    if shutil.which("npm") is None:
        if verbose:
            S.vlog("npm not found — cannot generate package-lock.json")
        return False
    if verbose:
        S.vlog(f"$ npm install --package-lock-only  ({note})")
    proc = await asyncio.create_subprocess_exec(
        "npm", "install", "--package-lock-only",
        "--silent", "--no-audit", "--no-fund", "--no-progress",
        cwd=str(target_dir),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    assert proc.stdout is not None
    async for raw in proc.stdout:
        line = raw.decode("utf-8", errors="replace").rstrip("\n")
        if verbose and line.strip():
            S.vlog(line)
    await proc.wait()
    ok = (target_dir / "package-lock.json").exists()
    if verbose and ok:
        S.vlog("lockfile written ✓")
    return ok


async def _ensure_lockfile(target_dir: Path, *, verbose: bool) -> bool:
    """Generate package-lock.json if missing (the patcher needs one)."""
    if (target_dir / "package-lock.json").exists():
        return True
    if not (target_dir / "package.json").exists():
        return False
    return await _npm_lock(target_dir, verbose=verbose, note="no lockfile in repo")


def _pkg_url() -> str:
    return os.environ.get("ROOTIO_PKG_URL", "https://pkg.root.io").rstrip("/")


def _write_npmrc(target_dir: Path) -> None:
    """Point the @rootio npm scope at the Root.io registry with auth.

    The patcher rewrites deps to `npm:@rootio/<pkg>@...` aliases; those resolve
    only from Root.io's authenticated registry (pkg.root.io), never public npm.
    Auth format matches the patcher's own example: `_auth` = base64("root:<key>").
    """
    key = _api_key()
    if not key:
        return
    host = _pkg_url().split("://", 1)[-1]
    auth = base64.b64encode(f"root:{key}".encode()).decode()
    npmrc = (
        f"@rootio:registry={_pkg_url()}/npm/\n"
        f'//{host}/npm/:_auth="{auth}"\n'
    )
    (target_dir / ".npmrc").write_text(npmrc)


async def _regenerate_lockfile(target_dir: Path, *, verbose: bool) -> bool:
    """Refresh the lockfile after patching so it reflects the patched versions.

    Requires the Root.io npm registry to be reachable with a valid key — the
    `@rootio/*` aliases are not on public npm.
    """
    _write_npmrc(target_dir)
    return await _npm_lock(target_dir, verbose=verbose, note="refreshing after patch")


async def _run_patcher(target_dir: Path, *, apply: bool, verbose: bool) -> ScanResult:
    binary = _patcher_bin()
    if binary is None:
        msg = "rootio_patcher not found (set ROOTIO_PATCHER_BIN or add it to PATH)"
        if verbose:
            S.vlog(f"{msg} — skipping scan")
        return ScanResult(error=msg)
    key = _api_key()
    if not key:
        msg = "ROOTIO_API_KEY not set — get a key at https://root.io"
        if verbose:
            S.vlog(f"{msg} — skipping scan")
        return ScanResult(error=msg)

    flag = "--dry-run=false" if apply else "--dry-run"
    if verbose:
        S.vlog(f"$ rootio_patcher npm remediate {flag}  (cwd={target_dir.name})")
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "npm", "remediate", flag,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            cwd=str(target_dir),
            env={**os.environ, "ROOTIO_API_KEY": key},
        )
        captured: list[str] = []
        assert proc.stdout is not None
        async for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip("\n")
            captured.append(line)
            if verbose:
                S.vlog(line)
        await proc.wait()
        return ScanResult(packages=_parse("\n".join(captured)), ran=True)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            S.vlog(f"rootio_patcher error: {exc}")
        return ScanResult(error=str(exc))


class RootioBackend(ScannerBackend):
    name = "rootio"

    async def scan(self, target_dir: Path, *, verbose: bool = False) -> ScanResult:
        await _ensure_lockfile(target_dir, verbose=verbose)
        return await _run_patcher(target_dir, apply=False, verbose=verbose)

    async def remediate(self, target_dir: Path, *, verbose: bool = False) -> ScanResult:
        await _ensure_lockfile(target_dir, verbose=verbose)
        result = await _run_patcher(target_dir, apply=True, verbose=verbose)
        # The patcher rewrites package.json overrides; regenerate the lockfile
        # so a subsequent scan reflects the patched versions (not the stale lock).
        if result.ran:
            await _regenerate_lockfile(target_dir, verbose=verbose)
        return result
