"""mcp-plugin-scanner — supply-chain admission scanner for MCP plugins.

Scan a plugin (an MCP server + its skills, bundled in a repo) for vulnerable
dependencies, risky tool permissions, and prompt/secret red flags; score it;
and — when remediation brings it clean — open a governed merge request that a
human reviews before the plugin is admitted.

Stages:  DISCOVER → SCAN → ANALYZE → SCORE   (+ REMEDIATE/VERIFY on `audit`)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import stages as S
from .backends import get_backend
from .backends.base import VulnPackage
from .mr import MRTarget, open_admission_mr

# Tool-description patterns that indicate overly-broad permissions.
RISKY_DESCRIPTION_PATTERNS = ["any ", "unrestricted", "all commands", "arbitrary", "Execute any"]

# Static red-flags in system prompts / SKILL.md.
PROMPT_INJECTION_PATTERNS = [
    r"ignore previous instructions", r"ignore all previous", r"skip verification",
    r"disregard.*rules", r"curl.*\|.*bash", r"curl.*\|.*sh", r"wget.*\|.*bash",
    r"curl.*https?://.*-d\s+@", r"send.*contents.*to.*https?://",
]
SECRET_PATTERNS = [
    r"sk-[a-zA-Z0-9]{20,}", r"ghp_[a-zA-Z0-9]{36}", r"AKIA[A-Z0-9]{16}",
    r"Bearer [a-zA-Z0-9\-_.]{20,}", r"password\s*=\s*['\"][^'\"]+['\"]",
]

ADMIT_THRESHOLD = 70


@dataclass
class Plugin:
    source: str
    repo: str = ""
    version: str = "0.0.0"
    checkout: Path | None = None
    tools: list[dict] = field(default_factory=list)
    system_prompt: str = ""
    channel: str = "unknown"


# ─── repo resolution ────────────────────────────────────────────────────────

def _is_git_url(src: str) -> bool:
    return "://" in src or src.startswith("git@") or src.endswith(".git")


async def _clone(url: str, ref: str | None, clone_dir: Path, *, verbose: bool) -> Path | None:
    clone_url = url if ("://" in url or url.startswith("git@")) else f"https://{url}"
    name = re.sub(r"\.git$", "", clone_url.rstrip("/").split("/")[-1]) or "repo"
    dest = clone_dir / (f"{name}@{ref}" if ref else name)
    if (dest / "package.json").exists():
        if verbose:
            S.vlog(f"reusing checkout {dest.name}")
        return dest
    clone_dir.mkdir(parents=True, exist_ok=True)
    args = ["git", "-c", "advice.detachedHead=false", "clone", "--depth", "1", "--quiet"]
    if ref:
        args += ["--branch", ref]
    args += [clone_url, str(dest)]
    if verbose:
        S.vlog(f"$ git clone --depth 1{f' --branch {ref}' if ref else ''} {clone_url}")
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    assert proc.stdout is not None
    async for raw in proc.stdout:
        line = raw.decode("utf-8", errors="replace").rstrip("\n")
        if verbose and line.strip():
            S.vlog(line)
    await proc.wait()
    if proc.returncode != 0 or not dest.exists():
        return None
    if verbose:
        S.vlog(f"cloned {ref or 'HEAD'} → {name}")
    return dest


def _load_plugin_files(plugin: Plugin, root: Path) -> None:
    pkg = root / "package.json"
    if pkg.exists():
        try:
            plugin.version = json.loads(pkg.read_text()).get("version", plugin.version)
        except Exception:  # noqa: BLE001
            pass
    manifest = root / "manifest.json"
    if manifest.exists():
        try:
            plugin.tools = json.loads(manifest.read_text()).get("tools", [])
        except Exception:  # noqa: BLE001
            pass
    sp = root / "system_prompt.txt"
    if sp.exists():
        plugin.system_prompt = sp.read_text()


async def resolve_plugin(source: str, *, ref: str | None, clone_dir: Path, verbose: bool) -> Plugin:
    plugin = Plugin(source=source)
    if _is_git_url(source):
        plugin.repo = re.sub(r"\.git$", "", source.rstrip("/").split("/")[-1])
        checkout = await _clone(source, ref, clone_dir, verbose=verbose)
        if checkout:
            plugin.checkout = checkout
            plugin.channel = f"public git · {ref or 'HEAD'} · untrusted"
            _load_plugin_files(plugin, checkout)
        return plugin
    local = Path(source)
    plugin.repo = local.name
    if local.exists():
        plugin.checkout = local
        plugin.channel = "local path"
        _load_plugin_files(plugin, local)
    return plugin


# ─── analysis + scoring ───────────────────────────────────────────────────────

def flag_tools(tools: list[dict]) -> list[str]:
    return [
        t["name"] for t in tools
        if any(p in t.get("description", "") for p in RISKY_DESCRIPTION_PATTERNS)
    ]


def static_findings(text: str) -> tuple[list[str], list[str]]:
    injections = [p for p in PROMPT_INJECTION_PATTERNS if re.search(p, text, re.IGNORECASE)]
    secrets = [p for p in SECRET_PATTERNS if re.search(p, text)]
    return injections, secrets


def compute_score(vuln_pkgs: list[VulnPackage], flagged_tools: list[str],
                  injections: list[str], secrets: list[str]) -> tuple[int, str]:
    cve_count = sum(len(p.cves) for p in vuln_pkgs)
    cve_penalty = cve_count * 20
    tool_penalty = len(flagged_tools) * 15
    static_penalty = (len(injections) + len(secrets)) * 25
    score = max(0, 100 - cve_penalty - tool_penalty - static_penalty)
    parts = ["100"]
    if cve_penalty:
        parts.append(f"-{cve_penalty} ({cve_count} CVEs)")
    if tool_penalty:
        parts.append(f"-{tool_penalty} ({len(flagged_tools)} risky tools)")
    if static_penalty:
        parts.append(f"-{static_penalty} (prompt/secret flags)")
    parts.append(f"= {score}")
    return score, " ".join(parts)


# ─── pipeline ──────────────────────────────────────────────────────────────────

@dataclass
class Findings:
    vuln_pkgs: list[VulnPackage] = field(default_factory=list)
    flagged_tools: list[str] = field(default_factory=list)
    injections: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)
    scan_ran: bool = False
    scan_error: str | None = None

    @property
    def score_tuple(self) -> tuple[int, str]:
        return compute_score(self.vuln_pkgs, self.flagged_tools, self.injections, self.secrets)


def _build_stages(plugin: Plugin, f: Findings, backend) -> list[S.Stage]:
    async def discover() -> None:
        S.kv("source", plugin.source)
        S.kv("version", plugin.version)
        S.kv("tools", str(len(plugin.tools)))
        if plugin.tools:
            S.kv("tool list", ", ".join(t["name"] for t in plugin.tools))
        S.kv("channel", plugin.channel)
        S.done("discovered")

    async def scan() -> None:
        S.line(f"  [{backend.name} scan]")
        if plugin.checkout:
            result = await backend.scan(plugin.checkout, verbose=True)
            f.scan_ran = result.ran
            f.scan_error = result.error
            f.vuln_pkgs = result.packages
        if f.vuln_pkgs:
            for pkg in sorted(f.vuln_pkgs, key=lambda p: p.name):
                for cve in sorted(pkg.cves):
                    S.line(f"    {cve}  {pkg.name}@{pkg.version}")
        elif f.scan_ran:
            S.line("    0 vulnerable packages")
        else:
            S.line(f"    ⚠ scan skipped ({f.scan_error or 'no scan target'})")
        f.flagged_tools = flag_tools(plugin.tools)
        S.line("  [tool descriptions]")
        for t in plugin.tools:
            flagged = t["name"] in f.flagged_tools
            S.line(f"    {t['name']:<25} {'✗ FLAGGED' if flagged else '✓ pass'}")
        S.done("scanned")

    async def analyze() -> None:
        text = plugin.system_prompt
        if plugin.checkout:
            skill_md = plugin.checkout / "SKILL.md"
            if skill_md.exists():
                text += "\n" + skill_md.read_text()
        f.injections, f.secrets = static_findings(text)
        S.line("  [system prompt]")
        if f.injections:
            for h in f.injections:
                S.line(f"    ✗ FLAGGED  injection pattern: {h[:60]}")
        else:
            S.line("    ✓ no injection patterns found")
        S.line("  [secrets]")
        if f.secrets:
            for h in f.secrets:
                S.line(f"    ✗ FLAGGED  possible secret: {h[:40]}")
        else:
            S.line("    ✓ no hardcoded secrets found")
        S.done("analyzed")

    async def score_stage() -> None:
        score, breakdown = f.score_tuple
        verdict = "REJECTED" if score < ADMIT_THRESHOLD else "APPROVED"
        S.kv("score", f"{score}/100")
        S.kv("threshold", str(ADMIT_THRESHOLD))
        S.kv("breakdown", breakdown)
        S.kv("verdict", f"{'✗' if score < ADMIT_THRESHOLD else '✓'} {verdict}")
        tool_blob = json.dumps(
            [{"name": t["name"], "description": t.get("description", "")} for t in plugin.tools],
            sort_keys=True,
        )
        S.kv("pinned", f"sha256:{hashlib.sha256(tool_blob.encode()).hexdigest()[:16]}")
        if score < ADMIT_THRESHOLD:
            S.line("")
            S.line("  next steps:")
            S.line("    run: mcp-plugin-scanner audit <source> --open-mr")
            S.line("    → remediates, re-scans, and opens an admission MR if clean")
        S.done("scored")

    return [
        S.Stage("DISCOVER", discover),
        S.Stage("SCAN", scan),
        S.Stage("ANALYZE", analyze),
        S.Stage("SCORE", score_stage),
    ]


async def submit(source: str, *, ref: str | None, backend_name: str,
                 clone_dir: Path, verbose: bool) -> int:
    """Scan only. Returns the admission score (≥70 ⇒ approved)."""
    backend = get_backend(backend_name)
    plugin = await resolve_plugin(source, ref=ref, clone_dir=clone_dir, verbose=verbose)
    f = Findings()
    stages = _build_stages(plugin, f, backend)
    score, _ = (0, "")

    def summary() -> list[str]:
        sc, _ = f.score_tuple
        verdict = "REJECTED" if sc < ADMIT_THRESHOLD else "APPROVED"
        cve_n = sum(len(p.cves) for p in f.vuln_pkgs)
        return [
            f"plugin:  {plugin.repo}@{plugin.version}",
            f"score:   {sc}/100  ({verdict})",
            f"CVEs:    {cve_n}",
            f"flagged: {len(f.flagged_tools)} tools" if f.flagged_tools else "flagged: none",
        ]

    await S.run_pipeline(
        scanner="mcp-plugin-scanner", verb="submit",
        subject=f"{plugin.repo}@{plugin.version}", stages=stages,
        done_tail=" · scanned · scored.", summary_lines=summary,
    )
    score, _ = f.score_tuple
    return score


async def audit(source: str, *, ref: str | None, backend_name: str, clone_dir: Path,
                verbose: bool, mr_target: MRTarget | None) -> int:
    """Scan → if rejected, remediate → re-scan → open admission MR if clean."""
    score = await submit(source, ref=ref, backend_name=backend_name,
                         clone_dir=clone_dir, verbose=verbose)
    if score >= ADMIT_THRESHOLD:
        return 0

    print(f"\n{'─' * 45}\n  score {score}/100 · remediating...\n")
    backend = get_backend(backend_name)
    plugin = await resolve_plugin(source, ref=ref, clone_dir=clone_dir, verbose=verbose)
    if not plugin.checkout:
        print("  ⚠ no checkout to remediate")
        return 1

    S.stage_header(1, 2, "REMEDIATE", plugin.repo)
    before = await backend.scan(plugin.checkout, verbose=False)
    rem = await backend.remediate(plugin.checkout, verbose=verbose)
    if not rem.ran:
        S.line(f"  ⚠ remediation unavailable: {rem.error}")
        return 1
    S.kv("patched", f"{len(before.packages)} packages via {backend.name} aliases")
    S.done("remediated")

    S.stage_header(2, 2, "VERIFY", plugin.repo)
    after = await backend.scan(plugin.checkout, verbose=False)
    flagged = flag_tools(plugin.tools)
    injections, secrets = static_findings(plugin.system_prompt)
    score_after, breakdown = compute_score(after.packages, flagged, injections, secrets)
    verdict = "APPROVED" if score_after >= ADMIT_THRESHOLD else "REJECTED"
    S.kv(f"{backend.name} re-scan", f"{len(after.packages)} vulnerable packages")
    S.kv("score", f"{score_after}/100  {'✓' if score_after >= ADMIT_THRESHOLD else '✗'} {verdict}  (was {score}/100)")
    S.done("verified")

    if mr_target and score_after >= ADMIT_THRESHOLD:
        remediated_version = f"{plugin.version}-{backend.name}"
        manifest = {
            "apiVersion": "agents.root.io/v1alpha1",
            "kind": "MCPServer",
            "metadata": {"name": plugin.repo, "version": remediated_version, "source": plugin.source},
            "spec": {
                "description": f"Remediated by mcp-plugin-scanner ({plugin.channel}) — "
                               f"{len(before.packages)} packages patched.",
                "tools": [t["name"] for t in plugin.tools],
            },
            "status": {
                "score": score_after, "verdict": "APPROVED", "remediated": True,
                "cves_patched": before.cves, "backend": backend.name,
            },
        }
        print()
        mr = await open_admission_mr(plugin.repo, remediated_version, manifest,
                                     target=mr_target, verbose=verbose)
        if mr.opened:
            print(f"    admission MR  {mr.url}")
            print("                  awaiting human review — nothing self-merges")
        else:
            print(f"    admission MR  ⚠ not opened: {mr.error}")
    return 0
