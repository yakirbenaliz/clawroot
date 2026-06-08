"""Open a governed merge request admitting a scanned plugin.

Writes a manifest into a target git checkout, branches off main, commits,
pushes, and opens an MR via `glab` (GitLab) — one MR per plugin. Admission
stays human-gated: nothing self-merges.

The target repo, branch prefix, and manifest path are all configurable via
`MRTarget` so this works against any fleet/catalog layout, not a hardcoded one.
"""

from __future__ import annotations

import asyncio
import json
import shutil
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import stages as S


@dataclass
class MRTarget:
    repo_dir: Path              # local checkout of the catalog repo
    manifest_subdir: str = "mcp-servers"   # where manifests live in the repo
    branch_prefix: str = "plugin"          # branch = <prefix>/<name>
    default_branch: str = "main"


@dataclass
class MRResult:
    opened: bool
    url: str | None = None
    branch: str | None = None
    error: str | None = None


async def _run(cmd: list[str], *, cwd: Path, verbose: bool) -> tuple[int, str]:
    if verbose:
        S.vlog(f"$ {' '.join(cmd)}")
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    lines: list[str] = []
    assert proc.stdout is not None
    async for raw in proc.stdout:
        line = raw.decode("utf-8", errors="replace").rstrip("\n")
        lines.append(line)
        if verbose:
            S.vlog(line)
    await proc.wait()
    return proc.returncode or 0, "\n".join(lines)


def _find_mr_url(text: str) -> str | None:
    for tok in text.split():
        if "/merge_requests/" in tok and tok.startswith("http"):
            return tok.rstrip(".,)")
    return None


async def open_admission_mr(name: str, version: str, manifest: dict, *,
                            target: MRTarget, verbose: bool = False) -> MRResult:
    if not target.repo_dir.exists():
        return MRResult(False, error=f"catalog repo not found at {target.repo_dir}")
    if shutil.which("glab") is None:
        return MRResult(False, error="glab CLI not found (https://gitlab.com/gitlab-org/cli)")
    if shutil.which("git") is None:
        return MRResult(False, error="git not found")

    repo = target.repo_dir
    branch = f"{target.branch_prefix}/{name}"
    title = f"add plugin: {name}@{version}"
    rel_path = f"{target.manifest_subdir}/{name}@{version}.yaml"

    # Refuse a dirty tree (tracked changes only) so the MR diff is just ours.
    _, status = await _run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=repo, verbose=False)
    if status.strip():
        return MRResult(False, error="catalog repo has uncommitted tracked changes — clean it first")

    await _run(["git", "checkout", target.default_branch], cwd=repo, verbose=verbose)
    await _run(["git", "pull", "--ff-only", "origin", target.default_branch], cwd=repo, verbose=verbose)
    await _run(["git", "branch", "-D", branch], cwd=repo, verbose=verbose)
    rc_co, _ = await _run(["git", "checkout", "-b", branch], cwd=repo, verbose=verbose)
    if rc_co != 0:
        return MRResult(False, branch=branch, error="could not branch off default")

    # Write manifest onto the clean branch, then commit.
    (repo / target.manifest_subdir).mkdir(parents=True, exist_ok=True)
    (repo / rel_path).write_text(yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True))
    await _run(["git", "add", rel_path], cwd=repo, verbose=verbose)
    await _run(["git", "commit", "-m", title], cwd=repo, verbose=verbose)

    rc_push, _ = await _run(["git", "push", "-f", "-u", "origin", branch], cwd=repo, verbose=verbose)
    if rc_push != 0:
        return MRResult(False, branch=branch, error="git push failed")

    desc = (f"Auto-opened by mcp-plugin-scanner after scanning `{name}@{version}`.\n\n"
            f"Manifest: `{rel_path}`")
    _, out = await _run(
        ["glab", "mr", "create", "--source-branch", branch,
         "--target-branch", target.default_branch,
         "--title", title, "--description", desc, "--yes"],
        cwd=repo, verbose=verbose,
    )
    url = _find_mr_url(out)
    if url:
        return MRResult(True, url=url, branch=branch)
    if "already exists" in out:
        _, list_out = await _run(
            ["glab", "mr", "list", "--source-branch", branch, "--output", "json"],
            cwd=repo, verbose=False,
        )
        try:
            data = json.loads(list_out)
            if data:
                return MRResult(True, url=data[0].get("web_url"), branch=branch)
        except Exception:  # noqa: BLE001
            pass
    return MRResult(False, branch=branch, error="could not determine MR URL")
