"""mcp-plugin-scanner CLI."""

from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path

from .backends import BACKENDS, DEFAULT_BACKEND
from .mr import MRTarget
from .scanner import audit, submit

DEFAULT_CLONE_DIR = Path(os.environ.get("MPS_CLONE_DIR", ".mps-clones"))


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("source", help="Git URL (cloned + scanned) or local path to a plugin.")
    p.add_argument("--ref", help="Clone this tag/branch (e.g. v2.5.0).")
    p.add_argument("--backend", default=DEFAULT_BACKEND, choices=sorted(BACKENDS),
                   help=f"Scanner backend (default: {DEFAULT_BACKEND}).")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Stream backend output line-by-line.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-plugin-scanner",
        description="Supply-chain admission scanner for MCP plugins.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_submit = sub.add_parser("submit", help="Scan only — report findings + score.")
    _add_common(p_submit)

    p_audit = sub.add_parser("audit", help="Scan → remediate if rejected → open admission MR.")
    _add_common(p_audit)
    p_audit.add_argument("--open-mr", action="store_true",
                         help="After remediation passes, open a real admission MR.")
    p_audit.add_argument("--mr-repo", type=Path,
                         help="Local checkout of the catalog repo the MR targets.")
    p_audit.add_argument("--mr-subdir", default="mcp-servers",
                         help="Manifest subdir in the catalog repo (default: mcp-servers).")
    p_audit.add_argument("--mr-branch", default="main",
                         help="Default branch to target (default: main).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    clone_dir = DEFAULT_CLONE_DIR

    if args.cmd == "submit":
        score = asyncio.run(submit(args.source, ref=args.ref, backend_name=args.backend,
                                   clone_dir=clone_dir, verbose=args.verbose))
        return 0 if score >= 70 else 1

    if args.cmd == "audit":
        mr_target = None
        if args.open_mr:
            if not args.mr_repo:
                raise SystemExit("--open-mr requires --mr-repo <path to catalog checkout>")
            mr_target = MRTarget(repo_dir=args.mr_repo, manifest_subdir=args.mr_subdir,
                                 default_branch=args.mr_branch)
        return asyncio.run(audit(args.source, ref=args.ref, backend_name=args.backend,
                                 clone_dir=clone_dir, verbose=args.verbose, mr_target=mr_target))

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
