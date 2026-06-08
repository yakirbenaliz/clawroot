"""Staged banner runner with per-stage color + timestamped verbose logging.

The pipeline runs N stages (each: header + key/value lines), then a closing
summary. This module owns the formatting so the scanner only declares its
stage functions. Colors auto-disable when output is not a TTY or NO_COLOR is
set; `vlog` streams timestamped subprocess output under --verbose.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

KV_WIDTH = 14
RULE = "─────────────────────────────────────────────"

# ── ANSI colors ────────────────────────────────────────────────────────────
# Disabled automatically when not a TTY or when NO_COLOR is set (https://no-color.org).
_COLOR_ON = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

RESET = "\033[0m" if _COLOR_ON else ""
BOLD = "\033[1m" if _COLOR_ON else ""
DIM = "\033[2m" if _COLOR_ON else ""

# One distinct color per pipeline stage, applied to its header. Cycles if a
# pipeline has more stages than colors.
_STAGE_COLORS = ["\033[36m", "\033[35m", "\033[33m", "\033[32m", "\033[34m", "\033[31m"]
_GREEN = "\033[32m" if _COLOR_ON else ""

# Current stage color — set by stage_header(), consumed by line()/kv()/vlog()
# so an entire stage's output shares one accent without threading it through
# every call. Empty string when color is off.
_current_color = ""


def _c(code: str) -> str:
    return code if _COLOR_ON else ""


@dataclass
class Stage:
    label: str
    fn: Callable[..., Awaitable[None]]


def stage_header(idx: int, total: int, label: str, subject: str) -> None:
    global _current_color
    _current_color = _STAGE_COLORS[(idx - 1) % len(_STAGE_COLORS)] if _COLOR_ON else ""
    suffix = f"  {subject}" if subject else ""
    head = f"── {idx}/{total} · {label}{suffix} ─────────────────────────────────"
    print(f"\n  {_current_color}{BOLD}{head}{RESET}")
    sys.stdout.flush()


def line(text: str) -> None:
    print(f"  {_current_color}{text}{RESET}")
    sys.stdout.flush()


def vlog(text: str) -> None:
    """Verbose, timestamped log line — used to stream real subprocess output."""
    ts = time.strftime("%H:%M:%S")
    print(f"  {DIM}{ts} │{RESET} {_current_color}{text}{RESET}")
    sys.stdout.flush()


def kv(key: str, value: str, *, width: int = KV_WIDTH) -> None:
    # Pad to at least len(key)+2 so long labels still get a visible gap.
    line(f"{key.ljust(max(width, len(key) + 2))}{value}")


def done(verb: str) -> None:
    print(f"  {_GREEN}✓ {verb}.{RESET}")
    sys.stdout.flush()


async def run_pipeline(
    *,
    scanner: str,
    verb: str,
    subject: str,
    stages: list[Stage],
    done_tail: str,
    summary_lines,
) -> int:
    global _current_color
    started = time.monotonic()
    head = f"{scanner} · {verb} {subject}".rstrip()
    print(f"\n{BOLD}{head}{RESET}")
    print(f"{DIM}{RULE}{RESET}")
    sys.stdout.flush()

    total = len(stages)
    for idx, st in enumerate(stages, start=1):
        stage_header(idx, total, st.label, subject)
        await st.fn()

    elapsed = time.monotonic() - started
    elapsed_label = f"{elapsed:.1f}s"

    _current_color = ""  # summary is stage-neutral
    # Accept a callable so callers can compute the summary AFTER stages run
    # (the stages mutate shared findings in place).
    lines = summary_lines() if callable(summary_lines) else summary_lines
    print()
    print(f"  {_GREEN}{BOLD}Done in {elapsed_label}{done_tail}{RESET}")
    if lines:
        print()
        for s in lines:
            print(f"  {DIM}{s}{RESET}")
    sys.stdout.flush()
    return 0
