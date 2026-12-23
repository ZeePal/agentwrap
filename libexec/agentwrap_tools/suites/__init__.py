"""Shared context and helpers for agentwrap-test suites."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from agentwrap_tools.ui import Reporter


@dataclass
class TestContext:
    """Runtime parameters shared across all test suites."""

    tmp_root: Path
    home: Path
    rep: Reporter
    private_url: str = ""
    harness_filter: str = ""
    sudolog_strict: bool = False
    last_canary: tuple[str, str] | None = None


def run_aw(
    args: list[str],
    cwd: Path,
    *,
    env: dict[str, str] | None = None,
    timeout: int = 30,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess[str]:
    """Runs `agentwrap` with stdin closed and captured UTF-8 output.

    Uses the caller's normal profile resolution (user `~/.config/agentwrap/` overrides
    falling back to `/etc/agentwrap/`) so `agentwrap-test` verifies the effective host setup.
    """
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    cmd = ["agentwrap", *args]
    # Pass an EOF pipe (`input=""`) rather than `stdin=DEVNULL` because `/dev/null` is a char
    # device (`os.ModeCharDevice`), which trips interactive-TTY checks in Go CLIs like `agy`.
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=run_env,
        input="",
        capture_output=True,
        text=True,
        timeout=timeout,
        pass_fds=pass_fds,
        check=False,
    )
