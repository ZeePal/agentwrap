"""Color-coded terminal output and test/check reporting."""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field


def _should_use_color(force_no_color: bool = False) -> bool:
    if force_no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") not in (None, "", "0"):
        return True
    return sys.stdout.isatty()


class Ansi:
    """ANSI escape helpers with automatic TTY/NO_COLOR degradation."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    @classmethod
    def for_stdout(cls, no_color: bool = False) -> Ansi:
        """Creates an Ansi formatter configured from stdout TTY, NO_COLOR, and FORCE_COLOR."""
        return cls(_should_use_color(no_color))

    def wrap(self, code: str, text: str) -> str:
        """Wraps text in an ANSI SGR sequence when color is enabled."""
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self.wrap("1", text)

    def dim(self, text: str) -> str:
        return self.wrap("2", text)

    def green(self, text: str) -> str:
        return self.wrap("1;32", text)

    def red(self, text: str) -> str:
        return self.wrap("1;31", text)

    def yellow(self, text: str) -> str:
        return self.wrap("1;33", text)

    def cyan(self, text: str) -> str:
        return self.wrap("1;36", text)


@dataclass
class Reporter:
    """Tracks check/test results and renders scannable color-coded output."""

    title: str
    no_color: bool = False
    pass_count: int = 0
    warn_count: int = 0
    skip_count: int = 0
    fail_count: int = 0
    _started_at: float = field(default_factory=time.monotonic)

    def __post_init__(self) -> None:
        self.ansi = Ansi.for_stdout(self.no_color)

    def banner(self, subtitle: str = "") -> None:
        """Prints the tool title banner."""
        head = self.ansi.cyan(self.title)
        if subtitle:
            print(f"{head} {self.ansi.dim(subtitle)}", flush=True)
        else:
            print(head, flush=True)

    def section(self, tag: str, label: str) -> None:
        """Prints a visual section divider."""
        rule = self.ansi.dim("──")
        print(f"\n{rule} {self.ansi.cyan(tag)} {self.ansi.bold(label)} {rule}", flush=True)

    def passed(self, msg: str, elapsed: float | None = None) -> None:
        """Records and prints a passing check."""
        self.pass_count += 1
        badge = self.ansi.green("  PASS ")
        suffix = self._fmt_elapsed(elapsed)
        print(f"{badge} {msg}{suffix}", flush=True)

    def failed(self, msg: str, detail: str = "", elapsed: float | None = None) -> None:
        """Records and prints a failing check with optional indented detail."""
        self.fail_count += 1
        badge = self.ansi.red("  FAIL ")
        suffix = self._fmt_elapsed(elapsed)
        print(f"{badge} {msg}{suffix}", flush=True)
        if detail:
            for line in detail.strip().splitlines()[-15:]:
                print(f"         {self.ansi.dim(line)}", flush=True)

    def warned(self, msg: str) -> None:
        """Records and prints a warning."""
        self.warn_count += 1
        badge = self.ansi.yellow("  WARN ")
        print(f"{badge} {msg}", flush=True)

    def skipped(self, msg: str) -> None:
        """Records and prints a skipped check."""
        self.skip_count += 1
        badge = self.ansi.dim("  SKIP ")
        print(f"{badge} {self.ansi.dim(msg)}", flush=True)

    def info(self, msg: str) -> None:
        """Prints an informational status line."""
        badge = self.ansi.cyan("  INFO ")
        print(f"{badge} {msg}", flush=True)

    def summary(self, show_warn: bool = False, show_skip: bool = False) -> None:
        """Prints a highlighted final summary line with elapsed time."""
        elapsed = time.monotonic() - self._started_at
        parts = [self.ansi.green(f"{self.pass_count} pass")]
        if show_warn or self.warn_count:
            warn_txt = f"{self.warn_count} warn"
            parts.append(self.ansi.yellow(warn_txt) if self.warn_count else self.ansi.dim(warn_txt))
        if show_skip or self.skip_count:
            parts.append(self.ansi.dim(f"{self.skip_count} skip"))
        fail_txt = f"{self.fail_count} fail"
        parts.append(self.ansi.red(fail_txt) if self.fail_count else self.ansi.dim(fail_txt))
        divider = self.ansi.dim("─" * 58)
        status = self.ansi.green("OK") if self.fail_count == 0 else self.ansi.red("FAILED")
        print(f"\n{divider}", flush=True)
        print(f"Summary [{status}]: {', '.join(parts)} {self.ansi.dim(f'({elapsed:.1f}s)')}", flush=True)
        print(divider, flush=True)

    def _fmt_elapsed(self, elapsed: float | None) -> str:
        if elapsed is None or elapsed < 0.25:
            return ""
        return f" {self.ansi.dim(f'({elapsed:.1f}s)')}"
