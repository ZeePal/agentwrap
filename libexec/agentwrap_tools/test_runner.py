"""Unprivileged end-to-end security & bypass test runner (agentwrap-test)."""

from __future__ import annotations

import argparse
import grp
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from agentwrap_tools.suites import TestContext, fs, hardening, live, net, runtime, secrets
from agentwrap_tools.ui import Reporter


@dataclass(frozen=True)
class SuiteSpec:
    """Definition of one selectable test suite."""

    name: str
    default: bool
    description: str
    runner: Callable[[TestContext], None]


SUITES: tuple[SuiteSpec, ...] = (
    SuiteSpec("fs", True, "Synthetic rootfs, RO carveouts, globs, symlinks, stub cleanup", fs.run),
    SuiteSpec("net", True, "Network isolation (isolated & none), blocked ranges, host-port probe", net.run),
    SuiteSpec("hardening", True, "NoNewPrivs, seccomp BPF, FD hygiene, nesting & handoff guards", hardening.run),
    SuiteSpec("secrets", True, "Cleared host env, cmdline secret check, AF_UNIX socket cleanup", secrets.run_secrets),
    SuiteSpec(
        "runtime",
        True,
        "Python/git/PTY, nested bwrap, harness --version & inner sandboxes (codex/agy)",
        runtime.run,
    ),
    SuiteSpec(
        "sudolog",
        True,
        "Journald sudo audit log canary check (skips without perms unless explicit)",
        secrets.run_sudolog,
    ),
    SuiteSpec("live", False, "Live authenticated LLM shell probes on cheapest models (opt-in)", live.run),
)

SUITE_ORDER: tuple[str, ...] = tuple(s.name for s in SUITES)
DEFAULT_SUITES: tuple[str, ...] = tuple(s.name for s in SUITES if s.default)
SUITE_MAP: dict[str, SuiteSpec] = {s.name: s for s in SUITES}


def resolve_suites(specs: list[str]) -> list[str]:
    """Resolves `-s/--suite` specs supporting exact selection, `all`, and `+`/`-` modifiers.

    Examples:
        []                  -> default suites (fs, net, hardening, secrets, runtime, sudolog)
        ["live"]            -> ["live"]
        ["+live"]           -> default suites + ["live"]
        ["sudolog"]         -> ["sudolog"] (strict journald permission check)
        ["all,-live"]       -> all suites except "live"
        ["-runtime"]        -> default suites except "runtime"
    """
    if not specs:
        return list(DEFAULT_SUITES)

    tokens = [tok.strip() for raw in specs for tok in raw.split(",")]
    if any(not tok for tok in tokens):
        raise ValueError("empty suite segment in --suite")

    first = tokens[0]
    selected = list(DEFAULT_SUITES) if first.startswith(("+", "-")) else []

    for tok in tokens:
        if tok.startswith("-"):
            remove_set = set(_expand_suite_name(tok[1:]))
            selected = [s for s in selected if s not in remove_set]
        else:
            for name in _expand_suite_name(tok.removeprefix("+")):
                if name not in selected:
                    selected.append(name)

    if not selected:
        raise ValueError("suite selection resolved to zero suites")

    return [s for s in SUITE_ORDER if s in selected]


def is_suite_explicit(specs: list[str], suite_name: str) -> bool:
    """Returns True if `suite_name` was explicitly requested via `-s/--suite` (including `all`)."""
    explicit = False
    for raw in specs:
        for tok in raw.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok in (suite_name, f"+{suite_name}", "all", "+all"):
                explicit = True
            elif tok in (f"-{suite_name}", "-all"):
                explicit = False
    return explicit


def _expand_suite_name(name: str) -> list[str]:
    if name == "all":
        return list(SUITE_ORDER)
    if name not in SUITE_MAP:
        valid = ", ".join([*SUITE_ORDER, "all"])
        raise ValueError(f"unknown suite '{name}' (valid: {valid})")
    return [name]


def _print_suite_list(no_color: bool) -> None:
    rep = Reporter("agentwrap-test suites", no_color=no_color)
    rep.banner()
    for spec in SUITES:
        tag = rep.ansi.green("default") if spec.default else rep.ansi.yellow("opt-in ")
        print(f"  {rep.ansi.bold(f'{spec.name:<11}')} [{tag}]  {spec.description}")
    print(f"  {rep.ansi.bold('all'.ljust(11))} [{rep.ansi.cyan('meta   ')}]  All suites above")
    print("\nExamples: -s live | -s +live | -s sudolog | -s all,-live | -s -runtime")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentwrap-test",
        description="Unprivileged live security & bypass verification suite for agentwrap.",
        epilog="Suite examples: -s live | -s +live | -s sudolog | -s all,-live | -s -runtime",
    )
    parser.add_argument(
        "-s",
        "--suite",
        action="append",
        default=[],
        metavar="SPEC",
        help="Suites to run (comma-separated, repeatable; supports 'all' and '+'/'-' modifiers)",
    )
    parser.add_argument("--list-suites", action="store_true", help="List available suite IDs and exit")
    parser.add_argument(
        "--harness",
        choices=["agy", "codex", "pi", "claude"],
        default="",
        help="Limit 'live' suite to one harness",
    )
    parser.add_argument("--private-url", default="", help="Optional private LAN URL to verify blocked in 'net'")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    return parser


def _ensure_unprivileged_agentwrap_member() -> str | None:
    if os.geteuid() == 0:
        return "must run as an unprivileged user in group 'agentwrap', not root"
    try:
        aw_gid = grp.getgrnam("agentwrap").gr_gid
    except KeyError:
        return "group 'agentwrap' does not exist (run sudo agentwrap-setup)"
    user_gids = set(os.getgroups()) | {os.getgid(), os.getegid()}
    if aw_gid not in user_gids:
        return "current shell is not in group 'agentwrap' (run 'newgrp agentwrap' or re-login)"
    return None


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for agentwrap-test."""
    args = _build_parser().parse_args(argv)
    if args.list_suites:
        _print_suite_list(args.no_color)
        return 0

    try:
        selected = resolve_suites(args.suite)
    except ValueError as exc:
        print(f"agentwrap-test: {exc}", file=sys.stderr)
        return 2

    err = _ensure_unprivileged_agentwrap_member()
    if err:
        print(f"agentwrap-test: {err}", file=sys.stderr)
        return 1

    home = Path.home()
    tmp_root = Path(tempfile.mkdtemp(prefix=".cache-agentwrap-test-", dir=str(home)))
    os.chmod(tmp_root, 0o700)

    rep = Reporter("agentwrap-test", no_color=args.no_color)
    rep.banner(f"(suites: {', '.join(selected)})")
    ctx = TestContext(
        tmp_root=tmp_root,
        home=home,
        rep=rep,
        private_url=args.private_url,
        harness_filter=args.harness,
        sudolog_strict=is_suite_explicit(args.suite, "sudolog"),
    )

    try:
        for name in selected:
            SUITE_MAP[name].runner(ctx)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    rep.summary(show_skip=True)
    return 0 if rep.fail_count == 0 else 1
