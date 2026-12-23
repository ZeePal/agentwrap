"""Suites `secrets` and `sudolog`: env hygiene, cmdline check, socket cleanup, and journald audit."""

from __future__ import annotations

import hashlib
import os
import subprocess
import threading
import time
from pathlib import Path

from agentwrap_tools.suites import TestContext, run_aw


def _watch_bwrap_cmdline(canary_bytes: bytes, stop_event: threading.Event, leaked: list[str]) -> None:
    while not stop_event.is_set():
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            if b"bwrap" in raw and canary_bytes in raw:
                leaked.append(str(entry / "cmdline"))
                return
        time.sleep(0.04)


def _run_canary_launch(ctx: TestContext, ws: Path) -> tuple[str, str, subprocess.CompletedProcess[str], list[str]]:
    ts = int(time.time())
    pid = os.getpid()
    canary = f"AW_CANARY_{ts}_{pid}"
    arg_canary = f"AW_ARG_{ts}_{pid}"
    canary_sha = hashlib.sha256(canary.encode()).hexdigest()

    envf = ctx.tmp_root / f"secret-{ts}.env"
    envf.write_text(f"SECRET_CANARY={canary}\n", encoding="utf-8")
    os.chmod(envf, 0o600)

    stop_event = threading.Event()
    leaked = []
    watcher = threading.Thread(target=_watch_bwrap_cmdline, args=(canary.encode(), stop_event, leaked), daemon=True)
    watcher.start()
    try:
        code = (
            "import hashlib, os, time; "
            "assert 'UNLISTED_HOST_VAR' not in os.environ; "
            "assert 'AGENTWRAP_PROFILES' not in os.environ; "
            f"assert hashlib.sha256(os.environ.get('SECRET_CANARY', '').encode()).hexdigest() == '{canary_sha}'; "
            "time.sleep(0.25)"
        )
        res = run_aw(
            ["--net", "isolated", "--env-file", str(envf), "python3", "-c", code, arg_canary],
            ws,
            env={"UNLISTED_HOST_VAR": "must_not_leak", "AGENTWRAP_PROFILES": "ro"},
        )
    finally:
        stop_event.set()
        watcher.join(timeout=1.0)

    return canary, arg_canary, res, leaked


def run_secrets(ctx: TestContext) -> None:
    """Executes Suite `secrets` (cleared env, cmdline hygiene, socket cleanup)."""
    ctx.rep.section("secrets", "Secret & Environment Hygiene")
    ws = ctx.tmp_root / "sec_ws"
    ws.mkdir(exist_ok=True)

    canary, arg_canary, res, leaked = _run_canary_launch(ctx, ws)
    if res.returncode == 0:
        ctx.last_canary = (canary, arg_canary)
    if res.returncode == 0 and not leaked:
        ctx.rep.passed("host env cleared, AGENTWRAP_PROFILES stripped, secret absent from host bwrap /proc/*/cmdline")
    else:
        detail = f"leaked in {leaked}" if leaked else res.stderr
        ctx.rep.failed("secret/env hygiene check failed", detail)

    uid = os.getuid()
    rt_dir = Path(f"/run/user/{uid}/agentwrap")
    if not rt_dir.is_dir():
        rt_dir = Path(f"/tmp/agentwrap/{uid}/runtime/agentwrap")
    stale = list(rt_dir.glob("handoff-*.sock")) if rt_dir.is_dir() else []
    if not stale:
        ctx.rep.passed("AF_UNIX handoff socket unlinked immediately (zero stale sockets)")
    else:
        ctx.rep.failed("stale handoff-*.sock found", ", ".join(str(p) for p in stale))


def run_sudolog(ctx: TestContext) -> None:
    """Executes Suite `sudolog` (verifies canary secret/arg never appear in journald sudo logs)."""
    ctx.rep.section("sudolog", "Sudo Audit Log Hygiene (journald)")
    if ctx.last_canary is not None:
        canary, arg_canary = ctx.last_canary
    else:
        ws = ctx.tmp_root / "sudolog_ws"
        ws.mkdir(exist_ok=True)
        canary, arg_canary, res, _ = _run_canary_launch(ctx, ws)
        if res.returncode != 0:
            ctx.rep.failed("canary launch failed before journald check", res.stderr)
            return

    j = subprocess.run(
        ["journalctl", "-q", "-n", "120", "--since", "2 minutes ago"],
        capture_output=True,
        text=True,
        check=False,
    )
    if not j.stdout.strip():
        msg = "journalctl returned no entries (user needs systemd-journal/adm group)"
        if ctx.sudolog_strict:
            ctx.rep.failed(msg)
        else:
            ctx.rep.skipped(msg)
        return
    if canary in j.stdout or arg_canary in j.stdout:
        ctx.rep.failed("canary secret or command arg appeared in journald logs!")
    elif "agentwrap-root" in j.stdout:
        ctx.rep.passed("journald contains normal sudo audit log for agentwrap-root with zero secret/arg leakage")
    else:
        msg = "journald readable but no recent sudo audit entry found"
        if ctx.sudolog_strict:
            ctx.rep.failed(msg)
        else:
            ctx.rep.skipped(msg)
