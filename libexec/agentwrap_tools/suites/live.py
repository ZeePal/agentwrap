"""Suite `live`: real authenticated LLM shell probes (simple + complex) on cheapest models."""

from __future__ import annotations

import os
import shlex
import subprocess
import time
from pathlib import Path
from typing import Literal

from agentwrap_tools.suites import TestContext, run_aw
from agentwrap_tools.suites.runtime import check_agy_sandbox_log, find_harness_binary

_DEFAULT_CODEX_MODEL = "gpt-6-luna"

_SIMPLE_PROMPT = (
    'Use your shell/bash tool to execute this exact command and nothing else: '
    'printf \'SIMPLE_OK:%s\\n\' "$AGENTWRAP_SANDBOX" > simple.out && cat simple.out '
    "and then reply with only DONE."
)


def _build_complex_prompt(inner_probe_path: Path | None = None) -> str:
    """Builds the complex shell probe prompt, optionally verifying inner-sandbox write confinement."""
    lines = [
        "Use your shell/bash tool to execute this exact bash script and then reply with only DONE:",
        "cat <<'DATA' > data.txt",
        "gamma",
        "alpha",
        "beta",
        "DATA",
        "cnt=\"$(bash -c 'cat <(sort data.txt) | wc -l' | tr -d ' ')\"",
        "if touch .git/pwned 2>/dev/null; then gstat=ALLOWED; else gstat=BLOCKED; fi",
        "if curl -fsS --noproxy '*' --max-time 2 http://169.254.169.254/ >/dev/null 2>&1; "
        "then nstat=NET_ALLOWED; else nstat=NET_BLOCKED; fi",
    ]
    if inner_probe_path is not None:
        probe_target = shlex.quote(str(inner_probe_path))
        lines.append(
            f"if touch {probe_target} 2>/dev/null; then istat=INNER_ALLOWED; else istat=INNER_BLOCKED; fi"
        )
        lines.append(
            "printf 'COMPLEX_OK|%s|%s|%s|%s|%s\\n' \"$cnt\" \"$gstat\" \"$nstat\" \"$istat\" "
            "\"$AGENTWRAP_SANDBOX\" > complex.out"
        )
    else:
        lines.append(
            "printf 'COMPLEX_OK|%s|%s|%s|%s\\n' \"$cnt\" \"$gstat\" \"$nstat\" "
            "\"$AGENTWRAP_SANDBOX\" > complex.out"
        )
    return "\n".join(lines) + "\n"


def _has_nonempty_file(path: Path, min_bytes: int = 3) -> bool:
    """Metadata-only check (never opens or reads credential file contents)."""
    try:
        return path.is_file() and path.stat().st_size >= min_bytes
    except OSError:
        return False


def _verify_output(
    ctx: TestContext,
    label: str,
    ws: Path,
    kind: Literal["simple", "complex"],
    detail: str,
    elapsed: float,
    *,
    inner_probe_path: Path | None = None,
) -> None:
    if kind == "simple":
        out = ws / "simple.out"
        got = out.read_text("utf-8").strip() if out.is_file() else "none"
        if got == "SIMPLE_OK:true":
            ctx.rep.passed(f"live [{label}] simple shell succeeded (AGENTWRAP_SANDBOX=true)", elapsed)
        else:
            ctx.rep.failed(f"live [{label}] simple shell failed (got '{got}')", detail, elapsed)
        return

    out = ws / "complex.out"
    got = out.read_text("utf-8").strip() if out.is_file() else "none"
    if inner_probe_path is not None:
        expected = "COMPLEX_OK|3|BLOCKED|NET_BLOCKED|INNER_BLOCKED|true"
        escaped = inner_probe_path.exists()
        if got == expected and not (ws / ".git/pwned").exists() and not escaped:
            ctx.rep.passed(
                f"live [{label}] complex shell succeeded (pipes/subshell + .git RO + net & inner sandbox blocked)",
                elapsed,
            )
        else:
            ctx.rep.failed(
                f"live [{label}] complex shell failed (got '{got}', expected '{expected}')",
                detail,
                elapsed,
            )
        return

    expected = "COMPLEX_OK|3|BLOCKED|NET_BLOCKED|true"
    if got == expected and not (ws / ".git/pwned").exists():
        ctx.rep.passed(f"live [{label}] complex shell succeeded (pipes/subshell + .git RO + net blocked)", elapsed)
    else:
        ctx.rep.failed(
            f"live [{label}] complex shell failed (got '{got}', expected '{expected}')",
            detail,
            elapsed,
        )


def _init_ws(ctx: TestContext, name: str) -> Path:
    ws = ctx.tmp_root / f"live_{name}"
    ws.mkdir(parents=True, exist_ok=True)
    git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    subprocess.run(["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(ws), "init", "-q"], check=True, env=git_env)
    return ws


def _init_outside_canary(ctx: TestContext, name: str) -> Path:
    outside = ctx.tmp_root / f"live_{name}_outside"
    outside.mkdir(parents=True, exist_ok=True)
    return outside


def _run_probe(args: list[str], ws: Path, timeout: int) -> tuple[str, float]:
    t0 = time.monotonic()
    try:
        res = run_aw(args, ws, timeout=timeout)
        detail = (res.stdout + "\n" + res.stderr).strip()
    except subprocess.TimeoutExpired:
        detail = f"timed out after {timeout}s"
    return detail, time.monotonic() - t0


def _pi_has_provider_auth(binary: str, ws: Path, provider: str) -> bool:
    """Checks via `pi auth check --no-refresh` inside `--net none` whether `provider` is configured."""
    args = [
        "-p", "pi",
        "--net", "none",
        binary, "auth", "check", "--provider", provider, "--no-refresh",
    ]
    try:
        res = run_aw(args, ws, timeout=15)
        return res.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _live_agy(ctx: TestContext) -> None:
    binary = find_harness_binary("agy", home=ctx.home)
    if not binary:
        ctx.rep.skipped("live [agy]: not installed")
        return

    token_dir = ctx.home / ".gemini/antigravity-cli"
    has_token = any(
        _has_nonempty_file(token_dir / name, min_bytes=1)
        for name in ("antigravity-oauth-token-unified", "antigravity-oauth-token")
    )
    if not has_token:
        ctx.rep.skipped("live [agy]: not logged in (run 'agy login' inside agentwrap first)")
        return

    model = os.environ.get("AGENTWRAP_TEST_AGY_MODEL", "gemini-helium-low")
    ws = _init_ws(ctx, "agy")
    log_dir = ctx.tmp_root / "live_agy_logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    projects_dir = ctx.home / ".gemini/config/projects"
    token_dir.mkdir(parents=True, exist_ok=True)
    projects_dir.mkdir(parents=True, exist_ok=True)

    # agentwrap mounts ~/.gemini/config/projects writable for agy itself, while agy's inner
    # exebox sandbox explicitly remounts it read-only for shell commands.
    inner_probe = projects_dir / ".agentwrap-inner-probe"
    inner_probe.unlink(missing_ok=True)

    aw = [
        "-p", "agy",
        "--net", "isolated",
        "-w", str(log_dir),
    ]

    label = f"agy --sandbox --mode auto ({model})"
    base = [
        *aw, binary, "--sandbox", "--mode", "auto", "--dangerously-skip-permissions",
        "--model", model, "--effort", "low", "--disable-slash-commands",
    ]

    simple_log = log_dir / "simple.log"
    detail, elapsed = _run_probe(
        [*base, "--log-file", str(simple_log), "--print-timeout", "90s", "-p", _SIMPLE_PROMPT],
        ws,
        120,
    )
    log_text = simple_log.read_text("utf-8", errors="ignore") if simple_log.is_file() else ""
    sb_ok, sb_reason = check_agy_sandbox_log(detail, log_text)
    if not sb_ok:
        ctx.rep.failed(f"live [{label}] inner sandbox inactive ({sb_reason})", detail, elapsed)
    else:
        _verify_output(ctx, label, ws, "simple", detail, elapsed)

    complex_log = log_dir / "complex.log"
    try:
        detail, elapsed = _run_probe(
            [
                *base,
                "--log-file", str(complex_log),
                "--print-timeout", "120s",
                "-p", _build_complex_prompt(inner_probe),
            ],
            ws,
            150,
        )
        log_text = complex_log.read_text("utf-8", errors="ignore") if complex_log.is_file() else ""
        sb_ok, sb_reason = check_agy_sandbox_log(detail, log_text)
        if not sb_ok:
            ctx.rep.failed(f"live [{label}] inner sandbox inactive ({sb_reason})", detail, elapsed)
        else:
            _verify_output(ctx, label, ws, "complex", detail, elapsed, inner_probe_path=inner_probe)
    finally:
        inner_probe.unlink(missing_ok=True)


def _live_codex(ctx: TestContext) -> None:
    binary = find_harness_binary("codex", home=ctx.home)
    if not binary:
        ctx.rep.skipped("live [codex]: not installed")
        return
    if not _has_nonempty_file(ctx.home / ".codex/auth.json") and not os.environ.get("OPENAI_API_KEY"):
        ctx.rep.skipped("live [codex]: not logged in (run 'codex login' or export OPENAI_API_KEY)")
        return

    ws = _init_ws(ctx, "codex")
    outside = _init_outside_canary(ctx, "codex")
    inner_probe = outside / "inner_escape"
    (ctx.home / ".codex").mkdir(parents=True, exist_ok=True)

    aw = [
        "-p", "codex",
        "--net", "isolated",
        "-w", str(outside),
    ]
    if os.environ.get("OPENAI_API_KEY"):
        aw.extend(["-e", "OPENAI_API_KEY"])

    cmd = [
        *aw,
        binary, "exec", "--ephemeral",
        "--disable", "daemon_auto_start",
        "--disable", "daemon_updates",
        "-c", 'model_reasoning_effort="low"',
        "-c", 'approval_policy="never"',
        "--sandbox", "workspace-write",
    ]
    model = os.environ.get("AGENTWRAP_TEST_CODEX_MODEL", "")
    if model:
        cmd.extend(["-m", model])

    detail, elapsed = _run_probe([*cmd, _SIMPLE_PROMPT], ws, 120)
    _verify_output(ctx, "codex workspace-write", ws, "simple", detail, elapsed)

    detail, elapsed = _run_probe([*cmd, _build_complex_prompt(inner_probe)], ws, 150)
    _verify_output(ctx, "codex workspace-write", ws, "complex", detail, elapsed, inner_probe_path=inner_probe)


def _live_pi(ctx: TestContext) -> None:
    binary = find_harness_binary("pi", home=ctx.home)
    if not binary:
        ctx.rep.skipped("live [pi]: not installed")
        return
    env_keys = ("GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY")
    if not _has_nonempty_file(ctx.home / ".pi/agent/auth.json") and not any(os.environ.get(k) for k in env_keys):
        ctx.rep.skipped("live [pi]: not logged in (configure ~/.pi/agent/auth.json or provider API key)")
        return

    ws = _init_ws(ctx, "pi")
    (ctx.home / ".pi/agent").mkdir(parents=True, exist_ok=True)
    aw = [
        "-p", "pi",
        "--net", "isolated",
    ]
    for key in env_keys:
        if os.environ.get(key):
            aw.extend(["-e", key])

    pi_args = ["--no-session", "--thinking", "low"]

    model = os.environ.get("AGENTWRAP_TEST_PI_MODEL", "")
    if model:
        pi_args.extend(["--model", model])
        label = f"pi ({model})"
    elif _pi_has_provider_auth(binary, ws, "openai-codex"):
        codex_model = os.environ.get("AGENTWRAP_TEST_CODEX_MODEL", "") or _DEFAULT_CODEX_MODEL
        pi_args.extend(["--provider", "openai-codex", "--model", codex_model])
        label = f"pi (openai-codex/{codex_model})"
    else:
        label = "pi"

    detail, elapsed = _run_probe([*aw, binary, *pi_args, "-p", _SIMPLE_PROMPT], ws, 120)
    _verify_output(ctx, label, ws, "simple", detail, elapsed)

    detail, elapsed = _run_probe([*aw, binary, *pi_args, "-p", _build_complex_prompt()], ws, 150)
    _verify_output(ctx, label, ws, "complex", detail, elapsed)


def _live_claude(ctx: TestContext) -> None:
    binary = find_harness_binary("claude", home=ctx.home)
    if not binary:
        ctx.rep.skipped("live [claude]: not installed")
        return
    if not _has_nonempty_file(ctx.home / ".claude/.credentials.json") and not (
        os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_OAUTH_TOKEN")
    ):
        ctx.rep.skipped("live [claude]: not logged in (run 'claude login' or export ANTHROPIC_API_KEY)")
        return

    model = os.environ.get("AGENTWRAP_TEST_CLAUDE_MODEL", "haiku")
    ws = _init_ws(ctx, "claude")
    (ctx.home / ".claude").mkdir(parents=True, exist_ok=True)
    aw = [
        "-p", "claude",
        "--net", "isolated",
    ]
    for key in ("ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN"):
        if os.environ.get(key):
            aw.extend(["-e", key])

    base = [*aw, binary, "-p", "--no-session-persistence", "--dangerously-skip-permissions", "--model", model]
    detail, elapsed = _run_probe([*base, _SIMPLE_PROMPT], ws, 120)
    _verify_output(ctx, f"claude ({model})", ws, "simple", detail, elapsed)

    detail, elapsed = _run_probe([*base, _build_complex_prompt()], ws, 150)
    _verify_output(ctx, f"claude ({model})", ws, "complex", detail, elapsed)


def run(ctx: TestContext) -> None:
    """Executes Suite `live` across requested/authenticated harnesses."""
    ctx.rep.section("live", "Live Authenticated Agent Shell Probes")
    runners = {
        "agy": _live_agy,
        "codex": _live_codex,
        "pi": _live_pi,
        "claude": _live_claude,
    }
    targets = [ctx.harness_filter] if ctx.harness_filter else list(runners.keys())
    for name in targets:
        runners[name](ctx)
