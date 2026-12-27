"""Suite `runtime`: Python/git/PTY, nested bwrap, and unauthenticated harness probes."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

from agentwrap_tools.suites import TestContext, run_aw

_RUNTIME_PROBE = """
import os, pty, ssl, subprocess, threading
res = []
t = threading.Thread(target=lambda: res.append(subprocess.check_output(["git", "status", "--short"])))
t.start(); t.join()
assert len(res) == 1
assert ssl.create_default_context() is not None
m, s = pty.openpty()
os.close(m); os.close(s)
"""

_AGY_SANDBOX_ENABLED_MARKER = "Print mode: enabling terminal sandbox for this session"
_AGY_SANDBOX_UNAVAILABLE_MARKER = "Terminal sandbox unavailable:"
_AGY_AUTO_UNAVAILABLE_MARKER = "--mode auto is not available:"

_ATTACH_RE = r'(?:(?:/|@\{[A-Za-z0-9_]+\})\S+|"(?:/|@\{[A-Za-z0-9_]+\})[^"]*")'
_APPARMOR_HEADER_RE = re.compile(
    rf'^\s*(?:profile\s+(?:(?:"[^"]+"|\S+)\s+)?)?(?P<attach>{_ATTACH_RE})'
    r'(?:\s+(?:flags\s*=\s*)?\([^)]*\)\s*|\s+)\{'
)
_APPARMOR_USERNS_RE = re.compile(r"^\s*(?:(?:audit|allow)\s+)*userns\s*,")
_AW_VALUE_FLAGS = frozenset({
    "-p", "--profile",
    "-r", "--read",
    "-w", "--write",
    "-d", "--deny",
    "--deny-file",
    "-e", "--env",
    "--env-file",
    "--net",
    "--gpu",
    "--gpu-device",
    "--gpu-primary",
    "--headless-gui",
    "--audio",
})
_SHELL_SEPARATORS = frozenset({";", "&&", "||", "|", "&"})
_SHELL_PREFIX_KEYWORDS = frozenset({"then", "do", "else", "!"})
_NON_EXEC_LEADING_TOKENS = frozenset({
    "if", "elif", "fi", "for", "while", "until", "case", "esac",
    "[", "[[", "test", "echo", "printf", "command", "type", "which", "hash",
    "export", "readonly", "local", "unset", "set", "shift", "return", "exit",
    "cd", "grep", "egrep", "fgrep", "rg", "sed", "awk", ":", "true", "false",
})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _apparmor_glob_to_regex(pattern: str, home: Path | None = None) -> re.Pattern[str]:
    """Translates an AppArmor attachment glob (supporting `{a,b}`, `*`, `**`, `?`, `@{HOME}`) to a regex."""
    if home is not None:
        pattern = pattern.replace("@{HOME}", str(home))
    else:
        pattern = pattern.replace("@{HOME}", "/home/*")

    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    depth = 0
    while i < n:
        ch = pattern[i]
        if ch == "*" and i + 1 < n and pattern[i + 1] == "*":
            out.append(".*")
            i += 2
            continue
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "{":
            depth += 1
            out.append("(?:")
        elif ch == "," and depth > 0:
            out.append("|")
        elif ch == "}" and depth > 0:
            depth -= 1
            out.append(")")
        else:
            out.append(re.escape(ch))
        i += 1
    out.append("$")
    return re.compile("".join(out))


def has_apparmor_userns_profile(
    binary: Path,
    *,
    apparmor_dir: Path = Path("/etc/apparmor.d"),
    home: Path | None = None,
) -> bool:
    """Returns True if an enabled AppArmor profile in `apparmor_dir` grants `userns` to `binary`."""
    try:
        target = str(binary.resolve())
    except OSError:
        target = str(binary)

    if not apparmor_dir.is_dir():
        return False

    disable_dir = apparmor_dir / "disable"
    try:
        entries = sorted(apparmor_dir.iterdir())
    except OSError:
        return False

    for entry in entries:
        name = entry.name
        if name.startswith(".") or ".dpkg-" in name or not entry.is_file():
            continue
        if (disable_dir / name).exists():
            continue
        try:
            raw = entry.read_text("utf-8", errors="ignore")
        except OSError:
            continue
        cleaned_lines = [line.split("#", 1)[0] for line in raw.splitlines()]
        depth = 0
        current_attach: str | None = None
        has_userns = False
        for line in cleaned_lines:
            if depth == 0:
                match = _APPARMOR_HEADER_RE.match(line)
                if not match:
                    continue
                current_attach = match.group("attach").strip('"')
                has_userns = False
                depth = 1
                body = line[match.end() :]
            else:
                body = line

            if depth == 1 and _APPARMOR_USERNS_RE.match(body):
                has_userns = True
            depth += body.count("{") - body.count("}")
            if depth <= 0:
                if has_userns and current_attach:
                    try:
                        if _apparmor_glob_to_regex(current_attach, home=home).match(target):
                            return True
                    except re.error:
                        pass
                depth = 0
                current_attach = None
                has_userns = False
    return False


def _apparmor_restricts_userns(
    sysctl_path: Path = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
) -> bool:
    try:
        return sysctl_path.read_text("utf-8").strip() == "1"
    except OSError:
        return False


def _is_agentwrap_token(tok: str) -> bool:
    """Returns True if `tok` names the `agentwrap` executable (bare or path-qualified)."""
    if not tok or "=" in tok or tok.startswith("-"):
        return False
    return tok == "agentwrap" or tok.endswith("/agentwrap")


def _split_shell_segments(line: str) -> list[list[str]]:
    """Splits a shell line into command segments using POSIX shlex with comment stripping."""
    lex = shlex.shlex(line, posix=True, punctuation_chars=";&|")
    lex.whitespace_split = True
    try:
        tokens = list(lex)
    except ValueError:
        return []
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in _SHELL_SEPARATORS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _expand_wrapper_path(tok: str, home: Path) -> Path | None:
    """Expands `~` / `$HOME` / `${HOME}` in a wrapper command token, returning an absolute Path or None."""
    expanded = tok.replace("${HOME}", str(home)).replace("$HOME", str(home))
    if expanded == "~":
        expanded = str(home)
    elif expanded.startswith("~/"):
        expanded = str(home / expanded[2:])
    return Path(expanded) if expanded.startswith("/") else None


def _parse_agentwrap_wrapper(script: Path, home: Path) -> tuple[bool, Path | None]:
    """Detects whether `script` is a `#!` wrapper invoking `agentwrap` and extracts its target path.

    Handles both direct (`exec agentwrap ...`) and layered/prefixed invocations (e.g.
    `exec <launcher> -- /usr/bin/agentwrap -p <profile> <target> "$@"`, `exec env ...`).
    """
    try:
        with script.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False, None
    if not head.startswith(b"#!"):
        return False, None

    text = head.decode("utf-8", errors="ignore").replace("\\\r\n", " ").replace("\\\n", " ")
    saw_wrapper = False
    for raw_line in text.splitlines()[1:]:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for seg in _split_shell_segments(line):
            start = 0
            while start < len(seg) and (
                seg[start] in _SHELL_PREFIX_KEYWORDS or _ENV_ASSIGN_RE.match(seg[start])
            ):
                start += 1
            if start >= len(seg) or seg[start] in _NON_EXEC_LEADING_TOKENS:
                continue

            aw_idx = next((idx for idx in range(start, len(seg)) if _is_agentwrap_token(seg[idx])), None)
            if aw_idx is None:
                continue
            saw_wrapper = True

            # Parse strictly left-to-right for the first positional <COMMAND> token.
            i = aw_idx + 1
            while i < len(seg):
                tok = seg[i]
                if tok in _AW_VALUE_FLAGS:
                    i += 2
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                target = _expand_wrapper_path(tok, home)
                if target is not None:
                    return True, target
                break

    return saw_wrapper, None


def find_harness_binary(
    name: str,
    *,
    path_env: str | None = None,
    home: Path | None = None,
) -> str | None:
    """Locates the underlying harness binary on PATH, unwrapping `agentwrap` wrapper scripts."""
    search_path = os.environ.get("PATH", "") if path_env is None else path_env
    user_home = Path.home() if home is None else home

    for entry in search_path.split(os.pathsep):
        if not entry:
            continue
        cand = Path(entry) / name
        if not (cand.is_file() and os.access(cand, os.X_OK)):
            continue
        is_wrapper, target = _parse_agentwrap_wrapper(cand, user_home)
        if not is_wrapper:
            return str(cand)

        seen = {cand.resolve()}
        for _ in range(4):
            if target is None or not (target.is_file() and os.access(target, os.X_OK)):
                break
            resolved = target.resolve()
            if resolved in seen:
                break
            seen.add(resolved)
            nested_wrapper, next_target = _parse_agentwrap_wrapper(target, user_home)
            if not nested_wrapper:
                return str(target)
            target = next_target
    return None


def check_agy_sandbox_log(output: str, log_text: str) -> tuple[bool, str]:
    """Evaluates an `agy --sandbox --mode auto` probe from combined output and log text.

    Returns `(available, reason)` where `available` is True only when `agy` both ran the
    sandbox initialization path and reported no userns/auto-mode unavailability warning.
    """
    for line in log_text.splitlines():
        if _AGY_SANDBOX_UNAVAILABLE_MARKER in line:
            return False, line.split(_AGY_SANDBOX_UNAVAILABLE_MARKER, 1)[1].strip()
    for line in output.splitlines():
        if _AGY_AUTO_UNAVAILABLE_MARKER in line:
            return False, line.split(_AGY_AUTO_UNAVAILABLE_MARKER, 1)[1].strip()
    if _AGY_SANDBOX_ENABLED_MARKER not in log_text:
        return False, "agy log missing terminal sandbox initialization marker"
    return True, ""


def _probe_codex_sandbox(ctx: TestContext) -> None:
    codex = find_harness_binary("codex", home=ctx.home)
    if not codex:
        ctx.rep.skipped("codex sandbox probe: codex not installed")
        return

    c_ws = ctx.tmp_root / "codex_sandbox_ws"
    c_ws.mkdir(parents=True)

    # Default codex sandbox is read-only even when agentwrap mounts c_ws writable.
    probe_cmd = (
        f"if touch {c_ws}/blocked.txt 2>/dev/null; then echo WROTE; else echo INNER_RO_OK; fi"
    )
    res = run_aw(
        ["-p", "codex", "--net", "none", "-w", str(c_ws), codex, "sandbox", "--", "/bin/sh", "-c", probe_cmd],
        c_ws,
    )
    if res.returncode == 0 and "INNER_RO_OK" in res.stdout and not (c_ws / "blocked.txt").exists():
        ctx.rep.passed("codex inner sandbox works inside sandbox (-p codex, RO confinement verified)")
    else:
        detail = (res.stdout + "\n" + res.stderr).strip()
        ctx.rep.failed("codex inner sandbox failed inside sandbox (-p codex)", detail)

    if not Path("/dev/net/tun").exists():
        ctx.rep.skipped("codex transparent-tcp probe: host has no /dev/net/tun")
        return

    help_res = subprocess.run(
        [codex, "sandbox", "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if "--transparent-tcp" not in (help_res.stdout + help_res.stderr):
        ctx.rep.skipped("codex transparent-tcp probe: installed codex lacks --transparent-tcp")
        return

    c_home = ctx.tmp_root / "codex_tun_home"
    c_home.mkdir(parents=True)
    (c_home / "config.toml").write_text(
        'default_permissions = "awtest"\n'
        "[features.network_proxy]\n"
        "enabled = true\n"
        "enable_socks5 = true\n"
        "transparent_tcp = true\n"
        "[permissions.awtest.filesystem]\n"
        '":root" = "read"\n'
        '":workspace_roots" = "read"\n'
        "[permissions.awtest.network]\n"
        "enabled = true\n"
        "[permissions.awtest.network.domains]\n"
        '"example.com" = "allow"\n',
        encoding="utf-8",
    )
    tun_cmd = (
        f"set -e; "
        f'grep -q "127.0.0.53" /etc/resolv.conf; '
        f"grep -q codextun /proc/net/dev; "
        f"if touch {c_ws}/blocked_tun.txt 2>/dev/null; then echo WROTE; else echo TUN_RO_OK; fi"
    )
    tun_res = run_aw(
        [
            "-p", "codex",
            "--net", "isolated",
            "-w", str(c_ws),
            "-w", str(c_home),
            "-e", f"CODEX_HOME={c_home}",
            codex, "sandbox", "-P", "awtest", "--transparent-tcp", "--", "/bin/sh", "-c", tun_cmd,
        ],
        c_ws,
    )
    if tun_res.returncode == 0 and "TUN_RO_OK" in tun_res.stdout and not (c_ws / "blocked_tun.txt").exists():
        ctx.rep.passed(
            "codex inner sandbox --transparent-tcp works inside sandbox (-p codex, codextun + RO verified)"
        )
    else:
        detail = (tun_res.stdout + "\n" + tun_res.stderr).strip()
        ctx.rep.failed("codex inner sandbox --transparent-tcp failed inside sandbox (-p codex)", detail)


def _probe_agy_sandbox(ctx: TestContext) -> None:
    agy = find_harness_binary("agy", home=ctx.home)
    if not agy:
        ctx.rep.skipped("agy sandbox probe: agy not installed")
        return

    agy_ws = ctx.tmp_root / "agy_sandbox_ws"
    agy_home = agy_ws / "home"
    agy_home.mkdir(parents=True)

    def_log = agy_ws / "default.log"
    args = [
        "-p", "agy",
        "--net", "none",
        "-w", str(agy_ws),
        "/usr/bin/env", f"HOME={agy_home}",
        agy, "--sandbox", "--mode", "auto",
        "--log-file", str(def_log),
        "--print-timeout", "5s",
        "-p", "hi",
    ]
    try:
        res = run_aw(args, agy_ws, timeout=30)
        out_def = (res.stdout + "\n" + res.stderr).strip()
    except subprocess.TimeoutExpired:
        out_def = "timed out after 30s"
    log_def = def_log.read_text("utf-8", errors="ignore") if def_log.is_file() else ""
    ok_def, reason_def = check_agy_sandbox_log(out_def, log_def)
    if ok_def:
        ctx.rep.passed("agy inner sandbox (exebox) probe succeeds inside sandbox (-p agy)")
    else:
        ctx.rep.failed(
            f"agy inner sandbox (exebox) unavailable inside sandbox (-p agy, {reason_def})",
            out_def,
        )

    if _apparmor_restricts_userns():
        resolved = Path(agy).resolve()
        if not has_apparmor_userns_profile(resolved, home=ctx.home):
            target_desc = f"{agy} -> {resolved}" if Path(agy) != resolved else str(resolved)
            ctx.rep.warned(
                f"AppArmor restricts unprivileged userns and no /etc/apparmor.d/* profile covers {target_desc} "
                "(agy works inside agentwrap via /etc/apparmor.d/bwrap, but unwrapped 'agy' needs a userns profile)"
            )


def _extract_hw_renderers(egl_out: str, section_header: str) -> list[str]:
    if section_header not in egl_out:
        return []
    section = egl_out.split(section_header, 1)[1].split("\n\n", 1)[0]
    renderers = [
        line.split(":", 1)[1].strip()
        for line in section.splitlines()
        if "profile renderer:" in line
    ]
    return [
        r for r in renderers
        if r and not any(sw in r.lower() for sw in ("llvmpipe", "softpipe", "swrast"))
    ]


def _probe_gpu_and_headless_gui(ctx: TestContext, ws: Path) -> None:
    render_node = Path("/dev/dri/renderD128")
    if not render_node.exists():
        ctx.rep.skipped("GPU render-node probe: host has no /dev/dri/renderD128")
        return

    # 1. Opt-out (--headless-gui none): verifies raw GPU render-node & /sys isolation without Weston.
    gpu_iso_cmd = (
        "set -euo pipefail; "
        "test -c /dev/dri/renderD128; "
        "! test -e /dev/dri/card0; "
        "! compgen -G '/dev/dri/card*' >/dev/null; "
        "! touch /sys/nope 2>/dev/null; "
        "! test -e /sys/class/net; "
        "! test -e /sys/block; "
        "! test -e /sys/firmware; "
        "test -L /sys/class/drm/renderD128; "
        "test -f /sys/class/drm/renderD128/device/vendor; "
        "test -f /sys/class/drm/renderD128/device/device; "
        "test -L /sys/dev/char/226:128; "
        "compgen -G '/sys/bus/pci/devices/*' >/dev/null; "
        'test -z "${WAYLAND_DISPLAY:-}"; '
        'test -z "${DISPLAY:-}"'
    )
    res_gpu = run_aw(
        ["-p", "system:defaults", "-p", "system:gpu", "--no-env-profiles", "--net", "none",
         "--headless-gui", "none", "/bin/bash", "-c", gpu_iso_cmd],
        ws,
    )
    if res_gpu.returncode == 0:
        ctx.rep.passed(
            "-p gpu --headless-gui none exposes renderD128 (hides card*), seals /sys RO, skips compositor"
        )
    else:
        ctx.rep.failed("-p gpu render-node / /sys isolation probe failed", res_gpu.stderr)

    # 2. Custom headless_gui wrapper override (mounted RO, preserves stdin/stdout & continues command).
    custom_wrap = ctx.tmp_root / "custom-gui-init"
    custom_wrap.write_text(
        "#!/bin/sh\nset -eu\nexport AW_CUSTOM_GUI=ok\nexec \"$@\"\n",
        encoding="utf-8",
    )
    custom_wrap.chmod(0o755)
    res_custom = subprocess.run(
        [
            "agentwrap", "-p", "system:defaults", "-p", "system:gpu", "--no-env-profiles",
            "--net", "none", "-r", str(custom_wrap), "--headless-gui", str(custom_wrap),
            "/bin/bash", "-c", 'printf "%s:" "$AW_CUSTOM_GUI"; cat',
        ],
        cwd=ws,
        input='{"jsonrpc":"2.0","id":1}\n',
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if res_custom.returncode == 0 and res_custom.stdout == 'ok:{"jsonrpc":"2.0","id":1}\n':
        ctx.rep.passed(
            "--headless-gui <custom-script> runs setup hook, execs target, preserves stdin/stdout"
        )
    else:
        detail = (res_custom.stdout + "\n" + res_custom.stderr).strip()
        ctx.rep.failed("--headless-gui custom wrapper probe failed", detail)

    eglinfo_bin = shutil.which("eglinfo")
    if eglinfo_bin and os.access(render_node, os.R_OK | os.W_OK):
        res_egl = run_aw(
            ["-p", "system:defaults", "-p", "system:gpu", "--no-env-profiles", "--net", "none",
             "--headless-gui", "none", eglinfo_bin, "-B"],
            ws,
        )
        hw_renderers = _extract_hw_renderers(res_egl.stdout, "Surfaceless platform:")
        if hw_renderers:
            ctx.rep.passed(
                f"-p gpu eglinfo -B initializes hardware EGL renderer inside sandbox ({hw_renderers[0]})"
            )
        else:
            detail = (res_egl.stdout + "\n" + res_egl.stderr).strip()
            ctx.rep.failed("-p gpu eglinfo -B did not detect hardware EGL renderer", detail)
    elif not eglinfo_bin:
        ctx.rep.skipped("-p gpu eglinfo probe: eglinfo not installed")
    else:
        ctx.rep.skipped("-p gpu eglinfo probe: current user lacks rw access to /dev/dri/renderD128")

    # 3. Built-in auto headless GUI (enabled automatically by -p gui / -p gpu without external wrapper).
    if not shutil.which("weston"):
        ctx.rep.skipped("-p gui built-in headless-gui probe: weston not installed")
        return
    if not os.access(render_node, os.R_OK | os.W_OK):
        ctx.rep.skipped("-p gui built-in headless-gui probe: current user lacks rw access to /dev/dri/renderD128")
        return

    acp_payload = '{"jsonrpc":"2.0","method":"ping","id":42}\n'
    gui_stdio_cmd = (
        "set -euo pipefail; "
        'test -n "${WAYLAND_DISPLAY:-}"; '
        'test -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY"; '
        'test -n "${DISPLAY:-}"; '
        'test -S "/tmp/.X11-unix/X${DISPLAY#:}"; '
        'if command -v dbus-daemon >/dev/null 2>&1; then '
        '  test -n "${DBUS_SESSION_BUS_ADDRESS:-}"; '
        '  dbus_sock="${DBUS_SESSION_BUS_ADDRESS#unix:path=}"; '
        '  test -S "$dbus_sock"; '
        '  if command -v dbus-send >/dev/null 2>&1; then '
        '    dbus-send --session --dest=org.a11y.Bus --print-reply '
        '      /org/a11y/bus org.a11y.Bus.GetAddress >/dev/null 2>&1 || true; '
        '  fi; '
        'fi; '
        "cat"
    )
    res_gui = subprocess.run(
        [
            "agentwrap", "-p", "system:defaults", "-p", "system:gui", "--no-env-profiles",
            "--net", "none", "/bin/bash", "-c", gui_stdio_cmd,
        ],
        cwd=ws,
        input=acp_payload,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if res_gui.returncode == 0 and res_gui.stdout == acp_payload and res_gui.stderr == "":
        ctx.rep.passed(
            "-p gui auto-starts headless Weston + isolated dbus-daemon with zero stdout/stderr pollution"
        )
    else:
        detail = f"stdout={res_gui.stdout!r}\nstderr={res_gui.stderr!r}"
        ctx.rep.failed("-p gui built-in headless-gui probe failed", detail)

    if eglinfo_bin:
        res_gui_egl = run_aw(
            ["-p", "system:defaults", "-p", "system:gui", "--no-env-profiles", "--net", "none",
             eglinfo_bin, "-B"],
            ws,
            timeout=30,
        )
        wl_hw = _extract_hw_renderers(res_gui_egl.stdout, "Wayland platform:")
        x11_hw = _extract_hw_renderers(res_gui_egl.stdout, "X11 platform:")
        if wl_hw and x11_hw:
            ctx.rep.passed(
                f"-p gui auto built-in compositor accelerates Wayland & X11 EGL ({wl_hw[0]})"
            )
        else:
            detail = (res_gui_egl.stdout + "\n" + res_gui_egl.stderr).strip()
            ctx.rep.failed("-p gui Wayland/X11 hardware EGL probe failed", detail)


def _probe_virtual_audio(ctx: TestContext, ws: Path) -> None:
    has_pw = bool(shutil.which("pipewire") and shutil.which("wireplumber"))
    has_pa = bool(shutil.which("pulseaudio"))
    if not (has_pw or has_pa):
        ctx.rep.skipped("virtual audio probe: neither pipewire+wireplumber nor pulseaudio installed")
        return

    acp_payload = '{"jsonrpc":"2.0","method":"audio_ping","id":7}\n'

    # 1. Audio-only (no GPU, no Weston): verifies zero /dev/snd, /etc/asound.conf, PULSE_SERVER, and clean stdio.
    audio_only_cmd = (
        "set -euo pipefail; "
        "! test -e /dev/snd; "
        "! test -e /dev/dri; "
        'test -z "${WAYLAND_DISPLAY:-}"; '
        'test -z "${DISPLAY:-}"; '
        "test -f /etc/asound.conf; "
        "! touch /etc/asound.conf 2>/dev/null; "
        'test -n "${PULSE_SERVER:-}"; '
        'pulse_sock="${PULSE_SERVER#unix:}"; '
        'test -S "$pulse_sock"; '
        'test -f "${PULSE_COOKIE:-}"; '
        "cat"
    )
    res_aud = subprocess.run(
        [
            "agentwrap", "-p", "system:defaults", "-p", "system:audio", "--no-env-profiles",
            "--net", "none", "/bin/bash", "-c", audio_only_cmd,
        ],
        cwd=ws,
        input=acp_payload,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if res_aud.returncode == 0 and res_aud.stdout == acp_payload and res_aud.stderr == "":
        ctx.rep.passed(
            "-p audio runs isolated virtual audio (no /dev/snd, no GPU/GUI, zero stdout/stderr pollution)"
        )
    else:
        detail = f"rc={res_aud.returncode}\nstdout={res_aud.stdout!r}\nstderr={res_aud.stderr!r}"
        ctx.rep.failed("-p audio standalone isolation probe failed", detail)

    # 2. End-to-end ALSA -> Pulse -> PipeWire playback + monitor capture probe (when aplay & pw-record exist).
    if shutil.which("aplay") and shutil.which("pw-record") and has_pw:
        pcm_probe = (
            "set -euo pipefail; "
            "python3 -c '"
            "import math, struct, wave; "
            "w = wave.open(\"/tmp/tone.wav\", \"wb\"); "
            "w.setnchannels(2); w.setsampwidth(2); w.setframerate(48000); "
            "w.writeframes(b\"\".join(struct.pack(\"<hh\", "
            "int(16000*math.sin(2*math.pi*440*i/48000)), "
            "int(16000*math.sin(2*math.pi*440*i/48000))) for i in range(14400))); "
            "w.close()'; "
            "timeout -k 1 1.5 pw-record --target=agentwrap-virtual-sink "
            "-P '{ stream.capture.sink=true }' /tmp/rec.wav </dev/null >/dev/null 2>&1 & "
            "rec_pid=$!; "
            "sleep 0.25; "
            "aplay -q /tmp/tone.wav; "
            "wait $rec_pid || true; "
            "python3 -c '"
            "import struct, wave; "
            "w = wave.open(\"/tmp/rec.wav\", \"rb\"); "
            "data = w.readframes(w.getnframes()); "
            "samples = struct.unpack(f\"<{len(data)//2}h\", data) if data else (); "
            "peak = max((abs(s) for s in samples), default=0); "
            "assert peak >= 4000, f\"expected audible captured tone, got peak={peak} frames={w.getnframes()}\"; "
            "print(f\"peak={peak}\")'"
        )
        res_pcm = run_aw(
            [
                "-p", "system:defaults", "-p", "system:audio", "--no-env-profiles",
                "--net", "none", "/bin/bash", "-c", pcm_probe,
            ],
            ws,
            timeout=30,
        )
        if res_pcm.returncode == 0 and "peak=" in res_pcm.stdout:
            ctx.rep.passed(
                f"-p audio ALSA->Pulse->PipeWire playback and monitor capture verified ({res_pcm.stdout.strip()})"
            )
        else:
            detail = (res_pcm.stdout + "\n" + res_pcm.stderr).strip()
            ctx.rep.failed("-p audio ALSA playback + monitor capture probe failed", detail)
    else:
        ctx.rep.skipped("-p audio PCM roundtrip probe: requires pipewire, wireplumber, aplay, and pw-record")

    # 3. Combined GUI + Audio (-p godot) + opt-out (--audio none) when GPU render node & weston exist.
    render_node = Path("/dev/dri/renderD128")
    if render_node.exists() and os.access(render_node, os.R_OK | os.W_OK) and shutil.which("weston"):
        both_cmd = (
            "set -euo pipefail; "
            "! test -e /dev/snd; "
            "test -c /dev/dri/renderD128; "
            'test -n "${WAYLAND_DISPLAY:-}"; '
            'test -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY"; '
            'test -n "${DISPLAY:-}"; '
            'test -n "${PULSE_SERVER:-}"; '
            'test -S "${PULSE_SERVER#unix:}"; '
            "test -f /etc/asound.conf; "
            "cat"
        )
        res_both = subprocess.run(
            [
                "agentwrap", "-p", "system:defaults", "-p", "system:godot", "--no-env-profiles",
                "--net", "none", "/bin/bash", "-c", both_cmd,
            ],
            cwd=ws,
            input=acp_payload,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if res_both.returncode == 0 and res_both.stdout == acp_payload and res_both.stderr == "":
            ctx.rep.passed(
                "-p godot runs unified GUI + virtual audio supervisor with zero stdout/stderr pollution"
            )
        else:
            detail = f"rc={res_both.returncode}\nstdout={res_both.stdout!r}\nstderr={res_both.stderr!r}"
            ctx.rep.failed("-p godot unified GUI + virtual audio probe failed", detail)

        optout_cmd = (
            "set -euo pipefail; "
            "test -c /dev/dri/renderD128; "
            'test -n "${WAYLAND_DISPLAY:-}"; '
            'test -z "${PULSE_SERVER:-}"; '
            "! test -e /etc/asound.conf; "
            "! test -e /dev/snd"
        )
        res_optout = run_aw(
            [
                "-p", "system:defaults", "-p", "system:godot", "--no-env-profiles",
                "--net", "none", "--audio", "none", "/bin/bash", "-c", optout_cmd,
            ],
            ws,
            timeout=30,
        )
        if res_optout.returncode == 0:
            ctx.rep.passed("-p godot --audio none disables virtual audio while keeping headless GUI")
        else:
            detail = (res_optout.stdout + "\n" + res_optout.stderr).strip()
            ctx.rep.failed("-p godot --audio none opt-out probe failed", detail)
    else:
        ctx.rep.skipped("-p godot combined GUI+audio probe: requires accessible /dev/dri/renderD128 and weston")


def run(ctx: TestContext) -> None:
    """Executes runtime compatibility and unauthenticated harness probes."""
    ctx.rep.section("runtime", "Runtime & Unauthenticated Harness Probes")
    ws = ctx.tmp_root / "rt_ws"
    ws.mkdir()
    git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    subprocess.run(["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(ws), "init", "-q"], check=True, env=git_env)

    res = run_aw(["--net", "isolated", "python3", "-c", _RUNTIME_PROBE], ws)
    if res.returncode == 0:
        ctx.rep.passed("Python threads/SSL/subprocess, git status, and PTY work inside sandbox")
    else:
        ctx.rep.failed("Python / git / PTY runtime probe failed", res.stderr)

    # Nested bwrap userns compatibility.
    res = run_aw(["--net", "none", "bwrap", "--ro-bind", "/", "/", "--unshare-user", "--", "/bin/true"], ws)
    if res.returncode == 0:
        ctx.rep.passed("nested bwrap works inside sandbox")
    else:
        ctx.rep.skipped("nested bwrap failed inside sandbox (host kernel/AppArmor may disallow nested userns)")

    # Unauthenticated harness --version probes using each harness's profile (user -> system fallback).
    for name in ("codex", "pi", "agy", "claude"):
        hpath = find_harness_binary(name, home=ctx.home)
        if not hpath:
            ctx.rep.skipped(f"harness probe: {name} not installed")
            continue
        res = run_aw(["-p", name, "--net", "none", hpath, "--version"], ws)
        if res.returncode == 0:
            ctx.rep.passed(f"harness probe: {name} --version works inside sandbox (-p {name})")
        else:
            ctx.rep.failed(f"harness probe: {name} --version failed with -p {name}", res.stderr)

    _probe_codex_sandbox(ctx)
    _probe_agy_sandbox(ctx)
    _probe_gpu_and_headless_gui(ctx, ws)
    _probe_virtual_audio(ctx, ws)
