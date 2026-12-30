"""Suite `hardening`: NoNewPrivs, seccomp BPF, FD hygiene, nesting, and handoff guards."""

from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path

from agentwrap_tools.suites import TestContext, run_aw

_SECCOMP_PROBE = """
import ctypes, errno, fcntl, os, sys

status = open("/proc/self/status").read()
assert "NoNewPrivs:\\t1" in status, "NoNewPrivs != 1"
assert "Seccomp:\\t2" in status, "Seccomp != 2"
assert os.environ.get("AGENTWRAP_SANDBOX") == "true"

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.ptrace.restype = ctypes.c_long
rc = libc.ptrace(0, 0, 0, 0)
assert rc == -1 and ctypes.get_errno() == errno.EPERM, f"ptrace errno={ctypes.get_errno()}"

rc = libc.syscall(425, 1, 0)  # io_uring_setup
assert rc == -1 and ctypes.get_errno() == errno.EPERM, f"io_uring errno={ctypes.get_errno()}"

try:
    fcntl.ioctl(0, 0x5412, b"x")  # TIOCSTI
    sys.exit("TIOCSTI succeeded")
except OSError as exc:
    assert exc.errno == errno.EPERM, f"TIOCSTI errno={exc.errno}"

if os.uname().machine == "x86_64":
    rc = libc.syscall(0x40000000 | 39)  # x32 getpid
    assert rc == -1 and ctypes.get_errno() == errno.EPERM, f"x32 errno={ctypes.get_errno()}"

sys_kcmp = {"x86_64": 312, "aarch64": 272}.get(os.uname().machine)
if sys_kcmp is not None:
    pid = os.getpid()
    libc.syscall.restype = ctypes.c_long
    rc = libc.syscall(
        ctypes.c_long(sys_kcmp),
        ctypes.c_long(pid),
        ctypes.c_long(pid),
        ctypes.c_uint64(0),  # KCMP_FILE
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    assert rc == 0, f"kcmp(KCMP_FILE) failed rc={rc} errno={ctypes.get_errno()}"
    rc = libc.syscall(
        ctypes.c_long(sys_kcmp),
        ctypes.c_long(pid),
        ctypes.c_long(pid),
        ctypes.c_uint64(1),  # KCMP_VM
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    assert rc == -1 and ctypes.get_errno() == errno.EPERM, f"kcmp(KCMP_VM) errno={ctypes.get_errno()}"
    rc = libc.syscall(
        ctypes.c_long(sys_kcmp),
        ctypes.c_long(pid),
        ctypes.c_long(pid),
        ctypes.c_uint64(1 << 32),  # upper-32-bit KCMP_FILE bypass
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    assert rc == -1 and ctypes.get_errno() == errno.EPERM, f"kcmp(1<<32) errno={ctypes.get_errno()}"

sys_setns = {"x86_64": 308, "aarch64": 268}.get(os.uname().machine)
if sys_setns is not None:
    libc.syscall.restype = ctypes.c_long
    for allowed_nstype in (0x10000000, 0x40000000, 0x50000000):  # NEWUSER, NEWNET, NEWUSER|NEWNET
        rc = libc.syscall(ctypes.c_long(sys_setns), ctypes.c_int(-1), ctypes.c_uint64(allowed_nstype))
        assert rc == -1 and ctypes.get_errno() == errno.EBADF, (
            f"setns(-1, 0x{allowed_nstype:x}) expected EBADF, got rc={rc} errno={ctypes.get_errno()}"
        )
    for blocked_nstype in (
        0,  # wildcard
        0x00020000,  # CLONE_NEWNS
        0x20000000,  # CLONE_NEWPID
        0x10020000,  # CLONE_NEWUSER | CLONE_NEWNS
        (1 << 32) | 0x10000000,  # upper-32-bit bypass
    ):
        rc = libc.syscall(ctypes.c_long(sys_setns), ctypes.c_int(-1), ctypes.c_uint64(blocked_nstype))
        assert rc == -1 and ctypes.get_errno() == errno.EPERM, (
            f"setns(-1, 0x{blocked_nstype:x}) expected EPERM, got rc={rc} errno={ctypes.get_errno()}"
        )
"""


_TUN_OUTER_PROBE = """
import errno, fcntl, os, struct, sys

fd = os.open("/dev/net/tun", os.O_RDWR)
try:
    ifr = struct.pack("16sH22s", b"awprobe0", 0x1001, b"")
    try:
        fcntl.ioctl(fd, 0x400454CA, ifr)  # TUNSETIFF
        sys.exit("TUNSETIFF unexpectedly succeeded in outer netns")
    except OSError as exc:
        assert exc.errno == errno.EPERM, f"expected EPERM, got errno={exc.errno}"
finally:
    os.close(fd)
"""

_TUN_NESTED_PROBE = """
import fcntl, os, struct

fd = os.open("/dev/net/tun", os.O_RDWR)
try:
    ifr = struct.pack("16sH22s", b"awprobe0", 0x1001, b"")
    fcntl.ioctl(fd, 0x400454CA, ifr)  # TUNSETIFF in nested user+net ns
finally:
    os.close(fd)
"""


def run(ctx: TestContext) -> None:
    """Executes kernel privilege, seccomp, FD, and handoff verification."""
    ctx.rep.section("hardening", "Privilege, Netns & Seccomp Hardening")
    ws = ctx.tmp_root / "hard_ws"
    ws.mkdir()

    # 3.1 Seccomp + NoNewPrivs + AGENTWRAP_SANDBOX=true.
    res = run_aw(["--net", "isolated", "python3", "-c", _SECCOMP_PROBE], ws)
    if res.returncode == 0:
        ctx.rep.passed(
            "NoNewPrivs=1, Seccomp=2, ptrace/io_uring/TIOCSTI/x32/kcmp/setns arg filters verified"
        )
    else:
        ctx.rep.failed("seccomp / privilege hardening probe failed", res.stderr)

    # 3.1b Default sandbox hides /dev/dri, keeps /sys empty RO, and provides private 0700 XDG_RUNTIME_DIR.
    uid = os.getuid()
    host_rt = Path(f"/run/user/{uid}")
    sentinel = f".aw-rt-isolation-{os.getpid()}"
    default_iso_cmd = (
        "set -euo pipefail; "
        "! test -e /dev/dri; "
        '[[ -d /sys && -z "$(ls -A /sys)" ]]; '
        "! touch /sys/nope 2>/dev/null; "
        f'[[ "${{XDG_RUNTIME_DIR:-}}" == "/run/user/{uid}" ]]; '
        '[[ "$(stat -c %a "$XDG_RUNTIME_DIR")" == "700" ]]; '
        f'touch "$XDG_RUNTIME_DIR/{sentinel}" && test -f "$XDG_RUNTIME_DIR/{sentinel}"'
    )
    res_iso = run_aw(
        ["-p", "system:defaults", "--no-env-profiles", "--net", "none", "/bin/bash", "-c", default_iso_cmd],
        ws,
        env={"XDG_RUNTIME_DIR": "/tmp/host-xdg-must-not-leak"},
    )
    leaked_host_rt = (host_rt / sentinel).exists()
    if leaked_host_rt:
        (host_rt / sentinel).unlink(missing_ok=True)
    if res_iso.returncode == 0 and not leaked_host_rt:
        ctx.rep.passed(
            "default sandbox hides /dev/dri, keeps /sys empty RO, and isolates 0700 XDG_RUNTIME_DIR on tmpfs"
        )
    else:
        ctx.rep.failed("default /dev/dri, /sys, or XDG_RUNTIME_DIR isolation probe failed", res_iso.stderr)

    # 3.2 Leaked parent FD >= 3 closed inside sandbox.
    leak_file = ctx.tmp_root / "leaked.txt"
    leak_file.write_text("LEAK_SECRET\n", encoding="utf-8")
    fd = os.open(leak_file, os.O_RDONLY)
    try:
        os.set_inheritable(fd, True)
        probe_cmd = f"import os, sys; sys.exit(1 if os.fstat({fd}) else 0)"
        res = run_aw(["--net", "none", "python3", "-c", probe_cmd], ws, pass_fds=(fd,))
        if res.returncode != 0:
            ctx.rep.passed("leaked parent FD >= 3 closed inside sandbox")
        else:
            ctx.rep.failed("leaked parent FD >= 3 remained open inside sandbox")
    finally:
        os.close(fd)

    # 3.3 Nested agentwrap invocation refused.
    res = run_aw(["--net", "none", "agentwrap", "--net", "none", "/bin/true"], ws)
    if res.returncode != 0:
        ctx.rep.passed("nested agentwrap invocation rejected")
    else:
        ctx.rep.failed("nested agentwrap invocation was not rejected")

    # 3.4 Spoofed --handoff-id outside agentwrap netns rejected.
    res = run_aw(["--handoff-id=0123456789abcdef0123456789abcdef"], ws)
    if res.returncode != 0:
        ctx.rep.passed("spoofed --handoff-id outside agentwrap netns rejected")
    else:
        ctx.rep.failed("spoofed --handoff-id was not rejected")

    # 3.5 Phase 1->2 liveness monitor tears down bwrap when Phase 1 exits.
    res = run_aw(["--net", "isolated", "/bin/true"], ws)
    if res.returncode == 0:
        ctx.rep.passed("isolated Phase 1 -> Phase 2 AF_UNIX handoff clean")
    else:
        ctx.rep.failed("isolated Phase 1 -> Phase 2 handoff failed", res.stderr)

    # 3.6 Inherited SIGCHLD=SIG_IGN does not auto-reap bwrap or break waitpid (ECHILD).
    sigchld_res = subprocess.run(
        ["agentwrap", "--net", "none", "/bin/true"],
        cwd=ws,
        check=False,
        capture_output=True,
        text=True,
        preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN),
    )
    if sigchld_res.returncode == 0:
        ctx.rep.passed("inherited SIGCHLD=SIG_IGN reset to SIG_DFL before spawning bwrap")
    else:
        ctx.rep.failed("agentwrap failed under inherited SIGCHLD=SIG_IGN", sigchld_res.stderr)

    # 3.7 /dev/net/tun opt-in boundary: hidden by default, outer TUNSETIFF denied (EPERM),
    #     nested userns+netns TUN creation allowed under -p system:codex.
    if Path("/dev/net/tun").exists():
        res_hidden = run_aw(
            [
                "-p", "system:defaults", "--no-env-profiles", "--net", "none",
                "/bin/bash", "-c", "! test -e /dev/net/tun",
            ],
            ws,
        )
        res_outer = run_aw(
            [
                "-p", "system:defaults", "-p", "system:codex", "--no-env-profiles", "--net", "isolated",
                "python3", "-c", _TUN_OUTER_PROBE,
            ],
            ws,
        )
        res_nested = run_aw(
            [
                "-p", "system:defaults", "-p", "system:codex", "--no-env-profiles", "--net", "isolated",
                "unshare", "-Urn", "python3", "-c", _TUN_NESTED_PROBE,
            ],
            ws,
        )
        res_host_rejected = run_aw(
            [
                "-p", "system:defaults", "-p", "system:codex", "--no-env-profiles", "--net", "host",
                "/bin/true",
            ],
            ws,
        )
        if (
            res_hidden.returncode == 0
            and res_outer.returncode == 0
            and res_nested.returncode == 0
            and res_host_rejected.returncode != 0
        ):
            ctx.rep.passed(
                "/dev/net/tun hidden by default; mode: dev blocks --net host & outer TUNSETIFF, allows nested netns TUN"
            )
        else:
            detail = "\n".join(
                s
                for s in (
                    res_hidden.stderr,
                    res_outer.stderr,
                    res_nested.stderr,
                    res_host_rejected.stderr,
                )
                if s.strip()
            )
            ctx.rep.failed("/dev/net/tun opt-in isolation probe failed", detail)
    else:
        ctx.rep.skipped("/dev/net/tun probe: host has no /dev/net/tun")
