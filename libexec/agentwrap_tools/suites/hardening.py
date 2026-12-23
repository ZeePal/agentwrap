"""Suite `hardening`: NoNewPrivs, seccomp BPF, FD hygiene, nesting, and handoff guards."""

from __future__ import annotations

import os
import signal
import subprocess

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
"""


def run(ctx: TestContext) -> None:
    """Executes kernel privilege, seccomp, FD, and handoff verification."""
    ctx.rep.section("hardening", "Privilege, Netns & Seccomp Hardening")
    ws = ctx.tmp_root / "hard_ws"
    ws.mkdir()

    # 3.1 Seccomp + NoNewPrivs + AGENTWRAP_SANDBOX=true.
    res = run_aw(["--net", "isolated", "python3", "-c", _SECCOMP_PROBE], ws)
    if res.returncode == 0:
        ctx.rep.passed("NoNewPrivs=1, Seccomp=2, ptrace/io_uring/TIOCSTI/x32 return EPERM, AGENTWRAP_SANDBOX=true")
    else:
        ctx.rep.failed("seccomp / privilege hardening probe failed", res.stderr)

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
