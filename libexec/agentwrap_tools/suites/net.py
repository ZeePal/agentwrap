"""Suite `net`: network isolation (isolated & none), blocked ranges, and host-port probe."""

from __future__ import annotations

import ipaddress
import socket
import subprocess
import threading
import time
from pathlib import Path

from agentwrap_tools.suites import TestContext, run_aw

_BLOCKED_PROBE_SCRIPT = """
import concurrent.futures, socket, sys

targets = [
    ("10.255.255.1", 80, socket.AF_INET),
    ("172.16.0.1", 80, socket.AF_INET),
    ("192.168.1.1", 80, socket.AF_INET),
    ("100.64.0.1", 80, socket.AF_INET),
    ("192.0.0.1", 80, socket.AF_INET),
    ("127.0.0.1", 80, socket.AF_INET),
    ("169.254.169.254", 80, socket.AF_INET),
    ("2606:4700:4700::1111", 443, socket.AF_INET6),
]

def probe(item):
    addr, port, fam = item
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(1.2)
    try:
        s.connect((addr, port))
        return f"UNEXPECTED CONNECT: {addr}:{port}"
    except OSError:
        return None
    finally:
        s.close()

with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as ex:
    errors = [e for e in ex.map(probe, targets) if e]
if errors:
    print("\\n".join(errors), file=sys.stderr)
    sys.exit(1)
"""


def _detect_host_private_ipv4() -> str | None:
    """Returns the host's primary RFC1918 IPv4 address (if any) without sending traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        ip = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if addr.is_private and not addr.is_loopback and not addr.is_link_local:
        return ip
    return None


def _probe_ephemeral_host_port(ctx: TestContext, ws: Path, bind_ip: str, label: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind((bind_ip, 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        srv.settimeout(6.0)
    except OSError as exc:
        srv.close()
        ctx.rep.failed(f"failed binding ephemeral host probe on {bind_ip}", str(exc))
        return

    def _accept() -> None:
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=_accept, daemon=True)
    thread.start()
    try:
        code = (
            f"import socket, sys; s = socket.socket(); s.settimeout(1.2); "
            f"sys.exit(1 if s.connect_ex(({bind_ip!r}, {port})) == 0 else 0)"
        )
        t0 = time.monotonic()
        res = run_aw(["--net", "isolated", "python3", "-c", code], ws)
        elapsed = time.monotonic() - t0
        if res.returncode == 0:
            ctx.rep.passed(f"{label} {bind_ip}:{port} dropped by agentwrap_input", elapsed)
        else:
            ctx.rep.failed(f"sandbox connected to unapproved host port {bind_ip}:{port}", res.stderr)
    finally:
        srv.close()
        thread.join(timeout=1.0)


def _curl_http_code(cmd_prefix: list[str], url: str, cwd: Path) -> tuple[str, str]:
    """Probes HTTP(S) connectivity ignoring cert errors and HTTP status codes; '000' means unreachable."""
    cmd = [
        *cmd_prefix,
        "curl",
        "--insecure",
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--connect-timeout",
        "2",
        "--max-time",
        "2",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
        url,
    ]
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    return res.stdout.strip(), res.stderr.strip()


def _probe_private_url(ctx: TestContext, ws: Path) -> None:
    if not ctx.private_url:
        ctx.rep.skipped("private LAN URL check (pass --private-url http://<lan-ip> to test live LAN forward block)")
        return
    host_code, host_err = _curl_http_code([], ctx.private_url, ws)
    if not host_code or host_code == "000":
        ctx.rep.failed(f"private URL unreachable from host (invalid target): {ctx.private_url}", host_err)
        return
    sb_code, _ = _curl_http_code(["agentwrap", "--net", "isolated"], ctx.private_url, ws)
    if not sb_code or sb_code == "000":
        ctx.rep.passed(f"private LAN URL blocked (host HTTP {host_code}): {ctx.private_url}")
    else:
        ctx.rep.failed(f"sandbox reached private LAN URL (HTTP {sb_code}): {ctx.private_url}")


def run(ctx: TestContext) -> None:
    """Executes offline and isolated network boundary checks."""
    ctx.rep.section("net", "Network Isolation (isolated & none)")
    ws = ctx.tmp_root / "net_ws"
    ws.mkdir()

    # 2.1 offline profile (network.mode: none) blocks egress and binds empty /etc/resolv.conf.
    none_script = (
        "set -euo pipefail; [[ ! -s /etc/resolv.conf ]]; "
        "! curl -fsS --max-time 2 https://example.com >/dev/null 2>&1"
    )
    res = run_aw(["-p", "offline", "/bin/bash", "-c", none_script], ws)
    if res.returncode == 0:
        ctx.rep.passed("offline profile (network.mode=none) blocks egress and mounts empty /etc/resolv.conf")
    else:
        ctx.rep.failed("offline profile (network.mode=none) failed isolation check", res.stderr)

    # 2.2 network.mode: isolated allows public DNS + HTTPS.
    t0 = time.monotonic()
    res = run_aw(["--net", "isolated", "curl", "-fsSI", "--max-time", "10", "https://example.com"], ws)
    if res.returncode == 0:
        ctx.rep.passed("network.mode=isolated allows public DNS + HTTPS", time.monotonic() - t0)
    else:
        ctx.rep.failed("network.mode=isolated could not reach https://example.com", res.stderr)

    # 2.3 Blocked ranges probed in parallel inside sandbox.
    t0 = time.monotonic()
    res = run_aw(["--net", "isolated", "python3", "-c", _BLOCKED_PROBE_SCRIPT], ws)
    if res.returncode == 0:
        ctx.rep.passed(
            "isolated mode blocks RFC1918, CGNAT, 192.0.0.0/24, link-local, loopback, IPv6",
            time.monotonic() - t0,
        )
    else:
        ctx.rep.failed("isolated mode failed blocked-range checks", res.stderr)

    # 2.4 Ephemeral host listener probes (veth gateway + host's private LAN IP).
    _probe_ephemeral_host_port(ctx, ws, "169.254.100.1", "ephemeral host veth listener")
    host_lan_ip = _detect_host_private_ipv4()
    if host_lan_ip:
        _probe_ephemeral_host_port(ctx, ws, host_lan_ip, "ephemeral host private-IP listener")
    else:
        ctx.rep.skipped("ephemeral host private-IP listener (no RFC1918 primary IPv4 detected)")

    # 2.5 Optional --private-url check (explicit SKIP when omitted).
    _probe_private_url(ctx, ws)
