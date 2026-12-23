"""Opt-in interactive/CLI host activation helper (agentwrap-setup)."""

from __future__ import annotations

import argparse
import grp
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Literal

from agentwrap_tools.conf import AgentwrapConf, ConfError, load_agentwrap_conf
from agentwrap_tools.ui import Ansi

_IFNAME_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,15}$")
_PORT_RE = re.compile(r"^([0-9]+)(?:-([0-9]+))?$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]*\$?$")


class SetupError(RuntimeError):
    """Raised on validation or host activation failure."""


def _run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def _validate_ifname(name: str) -> str:
    if not _IFNAME_RE.match(name):
        raise SetupError(f"invalid uplink interface name '{name}'")
    return name


def _validate_port_spec(spec: str) -> str:
    match = _PORT_RE.match(spec)
    if not match:
        raise SetupError(f"invalid port spec '{spec}' (expected N or N-M)")
    start = int(match.group(1))
    end = int(match.group(2)) if match.group(2) else start
    if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
        raise SetupError(f"port spec out of bounds: '{spec}'")
    return spec


def _validate_username(name: str) -> str:
    if not _USER_RE.match(name):
        raise SetupError(f"invalid username '{name}'")
    return name


def _detect_default_uplink() -> str:
    res = _run(["ip", "-4", "route", "show", "default"], check=False)
    parts = res.stdout.split()
    for idx, tok in enumerate(parts):
        if tok == "dev" and idx + 1 < len(parts):
            return parts[idx + 1]
    return ""


def _install_file_atomic(content: bytes, dst: Path, mode: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    os.chown(dst.parent, 0, 0)
    fd, tmp_name = tempfile.mkstemp(prefix=".aw-tmp-", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
        os.chown(tmp_path, 0, 0)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dst)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _has_external_firewall_manager() -> bool:
    if shutil.which("ufw"):
        res = _run(["ufw", "status"], check=False)
        if re.search(r"^Status:\s+active\b", res.stdout, re.MULTILINE):
            return True
    res = _run(["systemctl", "is-active", "--quiet", "firewalld"], check=False)
    return res.returncode == 0


def _is_unmodified_nftables_conf(conf_path: Path) -> bool:
    if not conf_path.exists():
        return True
    text = conf_path.read_text(encoding="utf-8", errors="replace")
    stripped = "\n".join(ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    norm = re.sub(r"\s+", " ", stripped).strip()
    if 'include "/etc/nftables.d/*.nft"' in norm and "policy drop;" in norm:
        return True
    stock_filter = (
        "flush ruleset table inet filter { "
        "chain input { type filter hook input priority filter; } "
        "chain forward { type filter hook forward priority filter; } "
        "chain output { type filter hook output priority filter; } }"
    )
    return norm in {stock_filter, stock_filter.replace("priority filter", "priority 0")}


def _render_nft(conf: AgentwrapConf, uplinks: list[str], host_ports: list[str], any_ports: list[str]) -> str:
    tmpl = Path(conf.templates_dir) / "nftables" / "agentwrap.nft.tmpl"
    if not tmpl.is_file():
        raise SetupError(f"missing template {tmpl}")

    uplink_str = ", ".join(f'"{u}"' for u in uplinks)
    ports_list = ["53"] + [p for p in host_ports if p != "53"]
    host_ports_str = ", ".join(ports_list) + ","
    any_line = f"        elements = {{ {', '.join(any_ports)} }}" if any_ports else ""

    raw = tmpl.read_text(encoding="utf-8")
    raw = raw.replace("@ALLOWED_UPLINKS@", uplink_str)
    raw = raw.replace("@ALLOWED_HOST_TCP_PORTS@", host_ports_str)
    raw = raw.replace("@ALLOWED_ANY_HOST_IP_TCP_PORTS_LINE@", any_line)
    return raw


def _validate_nft_syntax(content: str) -> None:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
        tf.write(content)
        tmp_path = Path(tf.name)
    try:
        res = _run(["nft", "-c", "-f", str(tmp_path)], check=False)
        if res.returncode != 0:
            raise SetupError(f"staged nftables config failed validation:\n{res.stderr.strip()}")
    finally:
        tmp_path.unlink(missing_ok=True)


def _ensure_tmp_root(dry_run: bool, ansi: Ansi, tmp_root: Path = Path("/tmp/agentwrap")) -> None:
    if tmp_root.is_symlink():
        raise SetupError(f"{tmp_root} is a symlink; refusing to modify")
    if dry_run:
        print(f"{ansi.yellow('[dry-run]')} would ensure {tmp_root} is root:root 1777")
        return
    try:
        os.mkdir(tmp_root, 0o1777)
    except FileExistsError:
        pass
    try:
        fd = os.open(tmp_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise SetupError(f"{tmp_root} must be a real directory (not a symlink or file): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SetupError(f"{tmp_root} exists and is not a directory")
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o1777)
    finally:
        os.close(fd)
    print(f"{ansi.green('[ok]')} ensured {tmp_root} is root:root 1777")


def _setup_group_and_users(users: list[str], dry_run: bool, ansi: Ansi) -> None:
    try:
        grp.getgrnam("agentwrap")
    except KeyError:
        if dry_run:
            print(f"{ansi.yellow('[dry-run]')} would create system group 'agentwrap'")
        else:
            _run(["groupadd", "--system", "agentwrap"])
            print(f"{ansi.green('[ok]')} created group 'agentwrap'")

    for user in users:
        try:
            pwd.getpwnam(user)
        except KeyError as exc:
            raise SetupError(f"user '{user}' does not exist") from exc
        if dry_run:
            print(f"{ansi.yellow('[dry-run]')} would add user '{user}' to group 'agentwrap'")
        else:
            _run(["usermod", "-aG", "agentwrap", user])
            print(f"{ansi.green('[ok]')} added '{user}' to group 'agentwrap'")


def _install_apparmor_bwrap(conf: AgentwrapConf, dry_run: bool, ansi: Ansi) -> None:
    res = _run(["sysctl", "-n", "kernel.apparmor_restrict_unprivileged_userns"], check=False)
    if res.stdout.strip() != "1":
        return
    probe = _run(
        [
            "setpriv",
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--",
            "bwrap",
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--",
            "/bin/true",
        ],
        check=False,
    )
    if probe.returncode == 0:
        return
    dst = Path("/etc/apparmor.d/bwrap")
    tmpl = Path(conf.templates_dir) / "apparmor" / "bwrap"
    if dst.exists() or not tmpl.is_file():
        return
    if dry_run:
        print(f"{ansi.yellow('[dry-run]')} would install {dst} and load via apparmor_parser")
        return
    _install_file_atomic(tmpl.read_bytes(), dst, 0o644)
    if shutil.which("apparmor_parser"):
        _run(["apparmor_parser", "-r", str(dst)])
    print(f"{ansi.green('[ok]')} installed and loaded {dst} for Ubuntu 24.04+ unprivileged userns")


def _install_nm(
    conf: AgentwrapConf,
    mode: Literal["auto", "enable", "skip"],
    dry_run: bool,
    ansi: Ansi,
) -> None:
    if mode == "skip":
        return
    active = _run(["systemctl", "is-active", "--quiet", "NetworkManager"], check=False).returncode == 0
    if mode == "auto" and not active:
        return
    tmpl = Path(conf.templates_dir) / "NetworkManager" / "agentwrap.conf"
    dst = Path("/etc/NetworkManager/conf.d/agentwrap.conf")
    if dry_run:
        print(f"{ansi.yellow('[dry-run]')} would install {dst}")
        return
    _install_file_atomic(tmpl.read_bytes(), dst, 0o644)
    if active:
        _run(["systemctl", "reload", "NetworkManager"], check=False)
    print(f"{ansi.green('[ok]')} installed {dst}")


def _enable_netns_service(dry_run: bool, ansi: Ansi) -> None:
    if dry_run:
        print(f"{ansi.yellow('[dry-run]')} would enable and start agentwrap-netns.service")
        return
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "--now", "agentwrap-netns.service"])
    print(f"{ansi.green('[ok]')} enabled and started agentwrap-netns.service")


def _install_dns(
    conf: AgentwrapConf,
    dns_mode: Literal["auto", "resolved", "manual"],
    dry_run: bool,
    ansi: Ansi,
) -> None:
    resolv_tmpl = Path(conf.templates_dir) / "netns" / "resolv.conf"
    if not resolv_tmpl.is_file():
        raise SetupError(f"missing template {resolv_tmpl}")
    resolv_dst = Path(f"/etc/netns/{conf.netns_name}/resolv.conf")
    if dry_run:
        print(f"{ansi.yellow('[dry-run]')} would install {resolv_dst}")
    else:
        Path("/etc/netns").mkdir(mode=0o755, exist_ok=True)
        os.chown("/etc/netns", 0, 0)
        os.chmod("/etc/netns", 0o755)
        resolv_dst.parent.mkdir(mode=0o755, exist_ok=True)
        os.chown(resolv_dst.parent, 0, 0)
        os.chmod(resolv_dst.parent, 0o755)
        _install_file_atomic(resolv_tmpl.read_bytes(), resolv_dst, 0o644)
        print(f"{ansi.green('[ok]')} installed {resolv_dst}")

    if dns_mode == "manual":
        print(f"{ansi.cyan('[info]')} --dns manual: configure resolver to listen on {conf.ns_gateway_addr}:53")
        return

    resolved_active = _run(["systemctl", "is-active", "--quiet", "systemd-resolved"], check=False).returncode == 0
    if not resolved_active:
        if dns_mode == "resolved":
            raise SetupError("--dns resolved requested but systemd-resolved is not active")
        print(f"{ansi.yellow('[warn]')} systemd-resolved inactive; configure DNS listener on {conf.ns_gateway_addr}:53")
        return

    ss_out = _run(["ss", "-H", "-l", "-n", "-u", "-t", "-p", "sport = :53"], check=False).stdout
    non_resolved = [ln for ln in ss_out.splitlines() if ln.strip() and "systemd-resolve" not in ln]
    if non_resolved:
        if dns_mode == "resolved":
            raise SetupError("another daemon owns port 53; refusing to modify systemd-resolved")
        print(f"{ansi.yellow('[warn]')} non-resolved DNS listener owns port 53; skipping systemd-resolved drop-in")
        return

    dropin_tmpl = Path(conf.templates_dir) / "resolved" / "agentwrap.conf"
    dropin_dst = Path("/etc/systemd/resolved.conf.d/agentwrap.conf")
    if dry_run:
        print(f"{ansi.yellow('[dry-run]')} would install {dropin_dst} and restart systemd-resolved")
        return
    _install_file_atomic(dropin_tmpl.read_bytes(), dropin_dst, 0o644)
    _run(["systemctl", "restart", "systemd-resolved"])
    print(f"{ansi.green('[ok]')} installed {dropin_dst} and restarted systemd-resolved")


def _install_nftables(
    conf: AgentwrapConf,
    args: argparse.Namespace,
    uplinks: list[str],
    ansi: Ansi,
) -> None:
    nft_dst = Path("/etc/nftables.d/agentwrap.nft")
    if nft_dst.exists() and not args.force:
        print(f"{ansi.cyan('[info]')} {nft_dst} already exists (use --force to overwrite)")
    else:
        rendered = _render_nft(conf, uplinks, args.host_tcp_port, args.any_host_ip_tcp_port)
        _validate_nft_syntax(rendered)
        if args.dry_run:
            print(f"{ansi.yellow('[dry-run]')} would install validated {nft_dst}")
        else:
            _install_file_atomic(rendered.encode("utf-8"), nft_dst, 0o644)
            print(f"{ansi.green('[ok]')} installed {nft_dst}")

    main_conf = Path("/etc/nftables.conf")
    if _has_external_firewall_manager() or not _is_unmodified_nftables_conf(main_conf):
        print(f"{ansi.yellow('[warn]')} custom /etc/nftables.conf or external firewall detected; not overwriting")
        print('  Ensure your persistent config sets `forward policy drop`, includes `/etc/nftables.d/*.nft`,')
        print("  and reloads `nftables.service`.")
        return

    example_conf = Path(conf.templates_dir) / "nftables" / "nftables.conf.example"
    if not example_conf.is_file():
        raise SetupError(f"missing template {example_conf}")
    if args.dry_run:
        print(f"{ansi.yellow('[dry-run]')} would install {main_conf} and enable/reload nftables.service")
        return

    backup = Path("/etc/nftables.conf.agentwrap.bak")
    if main_conf.is_file() and not backup.exists():
        shutil.copy2(main_conf, backup)

    content = example_conf.read_text(encoding="utf-8")
    _validate_nft_syntax(content)
    _install_file_atomic(content.encode("utf-8"), main_conf, 0o644)
    _run(["systemctl", "enable", "--now", "nftables.service"])
    reload_res = _run(["systemctl", "reload", "nftables.service"], check=False)
    if reload_res.returncode != 0:
        _run(["systemctl", "restart", "nftables.service"])
    print(f"{ansi.green('[ok]')} installed {main_conf} and enabled/reloaded nftables.service")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentwrap-setup",
        description="Opt-in host activation helper for agentwrap isolated netns mode.",
    )
    parser.add_argument("--uplink", action="append", default=[], help="Approved egress uplink interface (repeatable)")
    parser.add_argument("--user", action="append", default=[], help="Add user to agentwrap group (repeatable)")
    parser.add_argument(
        "--host-tcp-port",
        action="append",
        default=[],
        help="Extra allowed 169.254.100.1 TCP port or range (53 always included)",
    )
    parser.add_argument(
        "--any-host-ip-tcp-port",
        action="append",
        default=[],
        help="Extra allowed non-loopback host NIC TCP port or range",
    )
    parser.add_argument("--dns", choices=["auto", "resolved", "manual"], default="auto")
    parser.add_argument("--nm", choices=["auto", "enable", "skip"], default="auto")
    parser.add_argument("--dry-run", action="store_true", help="Show planned actions without modifying host")
    parser.add_argument("--force", action="store_true", help="Overwrite existing /etc/nftables.d/agentwrap.nft")
    parser.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    return parser


def _resolve_inputs(args: argparse.Namespace) -> tuple[list[str], list[str]]:
    uplinks = [_validate_ifname(u) for u in args.uplink]
    users = [_validate_username(u) for u in args.user]
    for port in args.host_tcp_port + args.any_host_ip_tcp_port:
        _validate_port_spec(port)

    if not uplinks:
        detected = _detect_default_uplink()
        if args.non_interactive:
            raise SetupError("missing --uplink in --non-interactive mode")
        ans = input(f"Approved egress uplink interface [{detected or 'eth0'}]: ").strip() or detected or "eth0"
        uplinks.append(_validate_ifname(ans))

    sudo_user = os.environ.get("SUDO_USER", "")
    if not users and not args.non_interactive and sudo_user and sudo_user != "root":
        ans = input(f"Add user '{sudo_user}' to group 'agentwrap'? [Y/n]: ").strip()
        if not ans or ans.lower() == "y":
            users.append(_validate_username(sudo_user))

    return uplinks, users


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for agentwrap-setup."""
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o022)
    args = _build_parser().parse_args(argv)
    ansi = Ansi.for_stdout(args.no_color)

    if os.geteuid() != 0:
        print("agentwrap-setup: must run as root (use sudo agentwrap-setup)", file=sys.stderr)
        return 1

    try:
        conf = load_agentwrap_conf()
        uplinks, users = _resolve_inputs(args)
        print(ansi.cyan("agentwrap-setup") + ansi.dim(f" (uplinks={','.join(uplinks)})"))
        _setup_group_and_users(users, args.dry_run, ansi)
        _ensure_tmp_root(args.dry_run, ansi)
        _install_apparmor_bwrap(conf, args.dry_run, ansi)
        _install_nm(conf, args.nm, args.dry_run, ansi)
        _enable_netns_service(args.dry_run, ansi)
        _install_dns(conf, args.dns, args.dry_run, ansi)
        _install_nftables(conf, args, uplinks, ansi)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        msg = f"{exc}\n{detail}" if detail else str(exc)
        print(f"agentwrap-setup: {msg}", file=sys.stderr)
        return 1
    except (ConfError, SetupError) as exc:
        print(f"agentwrap-setup: {exc}", file=sys.stderr)
        return 1

    if args.dry_run:
        print(ansi.yellow("agentwrap-setup: dry-run complete (no host changes made)"))
        return 0

    check_bin = Path(conf.prefix) / "bin" / "agentwrap-check"
    if check_bin.is_file() and os.access(check_bin, os.X_OK):
        print("", flush=True)
        check_cmd = [str(check_bin)]
        if args.no_color:
            check_cmd.append("--no-color")
        rc = subprocess.run(check_cmd, check=False).returncode
        if rc != 0:
            return rc

    print(
        "\nNext step: run 'agentwrap-test' as your unprivileged user "
        "(start a new login shell or run 'newgrp agentwrap' if newly added to group agentwrap)."
    )
    return 0
