"""Root host security, permission, live-state, and config-drift verifier (agentwrap-check)."""

from __future__ import annotations

import argparse
import grp
import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from agentwrap_tools.conf import AgentwrapConf, ConfError, load_agentwrap_conf, verify_root_entry
from agentwrap_tools.ui import Reporter

_ALLOWED_FHS_DIRS = frozenset(
    {
        "usr", "lib", "lib64", "bin", "sbin", "proc", "sys", "dev", "tmp",
        "run", "etc", "home", "opt", "var", "srv", "mnt", "media",
    }
)
_USRMERGE_LINKS = {
    "lib": "usr/lib",
    "lib64": "usr/lib64",
    "bin": "usr/bin",
    "sbin": "usr/sbin",
}
_USRMERGE_DIRS = _ALLOWED_FHS_DIRS - frozenset(_USRMERGE_LINKS)


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, capture_output=True, text=True)


def _read_text_or_none(path: Path) -> str | None:
    """Reads a text file with UTF-8 replacement, returning None if missing or unreadable."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _check_tcb(conf: AgentwrapConf, rep: Reporter) -> None:
    rep.section("1/4", "TCB Ownership & Permissions")
    libexec_dir = Path(conf.prefix) / "libexec" / "agentwrap"
    share_dir = Path(conf.prefix) / "share" / "agentwrap"
    netns_etc = Path(f"/etc/netns/{conf.netns_name}")

    parent_errs = [
        err
        for p in (libexec_dir, share_dir, Path("/etc/netns"), netns_etc)
        if (err := verify_root_entry(p, "dir")) is not None
    ]
    if parent_errs:
        rep.failed("TCB parent directory check failed", "\n".join(parent_errs))
    else:
        rep.passed("TCB parent directories are root:root, non-symlink, non-writable")

    _check_etc_netns_strict(netns_etc, rep)

    defaults_file = Path("/etc/agentwrap/defaults.yaml")
    profiles_dir = Path("/etc/agentwrap/profiles")
    err = (
        verify_root_entry(defaults_file.parent, "dir")
        or verify_root_entry(profiles_dir, "dir")
        or verify_root_entry(defaults_file, "file")
    )
    if err:
        rep.failed(err)
    else:
        check_res = _run([conf.bin_path, "--check"])
        if check_res.returncode == 0:
            rep.passed(f"{defaults_file} ownership/perms valid and schema check passed")
        else:
            rep.failed(f"{defaults_file} failed 'agentwrap --check'", check_res.stderr.strip())

    bin_errs = [
        err
        for p in (
            Path(conf.bin_path),
            Path(conf.root_helper_path),
            libexec_dir / "agentwrap-netns-init",
            libexec_dir / "agentwrap-netns-reset",
        )
        if (err := verify_root_entry(p, "file", 0o755)) is not None
    ]
    if bin_errs:
        rep.failed("binary/libexec permission check failed", "\n".join(bin_errs))
    else:
        rep.passed("agentwrap binaries & libexec helpers are root:root 0755 (no setuid/setgid)")

    _check_rootfs_and_stubs(Path(conf.rootfs_dir), share_dir, rep)

    for path, kind, mode, label in (
        (Path("/etc/sudoers.d/agentwrap"), "file", 0o440, "/etc/sudoers.d/agentwrap is root:root 0440"),
        (
            Path("/etc/nftables.d/agentwrap.nft"),
            "file",
            None,
            "/etc/nftables.d/agentwrap.nft is root:root non-writable",
        ),
        (Path("/run/netns"), "dir", 0o755, "/run/netns is root:root 0755 (stat-accessible to Phase 2)"),
    ):
        err = verify_root_entry(path, kind, mode)
        if err:
            rep.failed(err)
        else:
            rep.passed(label)

    _check_tmp_root(rep)


def _check_tmp_root(rep: Reporter) -> None:
    tmp_root = Path("/tmp/agentwrap")
    if not tmp_root.exists() and not tmp_root.is_symlink():
        rep.warned("/tmp/agentwrap not created yet (run systemd-tmpfiles --create or agentwrap-setup)")
        return
    st = os.lstat(tmp_root)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        rep.failed("/tmp/agentwrap must be a real directory (not a symlink or file)")
        return
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == 0 and st.st_gid == 0 and mode == 0o1777:
        rep.passed("/tmp/agentwrap is root:root 1777 (sticky multi-user tmp root)")
    elif st.st_uid != 0 and mode == 0o700:
        rep.warned("/tmp/agentwrap is single-user 0700 (run agentwrap-setup for multi-user root:root 1777)")
    else:
        rep.failed(f"/tmp/agentwrap has unsafe owner:mode {st.st_uid}:{st.st_gid} {mode:04o} (expected root:root 1777)")


def _check_etc_netns_strict(netns_etc: Path, rep: Reporter) -> None:
    if not netns_etc.is_dir() or netns_etc.is_symlink():
        return
    entries = sorted(p.name for p in netns_etc.iterdir())
    resolv_err = verify_root_entry(netns_etc / "resolv.conf", "file")
    if entries == ["resolv.conf"] and resolv_err is None:
        rep.passed(f"{netns_etc} contains strictly root-owned regular resolv.conf")
    else:
        detail = resolv_err or f"found entries: {entries}"
        rep.failed(f"{netns_etc} must contain strictly regular file resolv.conf", detail)


def _check_usrmerge_rootfs(usrmerge_dir: Path, rep: Reporter) -> None:
    err = verify_root_entry(usrmerge_dir, "dir", 0o755)
    if err:
        rep.failed(err)
        return
    bad = []
    seen = set()
    for item in sorted(usrmerge_dir.iterdir()):
        seen.add(item.name)
        if item.name in _USRMERGE_LINKS:
            st = os.lstat(item)
            if not stat.S_ISLNK(st.st_mode):
                bad.append(f"{item} must be a symlink to {_USRMERGE_LINKS[item.name]}")
            elif st.st_uid != 0 or st.st_gid != 0:
                bad.append(f"{item} owned by {st.st_uid}:{st.st_gid}, expected root:root")
            elif os.readlink(item) != _USRMERGE_LINKS[item.name]:
                bad.append(f"{item} target is '{os.readlink(item)}', expected '{_USRMERGE_LINKS[item.name]}'")
        elif item.name in _USRMERGE_DIRS:
            item_err = verify_root_entry(item, "dir", 0o755)
            if item_err:
                bad.append(item_err)
            elif any(item.iterdir()):
                bad.append(f"non-empty skeleton dir: {item}")
        else:
            bad.append(f"unexpected entry: {item}")
    missing_links = sorted(set(_USRMERGE_LINKS) - seen)
    if missing_links:
        bad.append(f"missing usrmerge symlinks in {usrmerge_dir}: {', '.join(missing_links)}")
    if bad:
        rep.failed("static usrmerge rootfs skeleton validation failed", "\n".join(bad))
    else:
        rep.passed("static usrmerge rootfs skeleton is root:root 0755 with expected usr/* symlinks only")


def _check_rootfs_and_stubs(rootfs_dir: Path, share_dir: Path, rep: Reporter) -> None:
    err = verify_root_entry(rootfs_dir, "dir", 0o755)
    if err:
        rep.failed(err)
    else:
        bad = []
        for item in sorted(rootfs_dir.iterdir()):
            if item.name not in _ALLOWED_FHS_DIRS:
                bad.append(f"unexpected entry: {item}")
                continue
            item_err = verify_root_entry(item, "dir", 0o755)
            if item_err:
                bad.append(item_err)
            elif any(item.iterdir()):
                bad.append(f"non-empty skeleton dir: {item}")
        if bad:
            rep.failed("static rootfs skeleton validation failed", "\n".join(bad))
        else:
            rep.passed("static rootfs skeleton is root:root 0755 with empty top-level FHS dirs only")

    _check_usrmerge_rootfs(share_dir / "rootfs-usrmerge", rep)

    for name, mode in (("deny-file", 0o000), ("empty-file", 0o444)):
        p = share_dir / name
        err = verify_root_entry(p, "file", mode)
        if err:
            rep.failed(err)
        elif p.stat().st_size != 0:
            rep.failed(f"static {name} ({p}) must be 0 bytes")
        else:
            rep.passed(f"static {name} is root:root {mode:04o} (0 bytes)")


def _sudoers_active_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def _check_drift(conf: AgentwrapConf, rep: Reporter) -> None:
    rep.section("2/4", "Config-Drift Verification")
    root_text = _read_text_or_none(Path(conf.root_helper_path)) or ""
    if f'NETNS_NAME="{conf.netns_name}"' in root_text and f'AGENTWRAP_BIN="{conf.bin_path}"' in root_text:
        rep.passed("agentwrap-root hardcoded NETNS_NAME and AGENTWRAP_BIN match agentwrap.conf")
    else:
        rep.failed("agentwrap-root constants drifted from agentwrap.conf")

    printed = _run([conf.bin_path, "--print-paths"])
    expected_lines = {
        f"AGENTWRAP_ROOT_HELPER_PATH={conf.root_helper_path}",
        f"AGENTWRAP_ROOTFS_DIR={conf.rootfs_dir}",
        f"NETNS_PATH={conf.netns_path}",
    }
    if printed.returncode == 0 and expected_lines.issubset(set(printed.stdout.splitlines())):
        rep.passed("agentwrap compiled-in paths match agentwrap.conf (no split-brain)")
    else:
        detail = "\n".join(part for part in (printed.stdout.strip(), printed.stderr.strip()) if part)
        rep.failed("agentwrap --print-paths drifted from agentwrap.conf", detail)

    sudo_file = Path("/etc/sudoers.d/agentwrap")
    visudo_ok = _run(["visudo", "-cf", str(sudo_file)]).returncode == 0
    expected_sudo = f"%agentwrap ALL=(root) NOPASSWD: {conf.root_helper_path}"
    sudo_text = _read_text_or_none(sudo_file)
    if visudo_ok and sudo_text is not None and _sudoers_active_lines(sudo_text) == [expected_sudo]:
        rep.passed("/etc/sudoers.d/agentwrap passes visudo and contains strictly expected NOPASSWD rule")
    else:
        rep.failed("/etc/sudoers.d/agentwrap invalid, unexpected extra rules, or missing expected NOPASSWD rule")

    resolv = Path(f"/etc/netns/{conf.netns_name}/resolv.conf")
    resolv_pat = rf"^\s*nameserver\s+{re.escape(conf.ns_gateway_addr)}\s*$"
    resolv_text = _read_text_or_none(resolv)
    if resolv_text is not None and re.search(resolv_pat, resolv_text, re.MULTILINE):
        rep.passed(f"{resolv} points to {conf.ns_gateway_addr}")
    else:
        rep.failed(f"{resolv} missing 'nameserver {conf.ns_gateway_addr}'")

    _check_live_nftables(conf, rep)


def _check_live_nftables(conf: AgentwrapConf, rep: Reporter) -> None:
    live_inet = _run(["nft", "list", "table", "inet", "agentwrap"]).stdout
    live_nat = _run(["nft", "list", "table", "ip", "agentwrap_nat"]).stdout
    if not live_inet or not live_nat:
        rep.failed("live nftables missing table inet agentwrap and/or table ip agentwrap_nat")
        return

    try:
        veth_cidr = str(ipaddress.IPv4Interface(conf.host_veth_addr_cidr).network)
    except ValueError:
        rep.failed(f"invalid HOST_VETH_ADDR_CIDR in agentwrap.conf: {conf.host_veth_addr_cidr}")
        return

    required = [
        f'"{conf.host_veth_name}"',
        veth_cidr,
        "meta nfproto != ipv4",
        f"ip daddr {conf.ns_gateway_addr}",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "chain agentwrap_drop",
    ]
    missing = [tok for tok in required if tok not in live_inet]
    if "masquerade" not in live_nat:
        missing.append("masquerade")
    if missing:
        rep.failed("live nftables agentwrap tables missing required rules/sets", ", ".join(missing))
    else:
        rep.passed("live nftables table inet agentwrap & ip agentwrap_nat match security policy")

    uplinks_txt = _run(["nft", "list", "set", "inet", "agentwrap", "agentwrap_allowed_uplinks"]).stdout
    uplinks = re.findall(r'"([^"]+)"', uplinks_txt)
    if not uplinks:
        rep.failed("live nftables @agentwrap_allowed_uplinks is empty")
    else:
        for nic in uplinks:
            if _run(["ip", "link", "show", "dev", nic]).returncode != 0:
                rep.warned(f"allowed uplink interface '{nic}' is currently absent on host")
        rep.passed(f"live nftables @agentwrap_allowed_uplinks populated ({', '.join(uplinks)})")


def _check_host_safety(conf: AgentwrapConf, rep: Reporter) -> None:
    rep.section("3/4", "Host-Damage & Weakened-Security Guards")
    ip_fwd = _run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
    if ip_fwd == "1":
        ruleset = _run(["nft", "list", "ruleset"]).stdout
        if re.search(r"type filter hook forward .*policy drop", ruleset):
            rep.passed("open-router guard: net.ipv4.ip_forward=1 paired with live forward policy drop")
        else:
            rep.failed("open-router guard: net.ipv4.ip_forward=1 WITHOUT live 'hook forward ... policy drop'")
    else:
        rep.failed(f"net.ipv4.ip_forward is {ip_fwd or 'unset'}, expected 1 for isolated netns NAT")

    _check_sudoers_hardening(rep)
    _check_dns_exposure(conf, rep)
    _check_sysctls_and_nm(conf, rep)


def _check_sudoers_hardening(rep: Reporter) -> None:
    sudo_txt = _read_text_or_none(Path("/etc/sudoers.d/agentwrap")) or ""
    if re.search(r"!log_allowed|env_keep|SETENV|--preserve-env", sudo_txt):
        rep.failed("/etc/sudoers.d/agentwrap contains forbidden directive (!log_allowed/env_keep/SETENV)")
    else:
        rep.passed("/etc/sudoers.d/agentwrap has zero env_keep / !log_allowed / SETENV directives")

    sudo_dir = Path("/etc/sudoers.d")
    sudo_files = [Path("/etc/sudoers")] + (sorted(sudo_dir.iterdir()) if sudo_dir.is_dir() else [])
    env_reset_disabled = any(
        f.is_file()
        and (txt := _read_text_or_none(f)) is not None
        and re.search(r"^\s*Defaults\s.*!env_reset", txt, re.MULTILINE)
        for f in sudo_files
    )
    if env_reset_disabled:
        rep.failed("host sudo config disables env_reset (!env_reset)")
    else:
        rep.passed("host sudo config preserves env_reset")


def _check_dns_exposure(conf: AgentwrapConf, rep: Reporter) -> None:
    ss_dns = _run(["ss", "-H", "-l", "-n", "-u", "-t", "sport = :53"]).stdout
    wild_re = re.compile(r"^(0\.0\.0\.0|\*|\[::\]|::):53$")
    wild = [parts[4] for ln in ss_dns.splitlines() if len(parts := ln.split()) >= 5 and wild_re.match(parts[4])]
    if wild:
        rep.warned(f"DNS listener bound to wildcard address(es): {' '.join(wild)}")
    else:
        rep.passed("DNS exposure guard: no wildcard 0.0.0.0:53 / [::]:53 listener detected")

    resolved_dropin = Path("/etc/systemd/resolved.conf.d/agentwrap.conf")
    if resolved_dropin.is_file():
        dropin_pat = rf"^\s*DNSStubListenerExtra={re.escape(conf.ns_gateway_addr)}\s*$"
        dropin_text = _read_text_or_none(resolved_dropin)
        if dropin_text is not None and re.search(dropin_pat, dropin_text, re.MULTILINE):
            rep.passed(f"systemd-resolved drop-in binds strictly to {conf.ns_gateway_addr}")
        else:
            rep.failed(f"{resolved_dropin} does not match DNSStubListenerExtra={conf.ns_gateway_addr}")


def _check_sysctls_and_nm(conf: AgentwrapConf, rep: Reporter) -> None:
    bad = []
    for key in ("all", "default", "lo"):
        sysctl_key = f"net.ipv6.conf.{key}.disable_ipv6"
        val = _run(["ip", "netns", "exec", conf.netns_name, "sysctl", "-n", sysctl_key]).stdout.strip()
        if val != "1":
            bad.append(f"netns net.ipv6.conf.{key}.disable_ipv6={val} (expected 1)")

    veth_expected = {
        f"net.ipv6.conf.{conf.host_veth_name}.disable_ipv6": "1",
        f"net.ipv4.conf.{conf.host_veth_name}.route_localnet": "0",
        f"net.ipv4.conf.{conf.host_veth_name}.rp_filter": "1",
        f"net.ipv4.conf.{conf.host_veth_name}.accept_redirects": "0",
        f"net.ipv4.conf.{conf.host_veth_name}.send_redirects": "0",
    }
    for key, exp in veth_expected.items():
        got = _run(["sysctl", "-n", key]).stdout.strip()
        if got != exp:
            bad.append(f"{key}={got} (expected {exp})")

    if bad:
        rep.failed("IPv6 / veth sysctl hardening mismatch", "\n".join(bad))
    else:
        rep.passed(f"IPv6 disabled in netns & {conf.host_veth_name}; veth IPv4 sysctls hardened")

    if _run(["systemctl", "is-active", "--quiet", "NetworkManager"]).returncode == 0 and shutil.which("nmcli"):
        nm = _run(["nmcli", "-t", "-f", "DEVICE,STATE", "dev", "status"]).stdout
        state = next((ln.split(":", 1)[1] for ln in nm.splitlines() if ln.startswith(f"{conf.host_veth_name}:")), "")
        if state in ("", "unmanaged"):
            rep.passed(f"NetworkManager leaves {conf.host_veth_name} unmanaged")
        else:
            rep.failed(f"NetworkManager is managing {conf.host_veth_name} (state: {state})")


def _check_live_state(conf: AgentwrapConf, rep: Reporter) -> None:
    rep.section("4/4", "Live Netns, Persistence & Prereqs")
    _check_netns_and_veth(conf, rep)
    _check_persistence_and_dns(conf, rep)
    _check_bwrap_and_group(conf, rep)


def _check_netns_and_veth(conf: AgentwrapConf, rep: Reporter) -> None:
    ns_path = Path(conf.netns_path)
    fstype = _run(["stat", "-f", "-c", "%T", str(ns_path)]).stdout.strip()
    if ns_path.exists() and fstype == "nsfs":
        ns_st = os.stat(ns_path)
        host_st = os.stat("/proc/1/ns/net")
        ns_list = _run(["ip", "netns", "list"]).stdout
        ns_pat = rf"^{re.escape(conf.netns_name)}(\s|$)"
        ns_distinct = (ns_st.st_dev, ns_st.st_ino) != (host_st.st_dev, host_st.st_ino)
        if ns_distinct and re.search(ns_pat, ns_list, re.MULTILINE):
            rep.passed(f"netns {conf.netns_name} active on nsfs and distinct from host netns")
        else:
            rep.failed(f"netns {conf.netns_name} invalid or matches host netns")
    else:
        rep.failed(f"netns {ns_path} missing or not on nsfs")

    host_addr = _run(["ip", "-4", "addr", "show", "dev", conf.host_veth_name]).stdout
    host_link = _run(["ip", "link", "show", "dev", conf.host_veth_name]).stdout
    if f"inet {conf.host_veth_addr_cidr}" in host_addr and "UP" in host_link:
        rep.passed(f"host veth {conf.host_veth_name} UP with {conf.host_veth_addr_cidr}")
    else:
        rep.failed(f"host veth {conf.host_veth_name} missing, DOWN, or wrong IP")

    ns_addr = _run(["ip", "-n", conf.netns_name, "-4", "addr", "show", "dev", conf.ns_veth_name]).stdout
    ns_lo = _run(["ip", "-n", conf.netns_name, "link", "show", "dev", "lo"]).stdout
    ns_route = _run(["ip", "-n", conf.netns_name, "-4", "route", "show", "default"]).stdout
    has_ns_ip = f"inet {conf.ns_veth_addr_cidr}" in ns_addr
    has_ns_gw = f"default via {conf.ns_gateway_addr}" in ns_route
    if has_ns_ip and "UP" in ns_lo and has_ns_gw:
        rep.passed(
            f"netns {conf.ns_veth_name} UP with {conf.ns_veth_addr_cidr}, "
            f"lo UP, default via {conf.ns_gateway_addr}"
        )
    else:
        rep.failed(f"netns interface/routing incomplete inside {conf.netns_name}")


def _check_persistence_and_dns(conf: AgentwrapConf, rep: Reporter) -> None:
    nft_conf = Path("/etc/nftables.conf")
    nft_text = _read_text_or_none(nft_conf)
    if (
        nft_text is not None
        and _run(["nft", "-c", "-f", str(nft_conf)]).returncode == 0
        and re.search(r'include\s+"/etc/nftables\.d/(\*|agentwrap)\.nft"', nft_text)
    ):
        rep.passed("/etc/nftables.conf passes 'nft -c -f' and includes agentwrap.nft")
    else:
        rep.failed("/etc/nftables.conf missing, invalid, or does not include /etc/nftables.d/*.nft")

    if (
        _run(["systemctl", "is-enabled", "--quiet", "agentwrap-netns.service"]).returncode == 0
        and _run(["systemctl", "is-enabled", "--quiet", "nftables.service"]).returncode == 0
    ):
        rep.passed("agentwrap-netns.service and nftables.service enabled for reboot persistence")
    else:
        rep.failed("agentwrap-netns.service and/or nftables.service not enabled")

    udp_dns = _run(["ss", "-H", "-l", "-n", "-u", f"src {conf.ns_gateway_addr} sport = :53"]).stdout.strip()
    tcp_dns = _run(["ss", "-H", "-l", "-n", "-t", f"src {conf.ns_gateway_addr} sport = :53"]).stdout.strip()
    if udp_dns and tcp_dns:
        rep.passed(f"DNS listener active on {conf.ns_gateway_addr}:53 (UDP and TCP)")
    else:
        rep.failed(f"DNS listener missing on {conf.ns_gateway_addr}:53 (UDP/TCP required)")


def _compiled_bwrap_path(conf: AgentwrapConf) -> str:
    printed = _run([conf.bin_path, "--print-paths"])
    if printed.returncode == 0:
        for line in printed.stdout.splitlines():
            if line.startswith("BWRAP_PATH="):
                return line.split("=", 1)[1].strip()
    return shutil.which("bwrap") or "/usr/bin/bwrap"


def _check_bwrap_and_group(conf: AgentwrapConf, rep: Reporter) -> None:
    bwrap = _compiled_bwrap_path(conf)
    bwrap_err = verify_root_entry(Path(bwrap), "file")
    if bwrap_err:
        rep.failed(f"bwrap ({bwrap}) failed TCB check: {bwrap_err}")
    else:
        probe = _run(
            [
                "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--",
                bwrap, "--ro-bind", "/", "/", "--unshare-user", "--", "/bin/true",
            ]
        )
        if probe.returncode == 0:
            rep.passed(f"bwrap ({bwrap}) is root:root non-setuid and unprivileged userns works")
        else:
            rep.failed("bwrap unprivileged userns test failed (on Ubuntu 24.04+, check /etc/apparmor.d/bwrap)")

    try:
        members = grp.getgrnam("agentwrap").gr_mem
        if members:
            rep.passed(f"group 'agentwrap' exists (members: {', '.join(members)})")
        else:
            rep.warned("group 'agentwrap' exists but has no members (run: sudo usermod -aG agentwrap <user>)")
    except KeyError:
        rep.failed("group 'agentwrap' does not exist")


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for agentwrap-check."""
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o022)
    parser = argparse.ArgumentParser(
        prog="agentwrap-check",
        description="Root host security & drift audit for agentwrap.",
    )
    parser.add_argument("--strict", action="store_true", help="Treat [WARN] findings as failures")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        print("agentwrap-check: must run as root (use sudo agentwrap-check)", file=sys.stderr)
        return 1

    rep = Reporter("agentwrap-check", no_color=args.no_color)
    rep.banner("(host TCB, drift & security posture audit)")

    try:
        conf = load_agentwrap_conf()
    except ConfError as exc:
        rep.failed(str(exc))
        rep.summary(show_warn=True)
        return 1

    rep.passed("/etc/agentwrap/agentwrap.conf ownership, permissions, and syntax valid")
    _check_tcb(conf, rep)
    _check_drift(conf, rep)
    _check_host_safety(conf, rep)
    _check_live_state(conf, rep)

    rep.summary(show_warn=True)
    if rep.fail_count > 0 or (args.strict and rep.warn_count > 0):
        return 1

    print("All required host checks passed. Run 'agentwrap-test' as an unprivileged user in group 'agentwrap'.")
    return 0
