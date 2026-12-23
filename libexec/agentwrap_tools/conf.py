"""Strict root-owned TCB path verification and /etc/agentwrap/agentwrap.conf parser."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

CONF_DIR = Path("/etc/agentwrap")
CONF_FILE = CONF_DIR / "agentwrap.conf"

_LINE_RE = re.compile(r'^([A-Z0-9_]+)="([^"]*)"$')
_ALLOWED_KEYS = frozenset(
    {
        "AGENTWRAP_PREFIX",
        "AGENTWRAP_BIN",
        "AGENTWRAP_ROOT_HELPER_PATH",
        "AGENTWRAP_ROOTFS_DIR",
        "AGENTWRAP_TEMPLATES_DIR",
        "NETNS_NAME",
        "NETNS_PATH",
        "HOST_VETH_NAME",
        "NS_VETH_NAME",
        "HOST_VETH_ADDR_CIDR",
        "NS_VETH_ADDR_CIDR",
        "NS_GATEWAY_ADDR",
    }
)


class ConfError(RuntimeError):
    """Raised when TCB path validation or agentwrap.conf parsing fails."""


@dataclass(frozen=True)
class AgentwrapConf:
    """Validated constants loaded from /etc/agentwrap/agentwrap.conf."""

    prefix: str
    bin_path: str
    root_helper_path: str
    rootfs_dir: str
    templates_dir: str
    netns_name: str
    netns_path: str
    host_veth_name: str
    ns_veth_name: str
    host_veth_addr_cidr: str
    ns_veth_addr_cidr: str
    ns_gateway_addr: str


def verify_root_entry(
    path: Path,
    expect_type: Literal["dir", "file"],
    exact_mode: int | None = None,
) -> str | None:
    """Verifies a TCB path is root:root, non-symlink, expected type, and safe mode.

    Returns None on success or an actionable error message string on failure.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return f"{path} missing or inaccessible"

    if stat.S_ISLNK(st.st_mode):
        return f"{path} must not be a symlink"
    if expect_type == "dir" and not stat.S_ISDIR(st.st_mode):
        return f"{path} must be a directory"
    if expect_type == "file" and not stat.S_ISREG(st.st_mode):
        return f"{path} must be a regular file"
    if st.st_uid != 0 or st.st_gid != 0:
        return f"{path} owned by {st.st_uid}:{st.st_gid}, expected root:root"

    mode = stat.S_IMODE(st.st_mode)
    if exact_mode is not None:
        if mode != exact_mode:
            return f"{path} mode is {mode:04o}, expected {exact_mode:04o}"
    elif mode & 0o6022:
        return f"{path} has unsafe mode {mode:04o} (must not be g+w/o+w/setuid/setgid)"

    return None


def load_agentwrap_conf(conf_dir: Path = CONF_DIR, conf_file: Path = CONF_FILE) -> AgentwrapConf:
    """Verifies ownership/mode and strictly parses /etc/agentwrap/agentwrap.conf."""
    for target, kind in ((conf_dir, "dir"), (conf_file, "file")):
        err = verify_root_entry(target, kind)
        if err:
            raise ConfError(err)

    values = {}
    try:
        with conf_file.open("r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                match = _LINE_RE.match(line)
                if not match:
                    raise ConfError(f"malformed line {lineno} in {conf_file}")
                key, val = match.groups()
                if key not in _ALLOWED_KEYS:
                    raise ConfError(f"unexpected key '{key}' in {conf_file}")
                values[key] = val
    except OSError as exc:
        raise ConfError(f"cannot read {conf_file}: {exc}") from exc

    missing = sorted(_ALLOWED_KEYS - values.keys())
    if missing:
        raise ConfError(f"missing required keys in {conf_file}: {', '.join(missing)}")

    return AgentwrapConf(
        prefix=values["AGENTWRAP_PREFIX"],
        bin_path=values["AGENTWRAP_BIN"],
        root_helper_path=values["AGENTWRAP_ROOT_HELPER_PATH"],
        rootfs_dir=values["AGENTWRAP_ROOTFS_DIR"],
        templates_dir=values["AGENTWRAP_TEMPLATES_DIR"],
        netns_name=values["NETNS_NAME"],
        netns_path=values["NETNS_PATH"],
        host_veth_name=values["HOST_VETH_NAME"],
        ns_veth_name=values["NS_VETH_NAME"],
        host_veth_addr_cidr=values["HOST_VETH_ADDR_CIDR"],
        ns_veth_addr_cidr=values["NS_VETH_ADDR_CIDR"],
        ns_gateway_addr=values["NS_GATEWAY_ADDR"],
    )
