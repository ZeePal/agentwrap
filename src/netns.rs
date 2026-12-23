//! Kernel-verified Linux network namespace detection (`nsfs` inode equality).
//!
//! Matches `ip netns identify` using two `stat(2)` calls plus `statfs(2)` (`NSFS_MAGIC`) with zero
//! subprocesses: `/proc/self/ns/net` (or `/proc/<pid>/ns/net`) and `/run/netns/agentwrap` must share
//! the same `(st_dev, st_ino)` on `nsfs`. Requires `/run/netns` mode `0755`.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::error::{Error, Result};

/// Linux kernel `NSFS_MAGIC` (`linux/magic.h`).
const NSFS_MAGIC: i64 = 0x6e73_6673;

/// Checks whether the current process is inside the network namespace mounted at `netns_path`.
///
/// Returns `Ok(false)` if `netns_path` does not exist or is not `nsfs` when `strict` is false.
/// When `strict` is true (Phase 2 verification), missing/non-nsfs paths return an error.
pub fn is_in_netns(netns_path: &Path, strict: bool) -> Result<bool> {
    let target_meta = match fs::metadata(netns_path) {
        Ok(m) => m,
        Err(e) if !strict && e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(Error::runtime(format!(
                "cannot stat netns {}: {e}",
                netns_path.display()
            )));
        }
    };

    if !is_nsfs(netns_path)? {
        if strict {
            return Err(Error::runtime(format!(
                "netns path {} is not on nsfs",
                netns_path.display()
            )));
        }
        return Ok(false);
    }

    let self_meta = fs::metadata("/proc/self/ns/net")
        .map_err(|e| Error::runtime(format!("cannot stat /proc/self/ns/net: {e}")))?;

    Ok(self_meta.dev() == target_meta.dev() && self_meta.ino() == target_meta.ino())
}

/// Verifies `path` resides on Linux `nsfs` via `statfs(2)`.
pub fn is_nsfs(path: &Path) -> Result<bool> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::runtime("netns path contains NUL byte"))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(Error::runtime(format!(
            "statfs({}) failed: {err}",
            path.display()
        )));
    }
    Ok(stat.f_type == NSFS_MAGIC)
}

/// Verifies a connecting peer PID is in `netns_path` (`nsfs`) and has `NoNewPrivs: 1`.
pub fn verify_peer_isolation(peer_pid: i32, netns_path: &Path) -> Result<()> {
    if peer_pid <= 0 {
        return Err(Error::runtime("invalid peer pid from SO_PEERCRED"));
    }
    if !is_nsfs(netns_path)? {
        return Err(Error::runtime(format!(
            "netns path {} is not on nsfs",
            netns_path.display()
        )));
    }
    let target = fs::metadata(netns_path)
        .map_err(|e| Error::runtime(format!("cannot stat {}: {e}", netns_path.display())))?;
    let peer_ns_path = format!("/proc/{peer_pid}/ns/net");
    let peer_ns = fs::metadata(&peer_ns_path)
        .map_err(|e| Error::runtime(format!("cannot stat {peer_ns_path}: {e}")))?;

    if peer_ns.dev() != target.dev() || peer_ns.ino() != target.ino() {
        return Err(Error::runtime(format!(
            "handoff peer pid {peer_pid} is not inside {}",
            netns_path.display()
        )));
    }

    let status_path = format!("/proc/{peer_pid}/status");
    let status = fs::read_to_string(&status_path)
        .map_err(|e| Error::runtime(format!("cannot read {status_path}: {e}")))?;
    let has_nnp = status.lines().any(|line| line.trim() == "NoNewPrivs:\t1");
    if !has_nnp {
        return Err(Error::runtime(format!(
            "handoff peer pid {peer_pid} does not have NoNewPrivs=1"
        )));
    }
    Ok(())
}
