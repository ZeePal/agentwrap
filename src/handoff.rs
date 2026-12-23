//! Two-phase privilege-lowering handoff (`network.mode: isolated`) over a private `AF_UNIX` socket.
//!
//! Protocol invariants:
//! - Phase 1 binds a `0600` pathname socket at `<runtime_dir>/agentwrap/handoff-<32-hex>.sock`
//!   inside a verified `0700` user-owned directory, then spawns `sudo -- <agentwrap-root> <32-hex>`.
//!   Zero secrets and zero `<COMMAND>` arguments cross `sudo` or root processes.
//! - Phase 2 (launched by `agentwrap-root` inside `/run/netns/agentwrap` with `NoNewPrivs=1` and
//!   dropped `UID`/`GID`) verifies `euid != 0`, `NoNewPrivs == 1`, and kernel `nsfs` netns identity
//!   before connecting across namespaces to the pathname socket.
//! - Phase 1 attests the peer via `SO_PEERCRED` (`uid`, `gid`, descendant of the `sudo` child PID),
//!   `/proc/<pid>/ns/net`, and `NoNewPrivs == 1`, streams `Phase2Handoff` JSON (<= 4 MiB, 15s
//!   timeout), unlinks the socket immediately, and zeroizes its in-memory copy of secrets.
//! - The connected stream stays open post-handoff as a liveness sentinel: if Phase 1 dies, kernel
//!   EOF wakes Phase 2's `pidfd`+`poll` loop to terminate `bwrap` and clean up stubs/ephemeral dirs.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Uid};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::cli::HandoffId;
use crate::error::{Error, Result};
use crate::netns::{is_in_netns, verify_peer_isolation};
use crate::paths::{
    current_ids, ensure_agentwrap_runtime_subdir, ensure_user_runtime_dir, passwd_home,
    random_hex_128, verify_private_user_dir, verify_root_entry, COMPILED_NETNS_PATH,
    COMPILED_ROOT_HELPER_PATH, COMPILED_SUDO_PATH,
};
use crate::policy::merge::validate_merged_policy;
use crate::policy::{EntryKind, Policy};
use crate::process::{
    exit_status_to_code, harden_process_dumpable, is_descendant_of, is_no_new_privs,
    try_pidfd_open, wait_child_forwarding_sigterm,
};
use crate::workspace::ResolvedWorkspaces;

const MAX_HANDOFF_BYTES: usize = 4 * 1024 * 1024;
const HANDOFF_TIMEOUT_SECS: u64 = 15;

/// Payload streamed directly unprivileged Phase 1 -> unprivileged Phase 2 over `AF_UNIX`.
/// Never crosses `sudo` or touches root processes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase2Handoff {
    pub policy: Policy,
    pub workspaces: ResolvedWorkspaces,
    pub host_home: PathBuf,
    pub xdg_cache_home: Option<PathBuf>,
    pub xdg_runtime_dir: PathBuf,
    pub cwd: PathBuf,
    pub final_sandbox_env: BTreeMap<String, String>,
    pub command: String,
    pub command_args: Vec<String>,
    pub orig_core_rlim_cur: u64,
}

impl Phase2Handoff {
    /// Overwrites in-memory secret env values and command arguments before freeing.
    pub fn zeroize_secrets(&mut self) {
        for v in self.final_sandbox_env.values_mut() {
            v.zeroize();
        }
        self.final_sandbox_env.clear();
        for a in &mut self.command_args {
            a.zeroize();
        }
        self.command_args.clear();
    }
}

struct SocketPathGuard(PathBuf);

impl Drop for SocketPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Phase 1 (`network.mode: isolated`): binds `0600` AF_UNIX socket, spawns `sudo agentwrap-root <id>`,
/// verifies connecting Phase 2 via `SO_PEERCRED` + descendant + kernel netns + `NoNewPrivs`,
/// streams `Phase2Handoff`, immediately unlinks the socket, zeroizes secrets, and waits for exit.
pub fn run_phase1_handoff(mut payload: Phase2Handoff) -> Result<i32> {
    let (uid, gid) = current_ids();
    let aw_dir = ensure_agentwrap_runtime_subdir(&payload.xdg_runtime_dir, uid)?;

    let handoff_id = generate_handoff_id()?;
    let sock_path = aw_dir.join(format!("handoff-{handoff_id}.sock"));
    let _ = fs::remove_file(&sock_path);

    let listener = bind_private_socket(&sock_path)?;
    let sock_guard = SocketPathGuard(sock_path.clone());
    listener
        .set_nonblocking(true)
        .map_err(|e| Error::runtime(format!("failed setting socket nonblocking: {e}")))?;

    verify_root_entry(Path::new(COMPILED_SUDO_PATH), EntryKind::File)?;
    let mut sudo_child = Command::new(COMPILED_SUDO_PATH)
        .arg("--")
        .arg(COMPILED_ROOT_HELPER_PATH)
        .arg(handoff_id.as_str())
        .spawn()
        .map_err(|e| {
            Error::runtime(format!(
                "failed spawning {COMPILED_SUDO_PATH} {COMPILED_ROOT_HELPER_PATH}: {e}"
            ))
        })?;
    let sudo_pid = sudo_child.id() as i32;

    let stream = accept_verified_peer(&listener, &mut sudo_child, sudo_pid, uid, gid)?;
    let write_res = send_payload(&stream, &payload);

    // Immediately unlink socket and zeroize Phase 1's copy of secrets.
    // Keep the connected UnixStream FD alive as a liveness sentinel: if Phase 1 exits or is
    // terminated (SIGTERM/SIGKILL/timeout), kernel EOF signals Phase 2 to kill bwrap cleanly.
    drop(listener);
    drop(sock_guard);
    payload.zeroize_secrets();

    if let Err(err) = write_res {
        drop(stream);
        let _ = sudo_child.kill();
        let _ = sudo_child.wait();
        return Err(err);
    }

    // Wait for sudo -> agentwrap-root -> Phase 2 -> bwrap to exit and propagate exact status.
    // Forward SIGTERM to Phase 2 via the liveness socket (and sudo_pid best-effort) while continuing
    // to wait so Phase 2 terminates bwrap and cleans up stubs and /tmp before Phase 1 exits.
    let res = wait_child_forwarding_sigterm(&mut sudo_child, Some(stream.as_raw_fd()), "sudo child");
    drop(stream);
    res
}

/// Phase 2 (`--handoff-id=<32-hex>`): enforces kernel netns + `NoNewPrivs`, connects to Phase 1's
/// `AF_UNIX` socket, verifies peer UID/GID, receives & validates `Phase2Handoff`, and returns
/// the open liveness stream so Phase 2 terminates `bwrap` if Phase 1 dies.
pub fn receive_phase2_handoff(handoff_id: &HandoffId) -> Result<(Phase2Handoff, UnixStream)> {
    let (uid, gid) = current_ids();
    let euid = nix::unistd::geteuid();
    if uid.as_raw() == 0 || euid.as_raw() == 0 {
        return Err(Error::runtime(
            "Phase 2 refuses to execute as root (uid/euid 0)",
        ));
    }
    if !is_no_new_privs()? {
        return Err(Error::runtime(
            "Phase 2 requires PR_GET_NO_NEW_PRIVS == 1 (fail closed)",
        ));
    }
    if !is_in_netns(Path::new(COMPILED_NETNS_PATH), true)? {
        return Err(Error::runtime(format!(
            "Phase 2 refused: process is not inside kernel netns {}",
            COMPILED_NETNS_PATH
        )));
    }

    // Derive runtime dir directly from getuid(); never trust sudo-reset HOME/XDG_*.
    let runtime_dir = ensure_user_runtime_dir(uid)?;
    let aw_dir = ensure_agentwrap_runtime_subdir(&runtime_dir, uid)?;
    let sock_path = aw_dir.join(format!("handoff-{handoff_id}.sock"));

    let mut stream = UnixStream::connect(&sock_path).map_err(|e| {
        Error::runtime(format!(
            "Phase 2 failed connecting to handoff socket {}: {e}",
            sock_path.display()
        ))
    })?;

    let cred = getsockopt(&stream.as_fd(), PeerCredentials)
        .map_err(|e| Error::runtime(format!("Phase 2 SO_PEERCRED failed: {e}")))?;
    if cred.uid() != uid.as_raw() || cred.gid() != gid.as_raw() {
        return Err(Error::runtime(format!(
            "Phase 2 rejected handoff peer uid:gid {}:{} (expected {}:{})",
            cred.uid(),
            cred.gid(),
            uid.as_raw(),
            gid.as_raw()
        )));
    }

    // Wait via MSG_PEEK until Phase 1 finishes /proc/<pid>/ns/net verification and starts writing,
    // then lock PR_SET_DUMPABLE=0 before pulling any secret payload bytes into Phase 2 memory.
    wait_for_first_payload_byte(&stream)?;
    harden_process_dumpable()?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| Error::runtime(format!("Phase 2 failed reading handoff length: {e}")))?;
    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if payload_len == 0 || payload_len > MAX_HANDOFF_BYTES {
        return Err(Error::runtime(format!(
            "Phase 2 handoff payload length {payload_len} out of bounds (max {MAX_HANDOFF_BYTES})"
        )));
    }

    let mut raw = vec![0u8; payload_len];
    stream
        .read_exact(&mut raw)
        .map_err(|e| Error::runtime(format!("Phase 2 failed reading handoff payload: {e}")))?;

    let handoff: Phase2Handoff = serde_json::from_slice(&raw)
        .map_err(|e| Error::runtime(format!("Phase 2 invalid handoff JSON: {e}")))?;
    raw.zeroize();

    verify_phase2_payload(&handoff, uid)?;
    Ok((handoff, stream))
}

fn verify_phase2_payload(handoff: &Phase2Handoff, uid: Uid) -> Result<()> {
    // Cross-check host_home with passwd entry (allow overridden test HOME only if owned by uid).
    if !handoff.host_home.is_absolute() || handoff.host_home == Path::new("/") {
        return Err(Error::runtime("Phase 2 received invalid host_home"));
    }
    let pw_home = passwd_home(uid)?;
    if handoff.host_home != pw_home {
        let meta = fs::metadata(&handoff.host_home).map_err(|e| {
            Error::runtime(format!(
                "Phase 2 cannot verify custom host_home '{}': {e}",
                handoff.host_home.display()
            ))
        })?;
        if !meta.is_dir() || meta.uid() != uid.as_raw() {
            return Err(Error::runtime(format!(
                "Phase 2 rejected host_home '{}' not owned by uid {}",
                handoff.host_home.display(),
                uid.as_raw()
            )));
        }
    }

    verify_private_user_dir(&handoff.xdg_runtime_dir, uid)?;

    if handoff.final_sandbox_env.get("AGENTWRAP_SANDBOX").map(String::as_str) != Some("true") {
        return Err(Error::runtime(
            "Phase 2 invariant violation: AGENTWRAP_SANDBOX must be 'true'",
        ));
    }
    if handoff.final_sandbox_env.contains_key("AGENTWRAP_PROFILES") {
        return Err(Error::runtime(
            "Phase 2 invariant violation: AGENTWRAP_PROFILES must be stripped",
        ));
    }

    validate_merged_policy(&handoff.policy)?;
    Ok(())
}

fn bind_private_socket(path: &Path) -> Result<UnixListener> {
    // Temporarily tighten umask to 0177 so the socket inode is born 0600 (no race window).
    let prev = unsafe { libc::umask(0o177) };
    let res = UnixListener::bind(path);
    unsafe { libc::umask(prev) };

    let listener = res.map_err(|e| {
        Error::runtime(format!(
            "failed binding handoff socket {}: {e}",
            path.display()
        ))
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        Error::runtime(format!(
            "failed setting mode 0600 on handoff socket {}: {e}",
            path.display()
        ))
    })?;
    Ok(listener)
}

fn accept_verified_peer(
    listener: &UnixListener,
    sudo_child: &mut std::process::Child,
    sudo_pid: i32,
    uid: Uid,
    gid: Gid,
) -> Result<UnixStream> {
    let deadline = Instant::now() + Duration::from_secs(HANDOFF_TIMEOUT_SECS);
    let sudo_pidfd = try_pidfd_open(sudo_pid);

    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if verify_connecting_peer(&stream, sudo_pid, uid, gid).is_ok() {
                    return Ok(stream);
                }
                // Reject unexpected peer and keep listening until timeout or real Phase 2 connects.
                drop(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(status) = sudo_child
                    .try_wait()
                    .map_err(|we| Error::runtime(format!("wait on sudo failed: {we}")))?
                {
                    return Err(Error::runtime(format!(
                        "sudo agentwrap-root exited early before Phase 2 handoff (status {})",
                        exit_status_to_code(status)
                    )));
                }
                let now = Instant::now();
                if now >= deadline {
                    let _ = sudo_child.kill();
                    let _ = sudo_child.wait();
                    return Err(Error::runtime(format!(
                        "timed out after {HANDOFF_TIMEOUT_SECS}s waiting for Phase 2 handoff"
                    )));
                }
                let rem_ms = deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .min(i32::MAX as u128) as libc::c_int;
                let mut fds = [
                    libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: sudo_pidfd.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let (nfds, timeout_ms) = if sudo_pidfd.is_some() {
                    (2, rem_ms.max(1))
                } else {
                    (1, rem_ms.clamp(1, 2))
                };
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout_ms) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::Interrupted {
                        return Err(Error::runtime(format!("handoff socket poll failed: {err}")));
                    }
                }
            }
            Err(e) => {
                return Err(Error::runtime(format!(
                    "handoff socket accept failed: {e}"
                )));
            }
        }
    }
}

fn verify_connecting_peer(stream: &UnixStream, sudo_pid: i32, uid: Uid, gid: Gid) -> Result<()> {
    let cred = getsockopt(&stream.as_fd(), PeerCredentials)
        .map_err(|e| Error::runtime(format!("SO_PEERCRED failed: {e}")))?;
    if cred.uid() != uid.as_raw() || cred.gid() != gid.as_raw() {
        return Err(Error::runtime("handoff peer uid/gid mismatch"));
    }
    if !is_descendant_of(cred.pid(), sudo_pid)? {
        return Err(Error::runtime(
            "handoff peer is not a descendant of spawned sudo process",
        ));
    }
    verify_peer_isolation(cred.pid(), Path::new(COMPILED_NETNS_PATH))
}

fn wait_for_first_payload_byte(stream: &UnixStream) -> Result<()> {
    let mut byte = [0u8; 1];
    loop {
        let rc = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                byte.as_mut_ptr().cast(),
                1,
                libc::MSG_PEEK,
            )
        };
        if rc == 1 {
            return Ok(());
        }
        if rc == 0 {
            return Err(Error::runtime(
                "Phase 2 handoff peer closed connection before sending payload",
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(Error::runtime(format!(
            "Phase 2 failed waiting for handoff payload: {err}"
        )));
    }
}

fn send_payload(mut stream: &UnixStream, payload: &Phase2Handoff) -> Result<()> {
    stream
        .set_write_timeout(Some(Duration::from_secs(HANDOFF_TIMEOUT_SECS)))
        .map_err(|e| Error::runtime(format!("failed setting handoff write timeout: {e}")))?;

    let mut json = serde_json::to_vec(payload)
        .map_err(|e| Error::runtime(format!("failed serializing handoff payload: {e}")))?;
    if json.len() > MAX_HANDOFF_BYTES {
        json.zeroize();
        return Err(Error::runtime(format!(
            "handoff payload ({} bytes) exceeds {MAX_HANDOFF_BYTES} byte limit",
            json.len()
        )));
    }
    let len_bytes = (json.len() as u32).to_be_bytes();
    let write_res = stream.write_all(&len_bytes).and_then(|()| stream.write_all(&json));
    json.zeroize();
    write_res.map_err(|e| Error::runtime(format!("failed writing handoff payload: {e}")))?;
    Ok(())
}

fn generate_handoff_id() -> Result<HandoffId> {
    HandoffId::parse(&random_hex_128()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_32_hex_handoff_ids() {
        let a = generate_handoff_id().unwrap();
        let b = generate_handoff_id().unwrap();
        assert_eq!(a.as_str().len(), 32);
        assert_eq!(b.as_str().len(), 32);
        assert_ne!(a, b);
    }
}
