//! Built-in in-sandbox session supervisor (`agentwrap --internal-session [--gui] [--audio] -- <CMD>`).
//!
//! Supervises optional headless GUI (Weston + Xwayland + isolated D-Bus) and/or isolated virtual
//! audio (sandbox-local PipeWire + WirePlumber or PulseAudio null sink) inside the sandbox's
//! private `XDG_RUNTIME_DIR`. Every background daemon runs in its own session (`setsid`) with
//! `stdin=/dev/null` and stdout/stderr redirected to private temp logs, so `<COMMAND> [ARGS...]`
//! keeps 100% exclusive `stdin`/`stdout`/`stderr` (safe for ACP JSON-RPC, pipes, and TTYs).

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::unistd::Uid;

use crate::audio::start_virtual_audio;
use crate::cli::CommandInvocation;
use crate::error::{Error, Result};
use crate::headless_gui::start_headless_gui;
use crate::process::wait_child_forwarding_sigterm;

pub(crate) const DAEMON_POLL_INTERVAL: Duration = Duration::from_millis(20);
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DAEMON_LOG_BYTES: usize = 8192;

/// Orthogonal in-sandbox session features supervised by `--internal-session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionFeatures {
    pub gui: bool,
    pub audio: bool,
}

impl SessionFeatures {
    pub fn any(self) -> bool {
        self.gui || self.audio
    }
}

/// RAII guard for a supervised background daemon running in its own `setsid` process group.
pub(crate) struct BackgroundDaemon {
    pub(crate) child: Child,
    pub(crate) pgid: i32,
    pub(crate) cleanup_paths: Vec<PathBuf>,
    pub(crate) cleanup_dirs: Vec<PathBuf>,
    pub(crate) log_path: PathBuf,
}

impl BackgroundDaemon {
    pub(crate) fn read_log_tail(&self) -> String {
        let Ok(bytes) = fs::read(&self.log_path) else {
            return String::new();
        };
        let slice = if bytes.len() > MAX_DAEMON_LOG_BYTES {
            &bytes[bytes.len() - MAX_DAEMON_LOG_BYTES..]
        } else {
            &bytes[..]
        };
        String::from_utf8_lossy(slice).trim().to_string()
    }
}

impl Drop for BackgroundDaemon {
    fn drop(&mut self) {
        if self.pgid > 0 {
            unsafe {
                libc::kill(-self.pgid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + DAEMON_STOP_TIMEOUT;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        if self.pgid > 0 {
                            unsafe {
                                libc::kill(-self.pgid, libc::SIGKILL);
                            }
                        }
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        break;
                    }
                    std::thread::sleep(DAEMON_POLL_INTERVAL);
                }
            }
        }
        for path in &self.cleanup_paths {
            let _ = fs::remove_file(path);
        }
        for dir in &self.cleanup_dirs {
            let _ = fs::remove_dir_all(dir);
        }
        let _ = fs::remove_file(&self.log_path);
    }
}

/// Runs `<COMMAND> [ARGS...]` inside an active sandbox with the requested headless GUI and/or
/// virtual audio daemons supervised cleanly around it.
pub fn run_internal_session(features: SessionFeatures, command: CommandInvocation) -> Result<i32> {
    verify_inside_sandbox(std::env::var("AGENTWRAP_SANDBOX").ok().as_deref())?;
    if !features.any() {
        return Err(Error::usage(
            "--internal-session requires at least one of --gui or --audio",
        ));
    }

    let runtime_dir = ensure_sandbox_runtime_dir()?;
    let pid = std::process::id();

    let gui_session = if features.gui {
        Some(start_headless_gui(&runtime_dir, pid)?)
    } else {
        None
    };

    let audio_session = if features.audio {
        Some(start_virtual_audio(&runtime_dir, pid)?)
    } else {
        None
    };

    // Launch target directly so stdin/stdout/stderr stay 100% exclusive to the target process.
    let mut target_cmd = Command::new(&command.program);
    target_cmd
        .args(&command.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env("XDG_RUNTIME_DIR", &runtime_dir);

    if let Some(ref gui) = gui_session {
        for (k, v) in gui.env_vars() {
            target_cmd.env(k, v);
        }
    }
    if let Some(ref audio) = audio_session {
        for (k, v) in audio.env_vars() {
            target_cmd.env(k, v);
        }
    }

    let mut child = target_cmd
        .spawn()
        .map_err(|e| Error::runtime(format!("failed to spawn '{}': {e}", command.program)))?;

    let exit_code = wait_child_forwarding_sigterm(&mut child, None, &command.program)?;
    drop(audio_session);
    drop(gui_session);
    Ok(exit_code)
}

pub(crate) fn verify_inside_sandbox(sandbox_env: Option<&str>) -> Result<()> {
    if sandbox_env != Some("true") {
        return Err(Error::runtime(
            "--internal-session is an internal entrypoint for sandboxed execution only",
        ));
    }
    Ok(())
}

fn ensure_sandbox_runtime_dir() -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", Uid::current().as_raw())));
    if !dir.is_dir() {
        fs::create_dir_all(&dir).map_err(|e| {
            Error::runtime(format!(
                "failed creating XDG_RUNTIME_DIR '{}': {e}",
                dir.display()
            ))
        })?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            Error::runtime(format!(
                "failed setting 0700 on XDG_RUNTIME_DIR '{}': {e}",
                dir.display()
            ))
        })?;
    }
    Ok(dir)
}

pub(crate) fn open_private_log(log_path: &Path, label: &str) -> Result<(fs::File, fs::File)> {
    let log_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(log_path)
        .map_err(|e| {
            Error::runtime(format!(
                "failed creating {label} log '{}': {e}",
                log_path.display()
            ))
        })?;
    let log_err = log_out.try_clone().map_err(|e| {
        Error::runtime(format!("failed duplicating {label} log descriptor: {e}"))
    })?;
    Ok((log_out, log_err))
}

pub(crate) fn format_log_suffix(log: &str) -> String {
    if log.is_empty() {
        String::new()
    } else {
        format!(":\n{log}")
    }
}

pub(crate) fn is_unix_socket(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

pub(crate) fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_internal_session_outside_sandbox() {
        assert!(verify_inside_sandbox(None).is_err());
        assert!(verify_inside_sandbox(Some("false")).is_err());
        assert!(verify_inside_sandbox(Some("true")).is_ok());
    }
}
