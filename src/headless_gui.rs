//! Built-in in-sandbox headless GUI supervisor (`agentwrap --internal-headless-gui`).
//!
//! Launches a headless Weston compositor (Wayland + Xwayland, GPU-accelerated via `--use-gl`
//! whenever `/dev/dri/renderD*` is present) and an optional isolated `dbus-daemon --session`,
//! each in its own session (`setsid`) with `stdin=/dev/null` and stdout/stderr redirected to
//! private temp logs, then runs `<COMMAND> [ARGS...]` directly with 100% untouched
//! `stdin`/`stdout`/`stderr` so ACP JSON-RPC streams, pipes, and interactive TTYs never receive
//! bytes from Weston, Xwayland, `dbus-daemon`, or D-Bus activated services.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::unistd::Uid;

use crate::cli::CommandInvocation;
use crate::error::{Error, Result};
use crate::process::wait_child_forwarding_sigterm;

const WESTON_READY_TIMEOUT: Duration = Duration::from_secs(5);
const DBUS_READY_TIMEOUT: Duration = Duration::from_secs(2);
const DAEMON_POLL_INTERVAL: Duration = Duration::from_millis(20);
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DAEMON_LOG_BYTES: usize = 8192;
const X11_UNIX_DIR: &str = "/tmp/.X11-unix";

struct BackgroundDaemon {
    child: Child,
    pgid: i32,
    cleanup_paths: Vec<PathBuf>,
    log_path: PathBuf,
}

impl BackgroundDaemon {
    fn read_log_tail(&self) -> String {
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
        let _ = fs::remove_file(&self.log_path);
    }
}

/// Runs `<COMMAND> [ARGS...]` inside an active sandbox under a headless Weston + isolated D-Bus session.
pub fn run_internal_headless_gui(command: CommandInvocation) -> Result<i32> {
    verify_inside_sandbox(std::env::var("AGENTWRAP_SANDBOX").ok().as_deref())?;

    let runtime_dir = ensure_sandbox_runtime_dir()?;
    ensure_x11_unix_dir(Path::new(X11_UNIX_DIR))?;
    let pre_x11 = snapshot_x11_sockets(Path::new(X11_UNIX_DIR));

    let pid = std::process::id();
    let wayland_display = format!("wayland-aw-{pid}");
    let wayland_sock = runtime_dir.join(&wayland_display);
    let weston_log = PathBuf::from(format!("/tmp/.agentwrap-weston-{pid}.log"));

    let mut weston_guard = spawn_weston(
        &runtime_dir,
        &wayland_display,
        &wayland_sock,
        &weston_log,
        has_dri_render_node(Path::new("/dev/dri")),
    )?;

    let display = wait_for_compositor(
        &mut weston_guard,
        &wayland_sock,
        Path::new(X11_UNIX_DIR),
        &pre_x11,
        WESTON_READY_TIMEOUT,
    )?;

    let dbus_sock = runtime_dir.join(format!("dbus-aw-{pid}.sock"));
    let dbus_log = PathBuf::from(format!("/tmp/.agentwrap-dbus-{pid}.log"));
    let dbus_guard = spawn_dbus_daemon(&runtime_dir, &wayland_display, &display, &dbus_sock, &dbus_log)?;

    // Launch target directly so stdin/stdout/stderr stay 100% exclusive to the target process
    // (never inherited by Weston, Xwayland, dbus-daemon, or D-Bus activated services).
    let mut target_cmd = Command::new(&command.program);
    target_cmd
        .args(&command.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("WAYLAND_DISPLAY", &wayland_display)
        .env("DISPLAY", &display);
    if dbus_guard.is_some() {
        target_cmd.env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", dbus_sock.display()),
        );
    }

    let mut child = target_cmd.spawn().map_err(|e| {
        Error::runtime(format!("failed to spawn '{}': {e}", command.program))
    })?;

    let exit_code = wait_child_forwarding_sigterm(&mut child, None, &command.program)?;
    drop(dbus_guard);
    drop(weston_guard);
    Ok(exit_code)
}

fn verify_inside_sandbox(sandbox_env: Option<&str>) -> Result<()> {
    if sandbox_env != Some("true") {
        return Err(Error::runtime(
            "--internal-headless-gui is an internal entrypoint for sandboxed execution only",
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

fn ensure_x11_unix_dir(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        fs::create_dir_all(dir).map_err(|e| {
            Error::runtime(format!("failed creating '{}': {e}", dir.display()))
        })?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o1777));
    }
    Ok(())
}

fn has_dri_render_node(dri_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dri_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("renderD"))
    })
}

fn spawn_weston(
    runtime_dir: &Path,
    wayland_display: &str,
    wayland_sock: &Path,
    log_path: &Path,
    use_gl: bool,
) -> Result<BackgroundDaemon> {
    let (log_out, log_err) = open_private_log(log_path, "weston")?;

    let mut cmd = Command::new("weston");
    cmd.arg("--backend=headless");
    if use_gl {
        cmd.arg("--use-gl");
    }
    cmd.arg("--xwayland")
        .arg(format!("--socket={wayland_display}"))
        .arg("--idle-time=0")
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    // Isolate Weston + Xwayland in their own session/pgid so they never touch stdin/TTY
    // and can be terminated together cleanly on exit.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(log_path);
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::runtime(
                "headless GUI requires 'weston' in PATH (install weston, or disable via gpu.headless_gui: none / --headless-gui none)",
            )
        } else {
            Error::runtime(format!("failed to start weston: {e}"))
        }
    })?;
    let pgid = child.id() as i32;
    let mut lock = wayland_sock.as_os_str().to_os_string();
    lock.push(".lock");

    Ok(BackgroundDaemon {
        child,
        pgid,
        cleanup_paths: vec![wayland_sock.to_path_buf(), PathBuf::from(lock)],
        log_path: log_path.to_path_buf(),
    })
}

fn spawn_dbus_daemon(
    runtime_dir: &Path,
    wayland_display: &str,
    display: &str,
    dbus_sock: &Path,
    log_path: &Path,
) -> Result<Option<BackgroundDaemon>> {
    let Some(dbus_bin) = find_in_path("dbus-daemon") else {
        return Ok(None);
    };
    let _ = fs::remove_file(dbus_sock);
    let (log_out, log_err) = open_private_log(log_path, "dbus-daemon")?;

    let address = format!("unix:path={}", dbus_sock.display());
    let mut cmd = Command::new(dbus_bin);
    cmd.arg("--session")
        .arg("--nofork")
        .arg("--nopidfile")
        .arg(format!("--address={address}"))
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("WAYLAND_DISPLAY", wayland_display)
        .env("DISPLAY", display)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    // Isolate dbus-daemon and any D-Bus activated services in their own session/pgid with
    // redirected stdio so activated services can never write to the target's stdout/stderr.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(log_path);
        Error::runtime(format!("failed to start dbus-daemon: {e}"))
    })?;
    let pgid = child.id() as i32;
    let mut guard = BackgroundDaemon {
        child,
        pgid,
        cleanup_paths: vec![dbus_sock.to_path_buf()],
        log_path: log_path.to_path_buf(),
    };

    let deadline = Instant::now() + DBUS_READY_TIMEOUT;
    loop {
        if let Some(status) = guard
            .child
            .try_wait()
            .map_err(|e| Error::runtime(format!("failed polling dbus-daemon status: {e}")))?
        {
            let log = guard.read_log_tail();
            return Err(Error::runtime(format!(
                "dbus-daemon exited prematurely ({status}){}",
                format_log_suffix(&log)
            )));
        }
        if is_unix_socket(dbus_sock) {
            return Ok(Some(guard));
        }
        if Instant::now() >= deadline {
            let log = guard.read_log_tail();
            return Err(Error::runtime(format!(
                "timed out waiting for dbus-daemon socket '{}'{}",
                dbus_sock.display(),
                format_log_suffix(&log)
            )));
        }
        std::thread::sleep(DAEMON_POLL_INTERVAL);
    }
}

fn open_private_log(log_path: &Path, label: &str) -> Result<(fs::File, fs::File)> {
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

fn wait_for_compositor(
    weston: &mut BackgroundDaemon,
    wayland_sock: &Path,
    x11_dir: &Path,
    pre_x11: &BTreeSet<String>,
    timeout: Duration,
) -> Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = weston
            .child
            .try_wait()
            .map_err(|e| Error::runtime(format!("failed polling weston status: {e}")))?
        {
            let log = weston.read_log_tail();
            return Err(Error::runtime(format!(
                "weston exited prematurely ({status}){}",
                format_log_suffix(&log)
            )));
        }

        if is_unix_socket(wayland_sock) {
            if let Some(display) = find_new_x11_display(x11_dir, pre_x11) {
                return Ok(display);
            }
        }

        if Instant::now() >= deadline {
            let log = weston.read_log_tail();
            let what = if is_unix_socket(wayland_sock) {
                "Xwayland socket in /tmp/.X11-unix"
            } else {
                "Wayland socket"
            };
            return Err(Error::runtime(format!(
                "timed out waiting for {what}{}",
                format_log_suffix(&log)
            )));
        }
        std::thread::sleep(DAEMON_POLL_INTERVAL);
    }
}

fn format_log_suffix(log: &str) -> String {
    if log.is_empty() {
        String::new()
    } else {
        format!(":\n{log}")
    }
}

fn is_unix_socket(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

fn snapshot_x11_sockets(x11_dir: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Ok(entries) = fs::read_dir(x11_dir) else {
        return set;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if parse_x11_socket_num(name_str).is_some() && is_unix_socket(&entry.path()) {
            set.insert(name_str.to_string());
        }
    }
    set
}

fn find_new_x11_display(x11_dir: &Path, pre_x11: &BTreeSet<String>) -> Option<String> {
    let entries = fs::read_dir(x11_dir).ok()?;
    let mut found: Vec<(u32, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if pre_x11.contains(name_str) {
            continue;
        }
        if let Some(num) = parse_x11_socket_num(name_str) {
            if is_unix_socket(&entry.path()) {
                found.push((num, format!(":{num}")));
            }
        }
    }
    found.sort_by_key(|(num, _)| *num);
    found.into_iter().next().map(|(_, display)| display)
}

fn parse_x11_socket_num(name: &str) -> Option<u32> {
    let rest = name.strip_prefix('X')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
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
    use std::os::unix::net::UnixListener;

    #[test]
    fn parses_x11_socket_names_and_detects_new_display_socket() {
        assert_eq!(parse_x11_socket_num("X0"), Some(0));
        assert_eq!(parse_x11_socket_num("X12"), Some(12));
        assert_eq!(parse_x11_socket_num("X"), None);
        assert_eq!(parse_x11_socket_num("Xfoo"), None);
        assert_eq!(parse_x11_socket_num("wayland-0"), None);

        let tmp = tempfile::tempdir().unwrap();
        let _x0 = UnixListener::bind(tmp.path().join("X0")).unwrap();
        let pre = snapshot_x11_sockets(tmp.path());
        assert!(pre.contains("X0"));
        assert_eq!(find_new_x11_display(tmp.path(), &pre), None);

        let _x1 = UnixListener::bind(tmp.path().join("X1")).unwrap();
        assert_eq!(
            find_new_x11_display(tmp.path(), &pre),
            Some(":1".to_string())
        );
    }

    #[test]
    fn refuses_internal_headless_gui_outside_sandbox() {
        assert!(verify_inside_sandbox(None).is_err());
        assert!(verify_inside_sandbox(Some("false")).is_err());
        assert!(verify_inside_sandbox(Some("true")).is_ok());
    }
}
