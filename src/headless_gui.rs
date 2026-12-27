//! Built-in in-sandbox headless GUI daemon management (Weston Wayland + Xwayland + isolated D-Bus).
//!
//! Supervised by [`crate::session::run_internal_session`]. Each background daemon runs in its own
//! session (`setsid`) with `stdin=/dev/null` and stdout/stderr redirected to private temp logs so
//! the target command keeps 100% untouched `stdin`/`stdout`/`stderr`.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::session::{
    find_in_path, format_log_suffix, is_unix_socket, open_private_log, BackgroundDaemon,
    DAEMON_POLL_INTERVAL,
};

const WESTON_READY_TIMEOUT: Duration = Duration::from_secs(5);
const DBUS_READY_TIMEOUT: Duration = Duration::from_secs(2);
const X11_UNIX_DIR: &str = "/tmp/.X11-unix";

/// Running headless Weston + optional isolated `dbus-daemon` session and its exported env vars.
pub(crate) struct HeadlessGuiSession {
    // Drop order: terminate D-Bus before Weston.
    _dbus: Option<BackgroundDaemon>,
    _weston: BackgroundDaemon,
    env: Vec<(String, String)>,
}

impl HeadlessGuiSession {
    pub(crate) fn env_vars(&self) -> &[(String, String)] {
        &self.env
    }
}

/// Starts headless Weston (Wayland + Xwayland) and an optional isolated `dbus-daemon --session`.
pub(crate) fn start_headless_gui(runtime_dir: &Path, pid: u32) -> Result<HeadlessGuiSession> {
    ensure_x11_unix_dir(Path::new(X11_UNIX_DIR))?;
    let pre_x11 = snapshot_x11_sockets(Path::new(X11_UNIX_DIR));

    let wayland_display = format!("wayland-aw-{pid}");
    let wayland_sock = runtime_dir.join(&wayland_display);
    let weston_log = PathBuf::from(format!("/tmp/.agentwrap-weston-{pid}.log"));

    let mut weston = spawn_weston(
        runtime_dir,
        &wayland_display,
        &wayland_sock,
        &weston_log,
        has_dri_render_node(Path::new("/dev/dri")),
    )?;

    let display = wait_for_compositor(
        &mut weston,
        &wayland_sock,
        Path::new(X11_UNIX_DIR),
        &pre_x11,
        WESTON_READY_TIMEOUT,
    )?;

    let dbus_sock = runtime_dir.join(format!("dbus-aw-{pid}.sock"));
    let dbus_log = PathBuf::from(format!("/tmp/.agentwrap-dbus-{pid}.log"));
    let dbus = spawn_dbus_daemon(runtime_dir, &wayland_display, &display, &dbus_sock, &dbus_log)?;

    let mut env = vec![
        ("WAYLAND_DISPLAY".to_string(), wayland_display),
        ("DISPLAY".to_string(), display),
    ];
    if dbus.is_some() {
        env.push((
            "DBUS_SESSION_BUS_ADDRESS".to_string(),
            format!("unix:path={}", dbus_sock.display()),
        ));
    }

    Ok(HeadlessGuiSession {
        _dbus: dbus,
        _weston: weston,
        env,
    })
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
        cleanup_dirs: Vec::new(),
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
        cleanup_dirs: Vec::new(),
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
}
