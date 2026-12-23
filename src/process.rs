use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

static SIGTERM_TARGET_PID: AtomicI32 = AtomicI32::new(0);
static SIGTERM_NOTIFY_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_sigterm(sig: libc::c_int) {
    let fd = SIGTERM_NOTIFY_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = b'T';
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
        }
    }
    let pid = SIGTERM_TARGET_PID.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

const GUARDED_SIGNALS: &[libc::c_int] = &[
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
];

/// Resets `SIGCHLD` to `SIG_DFL` so an inherited `SIG_IGN` from the caller cannot
/// cause the kernel to auto-reap child processes and break `waitpid` (`ECHILD`).
pub fn reset_sigchld_default() -> Result<()> {
    let prev = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    if prev == libc::SIG_ERR {
        return Err(Error::runtime(format!(
            "failed resetting SIGCHLD to SIG_DFL: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// RAII guard blocking `SIGHUP`, `SIGINT`, `SIGQUIT`, and `SIGTERM` across critical
/// sections (such as stub reservation and cleanup) so signals cannot interrupt between
/// filesystem mutation and registry persistence.
pub struct SignalMaskGuard {
    prev_mask: libc::sigset_t,
}

impl SignalMaskGuard {
    pub fn block_termination_signals() -> Result<Self> {
        let mut block: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut prev_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut block);
            for &sig in GUARDED_SIGNALS {
                libc::sigaddset(&mut block, sig);
            }
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut prev_mask);
            if rc != 0 {
                return Err(Error::runtime(format!(
                    "pthread_sigmask(SIG_BLOCK) failed: {}",
                    std::io::Error::from_raw_os_error(rc)
                )));
            }
        }
        Ok(Self { prev_mask })
    }
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.prev_mask, std::ptr::null_mut());
        }
    }
}

/// RAII guard that catches `SIGTERM` and `SIGHUP` while waiting on a child process, forwarding
/// them to `target_pid` and/or writing a wakeup byte to `notify_fd` (async-signal-safe) so the
/// parent keeps waiting until the child finishes cleanup instead of dying immediately.
pub struct SigtermForwardGuard {
    prev_term: libc::sigaction,
    prev_hup: libc::sigaction,
}

impl SigtermForwardGuard {
    pub fn install(target_pid: i32, notify_fd: Option<i32>) -> Result<Self> {
        SIGTERM_TARGET_PID.store(target_pid, Ordering::SeqCst);
        SIGTERM_NOTIFY_FD.store(notify_fd.unwrap_or(-1), Ordering::SeqCst);

        let mut new_action: libc::sigaction = unsafe { std::mem::zeroed() };
        new_action.sa_sigaction = handle_sigterm as *const () as usize;
        new_action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut new_action.sa_mask);
        }

        let mut prev_term: libc::sigaction = unsafe { std::mem::zeroed() };
        let rc_term = unsafe { libc::sigaction(libc::SIGTERM, &new_action, &mut prev_term) };
        if rc_term != 0 {
            SIGTERM_TARGET_PID.store(0, Ordering::SeqCst);
            SIGTERM_NOTIFY_FD.store(-1, Ordering::SeqCst);
            return Err(Error::runtime(format!(
                "sigaction(SIGTERM) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut prev_hup: libc::sigaction = unsafe { std::mem::zeroed() };
        let rc_hup = unsafe { libc::sigaction(libc::SIGHUP, &new_action, &mut prev_hup) };
        if rc_hup != 0 {
            unsafe {
                libc::sigaction(libc::SIGTERM, &prev_term, std::ptr::null_mut());
            }
            SIGTERM_TARGET_PID.store(0, Ordering::SeqCst);
            SIGTERM_NOTIFY_FD.store(-1, Ordering::SeqCst);
            return Err(Error::runtime(format!(
                "sigaction(SIGHUP) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self {
            prev_term,
            prev_hup,
        })
    }
}

impl Drop for SigtermForwardGuard {
    fn drop(&mut self) {
        unsafe {
            libc::sigaction(libc::SIGHUP, &self.prev_hup, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.prev_term, std::ptr::null_mut());
        }
        SIGTERM_TARGET_PID.store(0, Ordering::SeqCst);
        SIGTERM_NOTIFY_FD.store(-1, Ordering::SeqCst);
    }
}

struct SigintIgnoreGuard(libc::sighandler_t);

impl SigintIgnoreGuard {
    fn install() -> Self {
        Self(unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) })
    }
}

impl Drop for SigintIgnoreGuard {
    fn drop(&mut self) {
        unsafe {
            libc::signal(libc::SIGINT, self.0);
        }
    }
}

/// Opens a Linux `pidfd` for `pid` (`O_CLOEXEC`), returning `None` if unsupported (`ENOSYS`).
pub fn try_pidfd_open(pid: i32) -> Option<OwnedFd> {
    if pid <= 0 {
        return None;
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        return None;
    }
    Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Waits for `child` while forwarding `SIGTERM` (and optional wakeup byte to `notify_fd`)
/// and ignoring interactive `SIGINT` so foreground process-group delivery reaches the child.
pub fn wait_child_forwarding_sigterm(
    child: &mut Child,
    notify_fd: Option<i32>,
    label: &str,
) -> Result<i32> {
    let _term_guard = SigtermForwardGuard::install(child.id() as i32, notify_fd)?;
    let _int_guard = SigintIgnoreGuard::install();
    let status = child
        .wait()
        .map_err(|e| Error::runtime(format!("failed waiting for {label}: {e}")))?;
    Ok(exit_status_to_code(status))
}

/// Waits for `child` while monitoring an optional Phase 1->2 liveness socket (killing `child`
/// cleanly on EOF or `'T'` wakeup) and forwarding `SIGTERM`. Uses `pidfd` + `poll` on Linux 5.3+
/// to avoid spawning a background monitor thread per launch.
pub fn wait_child_with_liveness(
    child: &mut Child,
    parent_liveness: Option<UnixStream>,
    label: &str,
) -> Result<i32> {
    let Some(liveness) = parent_liveness else {
        return wait_child_forwarding_sigterm(child, None, label);
    };

    let child_pid = child.id() as i32;
    let _term_guard = SigtermForwardGuard::install(child_pid, None)?;
    let _int_guard = SigintIgnoreGuard::install();

    if let Some(pidfd) = try_pidfd_open(child_pid) {
        let mut fds = [
            libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: liveness.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        loop {
            fds[0].revents = 0;
            fds[1].revents = 0;
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if fds[0].revents != 0 {
                break;
            }
            if fds[1].revents != 0 {
                terminate_child_gracefully(child_pid, &pidfd);
                break;
            }
        }

        let status = child
            .wait()
            .map_err(|e| Error::runtime(format!("failed waiting for {label}: {e}")))?;
        return Ok(exit_status_to_code(status));
    }

    // Fallback for kernels without pidfd_open (< 5.3).
    let child_done = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::clone(&child_done);
    std::thread::spawn(move || monitor_liveness_fallback(liveness, child_pid, done_flag));

    let status = child
        .wait()
        .map_err(|e| Error::runtime(format!("failed waiting for {label}: {e}")))?;
    child_done.store(true, Ordering::SeqCst);
    Ok(exit_status_to_code(status))
}

fn terminate_child_gracefully(child_pid: i32, pidfd: &OwnedFd) {
    unsafe {
        libc::kill(child_pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let now = Instant::now();
        if now >= deadline {
            unsafe {
                libc::kill(child_pid, libc::SIGKILL);
            }
            return;
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
        if rc > 0 {
            return;
        }
        if rc < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
    }
}

fn monitor_liveness_fallback(
    mut stream: UnixStream,
    child_pid: i32,
    child_done: Arc<AtomicBool>,
) {
    use std::io::Read as _;
    let mut byte = [0u8; 1];
    let _ = stream.read(&mut byte);
    if child_done.load(Ordering::SeqCst) {
        return;
    }
    unsafe {
        libc::kill(child_pid, libc::SIGTERM);
    }
    for _ in 0..40 {
        if child_done.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !child_done.load(Ordering::SeqCst) {
        unsafe {
            libc::kill(child_pid, libc::SIGKILL);
        }
    }
}

/// Converts a Unix `ExitStatus` into a standard shell exit code (`128 + signal` on signal).
pub fn exit_status_to_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    if let Some(sig) = status.signal() {
        return 128 + sig;
    }
    1
}

/// Checks `prctl(PR_GET_NO_NEW_PRIVS) == 1`.
pub fn is_no_new_privs() -> Result<bool> {
    let rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if rc < 0 {
        return Err(Error::runtime(format!(
            "prctl(PR_GET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(rc == 1)
}

/// Sets soft `RLIMIT_CORE = 0` while preserving `rlim_max`, returning the original soft limit
/// so `bwrap`'s `pre_exec` can restore core dumps for inner sandboxed processes.
pub fn disable_core_dumps() -> Result<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) };
    if rc != 0 {
        return Err(Error::runtime(format!(
            "getrlimit(RLIMIT_CORE) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let orig_cur = lim.rlim_cur;
    lim.rlim_cur = 0;
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) };
    if rc != 0 {
        return Err(Error::runtime(format!(
            "setrlimit(RLIMIT_CORE, cur=0) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(orig_cur)
}

/// Restores soft `RLIMIT_CORE` (clamped to current `rlim_max`) between `fork` and `exec` of `bwrap`.
/// Uses only async-signal-safe syscalls (`getrlimit`, `setrlimit`).
pub fn restore_core_dump_soft_limit(orig_cur: u64) -> std::io::Result<()> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    lim.rlim_cur = orig_cur.min(lim.rlim_max);
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Disables core dumps and ptrace attachability (`PR_SET_DUMPABLE=0`, soft `RLIMIT_CORE=0`).
pub fn harden_process_dumpable() -> Result<()> {
    let _ = disable_core_dumps()?;
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(Error::runtime(format!(
            "prctl(PR_SET_DUMPABLE, 0) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Checks if `pid` is equal to or a descendant of `ancestor_pid` by walking `/proc/<p>/stat`.
pub fn is_descendant_of(pid: i32, ancestor_pid: i32) -> Result<bool> {
    if pid <= 0 || ancestor_pid <= 0 {
        return Ok(false);
    }
    let mut cur = pid;
    for _ in 0..64 {
        if cur == ancestor_pid {
            return Ok(true);
        }
        if cur <= 1 {
            return Ok(false);
        }
        let Some((ppid, _)) = read_proc_stat_ppid_and_start(cur)? else {
            return Ok(false);
        };
        if ppid == cur {
            return Ok(false);
        }
        cur = ppid;
    }
    Ok(false)
}

/// Returns the process start time (field 22 of `/proc/<pid>/stat`), or `None` if PID is dead.
pub fn proc_start_time(pid: i32) -> Result<Option<u64>> {
    if pid <= 0 {
        return Ok(None);
    }
    Ok(read_proc_stat_ppid_and_start(pid)?.map(|(_, start)| start))
}

fn read_proc_stat_ppid_and_start(pid: i32) -> Result<Option<(i32, u64)>> {
    let path = format!("/proc/{pid}/stat");
    let content = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::runtime(format!("cannot read {path}: {e}"))),
    };
    parse_proc_stat(&content)
        .map(Some)
        .map_err(|e| Error::runtime(format!("{path}: {e}")))
}

fn parse_proc_stat(content: &str) -> Result<(i32, u64)> {
    // Field 2 (comm) is enclosed in parentheses and may contain spaces or ')'.
    // Find the last ')' and parse subsequent whitespace-separated fields (starting at field 3 = state).
    let close = content
        .rfind(')')
        .ok_or_else(|| Error::runtime("malformed /proc/<pid>/stat"))?;
    let rest = content[close + 1..].trim();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] = state (field 3), fields[1] = ppid (field 4), ..., fields[19] = starttime (field 22).
    if fields.len() <= 19 {
        return Err(Error::runtime("truncated /proc/<pid>/stat"));
    }
    let ppid: i32 = fields[1]
        .parse()
        .map_err(|_| Error::runtime("invalid ppid in /proc/<pid>/stat"))?;
    let starttime: u64 = fields[19]
        .parse()
        .map_err(|_| Error::runtime("invalid starttime in /proc/<pid>/stat"))?;
    Ok((ppid, starttime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_parens_in_comm() {
        let sample = "1234 (weird (comm) name) S 42 1234 1234 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 12345 100";
        let (ppid, start) = parse_proc_stat(sample).unwrap();
        assert_eq!(ppid, 42);
        assert_eq!(start, 987654);
    }

    #[test]
    fn current_process_start_time_is_present() {
        let pid = std::process::id() as i32;
        assert!(proc_start_time(pid).unwrap().is_some());
        assert!(is_descendant_of(pid, pid).unwrap());
    }

    #[test]
    fn signal_mask_guard_and_sigchld_reset_succeed() {
        reset_sigchld_default().unwrap();
        let guard = SignalMaskGuard::block_termination_signals().unwrap();
        let mut current: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            assert_eq!(libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut current), 0);
            assert_eq!(libc::sigismember(&current, libc::SIGTERM), 1);
            assert_eq!(libc::sigismember(&current, libc::SIGHUP), 1);
        }
        drop(guard);
    }
}
