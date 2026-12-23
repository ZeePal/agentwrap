//! Ref-counted host mountpoint stubs for `if_missing: reserve` rules inside writable roots.
//!
//! Protocol:
//! - Tracks per-user leases in `<xdg_runtime_dir>/agentwrap/stubs/` (`0700`) under `SignalMaskGuard`
//!   + exclusive `flock`, recording `(pid, proc_start_time, anchor_root, rel_path, kind, dev, ino)`.
//! - Walks from the verified writable root using `openat(O_PATH | O_NOFOLLOW | O_DIRECTORY)` and
//!   pins both `parent_fd` and `leaf_fd` in memory; pre-existing real user files are never deleted.
//! - On exit (and startup recovery after `SIGKILL`), prunes dead PIDs using `/proc/<pid>/stat` start
//!   time (defeating PID reuse) and calls `unlinkat(parent_fd, leaf_name)` only when leases reach 0
//!   and `fstat`/`fstatat` confirm identical `(dev, ino)` (plus `size == 0 && nlink == 1` for files).

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use nix::unistd::Uid;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fs::symlink::fstat_fd;
use crate::paths::{ensure_agentwrap_runtime_subdir, ensure_private_dir};
use crate::policy::EntryKind;
use crate::process::{proc_start_time, SignalMaskGuard};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StubLease {
    pid: i32,
    start_time: u64,
    anchor_root: PathBuf,
    rel_path: PathBuf,
    kind: EntryKind,
    #[serde(default)]
    dev: Option<u64>,
    #[serde(default)]
    ino: Option<u64>,
}

/// In-memory `O_PATH` parent + leaf descriptors held by the owning `StubGuard` so cleanup
/// verifies `(dev, ino)` and `nlink == 1` directly on `parent_fd` without re-walking host paths.
#[derive(Debug)]
struct PinnedStub {
    anchor_root: PathBuf,
    rel_path: PathBuf,
    leaf_name: CString,
    kind: EntryKind,
    parent_fd: OwnedFd,
    leaf_fd: OwnedFd,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone)]
pub struct ReservedStub {
    pub path: PathBuf,
    pub kind: EntryKind,
}

/// RAII guard holding our ref-counted leases and pinned `O_PATH` descriptors for synthetic
/// `if_missing: reserve` stubs.
#[derive(Debug)]
pub struct StubGuard {
    stubs_dir: PathBuf,
    pid: i32,
    start_time: u64,
    active: bool,
    has_leases: bool,
    pinned_stubs: Vec<PinnedStub>,
}

/// Batched reservation session holding at most one `flock`, masked termination signals,
/// and a single atomic `registry.json` write.
pub struct StubBatch<'a> {
    guard: &'a mut StubGuard,
    // Field drop order matters: unlock `flock` before unblocking termination signals.
    lock: Option<FlockGuard>,
    sig_mask: Option<SignalMaskGuard>,
    leases: Option<Vec<StubLease>>,
    dirty: bool,
}

impl StubBatch<'_> {
    /// Reserves one missing stub inside `anchor_root`, lazily blocking termination signals
    /// and acquiring the registry lock once.
    pub fn reserve(
        &mut self,
        anchor_root: &Path,
        target_path: &Path,
        desired_kind: EntryKind,
    ) -> Result<ReservedStub> {
        let rel = target_path.strip_prefix(anchor_root).map_err(|_| {
            Error::runtime(format!(
                "stub target '{}' is not under writable anchor '{}'",
                target_path.display(),
                anchor_root.display()
            ))
        })?;
        let components = collect_normal_components(rel)?;
        if components.is_empty() {
            return Err(Error::runtime(format!(
                "cannot reserve stub directly on writable root '{}'",
                anchor_root.display()
            )));
        }

        if self.lock.is_none() {
            let sig_mask = SignalMaskGuard::block_termination_signals()?;
            let lock = acquire_registry_lock(&self.guard.stubs_dir)?;
            let mut leases = load_registry(&self.guard.stubs_dir)?;
            let before = leases.len();
            prune_dead_and_unlink(&mut leases);
            if leases.len() != before {
                self.dirty = true;
            }
            self.sig_mask = Some(sig_mask);
            self.lock = Some(lock);
            self.leases = Some(leases);
        }

        let leases = self.leases.as_mut().expect("initialized above");
        let before = leases.len();
        let (result, pinned) = walk_and_create_stub(
            anchor_root,
            &components,
            desired_kind,
            leases,
            self.guard.pid,
            self.guard.start_time,
        )?;
        if let Some(pin) = pinned {
            self.guard.pinned_stubs.push(pin);
        }
        if leases.len() != before {
            self.dirty = true;
            self.guard.has_leases = true;
        }
        Ok(result)
    }

    /// Persists any batched lease changes once, releases the registry lock, and restores signals.
    pub fn commit(mut self) -> Result<()> {
        if self.dirty {
            if let Some(ref leases) = self.leases {
                save_registry(&self.guard.stubs_dir, leases)?;
            }
            self.dirty = false;
        }
        self.lock = None;
        self.sig_mask = None;
        Ok(())
    }
}

impl Drop for StubBatch<'_> {
    fn drop(&mut self) {
        if self.dirty {
            if let Some(ref leases) = self.leases {
                let _ = save_registry(&self.guard.stubs_dir, leases);
            }
            self.dirty = false;
        }
    }
}

impl StubGuard {
    /// Initializes the per-user stubs registry and opportunistically cleans up crashed leases.
    pub fn new(runtime_dir: &Path, uid: Uid) -> Result<Self> {
        let aw_dir = ensure_agentwrap_runtime_subdir(runtime_dir, uid)?;
        let stubs_dir = aw_dir.join("stubs");
        ensure_private_dir(&stubs_dir, uid)?;

        let pid = std::process::id() as i32;
        let start_time = proc_start_time(pid)?
            .ok_or_else(|| Error::runtime("cannot determine current process start time"))?;

        let guard = Self {
            stubs_dir,
            pid,
            start_time,
            active: true,
            has_leases: false,
            pinned_stubs: Vec::new(),
        };
        if registry_might_have_entries(&guard.stubs_dir) {
            guard.prune_stale_leases()?;
        }
        Ok(guard)
    }

    /// Starts a batched stub-reservation session sharing one `flock`, signal mask, and registry write.
    pub fn begin_batch(&mut self) -> StubBatch<'_> {
        StubBatch {
            guard: self,
            lock: None,
            sig_mask: None,
            leases: None,
            dirty: false,
        }
    }

    /// Reserves a missing stub inside `anchor_root` using anchored `openat(..., O_NOFOLLOW | O_DIRECTORY)`.
    ///
    /// Returns the actual mountpoint path (which may be the first missing intermediate directory)
    /// and its `EntryKind`. Never deletes pre-existing untracked user files.
    pub fn reserve(
        &mut self,
        anchor_root: &Path,
        target_path: &Path,
        desired_kind: EntryKind,
    ) -> Result<ReservedStub> {
        let mut batch = self.begin_batch();
        let res = batch.reserve(anchor_root, target_path, desired_kind)?;
        batch.commit()?;
        Ok(res)
    }

    /// Computes what stub path/kind would be reserved during `--dry-run` without touching disk.
    pub fn plan_dry_run(
        anchor_root: &Path,
        target_path: &Path,
        desired_kind: EntryKind,
    ) -> Result<ReservedStub> {
        let rel = target_path.strip_prefix(anchor_root).map_err(|_| {
            Error::runtime(format!(
                "stub target '{}' is not under writable anchor '{}'",
                target_path.display(),
                anchor_root.display()
            ))
        })?;
        let mut cur = anchor_root.to_path_buf();
        let parts = collect_normal_components(rel)?;
        for (i, part) in parts.iter().enumerate() {
            cur.push(part);
            let is_last = i + 1 == parts.len();
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(Error::runtime(format!(
                        "refusing symlink '{}' while planning stub for '{}'",
                        cur.display(),
                        target_path.display()
                    )));
                }
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let kind = if is_last { desired_kind } else { EntryKind::Dir };
                    return Ok(ReservedStub { path: cur, kind });
                }
                Err(e) => {
                    return Err(Error::runtime(format!("cannot stat '{}': {e}", cur.display())));
                }
            }
        }
        Ok(ReservedStub {
            path: target_path.to_path_buf(),
            kind: desired_kind,
        })
    }

    /// Releases all leases held by this process and removes unreferenced empty stubs
    /// (verified via pinned `O_PATH` parent/leaf FDs, `(dev, ino)`, and `nlink == 1`).
    pub fn cleanup(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        if !self.has_leases && self.pinned_stubs.is_empty() {
            return Ok(());
        }
        let _sig_mask = SignalMaskGuard::block_termination_signals()?;
        let _lock = acquire_registry_lock(&self.stubs_dir)?;
        let mut leases = load_registry(&self.stubs_dir)?;
        let my_entries: Vec<_> = leases
            .iter()
            .filter(|l| l.pid == self.pid && l.start_time == self.start_time)
            .map(|l| (l.anchor_root.clone(), l.rel_path.clone(), l.kind, l.dev, l.ino))
            .collect();
        leases.retain(|l| !(l.pid == self.pid && l.start_time == self.start_time));
        prune_dead_and_unlink(&mut leases);

        // Prefer our in-memory pinned parent+leaf O_PATH FDs (reverse order: children before parents)
        // so cleanup never follows a renamed ancestor path or unlinks a replaced/hardlinked file.
        let pinned = std::mem::take(&mut self.pinned_stubs);
        let mut handled: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(pinned.len());
        for stub in pinned.into_iter().rev() {
            handled.push((stub.anchor_root.clone(), stub.rel_path.clone()));
            let still_held = leases.iter().any(|l| {
                (l.anchor_root == stub.anchor_root && l.rel_path == stub.rel_path)
                    || (l.dev == Some(stub.dev) && l.ino == Some(stub.ino))
            });
            if !still_held {
                let _ = unlink_pinned_stub(&stub);
            }
        }
        let fallback_entries: Vec<_> = my_entries
            .into_iter()
            .filter(|(a, r, ..)| !handled.iter().any(|(ha, hr)| ha == a && hr == r))
            .collect();
        unlink_unreferenced_stubs(fallback_entries, &leases);
        save_registry(&self.stubs_dir, &leases)?;
        Ok(())
    }

    fn prune_stale_leases(&self) -> Result<()> {
        let _sig_mask = SignalMaskGuard::block_termination_signals()?;
        let _lock = acquire_registry_lock(&self.stubs_dir)?;
        let mut leases = load_registry(&self.stubs_dir)?;
        let before = leases.len();
        prune_dead_and_unlink(&mut leases);
        if leases.len() != before {
            save_registry(&self.stubs_dir, &leases)?;
        }
        Ok(())
    }
}

impl Drop for StubGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn walk_and_create_stub(
    anchor_root: &Path,
    components: &[String],
    desired_kind: EntryKind,
    leases: &mut Vec<StubLease>,
    pid: i32,
    start_time: u64,
) -> Result<(ReservedStub, Option<PinnedStub>)> {
    let mut dir_fd = open_dir_nofollow(anchor_root)?;
    let mut rel_so_far = PathBuf::new();

    for (idx, seg) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        rel_so_far.push(seg);
        let c_seg = c_string(seg)?;

        match fstatat_nofollow(dir_fd.as_raw_fd(), &c_seg)? {
            Some(stat) => {
                let ftype = stat.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(Error::runtime(format!(
                        "refusing symlink '{}' while reserving stub",
                        anchor_root.join(&rel_so_far).display()
                    )));
                }
                if is_last {
                    let existing_kind = if ftype == libc::S_IFDIR {
                        EntryKind::Dir
                    } else {
                        EntryKind::File
                    };
                    let dev = stat.st_dev;
                    let ino = stat.st_ino;
                    // Join lease only if tracked by another live agentwrap process AND matching
                    // its recorded inode identity (never adopt a user's pre-existing or replaced file).
                    let tracked_by_peer = leases.iter().any(|l| {
                        l.anchor_root == anchor_root
                            && l.rel_path == rel_so_far
                            && (l.dev.is_none() || (l.dev == Some(dev) && l.ino == Some(ino)))
                    });
                    let pinned = if tracked_by_peer {
                        let leaf_fd = openat_leaf_opath(dir_fd.as_raw_fd(), &c_seg, existing_kind)?;
                        let leaf_stat = fstat_fd(&leaf_fd)?;
                        if (leaf_stat.st_dev, leaf_stat.st_ino) != (dev, ino) {
                            return Err(Error::runtime(format!(
                                "stub '{}' changed concurrently while pinning",
                                anchor_root.join(&rel_so_far).display()
                            )));
                        }
                        add_lease_unique(
                            leases,
                            pid,
                            start_time,
                            anchor_root,
                            &rel_so_far,
                            existing_kind,
                            dev,
                            ino,
                        );
                        Some(PinnedStub {
                            anchor_root: anchor_root.to_path_buf(),
                            rel_path: rel_so_far.clone(),
                            leaf_name: c_seg,
                            kind: existing_kind,
                            parent_fd: dir_fd,
                            leaf_fd,
                            dev,
                            ino,
                        })
                    } else {
                        None
                    };
                    return Ok((
                        ReservedStub {
                            path: anchor_root.join(&rel_so_far),
                            kind: existing_kind,
                        },
                        pinned,
                    ));
                }
                if ftype != libc::S_IFDIR {
                    return Err(Error::runtime(format!(
                        "intermediate component '{}' is not a directory",
                        anchor_root.join(&rel_so_far).display()
                    )));
                }
                dir_fd = openat_dir_nofollow(dir_fd.as_raw_fd(), &c_seg)?;
            }
            None => {
                let stub_kind = if is_last { desired_kind } else { EntryKind::Dir };
                let (leaf_fd, dev, ino) =
                    create_and_pin_stub_entry(dir_fd.as_raw_fd(), &c_seg, stub_kind)?;
                add_lease_unique(
                    leases,
                    pid,
                    start_time,
                    anchor_root,
                    &rel_so_far,
                    stub_kind,
                    dev,
                    ino,
                );
                let pinned = PinnedStub {
                    anchor_root: anchor_root.to_path_buf(),
                    rel_path: rel_so_far.clone(),
                    leaf_name: c_seg,
                    kind: stub_kind,
                    parent_fd: dir_fd,
                    leaf_fd,
                    dev,
                    ino,
                };
                return Ok((
                    ReservedStub {
                        path: anchor_root.join(&rel_so_far),
                        kind: stub_kind,
                    },
                    Some(pinned),
                ));
            }
        }
    }
    unreachable!("components is non-empty")
}

#[allow(clippy::too_many_arguments)]
fn add_lease_unique(
    leases: &mut Vec<StubLease>,
    pid: i32,
    start_time: u64,
    anchor_root: &Path,
    rel_path: &Path,
    kind: EntryKind,
    dev: u64,
    ino: u64,
) {
    let exists = leases.iter().any(|l| {
        l.pid == pid
            && l.start_time == start_time
            && l.anchor_root == anchor_root
            && l.rel_path == rel_path
    });
    if !exists {
        leases.push(StubLease {
            pid,
            start_time,
            anchor_root: anchor_root.to_path_buf(),
            rel_path: rel_path.to_path_buf(),
            kind,
            dev: Some(dev),
            ino: Some(ino),
        });
    }
}

type DeadStubTarget = (PathBuf, PathBuf, EntryKind, Option<u64>, Option<u64>);

fn prune_dead_and_unlink(leases: &mut Vec<StubLease>) {
    let mut dead_targets: Vec<DeadStubTarget> = Vec::new();
    leases.retain(|lease| {
        let alive = proc_start_time(lease.pid)
            .ok()
            .flatten()
            .is_some_and(|st| st == lease.start_time);
        if !alive {
            dead_targets.push((
                lease.anchor_root.clone(),
                lease.rel_path.clone(),
                lease.kind,
                lease.dev,
                lease.ino,
            ));
        }
        alive
    });

    unlink_unreferenced_stubs(dead_targets, leases);
}

fn unlink_unreferenced_stubs(targets: Vec<DeadStubTarget>, leases: &[StubLease]) {
    for (anchor, rel, kind, dev, ino) in targets {
        let still_held = leases.iter().any(|l| {
            (l.anchor_root == anchor && l.rel_path == rel)
                || (dev.is_some() && l.dev == dev && l.ino == ino)
        });
        if !still_held {
            // Best-effort: anchor dir may already be gone or non-empty if user created real files.
            let expected_id = dev.zip(ino);
            let _ = remove_stub_if_empty(&anchor, &rel, kind, expected_id);
        }
    }
}

/// Unlinks a pinned stub directly on its open `parent_fd` after verifying `(dev, ino)` on
/// both `leaf_fd` and `fstatat(parent_fd, leaf_name, NOFOLLOW)` plus `nlink == 1` for files.
fn unlink_pinned_stub(stub: &PinnedStub) -> Result<()> {
    let leaf_stat = fstat_fd(&stub.leaf_fd)?;
    if (leaf_stat.st_dev, leaf_stat.st_ino) != (stub.dev, stub.ino) {
        return Ok(());
    }
    let ftype = leaf_stat.st_mode & libc::S_IFMT;
    let flags = match stub.kind {
        EntryKind::File => {
            if ftype != libc::S_IFREG || leaf_stat.st_size != 0 || leaf_stat.st_nlink != 1 {
                return Ok(());
            }
            0
        }
        EntryKind::Dir => {
            if ftype != libc::S_IFDIR {
                return Ok(());
            }
            libc::AT_REMOVEDIR
        }
    };
    let Some(cur_stat) = fstatat_nofollow(stub.parent_fd.as_raw_fd(), &stub.leaf_name)? else {
        return Ok(());
    };
    if (cur_stat.st_dev, cur_stat.st_ino) != (stub.dev, stub.ino) {
        return Ok(());
    }
    unsafe {
        libc::unlinkat(stub.parent_fd.as_raw_fd(), stub.leaf_name.as_ptr(), flags);
    }
    Ok(())
}

fn remove_stub_if_empty(
    anchor_root: &Path,
    rel_path: &Path,
    kind: EntryKind,
    expected_id: Option<(u64, u64)>,
) -> Result<()> {
    let parts = collect_normal_components(rel_path)?;
    if parts.is_empty() {
        return Ok(());
    }
    let mut dir_fd = open_dir_nofollow(anchor_root)?;
    for seg in &parts[..parts.len() - 1] {
        let c_seg = c_string(seg)?;
        dir_fd = openat_dir_nofollow(dir_fd.as_raw_fd(), &c_seg)?;
    }
    let leaf = c_string(parts.last().unwrap())?;
    let Some(stat) = fstatat_nofollow(dir_fd.as_raw_fd(), &leaf)? else {
        return Ok(());
    };
    if let Some((exp_dev, exp_ino)) = expected_id {
        if (stat.st_dev, stat.st_ino) != (exp_dev, exp_ino) {
            return Ok(());
        }
    }
    let ftype = stat.st_mode & libc::S_IFMT;
    match kind {
        EntryKind::File => {
            if ftype == libc::S_IFREG && stat.st_size == 0 && stat.st_nlink == 1 {
                unsafe {
                    libc::unlinkat(dir_fd.as_raw_fd(), leaf.as_ptr(), 0);
                }
            }
        }
        EntryKind::Dir => {
            if ftype == libc::S_IFDIR {
                // AT_REMOVEDIR fails safely with ENOTEMPTY if any file was created inside.
                unsafe {
                    libc::unlinkat(dir_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR);
                }
            }
        }
    }
    Ok(())
}

fn create_and_pin_stub_entry(
    parent_fd: i32,
    name: &CString,
    kind: EntryKind,
) -> Result<(OwnedFd, u64, u64)> {
    match kind {
        EntryKind::Dir => {
            let rc = unsafe { libc::mkdirat(parent_fd, name.as_ptr(), 0o700) };
            if rc != 0 {
                return Err(Error::runtime(format!(
                    "mkdirat failed creating synthetic stub: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let leaf_fd = openat_leaf_opath(parent_fd, name, EntryKind::Dir)?;
            let st = fstat_fd(&leaf_fd)?;
            Ok((leaf_fd, st.st_dev, st.st_ino))
        }
        EntryKind::File => {
            let created_fd = unsafe {
                libc::openat(
                    parent_fd,
                    name.as_ptr(),
                    libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_WRONLY,
                    0o600,
                )
            };
            if created_fd < 0 {
                return Err(Error::runtime(format!(
                    "openat(O_CREAT|O_EXCL) failed creating synthetic file stub: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let created = unsafe { OwnedFd::from_raw_fd(created_fd) };
            let created_stat = fstat_fd(&created)?;
            drop(created);
            let leaf_fd = openat_leaf_opath(parent_fd, name, EntryKind::File)?;
            let leaf_stat = fstat_fd(&leaf_fd)?;
            if (leaf_stat.st_dev, leaf_stat.st_ino) != (created_stat.st_dev, created_stat.st_ino) {
                return Err(Error::runtime(
                    "synthetic file stub changed concurrently immediately after creation",
                ));
            }
            Ok((leaf_fd, leaf_stat.st_dev, leaf_stat.st_ino))
        }
    }
}

fn openat_leaf_opath(parent_fd: i32, name: &CString, kind: EntryKind) -> Result<OwnedFd> {
    let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if kind == EntryKind::Dir {
        flags |= libc::O_DIRECTORY;
    }
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags, 0) };
    if fd < 0 {
        return Err(Error::runtime(format!(
            "openat(O_PATH|O_NOFOLLOW) failed pinning synthetic stub: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_dir_nofollow(path: &Path) -> Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::runtime("path contains NUL byte"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(Error::runtime(format!(
            "cannot open directory '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat_dir_nofollow(dir_fd: i32, name: &CString) -> Result<OwnedFd> {
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(Error::runtime(format!(
            "openat(O_PATH|O_DIRECTORY|O_NOFOLLOW) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstatat_nofollow(dir_fd: i32, name: &CString) -> Result<Option<libc::stat>> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(Some(stat));
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(None);
    }
    Err(Error::runtime(format!("fstatat failed: {err}")))
}

struct FlockGuard(File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn acquire_registry_lock(stubs_dir: &Path) -> Result<FlockGuard> {
    let lock_path = stubs_dir.join("registry.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| Error::runtime(format!("cannot open stub lock {}: {e}", lock_path.display())))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(Error::runtime(format!(
            "flock failed on {}: {}",
            lock_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(FlockGuard(file))
}

/// Fast-path check avoiding flock + JSON parse when `registry.json` is absent or empty (`[]`).
fn registry_might_have_entries(stubs_dir: &Path) -> bool {
    let path = stubs_dir.join("registry.json");
    match fs::symlink_metadata(&path) {
        Ok(meta) => meta.len() > 2,
        Err(_) => false,
    }
}

fn load_registry(stubs_dir: &Path) -> Result<Vec<StubLease>> {
    let path = stubs_dir.join("registry.json");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::runtime(format!(
                "cannot read stub registry {}: {e}",
                path.display()
            )));
        }
    };
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| Error::runtime(format!("failed reading stub registry {}: {e}", path.display())))?;
    if content.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&content)
        .map_err(|e| Error::runtime(format!("corrupt stub registry {}: {e}", path.display())))
}

fn save_registry(stubs_dir: &Path, leases: &[StubLease]) -> Result<()> {
    let path = stubs_dir.join("registry.json");
    let tmp_path = stubs_dir.join(format!("registry.json.tmp.{}", std::process::id()));
    let json = serde_json::to_string(leases)
        .map_err(|e| Error::runtime(format!("failed serializing stub registry: {e}")))?;
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| Error::runtime(format!("cannot write stub registry {}: {e}", tmp_path.display())))?;
    file.write_all(json.as_bytes())
        .map_err(|e| Error::runtime(format!("failed writing stub registry {}: {e}", tmp_path.display())))?;
    drop(file);
    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        Error::runtime(format!("failed replacing stub registry {}: {e}", path.display()))
    })?;
    Ok(())
}

fn collect_normal_components(rel: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .ok_or_else(|| Error::runtime("non-UTF-8 stub path component"))?;
                out.push(text.to_string());
            }
            _ => {
                return Err(Error::runtime(format!(
                    "invalid relative component in stub path '{}'",
                    rel.display()
                )));
            }
        }
    }
    Ok(out)
}

fn c_string(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::runtime("path segment contains NUL byte"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn creates_refcounted_stub_and_cleans_up_on_drop_preserving_real_files() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        fs::create_dir(&rt).unwrap();
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).unwrap();

        let ws = tmp.path().join("ws");
        fs::create_dir(&ws).unwrap();
        fs::write(ws.join("real.env"), "keep").unwrap();

        let uid = Uid::current();
        {
            let mut guard = StubGuard::new(&rt, uid).unwrap();
            let dir_stub = guard.reserve(&ws, &ws.join(".pi"), EntryKind::Dir).unwrap();
            assert_eq!(dir_stub.path, ws.join(".pi"));
            assert!(ws.join(".pi").is_dir());

            let file_stub = guard.reserve(&ws, &ws.join(".env"), EntryKind::File).unwrap();
            assert_eq!(file_stub.path, ws.join(".env"));
            assert!(ws.join(".env").is_file());

            // Pre-existing real file is NOT tracked and never deleted on drop.
            let real = guard.reserve(&ws, &ws.join("real.env"), EntryKind::File).unwrap();
            assert_eq!(real.path, ws.join("real.env"));

            // Nested missing path places dir stub at first missing component.
            let nested = guard
                .reserve(&ws, &ws.join(".codex/sub/file"), EntryKind::File)
                .unwrap();
            assert_eq!(nested.path, ws.join(".codex"));
            assert_eq!(nested.kind, EntryKind::Dir);
            assert!(ws.join(".codex").is_dir());
        }

        assert!(!ws.join(".pi").exists());
        assert!(!ws.join(".env").exists());
        assert!(!ws.join(".codex").exists());
        assert_eq!(fs::read_to_string(ws.join("real.env")).unwrap(), "keep");
    }

    #[test]
    fn pinned_cleanup_preserves_replaced_hardlinked_and_renamed_workspace_files() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        fs::create_dir(&rt).unwrap();
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).unwrap();

        let ws = tmp.path().join("ws");
        let ws_moved = tmp.path().join("ws_moved");
        fs::create_dir(&ws).unwrap();

        let uid = Uid::current();
        {
            let mut guard = StubGuard::new(&rt, uid).unwrap();
            guard.reserve(&ws, &ws.join("replaced.env"), EntryKind::File).unwrap();
            guard.reserve(&ws, &ws.join("linked.env"), EntryKind::File).unwrap();
            guard.reserve(&ws, &ws.join("moved_stub.env"), EntryKind::File).unwrap();

            // 1. Replace stub with a new 0-byte file at the same path (different inode).
            fs::remove_file(ws.join("replaced.env")).unwrap();
            fs::write(ws.join("replaced.env"), "").unwrap();

            // 2. Hard-link stub so nlink == 2.
            fs::hard_link(ws.join("linked.env"), ws.join("linked_alias.env")).unwrap();

            // 3. Rename the workspace dir and create a brand-new empty file at the old path.
            fs::rename(&ws, &ws_moved).unwrap();
            fs::create_dir(&ws).unwrap();
            fs::write(ws.join("moved_stub.env"), "").unwrap();
        }

        // Replaced file (different inode) and hardlinked file (nlink > 1) MUST be preserved.
        assert!(ws_moved.join("replaced.env").is_file());
        assert!(ws_moved.join("linked.env").is_file());
        assert!(ws_moved.join("linked_alias.env").is_file());
        // Original stub inside renamed dir was unlinked via pinned parent_fd, while the
        // new unrelated file at the old workspace path was untouched.
        assert!(!ws_moved.join("moved_stub.env").exists());
        assert!(ws.join("moved_stub.env").is_file());
    }
}
