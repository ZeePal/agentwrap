//! Fail-closed symlink verification and `openat2` bind-source FD pinning.
//!
//! Invariants:
//! - Explicit `read`/`write`/`deny` rules never implicitly mount an unlisted symlink target: canonical
//!   targets must be covered by a compatible rule (`write` -> `write`, `read` -> `read`|`write`).
//! - Any `read` carveout or `deny` mask (exact or glob) traversing or terminating at a symlink inside
//!   a writable root fails closed (prevents runtime symlink retargeting TOCTTOU).
//! - Live bind sources are pinned via `openat2(RESOLVE_NO_SYMLINKS | O_PATH)` and checked against
//!   their deepest pinned parent via `RESOLVE_BENEATH` + `(st_dev, st_ino)` equality.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::paths::is_path_covering;
use crate::policy::PathMode;

/// Per-plan `lstat` cache mapping a path to `None` (NotFound) or `Some(is_symlink)`.
pub type LstatCache = HashMap<PathBuf, Option<bool>>;

/// Result of walking every component of a path without following symlinks.
#[derive(Debug, Clone)]
pub enum SymlinkStatus {
    None,
    Found {
        first_symlink: PathBuf,
        last_symlink: PathBuf,
        symlink_in_writable: Option<PathBuf>,
        canonical_target: Option<PathBuf>,
    },
}

/// Walks every component of `path` using `lstat` to detect symlinks and writable-ancestor TOCTTOU.
pub fn inspect_path_symlinks(path: &Path, writable_roots: &[PathBuf]) -> Result<SymlinkStatus> {
    let mut cache = LstatCache::new();
    inspect_path_symlinks_cached(path, writable_roots, &mut cache)
}

/// Walks every component of `path`, reusing cached `lstat` results for shared ancestors.
pub fn inspect_path_symlinks_cached(
    path: &Path,
    writable_roots: &[PathBuf],
    cache: &mut LstatCache,
) -> Result<SymlinkStatus> {
    let mut cur = PathBuf::new();
    let mut deepest_existing = PathBuf::from("/");
    let mut first_symlink = None;
    let mut last_symlink = None;
    let mut symlink_in_writable = None;

    for comp in path.components() {
        cur.push(comp);
        if cur == Path::new("/") {
            continue;
        }
        let is_symlink = if let Some(&cached) = cache.get(&cur) {
            match cached {
                Some(b) => b,
                None => break,
            }
        } else {
            match fs::symlink_metadata(&cur) {
                Ok(m) => {
                    let sym = m.file_type().is_symlink();
                    cache.insert(cur.clone(), Some(sym));
                    sym
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    cache.insert(cur.clone(), None);
                    break;
                }
                Err(e) => {
                    return Err(Error::runtime(format!(
                        "cannot stat component '{}' of '{}': {e}",
                        cur.display(),
                        path.display()
                    )));
                }
            }
        };

        deepest_existing = cur.clone();

        if is_symlink {
            if first_symlink.is_none() {
                first_symlink = Some(cur.clone());
            }
            last_symlink = Some(cur.clone());
            if symlink_in_writable.is_none() && is_inside_any(&cur, writable_roots) {
                symlink_in_writable = Some(cur.clone());
            }
        }
    }

    let (Some(first_symlink), Some(last_symlink)) = (first_symlink, last_symlink) else {
        return Ok(SymlinkStatus::None);
    };

    // Canonicalize the deepest existing prefix so a missing optional child under a valid
    // directory symlink resolves to `<canonical_parent>/<missing_tail>` instead of being
    // misdiagnosed as a dangling symlink; if `deepest_existing` fails to canonicalize,
    // `last_symlink` is genuinely dangling (or loops).
    let canonical_target = fs::canonicalize(&deepest_existing).ok().map(|canon| {
        match path.strip_prefix(&deepest_existing) {
            Ok(tail) if !tail.as_os_str().is_empty() => canon.join(tail),
            _ => canon,
        }
    });

    Ok(SymlinkStatus::Found {
        first_symlink,
        last_symlink,
        symlink_in_writable,
        canonical_target,
    })
}

/// Verifies fail-closed symlink rules and writable-symlink TOCTTOU invariants for a single path rule.
pub fn verify_rule_symlink_safety(
    path: &Path,
    mode: PathMode,
    writable_roots: &[PathBuf],
    readable_or_writable_roots: &[PathBuf],
    host_home: &Path,
) -> Result<Option<PathBuf>> {
    let mut cache = LstatCache::new();
    verify_rule_symlink_safety_cached(
        path,
        mode,
        writable_roots,
        readable_or_writable_roots,
        host_home,
        &mut cache,
    )
}

/// Verifies symlink safety for a path rule while sharing an [`LstatCache`] across rules.
pub fn verify_rule_symlink_safety_cached(
    path: &Path,
    mode: PathMode,
    writable_roots: &[PathBuf],
    readable_or_writable_roots: &[PathBuf],
    host_home: &Path,
    cache: &mut LstatCache,
) -> Result<Option<PathBuf>> {
    let SymlinkStatus::Found {
        first_symlink: sym,
        last_symlink,
        symlink_in_writable,
        canonical_target,
    } = inspect_path_symlinks_cached(path, writable_roots, cache)?
    else {
        return Ok(None);
    };

    // Writable-symlink TOCTTOU rejection: read carveouts, deny masks, and synthetic/managed mounts
    // cannot traverse or terminate at any symlink inside a writable root.
    if mode != PathMode::Write {
        if let Some(ref writable_sym) = symlink_in_writable {
            return Err(Error::runtime(format!(
                "refusing '{}' rule on '{}': traverses symlink '{}' inside a writable root (TOCTTOU risk)",
                mode.as_str(),
                path.display(),
                writable_sym.display()
            )));
        }
    }

    if matches!(mode, PathMode::Tmpfs | PathMode::Ephemeral | PathMode::Cache) {
        return Ok(None);
    }

    let target = match canonical_target {
        Some(t) => t,
        None => {
            // Dangling symlink: reject for write/read/deny inside existing paths.
            if mode == PathMode::Deny && !is_inside_any(path, writable_roots) {
                return Ok(None);
            }
            return Err(Error::runtime(format!(
                "dangling symlink at '{}' (via '{}') cannot be mounted",
                last_symlink.display(),
                path.display()
            )));
        }
    };

    match mode {
        PathMode::Write => {
            if !is_covered_by_any(&target, writable_roots, cache) {
                let yaml_hint = format_yaml_hint(&target, host_home, "write");
                return Err(Error::runtime(format!(
                    "symlink '{}' resolves to unlisted target '{}' for write rule; add explicit policy rule:\n  {yaml_hint}",
                    sym.display(),
                    target.display()
                )));
            }
        }
        PathMode::Read => {
            if !is_covered_by_any(&target, readable_or_writable_roots, cache) {
                let yaml_hint = format_yaml_hint(&target, host_home, "read");
                return Err(Error::runtime(format!(
                    "symlink '{}' resolves to unlisted target '{}' for read rule; add explicit policy rule:\n  {yaml_hint}",
                    sym.display(),
                    target.display()
                )));
            }
        }
        PathMode::Dev => {
            return Err(Error::runtime(format!(
                "symlink '{}' resolves to '{}' for dev rule; mount '{}' directly",
                sym.display(),
                target.display(),
                target.display()
            )));
        }
        PathMode::Deny => {
            if is_covered_by_any(&target, readable_or_writable_roots, cache) {
                return Err(Error::runtime(format!(
                    "deny rule on symlink '{}' cannot reliably hide target '{}' because the target is exposed via another mount; deny '{}' directly",
                    sym.display(),
                    target.display(),
                    target.display()
                )));
            }
        }
        PathMode::Tmpfs | PathMode::Ephemeral | PathMode::Cache => unreachable!("handled above"),
    }

    Ok(Some(target))
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

/// Opens `path` relative to `dirfd` with `openat2(..., O_PATH | O_CLOEXEC, resolve)`.
fn openat2_o_path(dirfd: i32, path: &Path, resolve: u64) -> std::io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte"))?;

    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };

    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Attempts to pin a verified host path using `openat2(..., O_PATH | O_CLOEXEC, RESOLVE_NO_SYMLINKS)`.
pub fn try_pin_path_openat2(path: &Path) -> std::io::Result<OwnedFd> {
    openat2_o_path(libc::AT_FDCWD, path, RESOLVE_NO_SYMLINKS)
}

/// Pins a verified host path using `openat2(..., O_PATH | O_CLOEXEC, RESOLVE_NO_SYMLINKS)`.
pub fn pin_path_openat2(path: &Path) -> Result<OwnedFd> {
    try_pin_path_openat2(path).map_err(|err| {
        Error::runtime(format!(
            "openat2(RESOLVE_NO_SYMLINKS) failed for '{}': {err}",
            path.display()
        ))
    })
}

/// Calls `fstat(2)` on an open file descriptor (including `O_PATH` descriptors).
pub fn fstat_fd(fd: &OwnedFd) -> Result<libc::stat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) };
    if rc != 0 {
        return Err(Error::runtime(format!(
            "fstat failed on pinned fd: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(stat)
}

/// Verifies that `child_fd` still refers to the exact `(st_dev, st_ino)` reached at `rel`
/// beneath `parent_fd` with `RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`, detecting concurrent
/// parent/child directory swaps between pinning the parent and pinning the child.
pub fn verify_pin_under_parent(
    parent_fd: &OwnedFd,
    rel: &Path,
    child_fd: &OwnedFd,
    dest: &Path,
) -> Result<()> {
    let resolved = openat2_o_path(
        parent_fd.as_raw_fd(),
        rel,
        RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH,
    )
    .map_err(|err| {
        Error::runtime(format!(
            "pinned mount '{}' failed parent verification at '{}': {err}",
            dest.display(),
            rel.display()
        ))
    })?;
    let expected = fstat_fd(child_fd)?;
    let actual = fstat_fd(&resolved)?;
    if (expected.st_dev, expected.st_ino) != (actual.st_dev, actual.st_ino) {
        return Err(Error::runtime(format!(
            "pinned mount source changed under parent directory (TOCTTOU detected): '{}'",
            dest.display()
        )));
    }
    Ok(())
}

fn is_inside_any(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| is_path_covering(root, path))
}

fn is_covered_by_any(target: &Path, roots: &[PathBuf], cache: &mut LstatCache) -> bool {
    roots.iter().any(|root| {
        // Never let a symlink rule canonicalize itself and self-authorize its own target.
        if matches!(
            inspect_path_symlinks_cached(root, &[], cache),
            Ok(SymlinkStatus::Found { .. })
        ) {
            return false;
        }
        is_path_covering(root, target)
    })
}

fn format_yaml_hint(target: &Path, host_home: &Path, mode: &str) -> String {
    if let Ok(rel) = target.strip_prefix(host_home) {
        format!("'~/{}': {mode}", rel.display())
    } else {
        format!("'{}': {mode}", target.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_unlisted_symlink_target_and_writable_symlink_toctou() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let dotfiles = home.join(".dotfiles/pi");
        let ws = home.join("repo");
        fs::create_dir_all(&dotfiles).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(dotfiles.join("settings.json"), "{}").unwrap();

        let link = home.join(".pi");
        symlink(&dotfiles, &link).unwrap();

        // Unlisted target fails even when the symlink path itself is present in readable_or_writable_roots.
        let err = verify_rule_symlink_safety(
            &link,
            PathMode::Read,
            std::slice::from_ref(&ws),
            &[ws.clone(), link.clone()],
            &home,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("~/.dotfiles/pi"));

        // Explicitly listing target as read succeeds.
        let ok = verify_rule_symlink_safety(
            &link,
            PathMode::Read,
            std::slice::from_ref(&ws),
            &[ws.clone(), dotfiles.clone()],
            &home,
        )
        .unwrap();
        assert_eq!(ok, Some(fs::canonicalize(&dotfiles).unwrap()));

        // Symlink inside writable root fails closed even if target is listed!
        let ws_link = ws.join(".env");
        symlink(dotfiles.join("settings.json"), &ws_link).unwrap();
        assert!(verify_rule_symlink_safety(
            &ws_link,
            PathMode::Deny,
            std::slice::from_ref(&ws),
            &[ws.clone(), dotfiles.clone()],
            &home,
        )
        .is_err());
    }

    #[test]
    fn distinguishes_missing_child_under_valid_dir_symlink_from_dangling_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let dotfiles = home.join(".dotfiles");
        let real_gemini = dotfiles.join("tool/.gemini");
        let ws = home.join("repo");
        fs::create_dir_all(&real_gemini).unwrap();
        fs::create_dir_all(&ws).unwrap();

        // Valid directory symlink: ~/.gemini -> ~/.dotfiles/tool/.gemini
        let gemini_link = home.join(".gemini");
        symlink(&real_gemini, &gemini_link).unwrap();

        let missing_leaf = gemini_link.join("AGENTS.md");
        let missing_deep = gemini_link.join("nested/dir/AGENTS.md");

        // Missing child under valid directory symlink with covered target resolves cleanly.
        let expected_leaf = fs::canonicalize(&real_gemini).unwrap().join("AGENTS.md");
        let ok = verify_rule_symlink_safety(
            &missing_leaf,
            PathMode::Read,
            std::slice::from_ref(&ws),
            &[ws.clone(), dotfiles.clone()],
            &home,
        )
        .unwrap();
        assert_eq!(ok, Some(expected_leaf));

        // Multi-level missing tail under valid directory symlink also resolves cleanly.
        let expected_deep = fs::canonicalize(&real_gemini)
            .unwrap()
            .join("nested/dir/AGENTS.md");
        let ok_deep = verify_rule_symlink_safety(
            &missing_deep,
            PathMode::Read,
            std::slice::from_ref(&ws),
            &[ws.clone(), dotfiles.clone()],
            &home,
        )
        .unwrap();
        assert_eq!(ok_deep, Some(expected_deep));

        // Missing child under valid directory symlink with UNLISTED target still fails closed.
        let unlisted_err = verify_rule_symlink_safety(
            &missing_leaf,
            PathMode::Read,
            std::slice::from_ref(&ws),
            std::slice::from_ref(&ws),
            &home,
        )
        .unwrap_err()
        .to_string();
        assert!(
            unlisted_err.contains("unlisted target"),
            "expected unlisted target error, got: {unlisted_err}"
        );

        // Truly dangling leaf symlink inside valid directory symlink is still rejected.
        let dangling_leaf = real_gemini.join("dangling.md");
        symlink(dotfiles.join("nonexistent.md"), &dangling_leaf).unwrap();
        let dangling_leaf_err = verify_rule_symlink_safety(
            &gemini_link.join("dangling.md"),
            PathMode::Read,
            std::slice::from_ref(&ws),
            &[ws.clone(), dotfiles.clone()],
            &home,
        )
        .unwrap_err()
        .to_string();
        assert!(
            dangling_leaf_err.contains("dangling symlink")
                && dangling_leaf_err.contains("dangling.md"),
            "unexpected error: {dangling_leaf_err}"
        );

        // Truly dangling ancestor directory symlink is still rejected.
        let broken_dir = home.join(".broken-dir");
        symlink(dotfiles.join("missing-target-dir"), &broken_dir).unwrap();
        let broken_dir_err = verify_rule_symlink_safety(
            &broken_dir.join("AGENTS.md"),
            PathMode::Read,
            std::slice::from_ref(&ws),
            &[ws.clone(), dotfiles.clone()],
            &home,
        )
        .unwrap_err()
        .to_string();
        assert!(
            broken_dir_err.contains("dangling symlink")
                && broken_dir_err.contains(".broken-dir"),
            "unexpected error: {broken_dir_err}"
        );
    }

    #[test]
    fn openat2_pins_regular_file_and_rejects_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("file.txt");
        let link = tmp.path().join("link.txt");
        fs::write(&f, "hi").unwrap();
        symlink(&f, &link).unwrap();

        let _fd = pin_path_openat2(&f).unwrap();
        assert!(pin_path_openat2(&link).is_err());
    }

    #[test]
    fn verify_pin_under_parent_detects_concurrent_dir_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("ws");
        let sub = parent.join("sub");
        let moved = parent.join("sub_moved");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("secret.txt"), "orig").unwrap();

        let parent_fd = pin_path_openat2(&parent).unwrap();
        let child_fd = pin_path_openat2(&sub.join("secret.txt")).unwrap();
        verify_pin_under_parent(&parent_fd, Path::new("sub/secret.txt"), &child_fd, &sub.join("secret.txt"))
            .unwrap();

        // Simulate concurrent rename swapping `sub` after `child_fd` was pinned.
        fs::rename(&sub, &moved).unwrap();
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("secret.txt"), "spoof").unwrap();

        let err = verify_pin_under_parent(
            &parent_fd,
            Path::new("sub/secret.txt"),
            &child_fd,
            &sub.join("secret.txt"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("TOCTTOU"), "unexpected error: {err}");
    }
}
