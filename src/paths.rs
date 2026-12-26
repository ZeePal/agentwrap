use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::unistd::{Gid, Uid, User};

use crate::error::{Error, Result};
use crate::policy::EntryKind;

pub const COMPILED_BIN_PATH: &str = env!("AGENTWRAP_COMPILED_BIN_PATH");
pub const COMPILED_ROOT_HELPER_PATH: &str = env!("AGENTWRAP_COMPILED_ROOT_HELPER_PATH");
pub const COMPILED_ROOTFS_DIR: &str = env!("AGENTWRAP_COMPILED_ROOTFS_DIR");
pub const COMPILED_ROOTFS_USRMERGE_DIR: &str = env!("AGENTWRAP_COMPILED_ROOTFS_USRMERGE_DIR");
pub const COMPILED_DENY_FILE: &str = env!("AGENTWRAP_COMPILED_DENY_FILE");
pub const COMPILED_EMPTY_FILE: &str = env!("AGENTWRAP_COMPILED_EMPTY_FILE");
pub const COMPILED_NETNS_PATH: &str = env!("AGENTWRAP_COMPILED_NETNS_PATH");
pub const COMPILED_BWRAP_PATH: &str = env!("AGENTWRAP_COMPILED_BWRAP_PATH");
pub const COMPILED_SUDO_PATH: &str = env!("AGENTWRAP_COMPILED_SUDO_PATH");

pub const SYSTEM_CONFIG_DIR: &str = "/etc/agentwrap";
pub const HOST_TMP_ROOT: &str = "/tmp/agentwrap";

/// Returns `/etc/netns/<name>/resolv.conf` derived from `COMPILED_NETNS_PATH` (`/run/netns/<name>`).
pub fn compiled_netns_resolv_conf_path() -> PathBuf {
    let name = Path::new(COMPILED_NETNS_PATH)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("agentwrap");
    PathBuf::from(format!("/etc/netns/{name}/resolv.conf"))
}

/// Prints compiled-in PREFIX-derived paths for `agentwrap-check` drift verification.
pub fn print_compiled_paths() {
    println!("AGENTWRAP_ROOT_HELPER_PATH={COMPILED_ROOT_HELPER_PATH}");
    println!("AGENTWRAP_ROOTFS_DIR={COMPILED_ROOTFS_DIR}");
    println!("NETNS_PATH={COMPILED_NETNS_PATH}");
    println!("BWRAP_PATH={COMPILED_BWRAP_PATH}");
}

/// Resolves the caller's home directory from host `HOME` or passwd fallback.
pub fn resolve_host_home() -> Result<PathBuf> {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() && home.starts_with('/') {
            return Ok(PathBuf::from(home));
        }
    }
    passwd_home(Uid::current())
}

/// Looks up the passwd home directory for a UID (used to cross-check Phase 2 handoff).
pub fn passwd_home(uid: Uid) -> Result<PathBuf> {
    let user = User::from_uid(uid)
        .map_err(|e| Error::runtime(format!("failed to query passwd for uid {uid}: {e}")))?
        .ok_or_else(|| Error::runtime(format!("no passwd entry found for uid {uid}")))?;
    Ok(user.dir)
}

/// Returns `${XDG_CONFIG_HOME:-$HOME/.config}/agentwrap`.
pub fn resolve_user_config_dir(host_home: &Path, xdg_config_home: Option<&Path>) -> PathBuf {
    match xdg_config_home {
        Some(dir) if dir.is_absolute() => dir.join("agentwrap"),
        _ => host_home.join(".config").join("agentwrap"),
    }
}

/// Returns an environment variable as an absolute `PathBuf` when present and non-empty.
pub fn env_abs_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Returns `${XDG_CACHE_HOME:-$HOME/.cache}`.
pub fn resolve_user_cache_base(host_home: &Path, xdg_cache_home: Option<&Path>) -> PathBuf {
    match xdg_cache_home {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        _ => host_home.join(".cache"),
    }
}

/// Returns the expected host path for a `mode: cache` mount (without touching disk).
pub fn cache_mount_path(host_home: &Path, xdg_cache_home: Option<&Path>, mount_name: &str) -> PathBuf {
    resolve_user_cache_base(host_home, xdg_cache_home)
        .join("agentwrap")
        .join(mount_name)
}

/// Ensures `${XDG_CACHE_HOME:-$HOME/.cache}/agentwrap/<mount_name>` exists as `0700` owned by `uid`.
pub fn ensure_user_cache_mount_dir(
    host_home: &Path,
    xdg_cache_home: Option<&Path>,
    uid: Uid,
    mount_name: &str,
) -> Result<PathBuf> {
    let base = resolve_user_cache_base(host_home, xdg_cache_home);
    ensure_owned_user_dir(&base, uid)?;
    let aw_cache = base.join("agentwrap");
    ensure_private_dir(&aw_cache, uid)?;
    let mount_dir = aw_cache.join(mount_name);
    ensure_private_dir(&mount_dir, uid)?;
    Ok(mount_dir)
}

/// Creates `path` with mode `0700` when absent (ignoring concurrent `AlreadyExists`).
fn create_dir_if_missing_0700(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => Ok(()),
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(ce) => Err(Error::runtime(format!(
                    "failed to create directory {}: {ce}",
                    path.display()
                ))),
            }
        }
        Err(e) => Err(Error::runtime(format!("failed to stat {}: {e}", path.display()))),
    }
}

/// Verifies (or creates `0700`) a user-owned, non-symlink parent directory (e.g. `~/.cache`).
/// Does not restrict permissions on the user's top-level XDG cache directory (commonly `0775`
/// under UPG `umask 0002`); strict `0700` is enforced on `<base>/agentwrap` and its children.
fn ensure_owned_user_dir(path: &Path, uid: Uid) -> Result<()> {
    create_dir_if_missing_0700(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| Error::runtime(format!("cannot stat {}: {e}", path.display())))?;
    if !meta.file_type().is_dir() {
        return Err(Error::runtime(format!(
            "{} must be a real directory (not a symlink or file)",
            path.display()
        )));
    }
    if meta.uid() != uid.as_raw() {
        return Err(Error::runtime(format!(
            "{} owned by uid {}, expected {}",
            path.display(),
            meta.uid(),
            uid.as_raw()
        )));
    }
    Ok(())
}

/// Ensures `/tmp/agentwrap` is a safe root-owned sticky dir (`1777`) or single-user private dir (`0700`),
/// then ensures `/tmp/agentwrap/<uid>` exists with mode `0700` owned by `uid`.
pub fn ensure_agentwrap_tmp_user_dir(uid: Uid) -> Result<PathBuf> {
    let root = Path::new(HOST_TMP_ROOT);
    // Single-user 0700 fallback when tmpfiles.d / agentwrap-setup hasn't created root:root 1777 yet.
    create_dir_if_missing_0700(root)?;
    verify_agentwrap_tmp_root(root, uid)?;
    let user_dir = root.join(uid.as_raw().to_string());
    ensure_private_dir(&user_dir, uid)?;
    Ok(user_dir)
}

fn verify_agentwrap_tmp_root(root: &Path, uid: Uid) -> Result<()> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| Error::runtime(format!("cannot stat {}: {e}", root.display())))?;
    if !meta.file_type().is_dir() {
        return Err(Error::runtime(format!(
            "{} must be a real directory (not a symlink or file)",
            root.display()
        )));
    }
    let owner = meta.uid();
    let mode = meta.permissions().mode() & 0o7777;
    let valid_system = owner == 0 && (mode == 0o1777 || mode == 0o0755);
    let valid_single_user = owner == uid.as_raw() && mode == 0o0700;
    if !valid_system && !valid_single_user {
        return Err(Error::runtime(format!(
            "{} has unsafe owner:mode {}:{:04o} (expected root:1777 or uid {}:0700; run agentwrap-setup)",
            root.display(),
            owner,
            mode,
            uid.as_raw()
        )));
    }
    Ok(())
}

/// Resolves and verifies the per-user runtime directory (`/run/user/<uid>` or `/tmp/agentwrap/<uid>/runtime`).
pub fn ensure_user_runtime_dir(uid: Uid) -> Result<PathBuf> {
    let systemd_dir = PathBuf::from(format!("/run/user/{}", uid.as_raw()));
    match fs::symlink_metadata(&systemd_dir) {
        Ok(_) => {
            verify_private_user_dir(&systemd_dir, uid)?;
            return Ok(systemd_dir);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::runtime(format!(
                "cannot stat runtime dir {}: {e}",
                systemd_dir.display()
            )));
        }
    }

    let user_tmp = ensure_agentwrap_tmp_user_dir(uid)?;
    let fallback = user_tmp.join("runtime");
    ensure_private_dir(&fallback, uid)?;
    Ok(fallback)
}

/// Ensures `<runtime_dir>/agentwrap` exists with mode `0700` owned by `uid`.
pub fn ensure_agentwrap_runtime_subdir(runtime_dir: &Path, uid: Uid) -> Result<PathBuf> {
    verify_private_user_dir(runtime_dir, uid)?;
    let subdir = runtime_dir.join("agentwrap");
    ensure_private_dir(&subdir, uid)?;
    Ok(subdir)
}

/// Creates a directory with mode `0700` if missing, then strictly verifies non-symlink, owner, and mode.
pub fn ensure_private_dir(path: &Path, uid: Uid) -> Result<()> {
    create_dir_if_missing_0700(path)?;
    verify_private_user_dir(path, uid)
}

/// Verifies that `path` is a real (non-symlink) directory owned by `uid` with mode `0700`.
pub fn verify_private_user_dir(path: &Path, uid: Uid) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| Error::runtime(format!("cannot stat directory {}: {e}", path.display())))?;
    verify_private_dir_fields(
        path,
        meta.file_type().is_dir(),
        meta.uid(),
        meta.permissions().mode(),
        uid,
    )
}

/// Verifies an `fstat(2)` result for a pinned `openat2` FD refers to a `0700` directory owned by `uid`.
pub fn verify_private_user_dir_stat(st: &libc::stat, path: &Path, uid: Uid) -> Result<()> {
    verify_private_dir_fields(
        path,
        (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
        st.st_uid,
        st.st_mode,
        uid,
    )
}

fn verify_private_dir_fields(
    path: &Path,
    is_dir: bool,
    owner_uid: u32,
    raw_mode: u32,
    expected_uid: Uid,
) -> Result<()> {
    if !is_dir {
        return Err(Error::runtime(format!(
            "directory {} must be a real directory (not a symlink or file)",
            path.display()
        )));
    }
    if owner_uid != expected_uid.as_raw() {
        return Err(Error::runtime(format!(
            "directory {} owned by uid {}, expected {}",
            path.display(),
            owner_uid,
            expected_uid.as_raw()
        )));
    }
    let perm = raw_mode & 0o7777;
    if perm != 0o700 {
        return Err(Error::runtime(format!(
            "directory {} has mode {:04o}, expected 0700",
            path.display(),
            perm
        )));
    }
    Ok(())
}

/// Verifies a root-owned, non-symlink, non-group/world-writable TCB file or directory.
pub fn verify_root_entry(path: &Path, kind: EntryKind) -> Result<()> {
    let (label, kind_ok, expected) = match kind {
        EntryKind::Dir => ("system dir", true, "a real directory"),
        EntryKind::File => ("system file", false, "a regular file"),
    };
    let meta = fs::symlink_metadata(path)
        .map_err(|e| Error::runtime(format!("required {label} {} unavailable: {e}", path.display())))?;
    let matches_kind = if kind_ok {
        meta.file_type().is_dir()
    } else {
        meta.file_type().is_file()
    };
    if !matches_kind {
        return Err(Error::runtime(format!(
            "{label} {} must be {expected} (not a symlink)",
            path.display()
        )));
    }
    if meta.uid() != 0 || meta.gid() != 0 {
        return Err(Error::runtime(format!(
            "{label} {} must be owned by root:root (found {}:{})",
            path.display(),
            meta.uid(),
            meta.gid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(Error::runtime(format!(
            "{label} {} must not be group- or world-writable (mode {:04o})",
            path.display(),
            mode
        )));
    }
    Ok(())
}

/// Verifies a user/system config file or directory is not group- or world-writable
/// and is owned by `expected_uid` (or root for system files).
pub fn verify_config_perms(path: &Path, expected_uid: Uid, allow_root: bool) -> Result<()> {
    // Follows symlinks intentionally so stowed user configs check their backing target;
    // loader::record_backing_dir adds the canonical backing directory to protected_config_dirs.
    let meta = fs::metadata(path)
        .map_err(|e| Error::runtime(format!("cannot stat config path {}: {e}", path.display())))?;
    let owner = meta.uid();
    if owner != expected_uid.as_raw() && !(allow_root && owner == 0) {
        return Err(Error::runtime(format!(
            "config path {} owned by unexpected uid {owner}",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(Error::usage(format!(
            "config path {} must not be group- or world-writable (mode {:04o})",
            path.display(),
            mode
        )));
    }
    Ok(())
}

/// Expands a leading `~` or `~/...` against `host_home`. Rejects `~user` forms.
pub fn expand_tilde(raw: &str, host_home: &Path) -> Result<PathBuf> {
    if raw == "~" {
        return Ok(host_home.to_path_buf());
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return Ok(host_home.join(rest));
    }
    if raw.starts_with('~') {
        return Err(Error::usage(format!(
            "unsupported tilde expansion '{raw}' (use '~/' or an absolute path)"
        )));
    }
    Ok(PathBuf::from(raw))
}

/// Lexically normalizes an absolute path (resolves `.` and `..` without touching the filesystem).
pub fn normalize_lexical(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::usage(format!(
            "expected absolute path, got '{}'",
            path.display()
        )));
    }
    let mut stack = Vec::new();
    for comp in path.components() {
        use std::path::Component;
        match comp {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => {
                if seg.as_bytes().contains(&0) {
                    return Err(Error::usage("path contains NUL byte"));
                }
                stack.push(seg);
            }
            Component::Prefix(_) => {
                return Err(Error::usage("unsupported path prefix"));
            }
        }
    }
    let mut out = PathBuf::from("/");
    for seg in stack {
        out.push(seg);
    }
    Ok(out)
}

/// Returns true if `ancestor` equals `descendant` or is a parent directory of `descendant`.
pub fn is_path_covering(ancestor: &Path, descendant: &Path) -> bool {
    descendant == ancestor || descendant.starts_with(ancestor)
}

/// RAII guard owning one per-session host directory (`/tmp/agentwrap/<uid>/session-<hex>`)
/// containing named `mode: ephemeral` mount subdirectories.
#[derive(Debug, Default)]
pub struct EphemeralGuard {
    session_root: Option<PathBuf>,
    cleaned: bool,
}

impl EphemeralGuard {
    /// Creates a private `0700` mount directory at `/tmp/agentwrap/<uid>/session-<hex>/<mount_name>`.
    pub fn create_mount(&mut self, uid: Uid, mount_name: &str) -> Result<PathBuf> {
        let root = match self.session_root {
            Some(ref r) => r.clone(),
            None => {
                let r = create_ephemeral_session_root(uid)?;
                self.session_root = Some(r.clone());
                r
            }
        };
        let path = root.join(mount_name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| {
                Error::runtime(format!(
                    "failed creating ephemeral mount dir {}: {e}",
                    path.display()
                ))
            })?;
        verify_private_user_dir(&path, uid)?;
        Ok(path)
    }

    pub fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        if let Some(ref root) = self.session_root {
            if fs::remove_dir_all(root).is_err() {
                make_dirs_writable_nofollow(root);
                if let Err(e) = fs::remove_dir_all(root) {
                    eprintln!(
                        "agentwrap: warning: failed to remove ephemeral dir {}: {e}",
                        root.display()
                    );
                }
            }
        }
    }
}

/// Generates 128 bits of OS randomness encoded as 32 lowercase hex characters.
pub fn random_hex_128() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Error::runtime(format!("getrandom failed: {e}")))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn create_ephemeral_session_root(uid: Uid) -> Result<PathBuf> {
    let user_dir = ensure_agentwrap_tmp_user_dir(uid)?;
    let hex = random_hex_128()?;
    let session_root = user_dir.join(format!("session-{hex}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&session_root)
        .map_err(|e| {
            Error::runtime(format!(
                "failed creating ephemeral session dir {}: {e}",
                session_root.display()
            ))
        })?;
    verify_private_user_dir(&session_root, uid)?;
    Ok(session_root)
}

impl Drop for EphemeralGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn make_dirs_writable_nofollow(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                make_dirs_writable_nofollow(&p);
            }
        }
    }
}

/// Returns the current real UID and GID.
pub fn current_ids() -> (Uid, Gid) {
    (Uid::current(), Gid::current())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_normalization() {
        assert_eq!(
            normalize_lexical(Path::new("/a/b/../c/./d/")).unwrap(),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(normalize_lexical(Path::new("/../../")).unwrap(), PathBuf::from("/"));
        assert!(normalize_lexical(Path::new("relative/path")).is_err());
    }

    #[test]
    fn tilde_expansion() {
        let home = Path::new("/home/alice");
        assert_eq!(expand_tilde("~", home).unwrap(), PathBuf::from("/home/alice"));
        assert_eq!(
            expand_tilde("~/.config/foo", home).unwrap(),
            PathBuf::from("/home/alice/.config/foo")
        );
        assert!(expand_tilde("~bob/foo", home).is_err());
    }

    #[test]
    fn path_covering_checks_boundaries() {
        assert!(is_path_covering(Path::new("/home/alice"), Path::new("/home/alice")));
        assert!(is_path_covering(
            Path::new("/home/alice"),
            Path::new("/home/alice/.config/agentwrap")
        ));
        assert!(!is_path_covering(
            Path::new("/home/alice"),
            Path::new("/home/alice2/.config/agentwrap")
        ));
    }

    #[test]
    fn cache_mount_allows_group_writable_top_level_cache_but_enforces_agentwrap_0700() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let top_cache = home.join(".cache");
        fs::create_dir(&top_cache).unwrap();
        fs::set_permissions(&top_cache, fs::Permissions::from_mode(0o775)).unwrap();

        let uid = Uid::current();
        let mount_dir = ensure_user_cache_mount_dir(home, None, uid, "xdg-cache").unwrap();
        assert_eq!(mount_dir, top_cache.join("agentwrap").join("xdg-cache"));

        let aw_mode = fs::symlink_metadata(top_cache.join("agentwrap"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        let mount_mode = fs::symlink_metadata(&mount_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(aw_mode, 0o700);
        assert_eq!(mount_mode, 0o700);

        // Relaxing agentwrap's own cache dir or mount subdir must still fail closed.
        fs::set_permissions(&mount_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(ensure_user_cache_mount_dir(home, None, uid, "xdg-cache").is_err());
        fs::set_permissions(&mount_dir, fs::Permissions::from_mode(0o700)).unwrap();

        fs::set_permissions(top_cache.join("agentwrap"), fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(ensure_user_cache_mount_dir(home, None, uid, "xdg-cache").is_err());
    }

    #[test]
    fn cache_mount_rejects_symlinked_top_level_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let target = home.join("real-cache");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, home.join(".cache")).unwrap();

        let uid = Uid::current();
        assert!(ensure_user_cache_mount_dir(home, None, uid, "xdg-cache").is_err());
    }
}
