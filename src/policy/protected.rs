//! Config-poisoning and TCB write-protection guard.
//!
//! Rejects any merged policy whose `write` paths cover (or overlap) compiled-in system TCB dirs,
//! `~/.config/agentwrap`, the active user config dir, or any loaded YAML file's canonical backing
//! directory (e.g., GNU Stow dotfiles), even when child `read`/`deny` carveouts exist.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::paths::{
    expand_tilde, is_path_covering, normalize_lexical, COMPILED_ROOTFS_DIR,
    COMPILED_ROOTFS_USRMERGE_DIR, COMPILED_ROOT_HELPER_PATH, SYSTEM_CONFIG_DIR,
};
use crate::policy::{PathRule, Policy};

/// Compiled-in system TCB directories that a sandbox write rule must never overlap.
const COMPILED_PROTECTED_SYSTEM_DIRS: &[&str] = &[
    SYSTEM_CONFIG_DIR,
    "/etc/sudoers.d",
    "/etc/nftables.d",
    COMPILED_ROOTFS_DIR,
    COMPILED_ROOTFS_USRMERGE_DIR,
];

/// Returns all compiled-in protected paths (system TCB + default `~/.config/agentwrap`).
pub fn compiled_protected_paths(host_home: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = COMPILED_PROTECTED_SYSTEM_DIRS
        .iter()
        .map(PathBuf::from)
        .collect();

    if let Some(helper_dir) = Path::new(COMPILED_ROOT_HELPER_PATH).parent() {
        paths.push(helper_dir.to_path_buf());
    }
    paths.push(host_home.join(".config").join("agentwrap"));
    paths
}

/// Rejects any write path covering compiled-in TCB paths, `~/.config/agentwrap`, or loaded YAML backing dirs.
pub fn enforce_write_protection(
    write_paths: &[PathBuf],
    dynamic_protected_dirs: &[PathBuf],
    host_home: &Path,
) -> Result<()> {
    let mut all_protected = Vec::new();

    for dir in compiled_protected_paths(host_home)
        .into_iter()
        .chain(dynamic_protected_dirs.iter().cloned())
    {
        for cand in canonical_and_lexical(&dir) {
            if !all_protected.contains(&cand) {
                all_protected.push(cand);
            }
        }
    }

    for wp in write_paths {
        for write_cand in canonical_and_lexical(wp) {
            for prot in &all_protected {
                if is_path_covering(&write_cand, prot) || is_path_covering(prot, &write_cand) {
                    return Err(Error::usage(format!(
                        "policy violation: write path '{}' overlaps protected path '{}'",
                        wp.display(),
                        prot.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Static pre-check for `--check` and early Phase 1 validation on literal/`~` write rules.
pub fn check_static_write_protection(policy: &Policy, host_home: &Path) -> Result<()> {
    let mut static_writes = Vec::new();
    for (key, rule) in &policy.filesystem.paths {
        if !matches!(rule, PathRule::Write { .. }) {
            continue;
        }
        if key == ":workspace" || key.starts_with(":workspace/") {
            continue;
        }
        let expanded = expand_tilde(key, host_home)?;
        static_writes.push(normalize_lexical(&expanded)?);
    }
    enforce_write_protection(&static_writes, &policy.protected_config_dirs, host_home)
}

fn canonical_and_lexical(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(norm) = normalize_lexical(path) {
        out.push(norm);
    }
    if let Some(canon) = canonicalize_with_missing_tail(path) {
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

/// Canonicalizes `path` even when leaf/tail components do not yet exist by canonicalizing
/// the deepest existing ancestor and re-appending the remaining lexical components.
fn canonicalize_with_missing_tail(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let norm = normalize_lexical(path).ok()?;
    let mut tail = Vec::new();
    let mut cur = norm.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        cur = cur.parent()?;
        if let Ok(mut base) = std::fs::canonicalize(cur) {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return Some(base);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_write_covering_missing_agentwrap_dir_under_symlinked_config() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let dotfiles = home.join(".dotfiles");
        let dot_cfg = dotfiles.join("config");
        fs::create_dir_all(&dot_cfg).unwrap();
        // ~/.config -> ~/.dotfiles/config, while ~/.config/agentwrap does not exist yet.
        symlink(&dot_cfg, home.join(".config")).unwrap();

        let err = enforce_write_protection(std::slice::from_ref(&dotfiles), &[], &home);
        assert!(
            err.is_err(),
            "write to ~/.dotfiles must be rejected when ~/.config symlinks into it"
        );
    }
}
