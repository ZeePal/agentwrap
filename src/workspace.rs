//! Untrusted-workspace root and linked-worktree `.git` discovery.
//!
//! Invariants:
//! - `workspace.primary: git` walks upward in pure Rust from canonical `cwd` looking for `.git`
//!   without spawning `git`, reading `.git/config` (`core.worktree`), or honoring `GIT_*` env vars.
//! - Discovered git roots must be canonical ancestors of `cwd` and never resolve to `/` or `$HOME`.
//! - Linked-worktree common dirs are parsed from regular `.git` pointer files (`O_NOFOLLOW`, <= 4 KiB)
//!   and accepted only when the reciprocal `<gitdir>/gitdir` back-link points back to `<root>/.git`
//!   under `<common_dir>/worktrees/<name>`.

use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::env::CommandCache;
use crate::error::{Error, Result};
use crate::paths::{expand_tilde, is_path_covering, normalize_lexical};
use crate::policy::{Policy, WorkspacePrimary};

const MAX_GIT_POINTER_BYTES: usize = 4096;

/// One resolved workspace root and its verified optional linked-worktree git common dir.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRoot {
    pub root: PathBuf,
    pub git_common_dir: Option<PathBuf>,
}

/// All resolved workspace roots (primary first when present, deduplicated).
/// `primary_root` is `None` when `workspace.primary` resolves to `$HOME` or an ancestor covering it
/// (e.g. `/`, `/home`), leaving the sandbox in synthetic read-only `$HOME` with no `:workspace` mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWorkspaces {
    pub primary_root: Option<PathBuf>,
    pub roots: Vec<WorkspaceRoot>,
}

/// Returns true when `path` equals `$HOME` or an ancestor covering `$HOME` (e.g. `/`, `/home`).
pub fn is_synthetic_home_workspace(path: &Path, canon_home: &Path) -> bool {
    is_path_covering(path, canon_home)
}

/// Resolves `workspace.primary` and `workspace.additional` on the host.
pub fn resolve_workspaces(
    policy: &Policy,
    cwd: &Path,
    host_home: &Path,
    cmd_cache: &mut CommandCache,
) -> Result<ResolvedWorkspaces> {
    let canon_cwd = fs::canonicalize(cwd).map_err(|e| {
        Error::runtime(format!("failed to canonicalize cwd '{}': {e}", cwd.display()))
    })?;
    let canon_home = fs::canonicalize(host_home).unwrap_or_else(|_| host_home.to_path_buf());

    let primary_path = match &policy.workspace.primary {
        WorkspacePrimary::Git => discover_git_root(&canon_cwd, &canon_home)?,
        WorkspacePrimary::Cwd => canon_cwd.clone(),
        WorkspacePrimary::Path(raw) => {
            let expanded = expand_tilde(raw, host_home)?;
            canonicalize_existing_dir(&expanded, "workspace.primary")?
        }
        WorkspacePrimary::Command(cmd_name) => {
            let out = cmd_cache.run_text(policy, cmd_name)?;
            let trimmed = out.trim();
            if trimmed.is_empty() || trimmed.contains('\n') {
                return Err(Error::runtime(format!(
                    "workspace.primary command '{cmd_name}' must output a single directory path"
                )));
            }
            let expanded = expand_tilde(trimmed, host_home)?;
            canonicalize_existing_dir(&expanded, "workspace.primary command")?
        }
    };

    let mut roots = Vec::new();
    let primary_root = if is_synthetic_home_workspace(&primary_path, &canon_home) {
        None
    } else {
        push_unique_root(&mut roots, primary_path.clone())?;
        Some(primary_path)
    };

    for raw in &policy.workspace.additional {
        let expanded = expand_tilde(raw, host_home)?;
        let canon = canonicalize_existing_dir(&expanded, "workspace.additional")?;
        push_unique_root(&mut roots, canon)?;
    }

    Ok(ResolvedWorkspaces {
        primary_root,
        roots,
    })
}

fn push_unique_root(roots: &mut Vec<WorkspaceRoot>, root: PathBuf) -> Result<()> {
    if roots.iter().any(|r| r.root == root) {
        return Ok(());
    }
    let git_common_dir = resolve_git_common_dir(&root)?;
    roots.push(WorkspaceRoot {
        root,
        git_common_dir,
    });
    Ok(())
}

fn canonicalize_existing_dir(path: &Path, label: &str) -> Result<PathBuf> {
    let canon = fs::canonicalize(path).map_err(|e| {
        Error::runtime(format!(
            "{label}: workspace root '{}' does not exist or cannot be resolved: {e}",
            path.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(Error::runtime(format!(
            "{label}: workspace root '{}' is not a directory",
            canon.display()
        )));
    }
    Ok(canon)
}

/// Pure-Rust upward walk from canonical `cwd` looking for `.git` (dir or regular pointer file).
/// Never runs `git`, never reads `.git/config`, never resolves to `/` or `$HOME`.
pub fn discover_git_root(canon_cwd: &Path, canon_home: &Path) -> Result<PathBuf> {
    let mut current = Some(canon_cwd);
    while let Some(dir) = current {
        if dir == Path::new("/") || dir == canon_home {
            break;
        }
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.file_type().is_symlink() {
                return Err(Error::runtime(format!(
                    "refusing symlinked .git at '{}' during workspace discovery",
                    dot_git.display()
                )));
            }
            if meta.file_type().is_dir() || meta.file_type().is_file() {
                // Verify canonical ancestor invariant.
                let canon_dir = fs::canonicalize(dir).map_err(|e| {
                    Error::runtime(format!("cannot canonicalize '{}': {e}", dir.display()))
                })?;
                if !canon_cwd.starts_with(&canon_dir)
                    || canon_dir == Path::new("/")
                    || canon_dir == canon_home
                {
                    return Err(Error::runtime(format!(
                        "discovered git root '{}' violates ancestor/home boundary",
                        canon_dir.display()
                    )));
                }
                return Ok(canon_dir);
            }
        }
        current = dir.parent();
    }
    Ok(canon_cwd.to_path_buf())
}

/// Resolves the verified git common dir for a workspace root (checking worktree reciprocal back-links).
pub fn resolve_git_common_dir(workspace_root: &Path) -> Result<Option<PathBuf>> {
    let dot_git = workspace_root.join(".git");
    let meta = match fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::runtime(format!(
                "cannot stat '{}': {e}",
                dot_git.display()
            )));
        }
    };

    if meta.file_type().is_symlink() {
        return Err(Error::runtime(format!(
            "refusing symlinked .git at '{}' when resolving linked worktree git dir",
            dot_git.display()
        )));
    }
    if meta.file_type().is_dir() {
        return Ok(Some(dot_git));
    }
    if !meta.file_type().is_file() {
        return Err(Error::runtime(format!(
            "unexpected file type for '{}'",
            dot_git.display()
        )));
    }

    verify_linked_worktree_common_dir(workspace_root, &dot_git).map(Some)
}

fn verify_linked_worktree_common_dir(workspace_root: &Path, dot_git: &Path) -> Result<PathBuf> {
    let content = read_nofollow_small(dot_git)?;
    let raw_gitdir = content
        .trim()
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::runtime(format!(
                "malformed .git pointer file at '{}' (expected 'gitdir: <path>')",
                dot_git.display()
            ))
        })?;

    let gitdir_path = resolve_relative_to(workspace_root, Path::new(raw_gitdir))?;
    let canon_gitdir = fs::canonicalize(&gitdir_path).map_err(|e| {
        Error::runtime(format!(
            "cannot resolve gitdir '{}' referenced by '{}': {e}",
            gitdir_path.display(),
            dot_git.display()
        ))
    })?;
    if !canon_gitdir.is_dir() {
        return Err(Error::runtime(format!(
            "gitdir '{}' is not a directory",
            canon_gitdir.display()
        )));
    }

    // Verify commondir pointer inside <gitdir> (linked worktree) or reciprocal submodule config.
    let commondir_file = canon_gitdir.join("commondir");
    if !commondir_file.exists() {
        return verify_submodule_gitdir(workspace_root, dot_git, &canon_gitdir);
    }
    let commondir_rel = read_nofollow_small(&commondir_file)?;
    let commondir_raw = commondir_rel.trim();
    if commondir_raw.is_empty() {
        return Err(Error::runtime(format!(
            "empty commondir file at '{}'",
            commondir_file.display()
        )));
    }
    let common_path = resolve_relative_to(&canon_gitdir, Path::new(commondir_raw))?;
    let canon_common = fs::canonicalize(&common_path).map_err(|e| {
        Error::runtime(format!(
            "cannot resolve commondir '{}' from '{}': {e}",
            common_path.display(),
            commondir_file.display()
        ))
    })?;

    // Verify <gitdir> resides directly under <common_dir>/worktrees/<name>.
    let expected_worktrees_dir = canon_common.join("worktrees");
    let Some(gitdir_parent) = canon_gitdir.parent() else {
        return Err(Error::runtime(format!(
            "gitdir '{}' is not under '<common_dir>/worktrees/<name>'",
            canon_gitdir.display()
        )));
    };
    if gitdir_parent != expected_worktrees_dir {
        return Err(Error::runtime(format!(
            "forged .git worktree pointer: '{}' is not inside '{}'",
            canon_gitdir.display(),
            expected_worktrees_dir.display()
        )));
    }

    // Verify reciprocal back-link: <gitdir>/gitdir must resolve back to <workspace>/.git.
    let backlink_file = canon_gitdir.join("gitdir");
    let backlink_raw = read_nofollow_small(&backlink_file)?;
    let backlink_path = resolve_relative_to(&canon_gitdir, Path::new(backlink_raw.trim()))?;
    let canon_backlink = fs::canonicalize(&backlink_path).map_err(|e| {
        Error::runtime(format!(
            "cannot resolve reciprocal back-link '{}' in '{}': {e}",
            backlink_path.display(),
            backlink_file.display()
        ))
    })?;
    let canon_dot_git = fs::canonicalize(dot_git).map_err(|e| {
        Error::runtime(format!("cannot canonicalize '{}': {e}", dot_git.display()))
    })?;
    if canon_backlink != canon_dot_git {
        return Err(Error::runtime(format!(
            "forged .git worktree pointer: reciprocal '{}' points to '{}', expected '{}'",
            backlink_file.display(),
            canon_backlink.display(),
            canon_dot_git.display()
        )));
    }

    Ok(canon_common)
}

/// Verifies a git submodule's `.git` pointer (`gitdir: .../.git/modules/<name>`) via a
/// reciprocal `[core] worktree = ...` entry in `<gitdir>/config` pointing back to `workspace_root`.
fn verify_submodule_gitdir(
    workspace_root: &Path,
    dot_git: &Path,
    canon_gitdir: &Path,
) -> Result<PathBuf> {
    let has_modules_ancestor = canon_gitdir
        .ancestors()
        .skip(1)
        .any(|p| p.file_name().and_then(|n| n.to_str()) == Some("modules"));
    if !has_modules_ancestor {
        return Err(Error::runtime(format!(
            "forged .git pointer at '{}': '{}' has no commondir and is not under a git modules directory",
            dot_git.display(),
            canon_gitdir.display()
        )));
    }

    let config_file = canon_gitdir.join("config");
    let config_text = read_nofollow_small(&config_file)?;
    let raw_worktree = parse_git_core_worktree(&config_text).ok_or_else(|| {
        Error::runtime(format!(
            "forged .git submodule pointer at '{}': missing [core] worktree back-link in '{}'",
            dot_git.display(),
            config_file.display()
        ))
    })?;

    let worktree_path = resolve_relative_to(canon_gitdir, Path::new(&raw_worktree))?;
    let canon_worktree = fs::canonicalize(&worktree_path).map_err(|e| {
        Error::runtime(format!(
            "cannot resolve submodule worktree '{}' from '{}': {e}",
            worktree_path.display(),
            config_file.display()
        ))
    })?;
    let canon_workspace = fs::canonicalize(workspace_root).map_err(|e| {
        Error::runtime(format!(
            "cannot canonicalize workspace '{}': {e}",
            workspace_root.display()
        ))
    })?;
    if canon_worktree != canon_workspace {
        return Err(Error::runtime(format!(
            "forged .git submodule pointer: '{}' worktree points to '{}', expected '{}'",
            config_file.display(),
            canon_worktree.display(),
            canon_workspace.display()
        )));
    }
    Ok(canon_gitdir.to_path_buf())
}

fn parse_git_core_worktree(config: &str) -> Option<String> {
    let mut in_core = false;
    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_core = section.eq_ignore_ascii_case("core");
            continue;
        }
        if !in_core {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case("worktree") {
                let val = v.trim().trim_matches('"');
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn resolve_relative_to(base: &Path, target: &Path) -> Result<PathBuf> {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    normalize_lexical(&joined)
}

fn read_nofollow_small(path: &Path) -> Result<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| Error::runtime(format!("cannot open '{}' (O_NOFOLLOW): {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| Error::runtime(format!("cannot stat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Error::runtime(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() as usize > MAX_GIT_POINTER_BYTES {
        return Err(Error::runtime(format!(
            "'{}' exceeds {MAX_GIT_POINTER_BYTES} byte limit",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take((MAX_GIT_POINTER_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| Error::runtime(format!("cannot read '{}': {e}", path.display())))?;
    if buf.len() > MAX_GIT_POINTER_BYTES {
        return Err(Error::runtime(format!(
            "'{}' exceeds {MAX_GIT_POINTER_BYTES} byte limit",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| Error::runtime(format!("'{}' is not valid UTF-8", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_git_root_without_escaping_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let repo = home.join("proj");
        let nested = repo.join("a/b");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&nested).unwrap();
        // Put a fake .git in $HOME too; must never resolve to $HOME.
        fs::create_dir_all(home.join(".git")).unwrap();

        assert_eq!(discover_git_root(&nested, &home).unwrap(), repo);

        let non_repo = home.join("other/sub");
        fs::create_dir_all(&non_repo).unwrap();
        assert_eq!(discover_git_root(&non_repo, &home).unwrap(), non_repo);
    }

    #[test]
    fn verifies_linked_worktree_and_rejects_forged_pointer() {
        let tmp = tempfile::tempdir().unwrap();
        let main_git = tmp.path().join("main/.git");
        let wt_meta = main_git.join("worktrees/wt1");
        let wt_dir = tmp.path().join("wt1");
        fs::create_dir_all(&wt_meta).unwrap();
        fs::create_dir_all(&wt_dir).unwrap();

        fs::write(wt_dir.join(".git"), format!("gitdir: {}\n", wt_meta.display())).unwrap();
        fs::write(wt_meta.join("commondir"), "../..\n").unwrap();
        fs::write(wt_meta.join("gitdir"), format!("{}\n", wt_dir.join(".git").display())).unwrap();

        assert_eq!(resolve_git_common_dir(&wt_dir).unwrap(), Some(main_git.clone()));

        // Forged worktree pointing at main_git/worktrees/wt1 without reciprocal back-link fails closed.
        let evil_dir = tmp.path().join("evil");
        fs::create_dir_all(&evil_dir).unwrap();
        fs::write(evil_dir.join(".git"), format!("gitdir: {}\n", wt_meta.display())).unwrap();
        assert!(resolve_git_common_dir(&evil_dir).is_err());
    }

    #[test]
    fn verifies_submodule_and_rejects_forged_submodule_pointer() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("parent");
        let mod_git = parent.join(".git/modules/sub");
        let sub_dir = parent.join("sub");
        fs::create_dir_all(&mod_git).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();

        fs::write(sub_dir.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
        fs::write(mod_git.join("config"), "[core]\n\tworktree = ../../../sub\n").unwrap();

        assert_eq!(
            resolve_git_common_dir(&sub_dir).unwrap(),
            Some(fs::canonicalize(&mod_git).unwrap())
        );

        // Forged pointer to main .git (no commondir, not under modules/) fails closed.
        let evil = tmp.path().join("evil");
        fs::create_dir_all(&evil).unwrap();
        fs::write(evil.join(".git"), format!("gitdir: {}\n", parent.join(".git").display())).unwrap();
        assert!(resolve_git_common_dir(&evil).is_err());

        // Forged pointer to real modules/sub from wrong directory fails reciprocal check.
        let evil2 = tmp.path().join("evil2");
        fs::create_dir_all(&evil2).unwrap();
        fs::write(evil2.join(".git"), format!("gitdir: {}\n", mod_git.display())).unwrap();
        assert!(resolve_git_common_dir(&evil2).is_err());
    }

    #[test]
    fn primary_resolving_to_home_or_ancestor_omits_primary_workspace() {
        use std::collections::BTreeMap;
        use crate::policy::{
            EnvironmentConfig, FilesystemConfig, GlobScanConfig, NetworkConfig, NetworkMode,
            WorkspaceConfig,
        };

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let extra = tmp.path().join("extra");
        let sub = home.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&extra).unwrap();
        fs::create_dir_all(&sub).unwrap();
        // Even with a stray .git in $HOME, launching in $HOME must not mount $HOME.
        fs::create_dir_all(home.join(".git")).unwrap();

        let make_policy = |primary: WorkspacePrimary, additional: Vec<String>| Policy {
            workspace: WorkspaceConfig {
                primary,
                additional,
            },
            filesystem: FilesystemConfig {
                glob_scan: GlobScanConfig::default(),
                paths: BTreeMap::new(),
            },
            network: NetworkConfig {
                mode: NetworkMode::None,
            },
            gpu: crate::policy::GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig {
                path: vec![],
                env_files: vec![],
                variables: BTreeMap::new(),
                commands: BTreeMap::new(),
            },
            protected_config_dirs: vec![],
        };

        let mut cache = CommandCache::default();
        // Launch in $HOME (git and cwd modes) -> no primary workspace.
        let at_home =
            resolve_workspaces(&make_policy(WorkspacePrimary::Git, vec![]), &home, &home, &mut cache)
                .unwrap();
        assert_eq!(at_home.primary_root, None);
        assert!(at_home.roots.is_empty());

        let at_home_cwd =
            resolve_workspaces(&make_policy(WorkspacePrimary::Cwd, vec![]), &home, &home, &mut cache)
                .unwrap();
        assert_eq!(at_home_cwd.primary_root, None);
        assert!(at_home_cwd.roots.is_empty());

        // Ancestor covering $HOME (parent of $HOME and `/`) -> no primary workspace.
        let at_parent = resolve_workspaces(
            &make_policy(WorkspacePrimary::Git, vec![]),
            tmp.path(),
            &home,
            &mut cache,
        )
        .unwrap();
        assert_eq!(at_parent.primary_root, None);
        assert!(at_parent.roots.is_empty());

        let at_root = resolve_workspaces(
            &make_policy(WorkspacePrimary::Git, vec![]),
            Path::new("/"),
            &home,
            &mut cache,
        )
        .unwrap();
        assert_eq!(at_root.primary_root, None);
        assert!(at_root.roots.is_empty());

        // Launching in $HOME with workspace.additional keeps the additional root.
        let with_additional = resolve_workspaces(
            &make_policy(WorkspacePrimary::Git, vec![extra.display().to_string()]),
            &home,
            &home,
            &mut cache,
        )
        .unwrap();
        assert_eq!(with_additional.primary_root, None);
        assert_eq!(
            with_additional.roots,
            vec![WorkspaceRoot {
                root: fs::canonicalize(&extra).unwrap(),
                git_common_dir: None,
            }]
        );

        // Normal subdir of $HOME and unrelated /tmp dir still mount normally.
        let at_sub =
            resolve_workspaces(&make_policy(WorkspacePrimary::Git, vec![]), &sub, &home, &mut cache)
                .unwrap();
        assert_eq!(at_sub.primary_root, Some(fs::canonicalize(&sub).unwrap()));
        assert_eq!(at_sub.roots.len(), 1);

        let at_extra = resolve_workspaces(
            &make_policy(WorkspacePrimary::Git, vec![]),
            &extra,
            &home,
            &mut cache,
        )
        .unwrap();
        assert_eq!(at_extra.primary_root, Some(fs::canonicalize(&extra).unwrap()));
        assert_eq!(at_extra.roots.len(), 1);
    }
}
