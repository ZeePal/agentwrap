pub mod glob;
pub mod stubs;
pub mod symlink;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};

use nix::unistd::Uid;

use crate::error::{Error, Result};
use crate::fs::glob::expand_glob_pattern;
use crate::fs::stubs::{StubBatch, StubGuard};
use crate::fs::symlink::{
    fstat_fd, pin_path_openat2, try_pin_path_openat2, verify_pin_under_parent,
    verify_rule_symlink_safety_cached, LstatCache,
};
use crate::gpu::resolve_gpu_plan;
use crate::paths::{
    cache_mount_path, ensure_user_cache_mount_dir, expand_tilde, is_path_covering,
    normalize_lexical, verify_private_user_dir_stat, EphemeralGuard, HOST_TMP_ROOT,
};
use crate::policy::protected::enforce_write_protection;
use crate::policy::{
    is_glob_pattern, validate_path_target, EntryKind, GlobMode, MissingPolicy, PathRule, Policy,
    TmpfsSize, WriteMissing,
};
use crate::workspace::ResolvedWorkspaces;

/// Top-level FHS buckets present in the static `$(PREFIX)/share/agentwrap/rootfs` skeleton
/// that can be mounted as synthetic `--tmpfs` buckets and sealed with `--remount-ro`.
const SYNTHETIC_BUCKETS: &[&str] = &["/sys", "/home", "/etc", "/opt", "/var", "/srv", "/mnt", "/media"];

/// Maximum pinned `openat2` FDs kept open for `--bind-fd` / `--ro-bind-fd` to stay well below RLIMIT_NOFILE.
pub const MAX_PINNED_FDS: usize = 256;

/// Concrete mount operation emitted to `bwrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountOp {
    BindRw { source: PathBuf, dest: PathBuf },
    BindRo { source: PathBuf, dest: PathBuf },
    BindDev { source: PathBuf, dest: PathBuf },
    Symlink { target: PathBuf, dest: PathBuf },
    DenyFile { dest: PathBuf },
    EmptyFileRo { dest: PathBuf },
    DenyDir { dest: PathBuf, traverse_only: bool },
    EmptyDirRo { dest: PathBuf },
    Tmpfs { dest: PathBuf, size: TmpfsSize },
}

impl MountOp {
    pub fn dest(&self) -> &Path {
        match self {
            Self::BindRw { dest, .. }
            | Self::BindRo { dest, .. }
            | Self::BindDev { dest, .. }
            | Self::Symlink { dest, .. }
            | Self::DenyFile { dest }
            | Self::EmptyFileRo { dest }
            | Self::DenyDir { dest, .. }
            | Self::EmptyDirRo { dest }
            | Self::Tmpfs { dest, .. } => dest,
        }
    }
}

/// Active host-side resource guards created for a live sandbox mount plan.
#[derive(Debug)]
pub struct LiveGuards {
    pub stub_guard: StubGuard,
    pub ephemeral_guard: EphemeralGuard,
}

impl LiveGuards {
    pub fn cleanup(&mut self) {
        if let Err(e) = self.stub_guard.cleanup() {
            eprintln!("agentwrap: warning: stub cleanup failed: {e}");
        }
        self.ephemeral_guard.cleanup();
    }
}

/// Complete depth-sorted mount plan plus synthetic FHS buckets, pre-pinned bind FDs, and live guards.
#[derive(Debug)]
pub struct MountPlan {
    pub synthetic_buckets: Vec<PathBuf>,
    pub mounts: Vec<MountOp>,
    pub pinned_fds: BTreeMap<PathBuf, OwnedFd>,
    pub gpu_primary_env: BTreeMap<String, String>,
    pub live_guards: Option<LiveGuards>,
}

impl MountPlan {
    pub fn cleanup(&mut self) {
        if let Some(ref mut guards) = self.live_guards {
            guards.cleanup();
        }
    }
}

#[derive(Debug, Clone)]
struct ExactEntry {
    origin_key: String,
    rule: PathRule,
}

type ExpandedPolicyKeys = (BTreeMap<PathBuf, ExactEntry>, Vec<(String, GlobMode)>);

/// Planning mode: dry-run never touches host disk; live requires a verified runtime directory.
#[derive(Debug, Clone, Copy)]
pub enum PlanMode<'a> {
    DryRun,
    Live { runtime_dir: &'a Path },
}

/// Inputs required to build a depth-sorted filesystem mount plan.
pub struct MountPlanRequest<'a> {
    pub policy: &'a Policy,
    pub workspaces: &'a ResolvedWorkspaces,
    pub host_home: &'a Path,
    pub xdg_cache_home: Option<&'a Path>,
    pub uid: Uid,
    pub mode: PlanMode<'a>,
}

/// Plans all filesystem mounts, enforcing conflicts, config-write guard, symlinks, globs, and stubs.
pub fn build_mount_plan(req: &MountPlanRequest<'_>) -> Result<MountPlan> {
    let MountPlanRequest {
        policy,
        workspaces,
        host_home,
        xdg_cache_home,
        uid,
        mode,
    } = *req;
    let (exact_map, glob_patterns) = expand_policy_keys(policy, workspaces, host_home)?;

    let writable_roots: Vec<PathBuf> = exact_map
        .iter()
        .filter(|(_, e)| matches!(e.rule, PathRule::Write { .. }))
        .map(|(p, _)| p.clone())
        .collect();

    // Enforce canonical write protection on ALL expanded write paths AND cache backing dirs
    // (preventing e.g. XDG_CACHE_HOME=~/.config/agentwrap from exposing protected config dirs).
    let mut protected_check_paths = writable_roots.clone();
    for entry in exact_map.values() {
        if let PathRule::Cache { ref name } = entry.rule {
            protected_check_paths.push(cache_mount_path(host_home, xdg_cache_home, name.as_str()));
        }
    }
    enforce_write_protection(&protected_check_paths, &policy.protected_config_dirs, host_home)?;

    let readable_or_writable_roots: Vec<PathBuf> = exact_map
        .iter()
        .filter(|(_, e)| matches!(e.rule, PathRule::Read { .. } | PathRule::Write { .. }))
        .map(|(p, _)| p.clone())
        .collect();

    // Expand globs; exact rules take precedence over glob rules matching the same path.
    let glob_matches_map = expand_all_globs(
        &glob_patterns,
        policy.filesystem.glob_scan,
        &writable_roots,
        &exact_map,
    )?;

    let mut live_guards = match mode {
        PlanMode::DryRun => None,
        PlanMode::Live { runtime_dir } => Some(LiveGuards {
            stub_guard: StubGuard::new(runtime_dir, uid)?,
            ephemeral_guard: EphemeralGuard::default(),
        }),
    };

    // Only reserve stubs inside writable roots that actually exist on host (skip missing parents).
    let existing_writable_roots: Vec<PathBuf> = writable_roots
        .iter()
        .filter(|p| p.is_dir())
        .cloned()
        .collect();

    let mut mounts = Vec::new();
    let mut mounted_rw_or_ro_dests = Vec::new();
    let mut pinned_fds: BTreeMap<PathBuf, OwnedFd> = BTreeMap::new();
    let is_live = matches!(mode, PlanMode::Live { .. });
    {
        let mut exact_ctx = ExactMountCtx {
            host_home,
            xdg_cache_home,
            uid,
            writable_roots: &existing_writable_roots,
            pinned_fds: &mut pinned_fds,
            guards: match live_guards {
                Some(ref mut g) => PlanGuards::Live {
                    stub_batch: g.stub_guard.begin_batch(),
                    ephemeral_guard: &mut g.ephemeral_guard,
                },
                None => PlanGuards::DryRun,
            },
        };

        let mut lstat_cache = LstatCache::new();
        for (path, entry) in &exact_map {
            validate_path_target(&entry.origin_key, path, entry.rule.mode())?;
            let verified_target = verify_rule_symlink_safety_cached(
                path,
                entry.rule.mode(),
                &writable_roots,
                &readable_or_writable_roots,
                host_home,
                &mut lstat_cache,
            )?;
            if let Some(ref target) = verified_target {
                validate_path_target(&entry.origin_key, target, entry.rule.mode())?;
            }

            if let Some(op) = resolve_exact_mount(
                path,
                &entry.rule,
                verified_target.as_deref(),
                &mut exact_ctx,
            )? {
                if matches!(
                    op,
                    MountOp::BindRw { .. } | MountOp::BindRo { .. } | MountOp::Tmpfs { .. }
                ) {
                    mounted_rw_or_ro_dests.push(op.dest().to_path_buf());
                }
                mounts.push(op);
            }
        }

        if let PlanGuards::Live { stub_batch, .. } = exact_ctx.guards {
            stub_batch.commit()?;
        }
    }

    for (path, (glob_mode, is_dir)) in glob_matches_map {
        match glob_mode {
            GlobMode::Read => {
                if is_live && pinned_fds.len() < MAX_PINNED_FDS {
                    pinned_fds.insert(path.clone(), pin_path_openat2(&path)?);
                }
                mounted_rw_or_ro_dests.push(path.clone());
                mounts.push(MountOp::BindRo {
                    source: path.clone(),
                    dest: path,
                });
            }
            GlobMode::Deny if is_dir => mounts.push(MountOp::DenyDir {
                dest: path,
                traverse_only: false,
            }),
            GlobMode::Deny => mounts.push(MountOp::DenyFile { dest: path }),
        }
    }

    // Resolve opt-in hardware GPU render-node mounts and minimal /sys + /etc ICD entries.
    let gpu_plan = resolve_gpu_plan(&policy.gpu)?;
    if !gpu_plan.mounts.is_empty() {
        let existing_dests: BTreeSet<PathBuf> =
            mounts.iter().map(|m| m.dest().to_path_buf()).collect();
        for op in gpu_plan.mounts {
            if existing_dests.contains(op.dest()) {
                continue;
            }
            if is_live {
                if let MountOp::BindRo {
                    ref source,
                    ref dest,
                } = op
                {
                    if pinned_fds.len() < MAX_PINNED_FDS {
                        pinned_fds.insert(dest.clone(), pin_path_openat2(source)?);
                    }
                }
            }
            if matches!(op, MountOp::BindRo { .. }) {
                mounted_rw_or_ro_dests.push(op.dest().to_path_buf());
            }
            mounts.push(op);
        }
    }

    // Upgrade denied directories that have explicitly mounted read/write descendants to perms 111.
    for op in &mut mounts {
        if let MountOp::DenyDir {
            dest,
            traverse_only,
        } = op
        {
            if mounted_rw_or_ro_dests
                .iter()
                .any(|d| d != dest && is_path_covering(dest, d))
            {
                *traverse_only = true;
            }
        }
    }

    // Sort shallowest-to-deepest so parent mounts always precede child mounts.
    mounts.sort_by(|a, b| {
        let da = a.dest().components().count();
        let db = b.dest().components().count();
        da.cmp(&db).then_with(|| a.dest().cmp(b.dest()))
    });

    // Drop strictly redundant child RO binds already covered by a parent RO bind with matching source.
    let mut mounts = prune_redundant_ro_binds(mounts);
    if is_live {
        let kept_dests: BTreeSet<&Path> = mounts.iter().map(MountOp::dest).collect();
        pinned_fds.retain(|dest, _| kept_dests.contains(dest.as_path()));
    }
    // Pin writable intermediate ancestor directories so in-sandbox rename(2) cannot move
    // nested RO/deny carveouts out of the way (returns EBUSY while keeping siblings writable).
    pin_writable_ancestors(&mut mounts, is_live, &mut pinned_fds)?;
    // Verify every pinned child FD still lives at its expected subpath beneath its pinned parent FD.
    if is_live {
        verify_pinned_mount_hierarchy(&mounts, &pinned_fds)?;
    }
    let synthetic_buckets = compute_synthetic_buckets(&mounts, host_home);

    Ok(MountPlan {
        synthetic_buckets,
        mounts,
        pinned_fds,
        gpu_primary_env: gpu_plan.primary_env,
        live_guards,
    })
}

fn expand_all_globs(
    glob_patterns: &[(String, GlobMode)],
    glob_scan: crate::policy::GlobScanConfig,
    writable_roots: &[PathBuf],
    exact_map: &BTreeMap<PathBuf, ExactEntry>,
) -> Result<BTreeMap<PathBuf, (GlobMode, bool)>> {
    let mut glob_matches = BTreeMap::new();
    let mut total_matches = 0;
    for (pattern, glob_mode) in glob_patterns {
        let matches =
            expand_glob_pattern(pattern, glob_scan, writable_roots, &mut total_matches)?;
        for m in matches {
            if exact_map.contains_key(&m.path) {
                continue;
            }
            glob_matches
                .entry(m.path)
                .and_modify(|(prev_mode, is_dir)| {
                    // Deny wins over read if two globs overlap on the same path.
                    if *glob_mode == GlobMode::Deny {
                        *prev_mode = GlobMode::Deny;
                        *is_dir = m.is_dir;
                    }
                })
                .or_insert((*glob_mode, m.is_dir));
        }
    }
    Ok(glob_matches)
}

/// Drops a child `BindRo` when its deepest covering mounted ancestor is also a `BindRo`
/// whose backing path either maps identically to the child's source or resolves strictly
/// through RO-mounted symlinks to that exact source (preserving carveouts, denies, and redirects).
fn prune_redundant_ro_binds(mounts: Vec<MountOp>) -> Vec<MountOp> {
    let all_mounts = mounts.clone();
    let mut kept: Vec<MountOp> = Vec::with_capacity(mounts.len());
    for op in mounts {
        let redundant = if let MountOp::BindRo {
            ref source,
            ref dest,
        } = op
        {
            let deepest_ancestor = kept
                .iter()
                .rev()
                .find(|anc| anc.dest() != dest && is_path_covering(anc.dest(), dest));
            match deepest_ancestor {
                Some(MountOp::BindRo {
                    source: anc_src,
                    dest: anc_dest,
                }) => dest
                    .strip_prefix(anc_dest)
                    .map(|rel| {
                        anc_src.join(rel) == *source
                            || resolves_via_ro_mounts(dest, source, &all_mounts, dest)
                    })
                    .unwrap_or(false),
                _ => false,
            }
        } else {
            false
        };
        if !redundant {
            kept.push(op);
        }
    }
    kept
}

/// Maps an in-sandbox `path` to its host backing path when its deepest covering mount
/// in `mounts` (excluding `exclude_dest`) is a `BindRo`.
fn map_sandbox_path_via_ro_mount(
    path: &Path,
    mounts: &[MountOp],
    exclude_dest: &Path,
) -> Option<PathBuf> {
    let deepest = mounts
        .iter()
        .filter(|m| m.dest() != exclude_dest && is_path_covering(m.dest(), path))
        .max_by_key(|m| m.dest().components().count());
    match deepest {
        Some(MountOp::BindRo { source, dest }) => {
            let rel = path.strip_prefix(dest).ok()?;
            Some(source.join(rel))
        }
        _ => None,
    }
}

/// Returns true when following symlinks from `sandbox_start` strictly through `BindRo`
/// mounts in `mounts` (excluding `exclude_dest`) lands on `expected_host_target`.
fn resolves_via_ro_mounts(
    sandbox_start: &Path,
    expected_host_target: &Path,
    mounts: &[MountOp],
    exclude_dest: &Path,
) -> bool {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut sandbox_cur = sandbox_start.to_path_buf();

    for _ in 0..MAX_SYMLINK_HOPS {
        let comps: Vec<Component<'_>> = sandbox_cur.components().collect();
        let mut prefix = PathBuf::new();
        let mut followed = false;

        for (idx, comp) in comps.iter().enumerate() {
            prefix.push(comp);
            if prefix == Path::new("/") {
                continue;
            }
            let Some(host_prefix) = map_sandbox_path_via_ro_mount(&prefix, mounts, exclude_dest)
            else {
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(&host_prefix) else {
                return false;
            };
            if meta.file_type().is_symlink() {
                let Ok(raw_target) = fs::read_link(&host_prefix) else {
                    return false;
                };
                let mut next = if raw_target.is_absolute() {
                    raw_target
                } else {
                    let Some(parent) = prefix.parent() else {
                        return false;
                    };
                    parent.join(raw_target)
                };
                for rest in &comps[idx + 1..] {
                    next.push(rest);
                }
                let Ok(norm) = normalize_lexical(&next) else {
                    return false;
                };
                sandbox_cur = norm;
                followed = true;
                break;
            }
        }

        if !followed {
            return map_sandbox_path_via_ro_mount(&sandbox_cur, mounts, exclude_dest).as_deref()
                == Some(expected_host_target);
        }
    }
    false
}

/// Pins every writable intermediate directory between a `BindRw` mount and any deeper mount
/// beneath it so an in-sandbox `rename(2)` on an ancestor directory fails with `EBUSY`
/// instead of moving a nested RO/deny carveout out of the way.
fn pin_writable_ancestors(
    mounts: &mut Vec<MountOp>,
    is_live: bool,
    pinned_fds: &mut BTreeMap<PathBuf, OwnedFd>,
) -> Result<()> {
    let existing_dests: BTreeSet<PathBuf> = mounts.iter().map(|m| m.dest().to_path_buf()).collect();
    let mut pins: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();

    for op in mounts.iter() {
        let dest = op.dest();
        let deepest = mounts
            .iter()
            .filter(|anc| anc.dest() != dest && is_path_covering(anc.dest(), dest))
            .max_by_key(|anc| anc.dest().components().count());

        let Some(MountOp::BindRw {
            source: parent_src,
            dest: parent_dest,
        }) = deepest
        else {
            continue;
        };

        let mut cur = dest.parent();
        while let Some(anc) = cur {
            if anc == parent_dest || existing_dests.contains(anc) {
                break;
            }
            if !pins.contains_key(anc) {
                let Ok(rel) = anc.strip_prefix(parent_dest) else {
                    break;
                };
                let host_src = parent_src.join(rel);
                if is_live {
                    match try_pin_path_openat2(&host_src) {
                        Ok(fd) => {
                            let st = fstat_fd(&fd)?;
                            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                                break;
                            }
                            if pinned_fds.len() < MAX_PINNED_FDS {
                                pinned_fds.insert(anc.to_path_buf(), fd);
                            }
                            pins.insert(anc.to_path_buf(), host_src);
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                            return Err(Error::runtime(format!(
                                "refusing to pin symlink ancestor '{}' for mount '{}'",
                                host_src.display(),
                                dest.display()
                            )));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(Error::runtime(format!(
                                "cannot open writable ancestor '{}': {e}",
                                host_src.display()
                            )));
                        }
                    }
                } else {
                    match fs::symlink_metadata(&host_src) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(Error::runtime(format!(
                                "refusing to pin symlink ancestor '{}' for mount '{}'",
                                host_src.display(),
                                dest.display()
                            )));
                        }
                        Ok(meta) if meta.file_type().is_dir() => {
                            pins.insert(anc.to_path_buf(), host_src);
                        }
                        Ok(_) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            // Uncreated ephemeral/cache backing dir (e.g. dry-run placeholder).
                        }
                        Err(e) => {
                            return Err(Error::runtime(format!(
                                "cannot stat writable ancestor '{}': {e}",
                                host_src.display()
                            )));
                        }
                    }
                }
            }
            cur = anc.parent();
        }
    }

    if !pins.is_empty() {
        for (dest, source) in pins {
            mounts.push(MountOp::BindRw { source, dest });
        }
        mounts.sort_by(|a, b| {
            let da = a.dest().components().count();
            let db = b.dest().components().count();
            da.cmp(&db).then_with(|| a.dest().cmp(b.dest()))
        });
    }
    Ok(())
}

/// Verifies every pinned child mount FD still resolves to the exact same inode at its relative
/// path beneath its deepest covering pinned parent bind FD (defeating parent-dir swap TOCTTOU).
fn verify_pinned_mount_hierarchy(
    mounts: &[MountOp],
    pinned_fds: &BTreeMap<PathBuf, OwnedFd>,
) -> Result<()> {
    for op in mounts {
        let (MountOp::BindRw { source, dest } | MountOp::BindRo { source, dest }) = op else {
            continue;
        };
        let Some(child_fd) = pinned_fds.get(dest) else {
            continue;
        };
        let deepest = mounts
            .iter()
            .filter(|anc| anc.dest() != dest && is_path_covering(anc.dest(), dest))
            .max_by_key(|anc| anc.dest().components().count());

        let Some(MountOp::BindRw {
            source: parent_src,
            dest: parent_dest,
        }
        | MountOp::BindRo {
            source: parent_src,
            dest: parent_dest,
        }) = deepest
        else {
            continue;
        };
        let Some(parent_fd) = pinned_fds.get(parent_dest) else {
            continue;
        };
        let Ok(rel) = dest.strip_prefix(parent_dest) else {
            continue;
        };
        // Only verify when child's host source actually lies at parent_src/rel (skip redirected
        // symlink targets, ephemeral/cache mounts, or separate backing trees).
        if parent_src.join(rel) != *source {
            continue;
        }
        verify_pin_under_parent(parent_fd, rel, child_fd, dest)?;
    }
    Ok(())
}

fn expand_policy_keys(
    policy: &Policy,
    workspaces: &ResolvedWorkspaces,
    host_home: &Path,
) -> Result<ExpandedPolicyKeys> {
    let mut exact: BTreeMap<PathBuf, ExactEntry> = BTreeMap::new();
    let mut globs = Vec::new();

    for (key, rule) in &policy.filesystem.paths {
        let expanded_items = expand_key_tokens(key, workspaces, host_home)?;
        if is_glob_pattern(key) {
            let glob_mode = rule.glob_mode().ok_or_else(|| {
                Error::usage(format!("glob '{key}' only supports mode 'read' or 'deny'"))
            })?;
            for item in expanded_items {
                globs.push((item, glob_mode));
            }
            continue;
        }
        for item in expanded_items {
            let norm = normalize_lexical(Path::new(&item))?;
            if let Some(prev) = exact.get(&norm) {
                if prev.rule != *rule {
                    return Err(Error::usage(format!(
                        "conflicting rules for expanded path '{}': key '{}' (mode: {}) conflicts with key '{}' (mode: {})",
                        norm.display(),
                        prev.origin_key,
                        prev.rule.mode().as_str(),
                        key,
                        rule.mode().as_str()
                    )));
                }
                continue;
            }
            exact.insert(
                norm,
                ExactEntry {
                    origin_key: key.clone(),
                    rule: rule.clone(),
                },
            );
        }
    }
    Ok((exact, globs))
}

fn expand_key_tokens(
    key: &str,
    workspaces: &ResolvedWorkspaces,
    host_home: &Path,
) -> Result<Vec<String>> {
    if key == ":workspace" || key.starts_with(":workspace/") {
        let suffix = key.strip_prefix(":workspace").unwrap();
        let git_suffix = suffix
            .strip_prefix("/.git")
            .filter(|rest| rest.is_empty() || rest.starts_with('/'));
        let mut out = Vec::new();
        for ws in &workspaces.roots {
            let expanded = format!("{}{suffix}", ws.root.display());
            out.push(expanded);
            // Automatically apply `:workspace/.git` rules to the verified linked-worktree common dir
            // so normal repos and linked worktrees behave identically (RO by default, RW with git-write).
            if let Some(sub) = git_suffix {
                if let Some(ref common) = ws.git_common_dir {
                    if *common != ws.root.join(".git") {
                        out.push(format!("{}{sub}", common.display()));
                    }
                }
            }
        }
        return Ok(out);
    }
    if key == "~" || key.starts_with("~/") {
        let expanded = expand_tilde(key, host_home)?;
        return Ok(vec![expanded.to_string_lossy().into_owned()]);
    }
    Ok(vec![key.to_string()])
}

enum PlanGuards<'a> {
    DryRun,
    Live {
        stub_batch: StubBatch<'a>,
        ephemeral_guard: &'a mut EphemeralGuard,
    },
}

struct ExactMountCtx<'a> {
    host_home: &'a Path,
    xdg_cache_home: Option<&'a Path>,
    uid: Uid,
    writable_roots: &'a [PathBuf],
    pinned_fds: &'a mut BTreeMap<PathBuf, OwnedFd>,
    guards: PlanGuards<'a>,
}

fn resolve_exact_mount(
    path: &Path,
    rule: &PathRule,
    verified_symlink_target: Option<&Path>,
    ctx: &mut ExactMountCtx<'_>,
) -> Result<Option<MountOp>> {
    match rule {
        PathRule::Tmpfs { size } => {
            return Ok(Some(MountOp::Tmpfs {
                dest: path.to_path_buf(),
                size: *size,
            }));
        }
        PathRule::Ephemeral { name } => {
            let source = match ctx.guards {
                PlanGuards::DryRun => PathBuf::from(format!(
                    "{HOST_TMP_ROOT}/{}/session-<RANDOM>/{name}",
                    ctx.uid.as_raw()
                )),
                PlanGuards::Live {
                    ref mut ephemeral_guard,
                    ..
                } => {
                    let dir = ephemeral_guard.create_mount(ctx.uid, name.as_str())?;
                    if ctx.pinned_fds.len() < MAX_PINNED_FDS {
                        ctx.pinned_fds
                            .insert(path.to_path_buf(), pin_path_openat2(&dir)?);
                    }
                    dir
                }
            };
            return Ok(Some(MountOp::BindRw {
                source,
                dest: path.to_path_buf(),
            }));
        }
        PathRule::Cache { name } => {
            let source = match ctx.guards {
                PlanGuards::DryRun => {
                    cache_mount_path(ctx.host_home, ctx.xdg_cache_home, name.as_str())
                }
                PlanGuards::Live { .. } => {
                    let dir = ensure_user_cache_mount_dir(
                        ctx.host_home,
                        ctx.xdg_cache_home,
                        ctx.uid,
                        name.as_str(),
                    )?;
                    let fd = pin_path_openat2(&dir)?;
                    verify_private_user_dir_stat(&fstat_fd(&fd)?, &dir, ctx.uid)?;
                    if ctx.pinned_fds.len() < MAX_PINNED_FDS {
                        ctx.pinned_fds.insert(path.to_path_buf(), fd);
                    }
                    dir
                }
            };
            return Ok(Some(MountOp::BindRw {
                source,
                dest: path.to_path_buf(),
            }));
        }
        PathRule::Dev { missing } => {
            return match fs::symlink_metadata(path) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if !(ft.is_char_device() || ft.is_block_device() || ft.is_dir()) {
                        return Err(Error::runtime(format!(
                            "mode 'dev' target '{}' must be a device node or directory under /dev",
                            path.display()
                        )));
                    }
                    Ok(Some(MountOp::BindDev {
                        source: path.to_path_buf(),
                        dest: path.to_path_buf(),
                    }))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => match missing {
                    WriteMissing::Skip => Ok(None),
                    WriteMissing::Error => Err(Error::runtime(format!(
                        "required device path '{}' does not exist on host (if_missing: error)",
                        path.display()
                    ))),
                },
                Err(e) => Err(Error::runtime(format!(
                    "cannot stat device path '{}': {e}",
                    path.display()
                ))),
            };
        }
        PathRule::Read { .. } | PathRule::Write { .. } | PathRule::Deny { .. } => {}
    }

    let source = verified_symlink_target.unwrap_or(path);
    let is_live = matches!(ctx.guards, PlanGuards::Live { .. });
    let is_bind_rule = matches!(rule, PathRule::Write { .. } | PathRule::Read { .. });

    // In live mode, pin Read/Write host sources once with openat2(RESOLVE_NO_SYMLINKS) during
    // planning so metadata inspection and bind FD refer to the exact same inode (zero plan->realize gap).
    let stat_result: std::io::Result<bool> = if is_live && is_bind_rule {
        match try_pin_path_openat2(source) {
            Ok(fd) => {
                let st = fstat_fd(&fd)?;
                let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                if ctx.pinned_fds.len() < MAX_PINNED_FDS {
                    ctx.pinned_fds.insert(path.to_path_buf(), fd);
                }
                Ok(is_dir)
            }
            Err(e) => Err(e),
        }
    } else {
        fs::symlink_metadata(source).map(|m| m.file_type().is_dir())
    };

    match stat_result {
        Ok(is_dir) => {
            let op = match rule {
                PathRule::Write { .. } => MountOp::BindRw {
                    source: source.to_path_buf(),
                    dest: path.to_path_buf(),
                },
                PathRule::Read { .. } => MountOp::BindRo {
                    source: source.to_path_buf(),
                    dest: path.to_path_buf(),
                },
                PathRule::Deny { .. } if is_dir => MountOp::DenyDir {
                    dest: path.to_path_buf(),
                    traverse_only: false,
                },
                PathRule::Deny { .. } => MountOp::DenyFile {
                    dest: path.to_path_buf(),
                },
                PathRule::Tmpfs { .. }
                | PathRule::Ephemeral { .. }
                | PathRule::Cache { .. }
                | PathRule::Dev { .. } => {
                    unreachable!("handled above")
                }
            };
            Ok(Some(op))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match rule {
            PathRule::Write {
                missing: WriteMissing::Skip,
            } => Ok(None),
            PathRule::Write {
                missing: WriteMissing::Error,
            } => Err(Error::runtime(format!(
                "required path '{}' does not exist on host (if_missing: error)",
                path.display()
            ))),
            PathRule::Read { missing } => handle_missing_read_or_deny(
                path,
                false,
                *missing,
                ctx.writable_roots,
                &mut ctx.guards,
            ),
            PathRule::Deny { missing } => handle_missing_read_or_deny(
                path,
                true,
                *missing,
                ctx.writable_roots,
                &mut ctx.guards,
            ),
            PathRule::Tmpfs { .. }
            | PathRule::Ephemeral { .. }
            | PathRule::Cache { .. }
            | PathRule::Dev { .. } => {
                unreachable!("handled above")
            }
        },
        Err(e) => Err(Error::runtime(format!(
            "cannot stat '{}': {e}",
            source.display()
        ))),
    }
}

fn handle_missing_read_or_deny(
    path: &Path,
    is_deny: bool,
    missing: MissingPolicy,
    writable_roots: &[PathBuf],
    guards: &mut PlanGuards<'_>,
) -> Result<Option<MountOp>> {
    match missing {
        MissingPolicy::Skip => Ok(None),
        MissingPolicy::Error => Err(Error::runtime(format!(
            "required path '{}' does not exist on host (if_missing: error)",
            path.display()
        ))),
        MissingPolicy::Reserve(desired_kind) => {
            // Only reserve stubs when inside a writable ancestor; outside writable ancestors it's a no-op.
            let Some(anchor) = deepest_writable_ancestor(path, writable_roots) else {
                return Ok(None);
            };
            let reserved = match guards {
                PlanGuards::DryRun => StubGuard::plan_dry_run(anchor, path, desired_kind)?,
                PlanGuards::Live { stub_batch, .. } => {
                    stub_batch.reserve(anchor, path, desired_kind)?
                }
            };
            let op = match (is_deny, reserved.kind) {
                (false, EntryKind::Dir) => MountOp::EmptyDirRo {
                    dest: reserved.path,
                },
                (false, EntryKind::File) => MountOp::EmptyFileRo {
                    dest: reserved.path,
                },
                (true, EntryKind::Dir) => MountOp::DenyDir {
                    dest: reserved.path,
                    traverse_only: false,
                },
                (true, EntryKind::File) => MountOp::DenyFile {
                    dest: reserved.path,
                },
            };
            Ok(Some(op))
        }
    }
}

fn deepest_writable_ancestor<'a>(path: &Path, writable_roots: &'a [PathBuf]) -> Option<&'a Path> {
    writable_roots
        .iter()
        .filter(|root| *root != path && is_path_covering(root, path))
        .max_by_key(|root| root.components().count())
        .map(PathBuf::as_path)
}

fn compute_synthetic_buckets(mounts: &[MountOp], host_home: &Path) -> Vec<PathBuf> {
    let mut buckets = BTreeSet::new();
    buckets.insert(PathBuf::from("/home"));
    buckets.insert(PathBuf::from("/etc"));

    if let Some(top) = top_level_dir(host_home) {
        if SYNTHETIC_BUCKETS.contains(&top.as_str()) {
            buckets.insert(PathBuf::from(top));
        }
    }

    for op in mounts {
        if let Some(top) = top_level_dir(op.dest()) {
            if SYNTHETIC_BUCKETS.contains(&top.as_str()) {
                buckets.insert(PathBuf::from(top));
            }
        }
    }

    buckets.into_iter().collect()
}

fn top_level_dir(path: &Path) -> Option<String> {
    let mut comps = path.components();
    if comps.next()? != Component::RootDir {
        return None;
    }
    match comps.next()? {
        Component::Normal(seg) => Some(format!("/{}", seg.to_string_lossy())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        EnvironmentConfig, FilesystemConfig, GpuConfig, IfMissing, NetworkConfig, NetworkMode,
        PathMode, PathRuleInput, WorkspaceConfig, WorkspacePrimary,
    };
    use crate::workspace::WorkspaceRoot;

    fn rule(key: &str, mode: PathMode) -> PathRule {
        PathRule::normalized(key, mode, PathRuleInput::default()).unwrap()
    }

    #[test]
    fn exact_rule_overrides_glob_and_denied_ancestor_gets_traverse_perms() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = home.join("repo");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::create_dir_all(ws.join("secret/allowed")).unwrap();
        fs::create_dir_all(ws.join("sub/.git")).unwrap();

        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert(":workspace/.git".to_string(), rule(":workspace/.git", PathMode::Write));
        paths.insert(":workspace/**/.git".to_string(), rule(":workspace/**/.git", PathMode::Read));
        paths.insert(":workspace/secret".to_string(), rule(":workspace/secret", PathMode::Deny));
        paths.insert(":workspace/secret/allowed".to_string(), rule(":workspace/secret/allowed", PathMode::Read));
        paths.insert(
            "/dev/shm".to_string(),
            PathRule::Tmpfs {
                size: TmpfsSize::Unlimited,
            },
        );

        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig {
                path: vec![],
                env_files: vec![],
                variables: BTreeMap::new(),
                commands: BTreeMap::new(),
            },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };

        let workspaces = ResolvedWorkspaces {
            primary_root: Some(ws.clone()),
            roots: vec![WorkspaceRoot { root: ws.clone(), git_common_dir: Some(ws.join(".git")) }],
        };

        let plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();
        // Root .git is BindRw (exact wins over glob), nested sub/.git is BindRo (glob).
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &ws.join(".git"))));
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRo { dest, .. } if dest == &ws.join("sub/.git"))));
        // secret dir has mounted descendant -> traverse_only = true (111).
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::DenyDir { dest, traverse_only: true } if dest == &ws.join("secret"))));
        // Generic tmpfs rule with unlimited size is emitted cleanly.
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::Tmpfs { dest, size: TmpfsSize::Unlimited } if dest == Path::new("/dev/shm"))));
    }

    #[test]
    fn workspace_git_rule_automatically_covers_linked_worktree_common_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let main_git = home.join("main/.git");
        let wt_meta = main_git.join("worktrees/wt1");
        let wt = home.join("wt1");
        fs::create_dir_all(&wt_meta).unwrap();
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_meta.display())).unwrap();

        let workspaces = ResolvedWorkspaces {
            primary_root: Some(wt.clone()),
            roots: vec![WorkspaceRoot { root: wt.clone(), git_common_dir: Some(main_git.clone()) }],
        };

        // Default read-only :workspace/.git mounts both worktree .git pointer and main .git RO.
        let mut ro_paths = BTreeMap::new();
        ro_paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        ro_paths.insert(":workspace/.git".to_string(), rule(":workspace/.git", PathMode::Read));
        let ro_policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Git, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths: ro_paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };
        let ro_plan = build_mount_plan(&MountPlanRequest {
            policy: &ro_policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();
        assert!(ro_plan.mounts.iter().any(|m| matches!(m, MountOp::BindRo { dest, .. } if dest == &wt.join(".git"))));
        assert!(ro_plan.mounts.iter().any(|m| matches!(m, MountOp::BindRo { dest, .. } if dest == &main_git)));

        // git-write (:workspace/.git: write) automatically upgrades both to RW.
        let mut rw_policy = ro_policy;
        rw_policy.filesystem.paths.insert(":workspace/.git".to_string(), rule(":workspace/.git", PathMode::Write));
        let rw_plan = build_mount_plan(&MountPlanRequest {
            policy: &rw_policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();
        assert!(rw_plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &wt.join(".git"))));
        assert!(rw_plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &main_git)));
    }

    #[test]
    fn skips_reserve_stub_when_writable_parent_does_not_exist() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = home.join("repo");
        fs::create_dir_all(&ws).unwrap();
        // ~/.cargo does NOT exist on disk.
        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert("~/.cargo".to_string(), rule("~/.cargo", PathMode::Write));
        paths.insert(
            "~/.cargo/config.toml".to_string(),
            PathRule::normalized(
                "~/.cargo/config.toml",
                PathMode::Read,
                PathRuleInput {
                    if_missing: Some(IfMissing::Reserve),
                    kind: Some(EntryKind::File),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };
        let workspaces = ResolvedWorkspaces {
            primary_root: Some(ws.clone()),
            roots: vec![WorkspaceRoot { root: ws, git_common_dir: None }],
        };
        let plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();
        assert!(!plan.mounts.iter().any(|m| m.dest().starts_with(home.join(".cargo"))));
    }

    #[test]
    fn prunes_redundant_ro_child_binds_while_preserving_carveouts_denies_and_symlinks() {
        let mounts = vec![
            // Case 1: RO parent + RO child (same backing path) -> prune child.
            MountOp::BindRo {
                source: PathBuf::from("/home/u/.local/bin"),
                dest: PathBuf::from("/home/u/.local/bin"),
            },
            MountOp::BindRo {
                source: PathBuf::from("/home/u/.local/bin/agy"),
                dest: PathBuf::from("/home/u/.local/bin/agy"),
            },
            // Case 2: RO parent + symlink-redirected RO child -> MUST keep.
            MountOp::BindRo {
                source: PathBuf::from("/opt/codex/bin/codex"),
                dest: PathBuf::from("/home/u/.local/bin/codex"),
            },
            // Case 3: RO parent -> RW mid -> RO child carveout -> MUST keep child.
            MountOp::BindRw {
                source: PathBuf::from("/home/u/.local/bin/rw"),
                dest: PathBuf::from("/home/u/.local/bin/rw"),
            },
            MountOp::BindRo {
                source: PathBuf::from("/home/u/.local/bin/rw/keep-ro"),
                dest: PathBuf::from("/home/u/.local/bin/rw/keep-ro"),
            },
            // Case 4: RO parent -> DenyDir -> RO punch-through -> MUST keep punch-through.
            MountOp::DenyDir {
                dest: PathBuf::from("/home/u/.local/bin/hidden"),
                traverse_only: true,
            },
            MountOp::BindRo {
                source: PathBuf::from("/home/u/.local/bin/hidden/ok"),
                dest: PathBuf::from("/home/u/.local/bin/hidden/ok"),
            },
            // Case 5: RW workspace -> RO .git (kept) -> RO .git/hooks (pruned).
            MountOp::BindRw {
                source: PathBuf::from("/ws"),
                dest: PathBuf::from("/ws"),
            },
            MountOp::BindRo {
                source: PathBuf::from("/ws/.git"),
                dest: PathBuf::from("/ws/.git"),
            },
            MountOp::BindRo {
                source: PathBuf::from("/ws/.git/hooks"),
                dest: PathBuf::from("/ws/.git/hooks"),
            },
        ];

        let pruned = prune_redundant_ro_binds(mounts);
        let dests: Vec<&Path> = pruned.iter().map(MountOp::dest).collect();
        assert!(dests.contains(&Path::new("/home/u/.local/bin")));
        assert!(!dests.contains(&Path::new("/home/u/.local/bin/agy")));
        assert!(dests.contains(&Path::new("/home/u/.local/bin/codex")));
        assert!(dests.contains(&Path::new("/home/u/.local/bin/rw/keep-ro")));
        assert!(dests.contains(&Path::new("/home/u/.local/bin/hidden/ok")));
        assert!(dests.contains(&Path::new("/ws/.git")));
        assert!(!dests.contains(&Path::new("/ws/.git/hooks")));
    }

    #[test]
    fn rejects_workspace_expanding_to_broad_host_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };
        let workspaces = ResolvedWorkspaces {
            primary_root: Some(PathBuf::from("/run")),
            roots: vec![WorkspaceRoot { root: PathBuf::from("/run"), git_common_dir: None }],
        };
        assert!(build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .is_err());
    }

    #[test]
    fn pins_writable_intermediate_ancestors_without_pinning_under_ro_or_deny() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = home.join("repo");
        fs::create_dir_all(ws.join("a/b")).unwrap();
        fs::write(ws.join("a/b/secret.txt"), "s").unwrap();
        fs::create_dir_all(ws.join(".pi")).unwrap();
        fs::write(ws.join(".pi/settings.json"), "{}").unwrap();
        fs::create_dir_all(ws.join("hidden/deep")).unwrap();
        fs::write(ws.join("hidden/deep/ok.txt"), "ok").unwrap();
        fs::create_dir_all(ws.join("rodir/sub")).unwrap();
        fs::write(ws.join("rodir/sub/deny.txt"), "d").unwrap();

        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert(":workspace/a/b/secret.txt".to_string(), rule(":workspace/a/b/secret.txt", PathMode::Deny));
        paths.insert(":workspace/.pi/settings.json".to_string(), rule(":workspace/.pi/settings.json", PathMode::Read));
        paths.insert(":workspace/hidden".to_string(), rule(":workspace/hidden", PathMode::Deny));
        paths.insert(":workspace/hidden/deep/ok.txt".to_string(), rule(":workspace/hidden/deep/ok.txt", PathMode::Read));
        paths.insert(":workspace/rodir".to_string(), rule(":workspace/rodir", PathMode::Read));
        paths.insert(":workspace/rodir/sub/deny.txt".to_string(), rule(":workspace/rodir/sub/deny.txt", PathMode::Deny));

        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };
        let workspaces = ResolvedWorkspaces {
            primary_root: Some(ws.clone()),
            roots: vec![WorkspaceRoot { root: ws.clone(), git_common_dir: None }],
        };

        let plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();

        // Writable intermediate ancestors of nested RO/deny mounts are pinned RW before their children.
        let pos = |p: PathBuf| plan.mounts.iter().position(|m| m.dest() == p);
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &ws.join("a"))));
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &ws.join("a/b"))));
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &ws.join(".pi"))));
        assert!(pos(ws.join("a")).unwrap() < pos(ws.join("a/b")).unwrap());
        assert!(pos(ws.join("a/b")).unwrap() < pos(ws.join("a/b/secret.txt")).unwrap());
        assert!(pos(ws.join(".pi")).unwrap() < pos(ws.join(".pi/settings.json")).unwrap());

        // Intermediate dirs beneath DenyDir or BindRo MUST NOT be pinned RW.
        assert!(!plan.mounts.iter().any(|m| m.dest() == ws.join("hidden/deep")));
        assert!(!plan.mounts.iter().any(|m| m.dest() == ws.join("rodir/sub")));
    }

    #[test]
    fn live_mount_plan_pre_pins_and_verifies_parent_child_fds() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        fs::create_dir(&rt).unwrap();
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).unwrap();

        let home = tmp.path().join("home");
        let ws = home.join("repo");
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/settings.json"), "{}").unwrap();

        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert(
            ":workspace/sub/settings.json".to_string(),
            rule(":workspace/sub/settings.json", PathMode::Read),
        );
        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };
        let workspaces = ResolvedWorkspaces {
            primary_root: Some(ws.clone()),
            roots: vec![WorkspaceRoot { root: ws.clone(), git_common_dir: None }],
        };

        let mut plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::Live { runtime_dir: &rt },
        })
        .unwrap();

        assert!(plan.pinned_fds.contains_key(&ws));
        assert!(plan.pinned_fds.contains_key(&ws.join("sub")));
        assert!(plan.pinned_fds.contains_key(&ws.join("sub/settings.json")));
        plan.cleanup();
    }

    #[test]
    fn prunes_redundant_ro_symlink_child_when_parent_and_target_are_ro_bound() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("rt");
        fs::create_dir(&rt).unwrap();
        fs::set_permissions(&rt, fs::Permissions::from_mode(0o700)).unwrap();

        let home = tmp.path().join("home");
        let ws = home.join("repo");
        let local_bin = home.join(".local/bin");
        let standalone = home.join(".codex/packages/standalone");
        let ver_bin = standalone.join("0.1.0/bin");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&ver_bin).unwrap();

        let codex_bin = ver_bin.join("codex");
        fs::write(&codex_bin, "#!/bin/sh\n").unwrap();
        symlink("0.1.0", standalone.join("current")).unwrap();
        symlink(standalone.join("current/bin/codex"), local_bin.join("codex")).unwrap();

        let workspaces = ResolvedWorkspaces {
            primary_root: Some(ws.clone()),
            roots: vec![WorkspaceRoot { root: ws, git_common_dir: None }],
        };

        // Composing python (~/.local/bin: read) + codex (~/.codex: write, standalone: read,
        // ~/.local/bin/codex: read) prunes the redundant ~/.local/bin/codex RO bind and its FD.
        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert("~/.local/bin".to_string(), rule("~/.local/bin", PathMode::Read));
        paths.insert("~/.codex".to_string(), rule("~/.codex", PathMode::Write));
        paths.insert(
            "~/.codex/packages/standalone".to_string(),
            rule("~/.codex/packages/standalone", PathMode::Read),
        );
        paths.insert(
            "~/.local/bin/codex".to_string(),
            rule("~/.local/bin/codex", PathMode::Read),
        );

        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };

        let mut plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::Live { runtime_dir: &rt },
        })
        .unwrap();

        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRo { dest, .. } if dest == &local_bin)));
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRo { dest, .. } if dest == &standalone)));
        assert!(
            !plan.mounts.iter().any(|m| m.dest() == local_bin.join("codex")),
            "redundant RO child symlink bind should be pruned: {:?}",
            plan.mounts
        );
        assert!(!plan.pinned_fds.contains_key(&local_bin.join("codex")));
        plan.cleanup();

        // When target is only covered by BindRw (not BindRo), do NOT prune the child RO bind.
        let mut rw_only_policy = policy;
        rw_only_policy
            .filesystem
            .paths
            .remove("~/.codex/packages/standalone");
        let rw_only_plan = build_mount_plan(&MountPlanRequest {
            policy: &rw_only_policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();
        assert!(
            rw_only_plan
                .mounts
                .iter()
                .any(|m| matches!(m, MountOp::BindRo { dest, .. } if dest == &local_bin.join("codex"))),
            "RO symlink bind pointing into RW-only target must not be pruned"
        );
    }

    #[test]
    fn missing_optional_child_under_valid_dir_symlink_respects_if_missing() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = home.join("repo");
        let shared = home.join(".dotfiles/tool/.gemini");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("GEMINI.md"), "hi").unwrap();
        // ~/.gemini -> ~/.dotfiles/tool/.gemini; AGENTS.md does not exist.
        symlink(&shared, home.join(".gemini")).unwrap();

        let workspaces = ResolvedWorkspaces {
            primary_root: Some(ws.clone()),
            roots: vec![WorkspaceRoot { root: ws, git_common_dir: None }],
        };

        let mut paths = BTreeMap::new();
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert("~/.dotfiles".to_string(), rule("~/.dotfiles", PathMode::Read));
        paths.insert("~/.gemini/GEMINI.md".to_string(), rule("~/.gemini/GEMINI.md", PathMode::Read));
        paths.insert("~/.gemini/AGENTS.md".to_string(), rule("~/.gemini/AGENTS.md", PathMode::Read));

        let policy = Policy {
            workspace: WorkspaceConfig { primary: WorkspacePrimary::Cwd, additional: vec![] },
            filesystem: FilesystemConfig { glob_scan: crate::policy::GlobScanConfig::default(), paths },
            network: NetworkConfig { mode: NetworkMode::None },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig { path: vec![], env_files: vec![], variables: BTreeMap::new(), commands: BTreeMap::new() },
            protected_config_dirs: vec![home.join(".config/agentwrap")],
        };

        let plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();

        assert!(plan.mounts.iter().any(|m| m.dest() == home.join(".gemini/GEMINI.md")));
        assert!(!plan.mounts.iter().any(|m| m.dest() == home.join(".gemini/AGENTS.md")));

        // With `if_missing: error`, missing child fails with missing-path error (not dangling symlink).
        let mut req_policy = policy;
        req_policy.filesystem.paths.insert(
            "~/.gemini/AGENTS.md".to_string(),
            PathRule::normalized(
                "~/.gemini/AGENTS.md",
                PathMode::Read,
                PathRuleInput {
                    if_missing: Some(IfMissing::Error),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let err = build_mount_plan(&MountPlanRequest {
            policy: &req_policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("does not exist on host"), "unexpected error: {err}");
    }

    #[test]
    fn omitted_primary_workspace_allows_home_launch_with_harness_rules_and_no_home_bind() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let codex_dir = home.join(".codex");
        let cfg_dir = home.join(".config/agentwrap");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(home.join(".ssh_secret"), "secret").unwrap();

        // Mirrors defaults.yaml + codex.yaml: would previously fail on ~/.config/agentwrap
        // write-protection and :workspace/.codex (read) vs ~/.codex (write) conflict.
        let mut paths = BTreeMap::new();
        paths.insert(
            "/tmp".to_string(),
            PathRule::normalized(
                "/tmp",
                PathMode::Ephemeral,
                PathRuleInput {
                    mount_name: Some("tmp".to_string()),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        paths.insert(":workspace".to_string(), rule(":workspace", PathMode::Write));
        paths.insert(
            ":workspace/.codex".to_string(),
            PathRule::normalized(
                ":workspace/.codex",
                PathMode::Read,
                PathRuleInput {
                    if_missing: Some(IfMissing::Reserve),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        paths.insert("~/.codex".to_string(), rule("~/.codex", PathMode::Write));

        let policy = Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Git,
                additional: vec![],
            },
            filesystem: FilesystemConfig {
                glob_scan: crate::policy::GlobScanConfig::default(),
                paths,
            },
            network: NetworkConfig {
                mode: NetworkMode::None,
            },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig {
                path: vec![],
                env_files: vec![],
                variables: BTreeMap::new(),
                commands: BTreeMap::new(),
            },
            protected_config_dirs: vec![cfg_dir],
        };
        let workspaces = ResolvedWorkspaces {
            primary_root: None,
            roots: vec![],
        };

        let plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();

        assert!(!plan.mounts.iter().any(|m| m.dest() == home));
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == &codex_dir)));
        assert!(plan.mounts.iter().any(|m| matches!(m, MountOp::BindRw { dest, .. } if dest == Path::new("/tmp"))));

        let bwrap = crate::bwrap::build_bwrap_plan(&policy, &plan, &home, &home);
        assert_eq!(bwrap.chdir_target, home);
    }

    #[test]
    fn dev_mode_mounts_real_device_skips_missing_and_rejects_required_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let workspaces = ResolvedWorkspaces {
            primary_root: None,
            roots: vec![],
        };

        let make_policy = |paths: BTreeMap<String, PathRule>| Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Git,
                additional: vec![],
            },
            filesystem: FilesystemConfig {
                glob_scan: crate::policy::GlobScanConfig::default(),
                paths,
            },
            network: NetworkConfig {
                mode: NetworkMode::None,
            },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig {
                path: vec![],
                env_files: vec![],
                variables: BTreeMap::new(),
                commands: BTreeMap::new(),
            },
            protected_config_dirs: vec![],
        };

        let mut paths = BTreeMap::new();
        paths.insert("/dev/null".to_string(), rule("/dev/null", PathMode::Dev));
        paths.insert(
            "/dev/agentwrap-nonexistent-dev".to_string(),
            rule("/dev/agentwrap-nonexistent-dev", PathMode::Dev),
        );
        let policy = make_policy(paths);
        let plan = build_mount_plan(&MountPlanRequest {
            policy: &policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .unwrap();
        assert!(plan.mounts.iter().any(|m| matches!(
            m,
            MountOp::BindDev { source, dest }
                if source == Path::new("/dev/null") && dest == Path::new("/dev/null")
        )));
        assert!(!plan
            .mounts
            .iter()
            .any(|m| m.dest() == Path::new("/dev/agentwrap-nonexistent-dev")));

        let mut req_paths = BTreeMap::new();
        req_paths.insert(
            "/dev/agentwrap-nonexistent-dev".to_string(),
            PathRule::normalized(
                "/dev/agentwrap-nonexistent-dev",
                PathMode::Dev,
                PathRuleInput {
                    if_missing: Some(IfMissing::Error),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let req_policy = make_policy(req_paths);
        assert!(build_mount_plan(&MountPlanRequest {
            policy: &req_policy,
            workspaces: &workspaces,
            host_home: &home,
            xdg_cache_home: None,
            uid: Uid::current(),
            mode: PlanMode::DryRun,
        })
        .is_err());

        // Symlink inside /dev (e.g. /dev/stdin -> /proc/self/fd/0) must fail closed for mode: dev.
        if fs::symlink_metadata("/dev/stdin")
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let mut sym_paths = BTreeMap::new();
            sym_paths.insert("/dev/stdin".to_string(), rule("/dev/stdin", PathMode::Dev));
            let sym_policy = make_policy(sym_paths);
            assert!(build_mount_plan(&MountPlanRequest {
                policy: &sym_policy,
                workspaces: &workspaces,
                host_home: &home,
                xdg_cache_home: None,
                uid: Uid::current(),
                mode: PlanMode::DryRun,
            })
            .is_err());
        }
    }
}
