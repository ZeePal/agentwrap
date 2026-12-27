use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nix::unistd::Uid;

use crate::cli::{append_profile_list, AdhocOverride, AdhocPathMode, PolicyArgs};
use crate::error::{Error, Result};
use crate::paths::{verify_config_perms, verify_root_entry, SYSTEM_CONFIG_DIR};
use crate::policy::merge::{apply_adhoc_overrides, merge_layers, validate_merged_policy};
use crate::policy::protected::check_static_write_protection;
use crate::policy::yaml::{
    parse_policy_yaml, FileKind, RawPolicyFile, MAX_YAML_BYTES, SYSTEM_DEFAULTS_OPT_OUT,
};
use crate::policy::{is_valid_profile_name, EntryKind, Policy, ProfileRef, ProfileScope};

const MAX_EXTENDS_DEPTH: usize = 16;
const MAX_EXTENDS_NODES: usize = 64;
const PROFILES_SUBDIR: &str = "profiles";
pub const DEFAULT_PROFILE_NAME: &str = "defaults";

/// Resolves `(parent_dir, file_path)` for `defaults` (`<root>/defaults.yaml`) or a profile (`<root>/profiles/<name>.yaml`).
fn profile_file_path(root: &Path, name: &str) -> (PathBuf, PathBuf) {
    if name == DEFAULT_PROFILE_NAME {
        (root.to_path_buf(), root.join(format!("{DEFAULT_PROFILE_NAME}.yaml")))
    } else {
        let sub = root.join(PROFILES_SUBDIR);
        let file = sub.join(format!("{name}.yaml"));
        (sub, file)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigOrigin {
    User,
    System,
}

type ProfileNode = (ConfigOrigin, String);

/// Resolved profile node in the inheritance/provenance tree for `--show`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileTraceNode {
    pub requested: String,
    pub name: String,
    pub origin: ConfigOrigin,
    pub overrides_system: bool,
    pub already_applied: bool,
    pub extends: Vec<ProfileTraceNode>,
}

/// Complete provenance of how a merged policy was constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyProvenance {
    pub base_profile: ProfileTraceNode,
    pub cli_profiles: Vec<ProfileTraceNode>,
    pub env_profiles: Vec<ProfileTraceNode>,
    pub merge_order: Vec<String>,
    pub cli_overrides: Vec<String>,
}

/// Merged policy alongside its resolved source tree and merge order.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub policy: Policy,
    pub provenance: PolicyProvenance,
}

/// Directories and security mode for loading defaults and profiles.
#[derive(Debug, Clone)]
pub struct ConfigSource {
    pub system_dir: PathBuf,
    pub user_dir: Option<PathBuf>,
    pub default_home_config_dir: Option<PathBuf>,
    pub owner_uid: Uid,
    pub strict_root_defaults: bool,
}

impl ConfigSource {
    pub fn for_user(user_dir: PathBuf, host_home: &Path, uid: Uid) -> Self {
        Self {
            system_dir: PathBuf::from(SYSTEM_CONFIG_DIR),
            user_dir: Some(user_dir),
            default_home_config_dir: Some(host_home.join(".config").join("agentwrap")),
            owner_uid: uid,
            strict_root_defaults: true,
        }
    }

    pub fn for_root() -> Self {
        Self {
            system_dir: PathBuf::from(SYSTEM_CONFIG_DIR),
            user_dir: None,
            default_home_config_dir: None,
            owner_uid: Uid::from_raw(0),
            strict_root_defaults: true,
        }
    }
}

#[derive(Debug, Clone)]
struct DiscoveredProfile {
    name: String,
    description: Option<String>,
    source_label: String,
    allow_from_env: bool,
    overrides_system: bool,
}

/// Loads, merges, and validates the complete policy for a CLI invocation.
///
/// Precedence (lowest to highest):
/// `defaults` (or `system:defaults`) -> CLI `-p` profiles -> `AGENTWRAP_PROFILES` -> ad-hoc CLI overrides.
pub fn load_and_merge_policy(
    src: &ConfigSource,
    args: &PolicyArgs,
    env_profiles_raw: Option<&str>,
) -> Result<Policy> {
    Ok(load_and_merge_policy_with_provenance(src, args, env_profiles_raw)?.policy)
}

/// Loads, merges, and validates the policy while recording the profile tree and merge order.
pub fn load_and_merge_policy_with_provenance(
    src: &ConfigSource,
    args: &PolicyArgs,
    env_profiles_raw: Option<&str>,
) -> Result<LoadedPolicy> {
    verify_system_default_tcb(src)?;

    let has_sys_default = args
        .profiles
        .iter()
        .any(|p| p.scope == ProfileScope::System && p.name == DEFAULT_PROFILE_NAME);
    let has_resolved_default = args
        .profiles
        .iter()
        .any(|p| p.scope == ProfileScope::Resolved && p.name == DEFAULT_PROFILE_NAME);
    if has_sys_default && has_resolved_default {
        return Err(Error::usage(
            "cannot combine 'defaults' and 'system:defaults' in -p/--profile",
        ));
    }

    let base_ref = ProfileRef {
        scope: if has_sys_default {
            ProfileScope::System
        } else {
            ProfileScope::Resolved
        },
        name: DEFAULT_PROFILE_NAME.to_string(),
    };

    let mut protected_dirs = collect_base_protected_dirs(src);
    let mut verified_dirs = HashSet::new();
    let mut applied = HashSet::new();
    let mut layers = Vec::new();
    let mut merge_order = Vec::new();

    let base_profile = load_chain(
        src,
        &base_ref,
        false,
        &mut protected_dirs,
        &mut verified_dirs,
        &mut applied,
        &mut layers,
        &mut merge_order,
    )?;

    let mut cli_profiles = Vec::with_capacity(args.profiles.len());
    for pref in &args.profiles {
        if *pref == base_ref {
            continue;
        }
        let node = load_chain(
            src,
            pref,
            false,
            &mut protected_dirs,
            &mut verified_dirs,
            &mut applied,
            &mut layers,
            &mut merge_order,
        )?;
        cli_profiles.push(node);
    }

    let env_refs = parse_env_profiles(args, env_profiles_raw)?;
    let mut env_profiles = Vec::with_capacity(env_refs.len());
    for pref in &env_refs {
        let node = load_chain(
            src,
            pref,
            true,
            &mut protected_dirs,
            &mut verified_dirs,
            &mut applied,
            &mut layers,
            &mut merge_order,
        )?;
        env_profiles.push(node);
    }

    let mut policy = merge_layers(&layers, protected_dirs);
    apply_adhoc_overrides(&mut policy, args)?;
    validate_merged_policy(&policy)?;

    let cli_overrides = describe_cli_overrides(args);
    if !cli_overrides.is_empty() {
        merge_order.push("cli overrides".to_string());
    }

    Ok(LoadedPolicy {
        policy,
        provenance: PolicyProvenance {
            base_profile,
            cli_profiles,
            env_profiles,
            merge_order,
            cli_overrides,
        },
    })
}

fn describe_cli_overrides(args: &PolicyArgs) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(mode) = args.net_mode {
        out.push(format!("--net {}", mode.as_str()));
    }
    if let Some(mode) = args.gpu_mode {
        out.push(format!("--gpu {}", mode.as_str()));
    }
    if let Some(ref device) = args.gpu_device {
        out.push(format!("--gpu-device {device}"));
    }
    if let Some(ref primary) = args.gpu_primary {
        out.push(format!("--gpu-primary {primary}"));
    }
    if let Some(ref headless_gui) = args.headless_gui {
        out.push(format!("--headless-gui {}", headless_gui.describe_cli()));
    }
    if let Some(mode) = args.audio_mode {
        out.push(format!("--audio {}", mode.as_str()));
    }
    if args.workspace_cwd {
        out.push("--cwd".to_string());
    }
    for ov in &args.overrides {
        let item = match ov {
            AdhocOverride::Path {
                key,
                mode: AdhocPathMode::Read,
            } => format!("-r {key}"),
            AdhocOverride::Path {
                key,
                mode: AdhocPathMode::Write,
            } => format!("-w {key}"),
            AdhocOverride::Path {
                key,
                mode: AdhocPathMode::Deny,
            } => format!("-d {key}"),
            AdhocOverride::Path {
                key,
                mode: AdhocPathMode::DenyFile,
            } => format!("--deny-file {key}"),
            AdhocOverride::WorkspaceRo => "--ro".to_string(),
            AdhocOverride::EnvPass(var) => format!("-e {var}"),
            AdhocOverride::EnvSet(var, _) => format!("-e {var}=..."),
            AdhocOverride::EnvFile(path) => format!("--env-file {path}"),
        };
        out.push(item);
    }
    out
}

/// Validates either a specific CLI combination or all discovered configs (`--check`).
///
/// When `host_home` is provided (unprivileged user), also enforces static write protection
/// against TCB and config directories on every validated policy.
pub fn check_configs(
    src: &ConfigSource,
    args: &PolicyArgs,
    env_profiles_raw: Option<&str>,
    host_home: Option<&Path>,
) -> Result<String> {
    let has_selection = !args.profiles.is_empty()
        || !args.overrides.is_empty()
        || args.net_mode.is_some()
        || args.gpu_mode.is_some()
        || args.gpu_device.is_some()
        || args.gpu_primary.is_some()
        || args.headless_gui.is_some()
        || args.audio_mode.is_some()
        || args.workspace_cwd
        || (!args.no_env_profiles && env_profiles_raw.is_some_and(|v| !v.is_empty()));

    if has_selection {
        let pol = load_and_merge_policy(src, args, env_profiles_raw)?;
        if let Some(home) = host_home {
            check_static_write_protection(&pol, home)?;
        }
        return Ok("configuration valid".to_string());
    }

    verify_system_default_tcb(src)?;
    let base_protected = collect_base_protected_dirs(src);
    let sys_default_ref = ProfileRef {
        scope: ProfileScope::System,
        name: DEFAULT_PROFILE_NAME.to_string(),
    };
    let resolved_default_ref = ProfileRef {
        scope: ProfileScope::Resolved,
        name: DEFAULT_PROFILE_NAME.to_string(),
    };

    check_profile_on_base(src, &sys_default_ref, None, &base_protected, host_home)?;
    check_profile_on_base(src, &resolved_default_ref, None, &base_protected, host_home)?;

    let entries = discover_profiles(src)?;
    let user_overrides_default = entries
        .iter()
        .any(|e| e.name == DEFAULT_PROFILE_NAME && e.overrides_system);

    let mut checked_profiles = 0usize;
    for entry in &entries {
        if entry.name == DEFAULT_PROFILE_NAME {
            continue;
        }
        checked_profiles += 1;

        let resolved_ref = ProfileRef {
            scope: ProfileScope::Resolved,
            name: entry.name.clone(),
        };
        check_profile_on_base(
            src,
            &resolved_default_ref,
            Some(&resolved_ref),
            &base_protected,
            host_home,
        )?;

        // Also validate the underlying system profile when shadowed by a user override,
        // or when user defaults overrides system:defaults.
        let has_system_profile = profile_file_path(&src.system_dir, &entry.name).1.exists();
        if entry.overrides_system {
            let sys_ref = ProfileRef {
                scope: ProfileScope::System,
                name: entry.name.clone(),
            };
            check_profile_on_base(
                src,
                &resolved_default_ref,
                Some(&sys_ref),
                &base_protected,
                host_home,
            )?;
        }
        if user_overrides_default && has_system_profile {
            let sys_ref = ProfileRef {
                scope: ProfileScope::System,
                name: entry.name.clone(),
            };
            check_profile_on_base(
                src,
                &sys_default_ref,
                Some(&sys_ref),
                &base_protected,
                host_home,
            )?;
        }
    }

    Ok(format!(
        "validated defaults and {checked_profiles} profile(s)"
    ))
}

fn check_profile_on_base(
    src: &ConfigSource,
    base_ref: &ProfileRef,
    extra_ref: Option<&ProfileRef>,
    base_protected: &[PathBuf],
    host_home: Option<&Path>,
) -> Result<()> {
    let mut protected = base_protected.to_vec();
    let mut verified_dirs = HashSet::new();
    let mut applied = HashSet::new();
    let mut raw_layers = Vec::new();
    let mut merge_order = Vec::new();
    load_chain(
        src,
        base_ref,
        false,
        &mut protected,
        &mut verified_dirs,
        &mut applied,
        &mut raw_layers,
        &mut merge_order,
    )?;
    if let Some(pref) = extra_ref {
        load_chain(
            src,
            pref,
            false,
            &mut protected,
            &mut verified_dirs,
            &mut applied,
            &mut raw_layers,
            &mut merge_order,
        )?;
    }
    let pol = merge_layers(&raw_layers, protected);
    validate_merged_policy(&pol)?;
    if let Some(home) = host_home {
        check_static_write_protection(&pol, home)?;
    }
    Ok(())
}

/// Lists all discovered profiles (`--list`).
pub fn format_list(src: &ConfigSource) -> Result<String> {
    let profiles = discover_profiles(src)?;

    let mut out = String::new();
    out.push_str("Profiles:\n");
    if profiles.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for p in profiles {
            let desc = p.description.as_deref().unwrap_or("");
            let tag = if p.name == DEFAULT_PROFILE_NAME {
                format!("{}, base", p.source_label)
            } else if p.allow_from_env {
                p.source_label
            } else {
                format!("{}, cli-only", p.source_label)
            };
            out.push_str(&format!("  {:<18} [{}] {}\n", p.name, tag, desc));
        }
    }
    Ok(out)
}

fn discover_profiles(src: &ConfigSource) -> Result<Vec<DiscoveredProfile>> {
    let mut by_name = BTreeMap::new();

    let (_, sys_defaults) = profile_file_path(&src.system_dir, DEFAULT_PROFILE_NAME);
    if sys_defaults.is_file() {
        verify_config_perms(&sys_defaults, src.owner_uid, true)?;
        let content = read_bounded_yaml(&sys_defaults)?;
        let parsed = parse_policy_yaml(
            &content,
            &sys_defaults.display().to_string(),
            FileKind::SystemDefault,
        )?;
        by_name.insert(
            DEFAULT_PROFILE_NAME.to_string(),
            DiscoveredProfile {
                name: DEFAULT_PROFILE_NAME.to_string(),
                description: parsed.description,
                source_label: "system".to_string(),
                allow_from_env: parsed.allow_from_env,
                overrides_system: false,
            },
        );
    }

    let sys_dir = src.system_dir.join(PROFILES_SUBDIR);
    if sys_dir.is_dir() {
        scan_yaml_dir(&sys_dir, src, "system", &mut by_name)?;
    }

    if let Some(ref user_root) = src.user_dir {
        let (_, user_defaults) = profile_file_path(user_root, DEFAULT_PROFILE_NAME);
        if user_defaults.is_file() {
            verify_config_perms(user_root, src.owner_uid, false)?;
            verify_config_perms(&user_defaults, src.owner_uid, false)?;
            let content = read_bounded_yaml(&user_defaults)?;
            let parsed = parse_policy_yaml(
                &content,
                &user_defaults.display().to_string(),
                FileKind::UserDefault,
            )?;
            let overrides_system = by_name.contains_key(DEFAULT_PROFILE_NAME);
            let source_label = if overrides_system {
                "user (overrides system)".to_string()
            } else {
                "user".to_string()
            };
            by_name.insert(
                DEFAULT_PROFILE_NAME.to_string(),
                DiscoveredProfile {
                    name: DEFAULT_PROFILE_NAME.to_string(),
                    description: parsed.description,
                    source_label,
                    allow_from_env: parsed.allow_from_env,
                    overrides_system,
                },
            );
        }

        let user_dir = user_root.join(PROFILES_SUBDIR);
        if user_dir.is_dir() {
            verify_config_perms(user_root, src.owner_uid, false)?;
            verify_config_perms(&user_dir, src.owner_uid, false)?;
            scan_yaml_dir(&user_dir, src, "user", &mut by_name)?;
        }
    }

    Ok(by_name.into_values().collect())
}

fn scan_yaml_dir(
    dir: &Path,
    src: &ConfigSource,
    label_prefix: &str,
    by_name: &mut BTreeMap<String, DiscoveredProfile>,
) -> Result<()> {
    let entries = fs::read_dir(dir)
        .map_err(|e| Error::runtime(format!("failed to read {}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::runtime(format!("dir entry error: {e}")))?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".yaml") else {
            continue;
        };
        if stem == DEFAULT_PROFILE_NAME {
            let parent = dir.parent().unwrap_or(dir);
            return Err(Error::usage(format!(
                "reserved defaults file '{}' must live at {}/{DEFAULT_PROFILE_NAME}.yaml, not inside {PROFILES_SUBDIR}/",
                path.display(),
                parent.display()
            )));
        }
        if !is_valid_profile_name(stem) {
            return Err(Error::usage(format!(
                "invalid config filename '{}' in {}",
                fname,
                dir.display()
            )));
        }
        let allow_root = label_prefix == "system";
        verify_config_perms(&path, src.owner_uid, allow_root)?;
        let content = read_bounded_yaml(&path)?;
        let parsed = parse_policy_yaml(&content, &path.display().to_string(), FileKind::Profile)?;
        let overrides_system = label_prefix == "user" && by_name.contains_key(stem);
        let source_label = if overrides_system {
            "user (overrides system)".to_string()
        } else {
            label_prefix.to_string()
        };
        by_name.insert(
            stem.to_string(),
            DiscoveredProfile {
                name: stem.to_string(),
                description: parsed.description,
                source_label,
                allow_from_env: parsed.allow_from_env,
                overrides_system,
            },
        );
    }
    Ok(())
}

fn verify_system_default_tcb(src: &ConfigSource) -> Result<PathBuf> {
    let (_, default_path) = profile_file_path(&src.system_dir, DEFAULT_PROFILE_NAME);
    if src.strict_root_defaults {
        verify_root_entry(&src.system_dir, EntryKind::Dir)?;
        verify_root_entry(&default_path, EntryKind::File)?;
    } else if !default_path.is_file() {
        return Err(Error::runtime(format!(
            "missing required system defaults file {}",
            default_path.display()
        )));
    }
    Ok(default_path)
}

#[allow(clippy::too_many_arguments)]
fn load_chain(
    src: &ConfigSource,
    leaf_ref: &ProfileRef,
    from_env: bool,
    protected_dirs: &mut Vec<PathBuf>,
    verified_dirs: &mut HashSet<PathBuf>,
    applied: &mut HashSet<ProfileNode>,
    out: &mut Vec<RawPolicyFile>,
    merge_order: &mut Vec<String>,
) -> Result<ProfileTraceNode> {
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut ctx = ChainCtx {
        src,
        leaf_ref,
        from_env,
        protected_dirs,
        verified_dirs,
        visiting: &mut visiting,
        visited: &mut visited,
        applied,
        out,
        merge_order,
    };
    load_chain_dfs(&mut ctx, leaf_ref, 0)
}

struct ChainCtx<'a> {
    src: &'a ConfigSource,
    leaf_ref: &'a ProfileRef,
    from_env: bool,
    protected_dirs: &'a mut Vec<PathBuf>,
    verified_dirs: &'a mut HashSet<PathBuf>,
    visiting: &'a mut HashSet<ProfileNode>,
    visited: &'a mut HashSet<ProfileNode>,
    applied: &'a mut HashSet<ProfileNode>,
    out: &'a mut Vec<RawPolicyFile>,
    merge_order: &'a mut Vec<String>,
}

fn load_chain_dfs(ctx: &mut ChainCtx<'_>, pref: &ProfileRef, depth: usize) -> Result<ProfileTraceNode> {
    let resolved = resolve_profile_file(ctx.src, pref)?;
    let node_key = (resolved.origin, pref.name.clone());
    let overrides_system = resolved.origin == ConfigOrigin::User
        && profile_file_path(&ctx.src.system_dir, &pref.name).1.exists();

    if ctx.visited.contains(&node_key) {
        return Ok(ProfileTraceNode {
            requested: pref.to_string(),
            name: pref.name.clone(),
            origin: resolved.origin,
            overrides_system,
            already_applied: true,
            extends: Vec::new(),
        });
    }
    if depth >= MAX_EXTENDS_DEPTH {
        return Err(Error::usage(format!(
            "profile '{}': extends chain exceeds max depth {MAX_EXTENDS_DEPTH}",
            ctx.leaf_ref
        )));
    }
    if !ctx.visiting.insert(node_key.clone()) {
        return Err(Error::usage(format!(
            "profile '{}': cyclic extends involving '{pref}'",
            ctx.leaf_ref
        )));
    }

    let raw = read_resolved_profile(
        ctx.src,
        &resolved,
        &pref.name,
        ctx.protected_dirs,
        ctx.verified_dirs,
    )?;
    if ctx.from_env && !raw.allow_from_env {
        return Err(Error::usage(format!(
            "profile '{pref}' sets allow_from_env: false and cannot be loaded via AGENTWRAP_PROFILES"
        )));
    }

    let parent_refs = raw.extends.refs();
    let mut children = Vec::with_capacity(parent_refs.len());
    for parent in parent_refs {
        children.push(load_chain_dfs(ctx, parent, depth + 1)?);
    }

    if resolved.origin == ConfigOrigin::User && pref.name == DEFAULT_PROFILE_NAME {
        let has_system_defaults = ctx
            .applied
            .contains(&(ConfigOrigin::System, DEFAULT_PROFILE_NAME.to_string()));
        if raw.extends.opts_out_system_defaults() {
            if has_system_defaults {
                return Err(Error::usage(format!(
                    "{}: cannot combine '{SYSTEM_DEFAULTS_OPT_OUT}' with an extended profile that includes 'system:defaults'",
                    resolved.file_path.display()
                )));
            }
        } else if !raw.extends.is_empty_list() && !has_system_defaults {
            return Err(Error::usage(format!(
                "{}: user defaults with non-empty 'extends' must include 'system:defaults' \
                 (or include '{SYSTEM_DEFAULTS_OPT_OUT}' to opt out while extending other profiles, \
                 or use 'extends: []' to replace system defaults)",
                resolved.file_path.display()
            )));
        }
    }

    ctx.visiting.remove(&node_key);
    ctx.visited.insert(node_key.clone());
    if ctx.visited.len() > MAX_EXTENDS_NODES {
        return Err(Error::usage(format!(
            "profile '{}': extends graph exceeds max node count {MAX_EXTENDS_NODES}",
            ctx.leaf_ref
        )));
    }

    let newly_applied = ctx.applied.insert(node_key);
    if newly_applied {
        let label = format_merge_order_label(ctx.src, pref, resolved.origin);
        ctx.merge_order.push(label);
        ctx.out.push(raw);
    }

    Ok(ProfileTraceNode {
        requested: pref.to_string(),
        name: pref.name.clone(),
        origin: resolved.origin,
        overrides_system,
        already_applied: !newly_applied,
        extends: if newly_applied { children } else { Vec::new() },
    })
}

fn format_merge_order_label(src: &ConfigSource, pref: &ProfileRef, origin: ConfigOrigin) -> String {
    if origin == ConfigOrigin::System {
        let user_shadows = src
            .user_dir
            .as_ref()
            .is_some_and(|u| profile_file_path(u, &pref.name).1.exists());
        if pref.scope == ProfileScope::System || user_shadows {
            return format!("system:{}", pref.name);
        }
    }
    pref.name.clone()
}

struct ResolvedProfileFile {
    origin: ConfigOrigin,
    root: PathBuf,
    sub_path: PathBuf,
    file_path: PathBuf,
}

fn resolve_profile_file(src: &ConfigSource, pref: &ProfileRef) -> Result<ResolvedProfileFile> {
    let candidates: [(Option<&Path>, ConfigOrigin); 2] = match pref.scope {
        ProfileScope::Resolved => [
            (src.user_dir.as_deref(), ConfigOrigin::User),
            (Some(src.system_dir.as_path()), ConfigOrigin::System),
        ],
        ProfileScope::System => [(Some(src.system_dir.as_path()), ConfigOrigin::System), (None, ConfigOrigin::System)],
    };

    for (root, origin) in candidates {
        let Some(root) = root else {
            continue;
        };
        let (sub_path, file_path) = profile_file_path(root, &pref.name);
        if file_path.exists() {
            return Ok(ResolvedProfileFile {
                origin,
                root: root.to_path_buf(),
                sub_path,
                file_path,
            });
        }
    }

    if pref.name == DEFAULT_PROFILE_NAME {
        return Err(Error::usage(format!(
            "system defaults file not found at {}/{DEFAULT_PROFILE_NAME}.yaml",
            src.system_dir.display()
        )));
    }

    match pref.scope {
        ProfileScope::System => Err(Error::usage(format!(
            "system profile '{}' not found in {}/{PROFILES_SUBDIR}/",
            pref.name,
            src.system_dir.display()
        ))),
        ProfileScope::Resolved => Err(Error::usage(format!(
            "profile '{}' not found in {PROFILES_SUBDIR}/",
            pref.name
        ))),
    }
}

fn verify_config_dir_once(
    dir: &Path,
    owner_uid: Uid,
    allow_root: bool,
    verified_dirs: &mut HashSet<PathBuf>,
) -> Result<()> {
    if verified_dirs.contains(dir) {
        return Ok(());
    }
    verify_config_perms(dir, owner_uid, allow_root)?;
    verified_dirs.insert(dir.to_path_buf());
    Ok(())
}

fn read_resolved_profile(
    src: &ConfigSource,
    resolved: &ResolvedProfileFile,
    name: &str,
    protected_dirs: &mut Vec<PathBuf>,
    verified_dirs: &mut HashSet<PathBuf>,
) -> Result<RawPolicyFile> {
    let kind = match (resolved.origin, name) {
        (ConfigOrigin::System, DEFAULT_PROFILE_NAME) => {
            verify_system_default_tcb(src)?;
            FileKind::SystemDefault
        }
        (ConfigOrigin::User, DEFAULT_PROFILE_NAME) => {
            verify_config_dir_once(&resolved.root, src.owner_uid, false, verified_dirs)?;
            verify_config_perms(&resolved.file_path, src.owner_uid, false)?;
            FileKind::UserDefault
        }
        (origin, _) => {
            let allow_root = origin == ConfigOrigin::System;
            verify_config_dir_once(&resolved.root, src.owner_uid, allow_root, verified_dirs)?;
            if resolved.sub_path != resolved.root {
                verify_config_dir_once(
                    &resolved.sub_path,
                    src.owner_uid,
                    allow_root,
                    verified_dirs,
                )?;
            }
            verify_config_perms(&resolved.file_path, src.owner_uid, allow_root)?;
            FileKind::Profile
        }
    };
    record_backing_dir(&resolved.file_path, protected_dirs);
    let content = read_bounded_yaml(&resolved.file_path)?;
    parse_policy_yaml(&content, &resolved.file_path.display().to_string(), kind)
}

fn parse_env_profiles(args: &PolicyArgs, raw: Option<&str>) -> Result<Vec<ProfileRef>> {
    if args.no_env_profiles {
        return Ok(Vec::new());
    }
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if val.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    append_profile_list(val, &mut out, &mut seen, "AGENTWRAP_PROFILES")?;
    Ok(out)
}

fn collect_base_protected_dirs(src: &ConfigSource) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for candidate in [&src.user_dir, &src.default_home_config_dir]
        .into_iter()
        .flatten()
    {
        push_canonical_or_raw(candidate, &mut dirs);
    }
    push_canonical_or_raw(&src.system_dir, &mut dirs);
    dirs
}

fn record_backing_dir(file_path: &Path, protected_dirs: &mut Vec<PathBuf>) {
    if let Ok(canon) = fs::canonicalize(file_path) {
        if let Some(parent) = canon.parent() {
            push_unique(parent.to_path_buf(), protected_dirs);
        }
    }
    if let Some(parent) = file_path.parent() {
        push_canonical_or_raw(parent, protected_dirs);
    }
}

fn push_canonical_or_raw(path: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(canon) = fs::canonicalize(path) {
        push_unique(canon, out);
    }
    push_unique(path.to_path_buf(), out);
}

fn push_unique(path: PathBuf, out: &mut Vec<PathBuf>) {
    if !out.contains(&path) {
        out.push(path);
    }
}

fn read_bounded_yaml(path: &Path) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| Error::runtime(format!("failed to open {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| Error::runtime(format!("failed to stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Error::usage(format!(
            "{}: config file must be a regular file",
            path.display()
        )));
    }
    if meta.len() as usize > MAX_YAML_BYTES {
        return Err(Error::usage(format!(
            "{}: file size {} exceeds {MAX_YAML_BYTES} byte limit",
            path.display(),
            meta.len()
        )));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_YAML_BYTES));
    file.take((MAX_YAML_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| Error::runtime(format!("failed to read {}: {e}", path.display())))?;
    if buf.len() > MAX_YAML_BYTES {
        return Err(Error::usage(format!(
            "{}: file size exceeds {MAX_YAML_BYTES} byte limit",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| Error::usage(format!("{}: config file is not valid UTF-8", path.display())))
}
