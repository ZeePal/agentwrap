use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use globset::Glob;

use crate::cli::{AdhocOverride, AdhocPathMode, PolicyArgs};
use crate::error::{Error, Result};
use crate::paths::{is_path_covering, normalize_lexical};
use crate::policy::yaml::{ListOp, MapOp, PathListOp, RawPolicyFile};
use crate::policy::{
    is_glob_pattern, is_reserved_env_name, is_valid_path_key, validate_path_target,
    validate_static_path_key, AudioConfig, CommandFormat, EntryKind, EnvVarSpec, EnvironmentConfig,
    FilesystemConfig, GlobScanConfig, GpuConfig, GpuMode, HeadlessGui, MissingPolicy,
    NetworkConfig, NetworkMode, PathMode, PathRule, Policy, TmpfsSize, WorkspaceConfig,
    WorkspacePrimary, WriteMissing, MIN_TMPFS_SIZE_BYTES,
};

/// Merges ordered policy layers (starting from empty baseline defaults) into a `Policy`.
pub fn merge_layers(layers: &[RawPolicyFile], protected_config_dirs: Vec<PathBuf>) -> Policy {
    let mut policy = Policy {
        workspace: WorkspaceConfig {
            primary: WorkspacePrimary::Git,
            additional: Vec::new(),
        },
        filesystem: FilesystemConfig {
            glob_scan: GlobScanConfig::default(),
            paths: BTreeMap::new(),
        },
        network: NetworkConfig {
            mode: NetworkMode::Isolated,
        },
        gpu: GpuConfig::default(),
        audio: AudioConfig::default(),
        environment: EnvironmentConfig {
            path: Vec::new(),
            env_files: Vec::new(),
            variables: BTreeMap::new(),
            commands: BTreeMap::new(),
        },
        protected_config_dirs,
    };
    for layer in layers {
        apply_layer(&mut policy, layer);
    }
    policy
}

fn apply_layer(policy: &mut Policy, layer: &RawPolicyFile) {
    if let Some(ref primary) = layer.workspace.primary {
        policy.workspace.primary = primary.clone();
    }
    apply_list_op(&mut policy.workspace.additional, &layer.workspace.additional);

    if let Some(depth) = layer.filesystem.glob_scan.max_depth {
        policy.filesystem.glob_scan.max_depth = depth;
    }
    if let Some(max_matches) = layer.filesystem.glob_scan.max_matches {
        policy.filesystem.glob_scan.max_matches = max_matches;
    }
    apply_map_op(&mut policy.filesystem.paths, &layer.filesystem.paths);

    if let Some(mode) = layer.network.mode {
        policy.network.mode = mode;
    }

    if let Some(mode) = layer.gpu.mode {
        policy.gpu.mode = mode;
    }
    if let Some(ref device) = layer.gpu.device {
        policy.gpu.device = device.clone();
    }
    if let Some(ref primary) = layer.gpu.primary {
        policy.gpu.primary = primary.clone();
    }
    if let Some(if_missing) = layer.gpu.if_missing {
        policy.gpu.if_missing = if_missing;
    }
    if let Some(ref headless_gui) = layer.gpu.headless_gui {
        policy.gpu.headless_gui = headless_gui.clone();
    }

    if let Some(mode) = layer.audio.mode {
        policy.audio.mode = mode;
    }

    apply_path_list_op(&mut policy.environment.path, &layer.environment.path);
    apply_list_op(&mut policy.environment.env_files, &layer.environment.env_files);
    apply_map_op(&mut policy.environment.variables, &layer.environment.variables);
    apply_map_op(&mut policy.environment.commands, &layer.environment.commands);
}

fn apply_path_list_op(target: &mut Vec<String>, op: &PathListOp) {
    match op {
        PathListOp::Unchanged => {}
        PathListOp::Replace(repl) => *target = dedup_preserve_order(repl),
        PathListOp::Delta {
            prepend,
            append,
            remove,
        } => {
            if !remove.is_empty() {
                target.retain(|item| !remove.contains(item));
            }
            if !prepend.is_empty() {
                let unique_pre = dedup_preserve_order(prepend);
                target.retain(|item| !unique_pre.contains(item));
                let mut next = unique_pre;
                next.append(target);
                *target = next;
            }
            if !append.is_empty() {
                let unique_app = dedup_preserve_order(append);
                target.retain(|item| !unique_app.contains(item));
                target.extend(unique_app);
            }
        }
    }
}

fn dedup_preserve_order(items: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

fn apply_list_op(target: &mut Vec<String>, op: &ListOp) {
    match op {
        ListOp::Unchanged => {}
        ListOp::Replace(repl) => *target = repl.clone(),
        ListOp::Delta { add, remove } => {
            if !remove.is_empty() {
                target.retain(|item| !remove.contains(item));
            }
            for item in add {
                if !target.contains(item) {
                    target.push(item.clone());
                }
            }
        }
    }
}

fn apply_map_op<V: Clone>(target: &mut BTreeMap<String, V>, op: &MapOp<V>) {
    match op {
        MapOp::Unchanged => {}
        MapOp::Replace(repl) => *target = repl.clone(),
        MapOp::Delta { add, remove } => {
            for key in remove {
                target.remove(key);
            }
            for (k, v) in add {
                target.insert(k.clone(), v.clone());
            }
        }
    }
}

/// Applies ad-hoc CLI overrides left-to-right onto the merged policy.
pub fn apply_adhoc_overrides(policy: &mut Policy, args: &PolicyArgs) -> Result<()> {
    if let Some(mode) = args.net_mode {
        policy.network.mode = mode;
    }
    if let Some(mode) = args.gpu_mode {
        policy.gpu.mode = mode;
    }
    if let Some(ref device) = args.gpu_device {
        policy.gpu.device = device.clone();
        if args.gpu_mode.is_none() && policy.gpu.mode == GpuMode::None {
            policy.gpu.mode = GpuMode::Render;
        }
    }
    if let Some(ref primary) = args.gpu_primary {
        policy.gpu.primary = primary.clone();
        if args.gpu_mode.is_none() && policy.gpu.mode == GpuMode::None {
            policy.gpu.mode = GpuMode::Render;
        }
    }
    if let Some(ref headless_gui) = args.headless_gui {
        policy.gpu.headless_gui = headless_gui.clone();
        if args.gpu_mode.is_none()
            && policy.gpu.mode == GpuMode::None
            && *headless_gui != HeadlessGui::None
        {
            policy.gpu.mode = GpuMode::Render;
        }
    }
    if let Some(mode) = args.audio_mode {
        policy.audio.mode = mode;
    }
    if args.workspace_cwd {
        policy.workspace.primary = WorkspacePrimary::Cwd;
    }

    for ov in &args.overrides {
        match ov {
            AdhocOverride::Path { key, mode } => {
                if !is_valid_path_key(key) {
                    return Err(Error::usage(format!(
                        "invalid path '{key}' (must start with /, ~/, or :workspace)"
                    )));
                }
                let is_glob = is_glob_pattern(key);
                let rule = match mode {
                    AdhocPathMode::Read => PathRule::Read {
                        missing: MissingPolicy::Skip,
                    },
                    AdhocPathMode::Write => {
                        if is_glob {
                            return Err(Error::usage(format!(
                                "glob path '{key}': mode 'write' is not allowed on globs"
                            )));
                        }
                        PathRule::Write {
                            missing: WriteMissing::Skip,
                        }
                    }
                    AdhocPathMode::Deny => PathRule::Deny {
                        missing: if is_glob {
                            MissingPolicy::Skip
                        } else {
                            MissingPolicy::Reserve(EntryKind::Dir)
                        },
                    },
                    AdhocPathMode::DenyFile => {
                        if is_glob {
                            return Err(Error::usage(format!(
                                "glob path '{key}': --deny-file cannot be used with glob patterns"
                            )));
                        }
                        PathRule::Deny {
                            missing: MissingPolicy::Reserve(EntryKind::File),
                        }
                    }
                };
                policy.filesystem.paths.insert(key.clone(), rule);
            }
            AdhocOverride::WorkspaceRo => {
                policy.filesystem.paths.insert(
                    ":workspace".to_string(),
                    PathRule::Read {
                        missing: MissingPolicy::Skip,
                    },
                );
            }
            AdhocOverride::EnvPass(var) => {
                policy
                    .environment
                    .variables
                    .insert(var.clone(), EnvVarSpec::Pass { required: false });
            }
            AdhocOverride::EnvSet(var, val) => {
                policy.environment.variables.insert(
                    var.clone(),
                    EnvVarSpec::Set {
                        value: val.clone(),
                        expand_tilde: false,
                    },
                );
            }
            AdhocOverride::EnvFile(path) => {
                if !policy.environment.env_files.contains(path) {
                    policy.environment.env_files.push(path.clone());
                }
            }
        }
    }
    Ok(())
}

/// Runs post-merge semantic checks (globs, commands, reserved env vars, duplicate mount names).
pub fn validate_merged_policy(policy: &Policy) -> Result<()> {
    if policy.filesystem.glob_scan.max_matches == 0 {
        return Err(Error::usage(
            "filesystem.glob_scan.max_matches must be positive",
        ));
    }

    for var_name in policy.environment.variables.keys() {
        if is_reserved_env_name(var_name) {
            return Err(Error::usage(format!(
                "reserved environment variable '{var_name}' cannot be configured"
            )));
        }
    }

    let mut seen_named_mounts = HashMap::new();
    for (key, rule) in &policy.filesystem.paths {
        if !is_valid_path_key(key) {
            return Err(Error::usage(format!(
                "invalid path '{key}' (must start with /, ~/, or :workspace)"
            )));
        }
        if is_glob_pattern(key) {
            validate_glob_key(key, rule)?;
        } else {
            validate_static_path_key(key, rule.mode())?;
        }
        match rule {
            PathRule::Tmpfs { size } => {
                if let TmpfsSize::Bytes(bytes) = size {
                    if *bytes < MIN_TMPFS_SIZE_BYTES {
                        return Err(Error::usage(format!(
                            "tmpfs size {bytes} bytes is below minimum {MIN_TMPFS_SIZE_BYTES} bytes"
                        )));
                    }
                }
            }
            PathRule::Ephemeral { name } | PathRule::Cache { name } => {
                let mode_str = rule.mode().as_str();
                if let Some(prev_key) =
                    seen_named_mounts.insert((rule.mode(), name.as_str()), key.as_str())
                {
                    return Err(Error::usage(format!(
                        "duplicate mount name '{name}' for {mode_str} paths '{prev_key}' and '{key}'"
                    )));
                }
            }
            PathRule::Dev { .. } => {
                if policy.network.mode == NetworkMode::Host {
                    let norm = normalize_lexical(Path::new(key))?;
                    if is_path_covering(&norm, Path::new("/dev/net/tun")) {
                        return Err(Error::usage(format!(
                            "policy violation: path '{key}' (mode: dev) exposes /dev/net/tun, which is forbidden with network.mode=host (use network.mode=isolated/none, or override with -d /dev/net/tun)"
                        )));
                    }
                }
            }
            PathRule::Read { .. } | PathRule::Write { .. } | PathRule::Deny { .. } => {}
        }
    }

    for (var_name, spec) in &policy.environment.variables {
        if let EnvVarSpec::CommandOutput { source, key, .. } = spec {
            let cmd = policy.environment.commands.get(source).ok_or_else(|| {
                Error::usage(format!(
                    "variable '{var_name}' references unknown command '{source}'"
                ))
            })?;
            match (cmd.format, key) {
                (CommandFormat::Text, Some(_)) => {
                    return Err(Error::usage(format!(
                        "variable '{var_name}': 'key' is forbidden when command '{source}' has format: text"
                    )));
                }
                (CommandFormat::Json | CommandFormat::Env, None) => {
                    return Err(Error::usage(format!(
                        "variable '{var_name}': 'key' is required when command '{source}' has format: {}",
                        cmd.format.as_str()
                    )));
                }
                _ => {}
            }
        }
    }

    if let WorkspacePrimary::Command(ref cmd_name) = policy.workspace.primary {
        let cmd = policy.environment.commands.get(cmd_name).ok_or_else(|| {
            Error::usage(format!(
                "workspace.primary references unknown command '{cmd_name}'"
            ))
        })?;
        if cmd.format != CommandFormat::Text {
            return Err(Error::usage(format!(
                "workspace.primary command '{cmd_name}' must have format: text"
            )));
        }
    }

    Ok(())
}

fn validate_glob_key(key: &str, rule: &PathRule) -> Result<()> {
    match rule {
        PathRule::Read {
            missing: MissingPolicy::Skip,
        }
        | PathRule::Deny {
            missing: MissingPolicy::Skip,
        } => {}
        PathRule::Read { .. } | PathRule::Deny { .. } => {
            return Err(Error::usage(format!(
                "glob '{key}' only supports if_missing: skip"
            )));
        }
        _ => {
            return Err(Error::usage(format!(
                "glob '{key}' only supports mode 'read' or 'deny'"
            )));
        }
    }
    let static_prefix = glob_static_prefix(key);
    if static_prefix.is_empty() || static_prefix == "/" {
        return Err(Error::usage(format!(
            "glob '{key}' must have a non-root static directory prefix"
        )));
    }
    if matches!(rule, PathRule::Read { .. }) && static_prefix.starts_with('/') {
        let norm_prefix = normalize_lexical(Path::new(&static_prefix))?;
        validate_path_target(key, &norm_prefix, PathMode::Read)?;
    }
    Glob::new(key).map_err(|e| Error::usage(format!("invalid glob pattern '{key}': {e}")))?;
    Ok(())
}

/// Extracts the static prefix before the first path segment containing glob metacharacters.
pub fn glob_static_prefix(pattern: &str) -> String {
    let mut prefix_parts = Vec::new();
    for part in pattern.split('/') {
        if is_glob_pattern(part) {
            break;
        }
        prefix_parts.push(part);
    }
    let joined = prefix_parts.join("/");
    if pattern.starts_with('/') && joined.is_empty() {
        "/".to_string()
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{parse_args, CliAction};
    use crate::policy::loader::{load_and_merge_policy, ConfigSource};
    use crate::policy::protected::enforce_write_protection;
    use crate::policy::test_support::{harden_config_tree, stage_config_dir, write_config_file};
    use nix::unistd::Uid;

    #[test]
    fn merges_profiles_env_precedence_system_extends_and_path_ops() {
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path().join("etc");
        let usr = tmp.path().join("user");
        stage_config_dir(Path::new("etc/agentwrap"), &sys);
        std::fs::create_dir_all(usr.join("profiles")).unwrap();

        // Synthetic user defaults & custom profiles (host-agnostic; no dependency on examples/).
        std::fs::write(
            usr.join("defaults.yaml"),
            r#"schema_version: 1
extends: [system:defaults, rust, go, node, python, playwright]
filesystem:
  paths-add:
    "~/shared-config": read
    "~/work": read
environment:
  variables-add:
    CUSTOM_BRIDGE_URL: pass
"#,
        )
        .unwrap();
        std::fs::write(
            usr.join("profiles/node.yaml"),
            r#"schema_version: 1
extends: system:node
filesystem:
  paths-add:
    "~/tools/node-prefix": read
environment:
  path-append:
    - ~/tools/node-prefix/bin
"#,
        )
        .unwrap();
        std::fs::write(
            usr.join("profiles/bridge-common.yaml"),
            r#"schema_version: 1
filesystem:
  paths-add:
    "~/.local/share/bridge/plugin.ts": read
"#,
        )
        .unwrap();
        std::fs::write(
            usr.join("profiles/bridge-prod.yaml"),
            r#"schema_version: 1
extends: bridge-common
filesystem:
  paths-add:
    "~/.local/share/bridge/prod-state": write
"#,
        )
        .unwrap();
        std::fs::write(
            usr.join("profiles/bridge-dev.yaml"),
            r#"schema_version: 1
extends: bridge-common
filesystem:
  paths-add:
    "~/.local/share/bridge/dev-state": write
"#,
        )
        .unwrap();

        harden_config_tree(&usr);

        let src = ConfigSource {
            system_dir: sys,
            user_dir: Some(usr),
            default_home_config_dir: Some(tmp.path().join("home/.config/agentwrap")),
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };

        // CLI -p pi (user defaults extends [system:defaults, rust, go, node, python, playwright]) + AGENTWRAP_PROFILES=ro,offline.
        let CliAction::Run { policy: args, .. } =
            parse_args(["agentwrap", "-p", "pi", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol = load_and_merge_policy(&src, &args, Some("ro,offline")).unwrap();
        assert_eq!(pol.network.mode, NetworkMode::None);
        assert_eq!(pol.filesystem.paths.get(":workspace").unwrap().mode(), PathMode::Read);
        assert_eq!(pol.filesystem.paths.get("~/.pi").unwrap().mode(), PathMode::Write);
        assert_eq!(pol.filesystem.paths.get("~/shared-config").unwrap().mode(), PathMode::Read);
        assert_eq!(
            pol.filesystem.paths.get("/tmp"),
            Some(&PathRule::Ephemeral {
                name: crate::policy::MountName::parse("tmp").unwrap(),
            })
        );
        assert_eq!(
            pol.filesystem.paths.get("/run"),
            Some(&PathRule::Tmpfs {
                size: TmpfsSize::Bytes(64 * 1024 * 1024),
            })
        );
        // XDG cache & state mounted directly as cache (no XDG_* env vars needed):
        assert_eq!(
            pol.filesystem.paths.get("~/.cache"),
            Some(&PathRule::Cache {
                name: crate::policy::MountName::parse("xdg-cache").unwrap(),
            })
        );
        assert_eq!(
            pol.filesystem.paths.get("~/.local/state"),
            Some(&PathRule::Cache {
                name: crate::policy::MountName::parse("xdg-state").unwrap(),
            })
        );
        assert!(!pol.environment.variables.contains_key("XDG_CACHE_HOME"));
        assert!(!pol.environment.variables.contains_key("XDG_STATE_HOME"));
        // Inherited via multi-parent extends in user defaults.yaml (user overrides + system fallbacks):
        assert_eq!(pol.filesystem.paths.get("~/.cargo/bin").unwrap().mode(), PathMode::Read);
        assert_eq!(
            pol.filesystem.paths.get("/var/cache/agentwrap/cargo").unwrap().mode(),
            PathMode::Cache
        );
        assert!(pol.environment.variables.contains_key("CARGO_HOME"));
        assert!(pol.environment.variables.contains_key("npm_config_cache"));
        assert!(pol.environment.variables.contains_key("COLORTERM"));
        assert!(pol.environment.variables.contains_key("TERMINFO"));
        assert!(pol.environment.variables.contains_key("CUSTOM_BRIDGE_URL"));
        assert_eq!(pol.filesystem.paths.get("~/work").unwrap().mode(), PathMode::Read);
        assert_eq!(
            pol.filesystem.paths.get("~/.cache/ms-playwright").unwrap().mode(),
            PathMode::Read
        );
        assert_eq!(pol.filesystem.paths.get("/etc/fonts").unwrap().mode(), PathMode::Read);

        // Verify claude (cli-only) and multi-parent opt-in bridge profiles merge & deduplicate cleanly.
        assert!(load_and_merge_policy(&src, &args, Some("claude")).is_err());
        let CliAction::Run { policy: args_claude, .. } =
            parse_args(["agentwrap", "-p", "claude", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol_claude = load_and_merge_policy(&src, &args_claude, Some("bridge-prod")).unwrap();
        assert_eq!(pol_claude.filesystem.paths.get("~/.claude").unwrap().mode(), PathMode::Write);
        assert_eq!(
            pol_claude.filesystem.paths.get("~/.local/share/claude").unwrap().mode(),
            PathMode::Read
        );
        assert_eq!(
            pol_claude
                .filesystem
                .paths
                .get("~/.local/share/bridge/plugin.ts")
                .unwrap()
                .mode(),
            PathMode::Read
        );
        assert_eq!(
            pol_claude
                .filesystem
                .paths
                .get("~/.local/share/bridge/prod-state")
                .unwrap()
                .mode(),
            PathMode::Write
        );
        assert!(!pol_claude.filesystem.paths.contains_key("~/.local/share/bridge/dev-state"));

        // bridge-dev alone gets shared bridge-common + dev-state without prod-state.
        let pol_dev_only =
            load_and_merge_policy(&src, &args_claude, Some("bridge-dev")).unwrap();
        assert_eq!(
            pol_dev_only
                .filesystem
                .paths
                .get("~/.local/share/bridge/plugin.ts")
                .unwrap()
                .mode(),
            PathMode::Read
        );
        assert_eq!(
            pol_dev_only
                .filesystem
                .paths
                .get("~/.local/share/bridge/dev-state")
                .unwrap()
                .mode(),
            PathMode::Write
        );
        assert!(!pol_dev_only
            .filesystem
            .paths
            .contains_key("~/.local/share/bridge/prod-state"));

        // Enabling both bridge-prod and bridge-dev deduplicates bridge-common and mounts both state dirs.
        let pol_both =
            load_and_merge_policy(&src, &args_claude, Some("bridge-prod,bridge-dev")).unwrap();
        assert_eq!(
            pol_both
                .filesystem
                .paths
                .get("~/.local/share/bridge/prod-state")
                .unwrap()
                .mode(),
            PathMode::Write
        );
        assert_eq!(
            pol_both
                .filesystem
                .paths
                .get("~/.local/share/bridge/dev-state")
                .unwrap()
                .mode(),
            PathMode::Write
        );

        // Verify user defaults.yaml path-prepend / path-append ordering (move-on-duplicate):
        let pol_base = load_and_merge_policy(&src, &PolicyArgs::default(), None).unwrap();
        let base_path = &pol_base.environment.path;
        assert_eq!(base_path[0], "~/.local/bin");
        assert_eq!(base_path[1], "~/go/bin");
        assert_eq!(base_path[2], "~/.cargo/bin");
        assert_eq!(base_path[3], "/usr/local/sbin");
        assert_eq!(base_path.last().map(String::as_str), Some("~/tools/node-prefix/bin"));

        // Applying -p pi keeps ~/.local/bin at front via move-on-duplicate:
        let path = &pol.environment.path;
        assert_eq!(path[0], "~/.local/bin");
        assert_eq!(path[1], "~/go/bin");
        assert_eq!(path[2], "~/.cargo/bin");
        assert_eq!(path[3], "/usr/local/sbin");
        assert_eq!(path.last().map(String::as_str), Some("~/tools/node-prefix/bin"));

        // Ad-hoc CLI --net isolated overrides AGENTWRAP_PROFILES=offline.
        let CliAction::Run { policy: args_net, .. } =
            parse_args(["agentwrap", "-p", "pi", "--net", "isolated", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol_net = load_and_merge_policy(&src, &args_net, Some("offline")).unwrap();
        assert_eq!(pol_net.network.mode, NetworkMode::Isolated);

        // host-net and defaults/system:defaults rejected from AGENTWRAP_PROFILES
        assert!(load_and_merge_policy(&src, &args, Some("host-net")).is_err());
        assert!(load_and_merge_policy(&src, &args, Some("defaults")).is_err());
        assert!(load_and_merge_policy(&src, &args, Some("system:defaults")).is_err());

        // host-net allowed via explicit CLI -p
        let CliAction::Run { policy: args2, .. } =
            parse_args(["agentwrap", "-p", "pi,host-net", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol2 = load_and_merge_policy(&src, &args2, None).unwrap();
        assert_eq!(pol2.network.mode, NetworkMode::Host);

        // system:defaults bypasses user defaults.yaml cleanly; system:node bypasses user node.yaml
        let CliAction::Run { policy: args_sys, .. } =
            parse_args(["agentwrap", "-p", "system:defaults,system:node,system:pi", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol_sys = load_and_merge_policy(&src, &args_sys, None).unwrap();
        assert_eq!(pol_sys.filesystem.paths.get("~/.pi").unwrap().mode(), PathMode::Write);
        assert!(!pol_sys.filesystem.paths.contains_key("~/shared-config"));
        assert!(!pol_sys.filesystem.paths.contains_key("~/tools/node-prefix"));
        assert!(!pol_sys.filesystem.paths.contains_key("~/.cargo/bin"));
    }

    #[test]
    fn user_default_enforces_explicit_extends_and_allows_empty_list_opt_out() {
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path().join("etc");
        let usr = tmp.path().join("user");
        std::fs::create_dir_all(sys.join("profiles")).unwrap();
        std::fs::create_dir_all(usr.join("profiles")).unwrap();
        std::fs::copy("etc/agentwrap/defaults.yaml", sys.join("defaults.yaml")).unwrap();
        std::fs::copy(
            "etc/agentwrap/profiles/rust.yaml",
            sys.join("profiles/rust.yaml"),
        )
        .unwrap();
        harden_config_tree(&sys);
        harden_config_tree(&usr);

        let src = ConfigSource {
            system_dir: sys,
            user_dir: Some(usr.clone()),
            default_home_config_dir: None,
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };

        // Omitted extends -> rejected
        write_config_file(&usr.join("defaults.yaml"), "schema_version: 1\n");
        assert!(load_and_merge_policy(&src, &PolicyArgs::default(), None).is_err());

        // extends: null -> rejected
        write_config_file(
            &usr.join("defaults.yaml"),
            "schema_version: 1\nextends: null\n",
        );
        assert!(load_and_merge_policy(&src, &PolicyArgs::default(), None).is_err());

        // Non-empty extends forgetting system:defaults -> rejected
        write_config_file(
            &usr.join("defaults.yaml"),
            "schema_version: 1\nextends: [rust]\n",
        );
        assert!(load_and_merge_policy(&src, &PolicyArgs::default(), None).is_err());

        // Explicit empty list extends: [] -> accepted (replaces system:defaults completely)
        write_config_file(
            &usr.join("defaults.yaml"),
            "schema_version: 1\nextends: []\nfilesystem:\n  paths:\n    ':workspace': read\n",
        );
        let pol = load_and_merge_policy(&src, &PolicyArgs::default(), None).unwrap();
        assert_eq!(pol.filesystem.paths.len(), 1);
        assert_eq!(pol.filesystem.paths.get(":workspace").unwrap().mode(), PathMode::Read);
        assert!(!pol.filesystem.paths.contains_key("/tmp"));
        assert!(!pol.filesystem.paths.contains_key("/run"));

        // Explicit -system:defaults opt-out while extending other profiles -> accepted
        write_config_file(
            &usr.join("defaults.yaml"),
            "schema_version: 1\nextends:\n  - -system:defaults\n  - rust\nfilesystem:\n  paths-add:\n    ':workspace': read\n",
        );
        let pol_opt_out = load_and_merge_policy(&src, &PolicyArgs::default(), None).unwrap();
        assert_eq!(
            pol_opt_out.filesystem.paths.get(":workspace").unwrap().mode(),
            PathMode::Read
        );
        assert_eq!(
            pol_opt_out.filesystem.paths.get("~/.cargo/bin").unwrap().mode(),
            PathMode::Read
        );
        assert!(!pol_opt_out.filesystem.paths.contains_key("/tmp"));
        assert!(!pol_opt_out.filesystem.paths.contains_key("/run"));

        // Transitive conflict: -system:defaults combined with a profile that extends system:defaults -> rejected
        write_config_file(
            &usr.join("profiles/wraps_sys.yaml"),
            "schema_version: 1\nextends: system:defaults\n",
        );
        write_config_file(
            &usr.join("defaults.yaml"),
            "schema_version: 1\nextends: [-system:defaults, wraps_sys]\n",
        );
        assert!(load_and_merge_policy(&src, &PolicyArgs::default(), None).is_err());
        std::fs::remove_file(usr.join("profiles/wraps_sys.yaml")).unwrap();

        // Restore valid opt-out defaults.yaml for subsequent -p system:defaults bypass check
        write_config_file(
            &usr.join("defaults.yaml"),
            "schema_version: 1\nextends: [-system:defaults, rust]\nfilesystem:\n  paths-add:\n    ':workspace': read\n",
        );

        // -p system:defaults bypasses user defaults even when user defaults uses extends: []
        let CliAction::Run { policy: sys_args, .. } =
            parse_args(["agentwrap", "-p", "system:defaults", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol_sys = load_and_merge_policy(&src, &sys_args, None).unwrap();
        assert_eq!(pol_sys.filesystem.paths.get(":workspace").unwrap().mode(), PathMode::Write);
        assert!(pol_sys.filesystem.paths.contains_key("/tmp"));
        assert!(pol_sys.filesystem.paths.contains_key("/run"));

        // Misplaced profiles/defaults.yaml is rejected by discovery / --check.
        write_config_file(&usr.join("profiles/defaults.yaml"), "schema_version: 1\n");
        assert!(crate::policy::loader::check_configs(&src, &PolicyArgs::default(), None, None).is_err());
    }

    #[test]
    fn path_prepend_append_remove_moves_duplicates_cleanly() {
        let mut target = vec![
            "/usr/local/bin".to_string(),
            "/usr/bin".to_string(),
            "/bin".to_string(),
        ];
        apply_path_list_op(
            &mut target,
            &PathListOp::Delta {
                prepend: vec!["~/.cargo/bin".to_string(), "~/.local/bin".to_string()],
                append: vec!["~/tools/bin".to_string()],
                remove: vec![],
            },
        );
        assert_eq!(
            target,
            vec![
                "~/.cargo/bin",
                "~/.local/bin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                "~/tools/bin",
            ]
        );

        // Later layer promotes ~/tools/bin to front, moves ~/.cargo/bin to end, removes /bin.
        apply_path_list_op(
            &mut target,
            &PathListOp::Delta {
                prepend: vec!["~/tools/bin".to_string(), "~/go/bin".to_string()],
                append: vec!["~/.cargo/bin".to_string()],
                remove: vec!["/bin".to_string()],
            },
        );
        assert_eq!(
            target,
            vec![
                "~/tools/bin",
                "~/go/bin",
                "~/.local/bin",
                "/usr/local/bin",
                "/usr/bin",
                "~/.cargo/bin",
            ]
        );
    }

    #[test]
    fn rejects_write_covering_protected_config_dir() {
        let home = PathBuf::from("/home/alice");
        let protected = vec![PathBuf::from("/home/alice/.config/agentwrap")];
        assert!(enforce_write_protection(&[PathBuf::from("/home/alice/.config")], &protected, &home).is_err());
        assert!(enforce_write_protection(&[PathBuf::from("/home/alice/.config/agentwrap/profiles")], &protected, &home).is_err());
        assert!(enforce_write_protection(&[PathBuf::from("/etc/sudoers.d")], &protected, &home).is_err());
        assert!(enforce_write_protection(&[PathBuf::from("/etc/nftables.d")], &protected, &home).is_err());
        assert!(enforce_write_protection(&[PathBuf::from("/home/alice/.pi")], &protected, &home).is_ok());
    }

    #[test]
    fn multi_parent_extends_applies_left_to_right_and_rejects_cycles() {
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path().join("etc");
        std::fs::create_dir_all(sys.join("profiles")).unwrap();
        std::fs::copy("etc/agentwrap/defaults.yaml", sys.join("defaults.yaml")).unwrap();

        std::fs::write(
            sys.join("profiles/base.yaml"),
            "schema_version: 1\nenvironment:\n  variables-add:\n    ORDER: { type: set, value: base }\n",
        )
        .unwrap();
        std::fs::write(
            sys.join("profiles/left.yaml"),
            "schema_version: 1\nextends: base\nenvironment:\n  variables-add:\n    ORDER: { type: set, value: left }\n    LEFT_ONLY: { type: set, value: '1' }\n",
        )
        .unwrap();
        std::fs::write(
            sys.join("profiles/right.yaml"),
            "schema_version: 1\nextends: base\nenvironment:\n  variables-add:\n    ORDER: { type: set, value: right }\n    RIGHT_ONLY: { type: set, value: '1' }\n",
        )
        .unwrap();
        std::fs::write(
            sys.join("profiles/combo.yaml"),
            "schema_version: 1\nextends: [left, right]\n",
        )
        .unwrap();
        std::fs::write(
            sys.join("profiles/cyc_a.yaml"),
            "schema_version: 1\nextends: [cyc_b]\n",
        )
        .unwrap();
        std::fs::write(
            sys.join("profiles/cyc_b.yaml"),
            "schema_version: 1\nextends: [cyc_a]\n",
        )
        .unwrap();
        harden_config_tree(&sys);

        let src = ConfigSource {
            system_dir: sys,
            user_dir: None,
            default_home_config_dir: Some(tmp.path().join("home/.config/agentwrap")),
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };

        let CliAction::Run { policy: args, .. } =
            parse_args(["agentwrap", "-p", "combo", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let pol = load_and_merge_policy(&src, &args, None).unwrap();
        assert_eq!(
            pol.environment.variables.get("ORDER"),
            Some(&EnvVarSpec::Set {
                value: "right".to_string(),
                expand_tilde: false,
            })
        );
        assert!(pol.environment.variables.contains_key("LEFT_ONLY"));
        assert!(pol.environment.variables.contains_key("RIGHT_ONLY"));

        let CliAction::Run { policy: cyc_args, .. } =
            parse_args(["agentwrap", "-p", "cyc_a", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert!(load_and_merge_policy(&src, &cyc_args, None).is_err());
    }

    #[test]
    fn packaged_etc_configs_validate_standalone_and_reject_duplicate_mount_names() {
        let staged = tempfile::tempdir().unwrap();
        let staged_etc = staged.path().join("etc");
        stage_config_dir(Path::new("etc/agentwrap"), &staged_etc);
        let src = ConfigSource {
            system_dir: staged_etc,
            user_dir: None,
            default_home_config_dir: None,
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };
        let msg = crate::policy::loader::check_configs(
            &src,
            &PolicyArgs::default(),
            None,
            Some(std::path::Path::new("/home/testuser")),
        )
        .unwrap();
        assert!(msg.contains("validated defaults and "));

        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path().join("etc");
        std::fs::create_dir_all(sys.join("profiles")).unwrap();
        std::fs::copy("etc/agentwrap/defaults.yaml", sys.join("defaults.yaml")).unwrap();
        std::fs::write(
            sys.join("profiles/dup.yaml"),
            "schema_version: 1\nfilesystem:\n  paths-add:\n    '/var/cache/a': { mode: cache, name: shared }\n    '/var/cache/b': { mode: cache, name: shared }\n",
        )
        .unwrap();
        harden_config_tree(&sys);
        let dup_src = ConfigSource {
            system_dir: sys,
            user_dir: None,
            default_home_config_dir: None,
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };
        let CliAction::Run { policy: args, .. } =
            parse_args(["agentwrap", "-p", "dup", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert!(load_and_merge_policy(&dup_src, &args, None).is_err());
    }

    #[test]
    fn validate_merged_policy_rejects_root_mounts_and_undersized_tmpfs() {
        let make_policy = |key: &str, rule: PathRule| Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Cwd,
                additional: vec![],
            },
            filesystem: FilesystemConfig {
                glob_scan: GlobScanConfig::default(),
                paths: BTreeMap::from([(key.to_string(), rule)]),
            },
            network: NetworkConfig {
                mode: NetworkMode::None,
            },
            gpu: GpuConfig::default(),
            audio: AudioConfig::default(),
            environment: EnvironmentConfig {
                path: vec![],
                env_files: vec![],
                variables: BTreeMap::new(),
                commands: BTreeMap::new(),
            },
            protected_config_dirs: vec![],
        };

        assert!(validate_merged_policy(&make_policy(
            "/",
            PathRule::Tmpfs {
                size: TmpfsSize::Unlimited,
            },
        ))
        .is_err());
        assert!(validate_merged_policy(&make_policy(
            "/run",
            PathRule::Read {
                missing: MissingPolicy::Skip,
            },
        ))
        .is_err());
        assert!(validate_merged_policy(&make_policy(
            "/run/*",
            PathRule::Read {
                missing: MissingPolicy::Skip,
            },
        ))
        .is_err());
        assert!(validate_merged_policy(&make_policy(
            "/run/user/1000/wayland-0",
            PathRule::Read {
                missing: MissingPolicy::Skip,
            },
        ))
        .is_ok());
        assert!(validate_merged_policy(&make_policy(
            "/run/myapp/*.sock",
            PathRule::Read {
                missing: MissingPolicy::Skip,
            },
        ))
        .is_ok());
        assert!(validate_merged_policy(&make_policy(
            "/dev/shm",
            PathRule::Tmpfs {
                size: TmpfsSize::Bytes(1024),
            },
        ))
        .is_err());
        assert!(validate_merged_policy(&make_policy(
            ":workspace/*.env",
            PathRule::Deny {
                missing: MissingPolicy::Reserve(EntryKind::File),
            },
        ))
        .is_err());
        assert!(validate_merged_policy(&make_policy(
            "/var/cache/x",
            PathRule::Cache {
                name: crate::policy::MountName::parse("go-build").unwrap(),
            },
        ))
        .is_ok());

        // Failsafe guard: exposing /dev/net/tun (directly or via /dev/net) is forbidden with network.mode=host.
        let make_dev_net_policy = |path: &str, net: NetworkMode| {
            let mut p = make_policy(path, PathRule::Dev { missing: WriteMissing::Skip });
            p.network.mode = net;
            p
        };
        assert!(validate_merged_policy(&make_dev_net_policy("/dev/net/tun", NetworkMode::Host)).is_err());
        assert!(validate_merged_policy(&make_dev_net_policy("/dev/net/./tun", NetworkMode::Host)).is_err());
        assert!(validate_merged_policy(&make_dev_net_policy("/dev/net", NetworkMode::Host)).is_err());
        assert!(validate_merged_policy(&make_dev_net_policy("/dev/net/tun", NetworkMode::Isolated)).is_ok());
        assert!(validate_merged_policy(&make_dev_net_policy("/dev/net/tun", NetworkMode::None)).is_ok());
        assert!(validate_merged_policy(&make_dev_net_policy("/dev/dri", NetworkMode::Host)).is_ok());
    }

    #[test]
    fn check_configs_enforces_static_write_protection() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let sys = tmp.path().join("etc");
        std::fs::create_dir_all(sys.join("profiles")).unwrap();
        std::fs::copy("etc/agentwrap/defaults.yaml", sys.join("defaults.yaml")).unwrap();
        std::fs::write(
            sys.join("profiles/bad.yaml"),
            "schema_version: 1\nfilesystem:\n  paths-add:\n    '~/.config': write\n",
        )
        .unwrap();
        harden_config_tree(&sys);

        let src = ConfigSource {
            system_dir: sys,
            user_dir: None,
            default_home_config_dir: Some(home.join(".config/agentwrap")),
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };

        // Full --check with host_home rejects profile writing over ~/.config/agentwrap.
        assert!(crate::policy::loader::check_configs(&src, &PolicyArgs::default(), None, Some(&home)).is_err());

        // Selective --check also rejects it in a single pass.
        let CliAction::Check(args) = parse_args(["agentwrap", "-p", "bad", "--check"]).unwrap() else {
            panic!("expected Check");
        };
        assert!(crate::policy::loader::check_configs(&src, &args, None, Some(&home)).is_err());
    }

    #[test]
    fn merges_gpu_profiles_and_cli_overrides() {
        let staged = tempfile::tempdir().unwrap();
        let staged_etc = staged.path().join("etc");
        let staged_examples = staged.path().join("examples");
        stage_config_dir(Path::new("etc/agentwrap"), &staged_etc);
        stage_config_dir(Path::new("examples"), &staged_examples);
        let src = ConfigSource {
            system_dir: staged_etc.clone(),
            user_dir: None,
            default_home_config_dir: None,
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };

        // Default has gpu.mode == none and audio.mode == none.
        let base = load_and_merge_policy(&src, &PolicyArgs::default(), None).unwrap();
        assert_eq!(base.gpu.mode, GpuMode::None);
        assert_eq!(base.audio.mode, crate::policy::AudioMode::None);

        // -p audio enables virtual audio without enabling GPU.
        let CliAction::Run { policy: audio_args, .. } =
            parse_args(["agentwrap", "-p", "audio", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let audio_pol = load_and_merge_policy(&src, &audio_args, None).unwrap();
        assert_eq!(audio_pol.gpu.mode, GpuMode::None);
        assert_eq!(audio_pol.audio.mode, crate::policy::AudioMode::Virtual);

        // -p godot extends gui + audio, inheriting gpu.mode: render, audio.mode: virtual, tmpfs sizes, and godot caches.
        let CliAction::Run { policy: godot_args, .. } =
            parse_args(["agentwrap", "-p", "godot", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let godot = load_and_merge_policy(&src, &godot_args, None).unwrap();
        assert_eq!(godot.gpu.mode, GpuMode::Render);
        assert_eq!(godot.audio.mode, crate::policy::AudioMode::Virtual);
        assert_eq!(
            godot.filesystem.paths.get("/dev/shm"),
            Some(&PathRule::Tmpfs {
                size: TmpfsSize::Bytes(2 * 1024 * 1024 * 1024),
            })
        );
        assert_eq!(
            godot.filesystem.paths.get("/run"),
            Some(&PathRule::Tmpfs {
                size: TmpfsSize::Bytes(256 * 1024 * 1024),
            })
        );
        assert_eq!(
            godot.filesystem.paths.get("~/.local/share/godot"),
            Some(&PathRule::Cache {
                name: crate::policy::MountName::parse("godot-data").unwrap(),
            })
        );

        // -p blender extends gui -> gpu, adding isolated ~/.config/blender cache.
        let CliAction::Run { policy: blender_args, .. } =
            parse_args(["agentwrap", "-p", "blender", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let blender = load_and_merge_policy(&src, &blender_args, None).unwrap();
        assert_eq!(blender.gpu.mode, GpuMode::Render);
        assert_eq!(
            blender.filesystem.paths.get("~/.config/blender"),
            Some(&PathRule::Cache {
                name: crate::policy::MountName::parse("blender-config").unwrap(),
            })
        );

        // examples/profiles/gamedev.yaml composes godot + blender + python cleanly.
        let gamedev_src = ConfigSource {
            system_dir: staged_etc,
            user_dir: Some(staged_examples),
            default_home_config_dir: None,
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };
        let CliAction::Run { policy: gd_args, .. } =
            parse_args(["agentwrap", "-p", "system:defaults", "-p", "gamedev", "/bin/true"])
                .unwrap()
        else {
            panic!("expected Run");
        };
        let gamedev = load_and_merge_policy(&gamedev_src, &gd_args, None).unwrap();
        assert_eq!(gamedev.gpu.mode, GpuMode::Render);
        assert_eq!(gamedev.audio.mode, crate::policy::AudioMode::Virtual);
        assert!(gamedev.filesystem.paths.contains_key("~/.local/share/godot"));
        assert!(gamedev.filesystem.paths.contains_key("~/.config/blender"));
        assert!(gamedev.filesystem.paths.contains_key("/var/cache/agentwrap/pip"));

        // --gpu-device implies render when gpu.mode was none; --gpu none overrides -p gpu.
        let CliAction::Run { policy: dev_args, .. } =
            parse_args(["agentwrap", "--gpu-device", "discrete", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let dev_pol = load_and_merge_policy(&src, &dev_args, None).unwrap();
        assert_eq!(dev_pol.gpu.mode, GpuMode::Render);
        assert_eq!(dev_pol.gpu.device.as_str(), "discrete");

        let CliAction::Run { policy: off_args, .. } =
            parse_args(["agentwrap", "-p", "gpu", "--gpu", "none", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let off_pol = load_and_merge_policy(&src, &off_args, None).unwrap();
        assert_eq!(off_pol.gpu.mode, GpuMode::None);

        // --headless-gui none disables auto headless GUI on -p gpu without changing gpu.mode;
        // --headless-gui none alone does not enable GPU; custom path implies render.
        let CliAction::Run { policy: nogui_args, .. } =
            parse_args(["agentwrap", "-p", "gpu", "--headless-gui", "none", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let nogui_pol = load_and_merge_policy(&src, &nogui_args, None).unwrap();
        assert_eq!(nogui_pol.gpu.mode, GpuMode::Render);
        assert_eq!(nogui_pol.gpu.headless_gui, HeadlessGui::None);

        let CliAction::Run { policy: nogui_alone, .. } =
            parse_args(["agentwrap", "--headless-gui", "none", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let nogui_alone_pol = load_and_merge_policy(&src, &nogui_alone, None).unwrap();
        assert_eq!(nogui_alone_pol.gpu.mode, GpuMode::None);

        let CliAction::Run { policy: custom_args, .. } =
            parse_args(["agentwrap", "--headless-gui", "/opt/my-init", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let custom_pol = load_and_merge_policy(&src, &custom_args, None).unwrap();
        assert_eq!(custom_pol.gpu.mode, GpuMode::Render);
        assert_eq!(
            custom_pol.gpu.headless_gui,
            HeadlessGui::Command(vec!["/opt/my-init".to_string()])
        );

        // --audio none overrides -p godot; --audio virtual enables audio without GPU.
        let CliAction::Run { policy: no_aud, .. } =
            parse_args(["agentwrap", "-p", "godot", "--audio", "none", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let no_aud_pol = load_and_merge_policy(&src, &no_aud, None).unwrap();
        assert_eq!(no_aud_pol.gpu.mode, GpuMode::Render);
        assert_eq!(no_aud_pol.audio.mode, crate::policy::AudioMode::None);

        let CliAction::Run { policy: aud_only, .. } =
            parse_args(["agentwrap", "--audio", "virtual", "/bin/true"]).unwrap()
        else {
            panic!("expected Run");
        };
        let aud_only_pol = load_and_merge_policy(&src, &aud_only, None).unwrap();
        assert_eq!(aud_only_pol.gpu.mode, GpuMode::None);
        assert_eq!(aud_only_pol.audio.mode, crate::policy::AudioMode::Virtual);
    }
}
