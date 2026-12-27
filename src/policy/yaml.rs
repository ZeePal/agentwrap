use std::collections::{BTreeMap, HashSet};

use crate::error::{Error, Result};
use crate::policy::strict_yaml::{
    expect_bool, expect_int, expect_map, expect_opt_str, expect_opt_usize, expect_str,
    expect_str_list, parse_strict_yaml, YamlVal,
};
pub use crate::policy::strict_yaml::MAX_YAML_BYTES;
use crate::policy::{
    is_reserved_env_name, is_valid_env_name, is_valid_path_key, AudioMode, CommandExec,
    CommandFormat, CommandSpec, EntryKind, EnvVarSpec, GpuDeviceSelector, GpuMissing, GpuMode,
    GpuPrimarySelector, HeadlessGui, IfMissing, NetworkMode, PathMode, PathRule, PathRuleInput,
    ProfileRef, ProfileScope, TmpfsSize, WorkspacePrimary,
};

/// Sentinel entry in user `defaults.yaml` `extends` to explicitly opt out of `system:defaults`
/// while still extending other profiles.
pub const SYSTEM_DEFAULTS_OPT_OUT: &str = "-system:defaults";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    SystemDefault,
    UserDefault,
    Profile,
}

/// Explicit representation of a YAML `extends` declaration so user `defaults.yaml`
/// distinguishes omitted/`null` from an intentional empty list (`extends: []`) or
/// explicit opt-out (`-system:defaults`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ExtendsDecl {
    #[default]
    Omitted,
    Explicit {
        refs: Vec<ProfileRef>,
        opt_out_system_defaults: bool,
    },
}

impl ExtendsDecl {
    pub fn refs(&self) -> &[ProfileRef] {
        match self {
            Self::Explicit { refs, .. } => refs,
            Self::Omitted => &[],
        }
    }

    pub fn opts_out_system_defaults(&self) -> bool {
        matches!(
            self,
            Self::Explicit {
                opt_out_system_defaults: true,
                ..
            }
        )
    }

    pub fn is_empty_list(&self) -> bool {
        matches!(
            self,
            Self::Explicit {
                refs,
                opt_out_system_defaults: false,
            } if refs.is_empty()
        )
    }
}

#[derive(Debug, Clone, Default)]
pub enum MapOp<V> {
    #[default]
    Unchanged,
    Replace(BTreeMap<String, V>),
    Delta {
        add: BTreeMap<String, V>,
        remove: Vec<String>,
    },
}

impl<V> MapOp<V> {
    fn set_replace(&mut self, map: BTreeMap<String, V>, label: &str, field: &str) -> Result<()> {
        if matches!(self, Self::Delta { .. }) {
            return Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-add' or '{field}-remove'"
            )));
        }
        *self = Self::Replace(map);
        Ok(())
    }

    fn set_add(&mut self, items: BTreeMap<String, V>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-add' or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    add: items,
                    remove: Vec::new(),
                };
                Ok(())
            }
            Self::Delta { add, remove } => {
                for key in remove.iter() {
                    if items.contains_key(key) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting key '{key}' in both '{field}-add' and '{field}-remove'"
                        )));
                    }
                }
                *add = items;
                Ok(())
            }
        }
    }

    fn set_remove(&mut self, keys: Vec<String>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-add' or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    add: BTreeMap::new(),
                    remove: keys,
                };
                Ok(())
            }
            Self::Delta { add, remove } => {
                for key in &keys {
                    if add.contains_key(key) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting key '{key}' in both '{field}-add' and '{field}-remove'"
                        )));
                    }
                }
                *remove = keys;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub enum ListOp {
    #[default]
    Unchanged,
    Replace(Vec<String>),
    Delta {
        add: Vec<String>,
        remove: Vec<String>,
    },
}

impl ListOp {
    fn set_replace(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        if matches!(self, Self::Delta { .. }) {
            return Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-add' or '{field}-remove'"
            )));
        }
        *self = Self::Replace(items);
        Ok(())
    }

    fn set_add(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-add' or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    add: items,
                    remove: Vec::new(),
                };
                Ok(())
            }
            Self::Delta { add, remove } => {
                for item in &items {
                    if remove.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-add' and '{field}-remove'"
                        )));
                    }
                }
                *add = items;
                Ok(())
            }
        }
    }

    fn set_remove(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-add' or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    add: Vec::new(),
                    remove: items,
                };
                Ok(())
            }
            Self::Delta { add, remove } => {
                for item in &items {
                    if add.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-add' and '{field}-remove'"
                        )));
                    }
                }
                *remove = items;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub enum PathListOp {
    #[default]
    Unchanged,
    Replace(Vec<String>),
    Delta {
        prepend: Vec<String>,
        append: Vec<String>,
        remove: Vec<String>,
    },
}

impl PathListOp {
    fn set_replace(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        if matches!(self, Self::Delta { .. }) {
            return Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-prepend', '{field}-append', or '{field}-remove'"
            )));
        }
        *self = Self::Replace(items);
        Ok(())
    }

    fn set_prepend(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-prepend', '{field}-append', or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    prepend: items,
                    append: Vec::new(),
                    remove: Vec::new(),
                };
                Ok(())
            }
            Self::Delta {
                prepend,
                append,
                remove,
            } => {
                for item in &items {
                    if append.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-prepend' and '{field}-append'"
                        )));
                    }
                    if remove.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-prepend' and '{field}-remove'"
                        )));
                    }
                }
                *prepend = items;
                Ok(())
            }
        }
    }

    fn set_append(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-prepend', '{field}-append', or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    prepend: Vec::new(),
                    append: items,
                    remove: Vec::new(),
                };
                Ok(())
            }
            Self::Delta {
                prepend,
                append,
                remove,
            } => {
                for item in &items {
                    if prepend.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-prepend' and '{field}-append'"
                        )));
                    }
                    if remove.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-append' and '{field}-remove'"
                        )));
                    }
                }
                *append = items;
                Ok(())
            }
        }
    }

    fn set_remove(&mut self, items: Vec<String>, label: &str, field: &str) -> Result<()> {
        match self {
            Self::Replace(_) => Err(Error::usage(format!(
                "{label}: cannot combine '{field}' with '{field}-prepend', '{field}-append', or '{field}-remove'"
            ))),
            Self::Unchanged => {
                *self = Self::Delta {
                    prepend: Vec::new(),
                    append: Vec::new(),
                    remove: items,
                };
                Ok(())
            }
            Self::Delta {
                prepend,
                append,
                remove,
            } => {
                for item in &items {
                    if prepend.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-prepend' and '{field}-remove'"
                        )));
                    }
                    if append.contains(item) {
                        return Err(Error::usage(format!(
                            "{label}: conflicting item '{item}' in both '{field}-append' and '{field}-remove'"
                        )));
                    }
                }
                *remove = items;
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RawWorkspace {
    pub primary: Option<WorkspacePrimary>,
    pub additional: ListOp,
}

#[derive(Debug, Clone, Default)]
pub struct RawGlobScan {
    pub max_depth: Option<Option<usize>>,
    pub max_matches: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct RawFilesystem {
    pub glob_scan: RawGlobScan,
    pub paths: MapOp<PathRule>,
}

#[derive(Debug, Clone, Default)]
pub struct RawNetwork {
    pub mode: Option<NetworkMode>,
}

#[derive(Debug, Clone, Default)]
pub struct RawGpu {
    pub mode: Option<GpuMode>,
    pub device: Option<GpuDeviceSelector>,
    pub primary: Option<GpuPrimarySelector>,
    pub if_missing: Option<GpuMissing>,
    pub headless_gui: Option<HeadlessGui>,
}

#[derive(Debug, Clone, Default)]
pub struct RawAudio {
    pub mode: Option<AudioMode>,
}

#[derive(Debug, Clone, Default)]
pub struct RawEnvironment {
    pub path: PathListOp,
    pub env_files: ListOp,
    pub variables: MapOp<EnvVarSpec>,
    pub commands: MapOp<CommandSpec>,
}

#[derive(Debug, Clone)]
pub struct RawPolicyFile {
    pub description: Option<String>,
    pub extends: ExtendsDecl,
    pub allow_from_env: bool,
    pub workspace: RawWorkspace,
    pub filesystem: RawFilesystem,
    pub network: RawNetwork,
    pub gpu: RawGpu,
    pub audio: RawAudio,
    pub environment: RawEnvironment,
}

/// Parses and validates a single YAML policy file (`defaults.yaml` or a profile).
pub fn parse_policy_yaml(source: &str, label: &str, kind: FileKind) -> Result<RawPolicyFile> {
    let root = parse_strict_yaml(source, label)?;
    let entries = expect_map(root, label, "root")?;
    decode_root(entries, label, kind)
}

fn decode_root(entries: Vec<(String, YamlVal)>, label: &str, kind: FileKind) -> Result<RawPolicyFile> {
    let mut schema_version = None;
    let mut description = None;
    let mut extends = ExtendsDecl::Omitted;
    let mut allow_from_env = matches!(kind, FileKind::Profile);
    let mut workspace = RawWorkspace::default();
    let mut filesystem = RawFilesystem::default();
    let mut network = RawNetwork::default();
    let mut gpu = RawGpu::default();
    let mut audio = RawAudio::default();
    let mut environment = RawEnvironment::default();

    for (key, val) in entries {
        match key.as_str() {
            "schema_version" => schema_version = Some(expect_int(val, label, "schema_version")?),
            "description" => description = expect_opt_str(val, label, "description")?,
            "extends" => {
                extends = decode_extends(val, label, kind)?;
            }
            "allow_from_env" => {
                if kind != FileKind::Profile {
                    return Err(Error::usage(format!(
                        "{label}: default profile cannot set 'allow_from_env'"
                    )));
                }
                allow_from_env = expect_bool(val, label, "allow_from_env")?;
            }
            "workspace" => workspace = decode_workspace(val, label, kind)?,
            "filesystem" => filesystem = decode_filesystem(val, label, kind)?,
            "network" => network = decode_network(val, label)?,
            "gpu" => gpu = decode_gpu(val, label)?,
            "audio" => audio = decode_audio(val, label)?,
            "environment" => environment = decode_environment(val, label, kind)?,
            other => {
                return Err(Error::usage(format!(
                    "{label}: unknown top-level key '{other}'"
                )));
            }
        }
    }

    match schema_version {
        Some(1) => {}
        Some(v) => {
            return Err(Error::usage(format!(
                "{label}: unsupported schema_version {v} (expected 1)"
            )));
        }
        None => {
            return Err(Error::usage(format!(
                "{label}: missing required 'schema_version: 1'"
            )));
        }
    }

    if kind == FileKind::UserDefault && matches!(extends, ExtendsDecl::Omitted) {
        return Err(Error::usage(format!(
            "{label}: user defaults must explicitly set 'extends' \
             (include 'system:defaults' to extend system defaults, '-system:defaults' to opt out while extending other profiles, or 'extends: []' to replace them)"
        )));
    }

    Ok(RawPolicyFile {
        description,
        extends,
        allow_from_env,
        workspace,
        filesystem,
        network,
        gpu,
        audio,
        environment,
    })
}

fn decode_extends(val: YamlVal, label: &str, kind: FileKind) -> Result<ExtendsDecl> {
    match val {
        YamlVal::Null => {
            if kind == FileKind::UserDefault {
                return Err(Error::usage(format!(
                    "{label}: user defaults cannot set 'extends: null' \
                     (include 'system:defaults' to extend system defaults, '-system:defaults' to opt out while extending other profiles, or 'extends: []' to replace them)"
                )));
            }
            Ok(ExtendsDecl::Omitted)
        }
        YamlVal::Str(s) => {
            if kind == FileKind::SystemDefault {
                return Err(Error::usage(format!(
                    "{label}: system default profile cannot use 'extends'"
                )));
            }
            if s == SYSTEM_DEFAULTS_OPT_OUT {
                if kind != FileKind::UserDefault {
                    return Err(Error::usage(format!(
                        "{label}: '{SYSTEM_DEFAULTS_OPT_OUT}' is only valid in user defaults.yaml"
                    )));
                }
                return Ok(ExtendsDecl::Explicit {
                    refs: Vec::new(),
                    opt_out_system_defaults: true,
                });
            }
            if s.starts_with('-') {
                return Err(Error::usage(format!(
                    "{label}: invalid extends target '{s}' (only '{SYSTEM_DEFAULTS_OPT_OUT}' is supported to opt out of system defaults in user defaults.yaml)"
                )));
            }
            let pref = ProfileRef::parse(&s)
                .map_err(|e| Error::usage(format!("{label}: invalid extends target '{s}': {e}")))?;
            Ok(ExtendsDecl::Explicit {
                refs: vec![pref],
                opt_out_system_defaults: false,
            })
        }
        YamlVal::Seq(items) => {
            if kind == FileKind::SystemDefault {
                return Err(Error::usage(format!(
                    "{label}: system default profile cannot use 'extends'"
                )));
            }
            let mut seen = HashSet::new();
            let mut refs = Vec::with_capacity(items.len());
            let mut opt_out_system_defaults = false;
            for item in items {
                let raw = expect_str(item, label, "extends")?;
                if raw == SYSTEM_DEFAULTS_OPT_OUT {
                    if kind != FileKind::UserDefault {
                        return Err(Error::usage(format!(
                            "{label}: '{SYSTEM_DEFAULTS_OPT_OUT}' is only valid in user defaults.yaml"
                        )));
                    }
                    if opt_out_system_defaults {
                        return Err(Error::usage(format!(
                            "{label}: duplicate extends target '{SYSTEM_DEFAULTS_OPT_OUT}'"
                        )));
                    }
                    opt_out_system_defaults = true;
                    continue;
                }
                if raw.starts_with('-') {
                    return Err(Error::usage(format!(
                        "{label}: invalid extends target '{raw}' (only '{SYSTEM_DEFAULTS_OPT_OUT}' is supported to opt out of system defaults in user defaults.yaml)"
                    )));
                }
                let pref = ProfileRef::parse(&raw).map_err(|e| {
                    Error::usage(format!("{label}: invalid extends target '{raw}': {e}"))
                })?;
                if !seen.insert(pref.clone()) {
                    return Err(Error::usage(format!(
                        "{label}: duplicate extends target '{pref}'"
                    )));
                }
                refs.push(pref);
            }
            if opt_out_system_defaults
                && refs
                    .iter()
                    .any(|r| r.scope == ProfileScope::System && r.name == "defaults")
            {
                return Err(Error::usage(format!(
                    "{label}: cannot combine 'system:defaults' and '{SYSTEM_DEFAULTS_OPT_OUT}' in 'extends'"
                )));
            }
            Ok(ExtendsDecl::Explicit {
                refs,
                opt_out_system_defaults,
            })
        }
        _ => Err(Error::usage(format!(
            "{label}: 'extends' must be a string, list of strings, or null"
        ))),
    }
}

fn decode_workspace(val: YamlVal, label: &str, kind: FileKind) -> Result<RawWorkspace> {
    let entries = expect_map(val, label, "workspace")?;
    let mut out = RawWorkspace::default();
    for (k, v) in entries {
        match k.as_str() {
            "primary" => out.primary = Some(decode_workspace_primary(v, label)?),
            "additional" => {
                let items = expect_str_list(v, label, "workspace.additional")?;
                out.additional.set_replace(items, label, "workspace.additional")?;
            }
            "additional-add" => {
                reject_op_in_defaults(kind, label, "workspace.additional-add")?;
                let items = expect_str_list(v, label, "workspace.additional-add")?;
                out.additional.set_add(items, label, "workspace.additional")?;
            }
            "additional-remove" => {
                reject_op_in_defaults(kind, label, "workspace.additional-remove")?;
                let items = expect_str_list(v, label, "workspace.additional-remove")?;
                out.additional.set_remove(items, label, "workspace.additional")?;
            }
            other => {
                return Err(Error::usage(format!(
                    "{label}: unknown key 'workspace.{other}'"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_workspace_primary(val: YamlVal, label: &str) -> Result<WorkspacePrimary> {
    match val {
        YamlVal::Str(s) => match s.as_str() {
            "git" => Ok(WorkspacePrimary::Git),
            "cwd" => Ok(WorkspacePrimary::Cwd),
            p if p.starts_with('/') || p == "~" || p.starts_with("~/") => {
                Ok(WorkspacePrimary::Path(s))
            }
            _ => Err(Error::usage(format!(
                "{label}: invalid workspace.primary '{s}' (expected git, cwd, absolute/~/ path, or {{ command: <name> }})"
            ))),
        },
        YamlVal::Map(entries) => {
            let mut cmd = None;
            for (k, v) in entries {
                if k == "command" {
                    cmd = Some(expect_str(v, label, "workspace.primary.command")?);
                } else {
                    return Err(Error::usage(format!(
                        "{label}: unknown key 'workspace.primary.{k}'"
                    )));
                }
            }
            let name = cmd.ok_or_else(|| {
                Error::usage(format!("{label}: workspace.primary mapping requires 'command'"))
            })?;
            Ok(WorkspacePrimary::Command(name))
        }
        _ => Err(Error::usage(format!(
            "{label}: workspace.primary must be a string or {{ command: <name> }}"
        ))),
    }
}

fn decode_filesystem(val: YamlVal, label: &str, kind: FileKind) -> Result<RawFilesystem> {
    let entries = expect_map(val, label, "filesystem")?;
    let mut out = RawFilesystem::default();
    for (k, v) in entries {
        match k.as_str() {
            "glob_scan" => {
                out.glob_scan = decode_glob_scan(v, label)?;
            }
            "paths" => {
                let map = decode_paths_map(v, label, "filesystem.paths")?;
                out.paths.set_replace(map, label, "filesystem.paths")?;
            }
            "paths-add" => {
                reject_op_in_defaults(kind, label, "filesystem.paths-add")?;
                let map = decode_paths_map(v, label, "filesystem.paths-add")?;
                out.paths.set_add(map, label, "filesystem.paths")?;
            }
            "paths-remove" => {
                reject_op_in_defaults(kind, label, "filesystem.paths-remove")?;
                let keys = expect_str_list(v, label, "filesystem.paths-remove")?;
                out.paths.set_remove(keys, label, "filesystem.paths")?;
            }
            other => {
                return Err(Error::usage(format!(
                    "{label}: unknown key 'filesystem.{other}'"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_glob_scan(val: YamlVal, label: &str) -> Result<RawGlobScan> {
    let entries = expect_map(val, label, "filesystem.glob_scan")?;
    let mut out = RawGlobScan::default();
    for (k, v) in entries {
        match k.as_str() {
            "max_depth" => {
                out.max_depth = Some(expect_opt_usize(v, label, "filesystem.glob_scan.max_depth")?);
            }
            "max_matches" => {
                let n = expect_int(v, label, "filesystem.glob_scan.max_matches")?;
                if n <= 0 {
                    return Err(Error::usage(format!(
                        "{label}: filesystem.glob_scan.max_matches must be positive"
                    )));
                }
                out.max_matches = Some(n as usize);
            }
            other => {
                return Err(Error::usage(format!(
                    "{label}: unknown key 'filesystem.glob_scan.{other}'"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_paths_map(val: YamlVal, label: &str, field: &str) -> Result<BTreeMap<String, PathRule>> {
    let entries = expect_map(val, label, field)?;
    let mut map = BTreeMap::new();
    for (path_key, rule_val) in entries {
        if !is_valid_path_key(&path_key) {
            return Err(Error::usage(format!(
                "{label}: invalid path key '{path_key}' (must start with /, ~/, or :workspace)"
            )));
        }
        let rule = decode_path_rule(&path_key, rule_val, label)?;
        map.insert(path_key, rule);
    }
    Ok(map)
}

fn decode_path_rule(key: &str, val: YamlVal, label: &str) -> Result<PathRule> {
    match val {
        YamlVal::Str(s) => {
            let mode = parse_mode(&s, label, key)?;
            PathRule::normalized(key, mode, PathRuleInput::default())
        }
        YamlVal::Map(entries) => {
            let mut mode = None;
            let mut input = PathRuleInput::default();
            for (k, v) in entries {
                match k.as_str() {
                    "mode" => mode = Some(parse_mode(&expect_str(v, label, key)?, label, key)?),
                    "if_missing" => {
                        let s = expect_str(v, label, key)?;
                        input.if_missing = Some(match s.as_str() {
                            "skip" => IfMissing::Skip,
                            "reserve" => IfMissing::Reserve,
                            "error" => IfMissing::Error,
                            _ => {
                                return Err(Error::usage(format!(
                                    "{label}: path '{key}': invalid if_missing '{s}'"
                                )));
                            }
                        });
                    }
                    "kind" => {
                        let s = expect_str(v, label, key)?;
                        input.kind = Some(match s.as_str() {
                            "dir" => EntryKind::Dir,
                            "file" => EntryKind::File,
                            _ => {
                                return Err(Error::usage(format!(
                                    "{label}: path '{key}': invalid kind '{s}'"
                                )));
                            }
                        });
                    }
                    "size" => {
                        input.tmpfs_size = Some(match v {
                            YamlVal::Str(s) => TmpfsSize::parse(&s)?,
                            YamlVal::Int(n) if n >= 0 => TmpfsSize::from_bytes(n as u64)?,
                            _ => {
                                return Err(Error::usage(format!(
                                    "{label}: path '{key}': 'size' must be a size string (e.g. 512m, unlimited) or positive integer bytes"
                                )));
                            }
                        });
                    }
                    "name" => {
                        input.mount_name = Some(expect_str(v, label, key)?);
                    }
                    other => {
                        return Err(Error::usage(format!(
                            "{label}: path '{key}': unknown key '{other}'"
                        )));
                    }
                }
            }
            let mode = mode.ok_or_else(|| {
                Error::usage(format!("{label}: path '{key}' requires 'mode'"))
            })?;
            PathRule::normalized(key, mode, input)
        }
        _ => Err(Error::usage(format!(
            "{label}: path '{key}' rule must be a string or mapping"
        ))),
    }
}

fn parse_mode(raw: &str, label: &str, key: &str) -> Result<PathMode> {
    match raw {
        "read" => Ok(PathMode::Read),
        "write" => Ok(PathMode::Write),
        "dev" => Ok(PathMode::Dev),
        "deny" => Ok(PathMode::Deny),
        "tmpfs" => Ok(PathMode::Tmpfs),
        "ephemeral" => Ok(PathMode::Ephemeral),
        "cache" => Ok(PathMode::Cache),
        _ => Err(Error::usage(format!(
            "{label}: path '{key}': invalid mode '{raw}' (expected read, write, dev, deny, tmpfs, ephemeral, or cache)"
        ))),
    }
}

fn decode_network(val: YamlVal, label: &str) -> Result<RawNetwork> {
    let entries = expect_map(val, label, "network")?;
    let mut out = RawNetwork::default();
    for (k, v) in entries {
        if k == "mode" {
            let raw = expect_str(v, label, "network.mode")?;
            out.mode = Some(NetworkMode::parse(&raw)?);
        } else {
            return Err(Error::usage(format!(
                "{label}: unknown key 'network.{k}'"
            )));
        }
    }
    Ok(out)
}

fn decode_gpu(val: YamlVal, label: &str) -> Result<RawGpu> {
    let entries = expect_map(val, label, "gpu")?;
    let mut out = RawGpu::default();
    for (k, v) in entries {
        match k.as_str() {
            "mode" => {
                let raw = expect_str(v, label, "gpu.mode")?;
                out.mode = Some(GpuMode::parse(&raw)?);
            }
            "device" => {
                let raw = expect_str(v, label, "gpu.device")?;
                out.device = Some(GpuDeviceSelector::parse(&raw)?);
            }
            "primary" => {
                let raw = expect_str(v, label, "gpu.primary")?;
                out.primary = Some(GpuPrimarySelector::parse(&raw)?);
            }
            "if_missing" => {
                let raw = expect_str(v, label, "gpu.if_missing")?;
                out.if_missing = Some(GpuMissing::parse(&raw)?);
            }
            "headless_gui" => {
                out.headless_gui = Some(decode_headless_gui(v, label)?);
            }
            other => {
                return Err(Error::usage(format!(
                    "{label}: unknown key 'gpu.{other}'"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_headless_gui(val: YamlVal, label: &str) -> Result<HeadlessGui> {
    match val {
        YamlVal::Str(s) => HeadlessGui::parse_scalar(&s)
            .map_err(|e| Error::usage(format!("{label}: {e}"))),
        YamlVal::Seq(_) => {
            let argv = expect_str_list(val, label, "gpu.headless_gui")?;
            HeadlessGui::parse_argv(argv).map_err(|e| Error::usage(format!("{label}: {e}")))
        }
        _ => Err(Error::usage(format!(
            "{label}: gpu.headless_gui must be 'builtin', 'none', a wrapper path string, or a list of argv strings"
        ))),
    }
}

fn decode_audio(val: YamlVal, label: &str) -> Result<RawAudio> {
    let entries = expect_map(val, label, "audio")?;
    let mut out = RawAudio::default();
    for (k, v) in entries {
        if k == "mode" {
            let raw = expect_str(v, label, "audio.mode")?;
            out.mode = Some(AudioMode::parse(&raw)?);
        } else {
            return Err(Error::usage(format!(
                "{label}: unknown key 'audio.{k}'"
            )));
        }
    }
    Ok(out)
}

fn decode_environment(val: YamlVal, label: &str, kind: FileKind) -> Result<RawEnvironment> {
    let entries = expect_map(val, label, "environment")?;
    let mut out = RawEnvironment::default();
    for (k, v) in entries {
        match k.as_str() {
            "path" => {
                let items = expect_str_list(v, label, "environment.path")?;
                out.path.set_replace(items, label, "environment.path")?;
            }
            "path-prepend" => {
                reject_op_in_defaults(kind, label, "environment.path-prepend")?;
                let items = expect_str_list(v, label, "environment.path-prepend")?;
                out.path.set_prepend(items, label, "environment.path")?;
            }
            "path-append" => {
                reject_op_in_defaults(kind, label, "environment.path-append")?;
                let items = expect_str_list(v, label, "environment.path-append")?;
                out.path.set_append(items, label, "environment.path")?;
            }
            "path-remove" => {
                reject_op_in_defaults(kind, label, "environment.path-remove")?;
                let items = expect_str_list(v, label, "environment.path-remove")?;
                out.path.set_remove(items, label, "environment.path")?;
            }
            "env_files" => {
                let items = expect_str_list(v, label, "environment.env_files")?;
                out.env_files.set_replace(items, label, "environment.env_files")?;
            }
            "env_files-add" => {
                reject_op_in_defaults(kind, label, "environment.env_files-add")?;
                let items = expect_str_list(v, label, "environment.env_files-add")?;
                out.env_files.set_add(items, label, "environment.env_files")?;
            }
            "env_files-remove" => {
                reject_op_in_defaults(kind, label, "environment.env_files-remove")?;
                let items = expect_str_list(v, label, "environment.env_files-remove")?;
                out.env_files.set_remove(items, label, "environment.env_files")?;
            }
            "variables" => {
                let map = decode_variables_map(v, label)?;
                out.variables.set_replace(map, label, "environment.variables")?;
            }
            "variables-add" => {
                reject_op_in_defaults(kind, label, "environment.variables-add")?;
                let map = decode_variables_map(v, label)?;
                out.variables.set_add(map, label, "environment.variables")?;
            }
            "variables-remove" => {
                reject_op_in_defaults(kind, label, "environment.variables-remove")?;
                let keys = expect_str_list(v, label, "environment.variables-remove")?;
                out.variables.set_remove(keys, label, "environment.variables")?;
            }
            "commands" => {
                let map = decode_commands_map(v, label)?;
                out.commands.set_replace(map, label, "environment.commands")?;
            }
            "commands-add" => {
                reject_op_in_defaults(kind, label, "environment.commands-add")?;
                let map = decode_commands_map(v, label)?;
                out.commands.set_add(map, label, "environment.commands")?;
            }
            "commands-remove" => {
                reject_op_in_defaults(kind, label, "environment.commands-remove")?;
                let keys = expect_str_list(v, label, "environment.commands-remove")?;
                out.commands.set_remove(keys, label, "environment.commands")?;
            }
            other => {
                return Err(Error::usage(format!(
                    "{label}: unknown key 'environment.{other}'"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_variables_map(val: YamlVal, label: &str) -> Result<BTreeMap<String, EnvVarSpec>> {
    let entries = expect_map(val, label, "environment.variables")?;
    let mut map = BTreeMap::new();
    for (var_name, spec_val) in entries {
        if !is_valid_env_name(&var_name) {
            return Err(Error::usage(format!(
                "{label}: invalid environment variable name '{var_name}'"
            )));
        }
        if is_reserved_env_name(&var_name) {
            return Err(Error::usage(format!(
                "{label}: reserved environment variable '{var_name}' cannot be configured"
            )));
        }
        map.insert(var_name.clone(), decode_env_var_spec(&var_name, spec_val, label)?);
    }
    Ok(map)
}

fn decode_env_var_spec(var: &str, val: YamlVal, label: &str) -> Result<EnvVarSpec> {
    match val {
        YamlVal::Str(s) => match s.as_str() {
            "pass" => Ok(EnvVarSpec::Pass { required: false }),
            "drop" => Ok(EnvVarSpec::Drop),
            _ => Err(Error::usage(format!(
                "{label}: variable '{var}': invalid scalar '{s}' (expected 'pass', 'drop', or mapping)"
            ))),
        },
        YamlVal::Map(entries) => decode_env_var_map(var, entries, label),
        _ => Err(Error::usage(format!(
            "{label}: variable '{var}' must be 'pass', 'drop', or a mapping"
        ))),
    }
}

fn decode_env_var_map(
    var: &str,
    mut entries: Vec<(String, YamlVal)>,
    label: &str,
) -> Result<EnvVarSpec> {
    let type_idx = entries
        .iter()
        .position(|(k, _)| k == "type")
        .ok_or_else(|| Error::usage(format!("{label}: variable '{var}' mapping requires 'type'")))?;
    let (_, type_val) = entries.swap_remove(type_idx);
    let kind = expect_str(type_val, label, var)?;

    match kind.as_str() {
        "pass" => {
            let mut required = false;
            for (k, v) in entries {
                match k.as_str() {
                    "required" => required = expect_bool(v, label, var)?,
                    other => {
                        return Err(Error::usage(format!(
                            "{label}: variable '{var}' (pass): unknown key '{other}'"
                        )));
                    }
                }
            }
            Ok(EnvVarSpec::Pass { required })
        }
        "drop" => {
            if let Some((other, _)) = entries.into_iter().next() {
                return Err(Error::usage(format!(
                    "{label}: variable '{var}' (drop): unexpected key '{other}'"
                )));
            }
            Ok(EnvVarSpec::Drop)
        }
        "set" => {
            let mut value = None;
            let mut expand_tilde = false;
            for (k, v) in entries {
                match k.as_str() {
                    "value" => value = Some(expect_str(v, label, var)?),
                    "expand_tilde" => expand_tilde = expect_bool(v, label, var)?,
                    other => {
                        return Err(Error::usage(format!(
                            "{label}: variable '{var}' (set): unknown key '{other}'"
                        )));
                    }
                }
            }
            let value = value.ok_or_else(|| {
                Error::usage(format!("{label}: variable '{var}' (set) requires 'value'"))
            })?;
            Ok(EnvVarSpec::Set {
                value,
                expand_tilde,
            })
        }
        "file" => {
            let mut path = None;
            let mut trim = true;
            let mut required = true;
            for (k, v) in entries {
                match k.as_str() {
                    "path" => path = Some(expect_str(v, label, var)?),
                    "trim" => trim = expect_bool(v, label, var)?,
                    "required" => required = expect_bool(v, label, var)?,
                    other => {
                        return Err(Error::usage(format!(
                            "{label}: variable '{var}' (file): unknown key '{other}'"
                        )));
                    }
                }
            }
            let path = path.ok_or_else(|| {
                Error::usage(format!("{label}: variable '{var}' (file) requires 'path'"))
            })?;
            Ok(EnvVarSpec::File {
                path,
                trim,
                required,
            })
        }
        "command_output" => {
            let mut source = None;
            let mut key = None;
            let mut required = true;
            for (k, v) in entries {
                match k.as_str() {
                    "source" => source = Some(expect_str(v, label, var)?),
                    "key" => key = Some(expect_str(v, label, var)?),
                    "required" => required = expect_bool(v, label, var)?,
                    other => {
                        return Err(Error::usage(format!(
                            "{label}: variable '{var}' (command_output): unknown key '{other}'"
                        )));
                    }
                }
            }
            let source = source.ok_or_else(|| {
                Error::usage(format!(
                    "{label}: variable '{var}' (command_output) requires 'source'"
                ))
            })?;
            Ok(EnvVarSpec::CommandOutput {
                source,
                key,
                required,
            })
        }
        other => Err(Error::usage(format!(
            "{label}: variable '{var}': unknown type '{other}'"
        ))),
    }
}

fn decode_commands_map(val: YamlVal, label: &str) -> Result<BTreeMap<String, CommandSpec>> {
    let entries = expect_map(val, label, "environment.commands")?;
    let mut map = BTreeMap::new();
    for (cmd_name, spec_val) in entries {
        map.insert(cmd_name.clone(), decode_command_spec(&cmd_name, spec_val, label)?);
    }
    Ok(map)
}

fn decode_command_spec(name: &str, val: YamlVal, label: &str) -> Result<CommandSpec> {
    let entries = expect_map(val, label, name)?;
    let mut argv = None;
    let mut shell = None;
    let mut format = CommandFormat::Text;
    let mut timeout_secs = 30u64;
    let mut max_output_bytes = 65536usize;

    for (k, v) in entries {
        match k.as_str() {
            "argv" => argv = Some(expect_str_list(v, label, name)?),
            "shell" => shell = Some(expect_str(v, label, name)?),
            "format" => {
                let s = expect_str(v, label, name)?;
                format = match s.as_str() {
                    "text" => CommandFormat::Text,
                    "json" => CommandFormat::Json,
                    "env" => CommandFormat::Env,
                    _ => {
                        return Err(Error::usage(format!(
                            "{label}: command '{name}': invalid format '{s}'"
                        )));
                    }
                };
            }
            "timeout_secs" => {
                let n = expect_int(v, label, "timeout_secs")?;
                if n <= 0 {
                    return Err(Error::usage(format!(
                        "{label}: command '{name}': timeout_secs must be positive"
                    )));
                }
                timeout_secs = n as u64;
            }
            "max_output_bytes" => {
                let n = expect_int(v, label, "max_output_bytes")?;
                if n <= 0 {
                    return Err(Error::usage(format!(
                        "{label}: command '{name}': max_output_bytes must be positive"
                    )));
                }
                max_output_bytes = n as usize;
            }
            other => {
                return Err(Error::usage(format!(
                    "{label}: command '{name}': unknown key '{other}'"
                )));
            }
        }
    }

    let exec = match (argv, shell) {
        (Some(a), None) => {
            if a.is_empty() {
                return Err(Error::usage(format!(
                    "{label}: command '{name}': argv cannot be empty"
                )));
            }
            CommandExec::Argv(a)
        }
        (None, Some(s)) => {
            if s.trim().is_empty() {
                return Err(Error::usage(format!(
                    "{label}: command '{name}': shell cannot be empty"
                )));
            }
            CommandExec::Shell(s)
        }
        (Some(_), Some(_)) => {
            return Err(Error::usage(format!(
                "{label}: command '{name}': argv and shell are mutually exclusive"
            )));
        }
        (None, None) => {
            return Err(Error::usage(format!(
                "{label}: command '{name}': requires either 'argv' or 'shell'"
            )));
        }
    };

    Ok(CommandSpec {
        exec,
        format,
        timeout_secs,
        max_output_bytes,
    })
}

fn reject_op_in_defaults(kind: FileKind, label: &str, field: &str) -> Result<()> {
    if kind == FileKind::SystemDefault {
        return Err(Error::usage(format!(
            "{label}: system default profile cannot use inheritance operator '{field}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_anchors_aliases_merge_and_unknown_keys() {
        let dup = "schema_version: 1\nnetwork:\n  mode: none\n  mode: host\n";
        assert!(parse_policy_yaml(dup, "dup.yaml", FileKind::Profile).is_err());

        let anchor = "schema_version: 1\ndescription: &a hi\n";
        assert!(parse_policy_yaml(anchor, "anchor.yaml", FileKind::Profile).is_err());

        let merge = "schema_version: 1\n<<: {}\n";
        assert!(parse_policy_yaml(merge, "merge.yaml", FileKind::Profile).is_err());

        let unknown = "schema_version: 1\nunknown_field: true\n";
        assert!(parse_policy_yaml(unknown, "u.yaml", FileKind::Profile).is_err());

        let bad_ver = "schema_version: 2\n";
        assert!(parse_policy_yaml(bad_ver, "v.yaml", FileKind::Profile).is_err());
    }

    #[test]
    fn rejects_ambiguous_replace_and_add_mix() {
        let yaml = "schema_version: 1\nfilesystem:\n  paths:\n    ':workspace': read\n  paths-add:\n    '/opt/tool': read\n";
        assert!(parse_policy_yaml(yaml, "mix.yaml", FileKind::Profile).is_err());
    }

    #[test]
    fn validates_path_ops_and_rejects_conflicts() {
        let ok = "schema_version: 1\nenvironment:\n  path-prepend: [~/.cargo/bin]\n  path-append: [~/tools/bin]\n  path-remove: [/sbin]\n";
        assert!(parse_policy_yaml(ok, "ok.yaml", FileKind::Profile).is_ok());

        let overlap = "schema_version: 1\nenvironment:\n  path-prepend: [~/.local/bin]\n  path-append: [~/.local/bin]\n";
        assert!(parse_policy_yaml(overlap, "overlap.yaml", FileKind::Profile).is_err());

        let mix = "schema_version: 1\nenvironment:\n  path: [/usr/bin]\n  path-prepend: [~/.local/bin]\n";
        assert!(parse_policy_yaml(mix, "mix.yaml", FileKind::Profile).is_err());

        let legacy = "schema_version: 1\nenvironment:\n  path-add: [~/.local/bin]\n";
        assert!(parse_policy_yaml(legacy, "legacy.yaml", FileKind::Profile).is_err());

        let defaults_env = "schema_version: 1\nallow_from_env: false\n";
        assert!(parse_policy_yaml(defaults_env, "defaults.yaml", FileKind::SystemDefault).is_err());
        assert!(parse_policy_yaml(defaults_env, "defaults.yaml", FileKind::UserDefault).is_err());

        // User defaults.yaml requires explicit `extends` (`[]`, `-system:defaults`, or `system:defaults`).
        assert!(parse_policy_yaml("schema_version: 1\n", "defaults.yaml", FileKind::UserDefault).is_err());
        assert!(parse_policy_yaml("schema_version: 1\nextends: null\n", "defaults.yaml", FileKind::UserDefault).is_err());
        let empty = parse_policy_yaml("schema_version: 1\nextends: []\n", "defaults.yaml", FileKind::UserDefault).unwrap();
        assert!(empty.extends.is_empty_list());
        assert!(!empty.extends.opts_out_system_defaults());
        assert!(!empty.allow_from_env);
        let opt_out = parse_policy_yaml(
            "schema_version: 1\nextends: [-system:defaults, rust]\n",
            "defaults.yaml",
            FileKind::UserDefault,
        )
        .unwrap();
        assert!(opt_out.extends.opts_out_system_defaults());
        assert_eq!(opt_out.extends.refs().len(), 1);
        let opt_out_scalar = parse_policy_yaml(
            "schema_version: 1\nextends: -system:defaults\n",
            "defaults.yaml",
            FileKind::UserDefault,
        )
        .unwrap();
        assert!(opt_out_scalar.extends.opts_out_system_defaults());
        assert!(opt_out_scalar.extends.refs().is_empty());
        // Direct conflict, duplicate opt-out, non-UserDefault opt-out, and arbitrary -name are rejected.
        assert!(parse_policy_yaml(
            "schema_version: 1\nextends: [system:defaults, -system:defaults]\n",
            "defaults.yaml",
            FileKind::UserDefault,
        )
        .is_err());
        assert!(parse_policy_yaml(
            "schema_version: 1\nextends: [-system:defaults, -system:defaults]\n",
            "defaults.yaml",
            FileKind::UserDefault,
        )
        .is_err());
        assert!(parse_policy_yaml(
            "schema_version: 1\nextends: [-system:defaults]\n",
            "profile.yaml",
            FileKind::Profile,
        )
        .is_err());
        assert!(parse_policy_yaml(
            "schema_version: 1\nextends: [-rust]\n",
            "defaults.yaml",
            FileKind::UserDefault,
        )
        .is_err());
        let sys_ext = parse_policy_yaml("schema_version: 1\nextends: system:defaults\n", "defaults.yaml", FileKind::UserDefault).unwrap();
        assert_eq!(sys_ext.extends.refs().len(), 1);
    }

    #[test]
    fn validates_glob_scan_fields() {
        let ok = "schema_version: 1\nfilesystem:\n  glob_scan:\n    max_depth: 6\n    max_matches: 1024\n";
        let raw = parse_policy_yaml(ok, "ok.yaml", FileKind::Profile).unwrap();
        assert_eq!(raw.filesystem.glob_scan.max_depth, Some(Some(6)));
        assert_eq!(raw.filesystem.glob_scan.max_matches, Some(1024));

        let zero = "schema_version: 1\nfilesystem:\n  glob_scan:\n    max_matches: 0\n";
        assert!(parse_policy_yaml(zero, "zero.yaml", FileKind::Profile).is_err());

        let legacy = "schema_version: 1\nfilesystem:\n  glob_scan_max_depth: 4\n";
        assert!(parse_policy_yaml(legacy, "legacy.yaml", FileKind::Profile).is_err());
    }

    #[test]
    fn validates_gpu_section_and_rejects_invalid_values() {
        let ok = "schema_version: 1\ngpu:\n  mode: render\n  device: discrete\n  primary: 0000:01:00.0\n  if_missing: error\n  headless_gui: none\n";
        let raw = parse_policy_yaml(ok, "ok.yaml", FileKind::Profile).unwrap();
        assert_eq!(raw.gpu.mode, Some(GpuMode::Render));
        assert_eq!(raw.gpu.device, Some(GpuDeviceSelector::parse("discrete").unwrap()));
        assert_eq!(raw.gpu.primary, Some(GpuPrimarySelector::parse("0000:01:00.0").unwrap()));
        assert_eq!(raw.gpu.if_missing, Some(GpuMissing::Error));
        assert_eq!(raw.gpu.headless_gui, Some(HeadlessGui::None));

        let custom_scalar = "schema_version: 1\ngpu:\n  headless_gui: ~/.local/bin/my-gui\n";
        let raw_s = parse_policy_yaml(custom_scalar, "s.yaml", FileKind::Profile).unwrap();
        assert_eq!(
            raw_s.gpu.headless_gui,
            Some(HeadlessGui::Command(vec!["~/.local/bin/my-gui".to_string()]))
        );

        let custom_list = "schema_version: 1\ngpu:\n  headless_gui: [/opt/my-gui, --flag]\n";
        let raw_l = parse_policy_yaml(custom_list, "l.yaml", FileKind::Profile).unwrap();
        assert_eq!(
            raw_l.gpu.headless_gui,
            Some(HeadlessGui::Command(vec![
                "/opt/my-gui".to_string(),
                "--flag".to_string()
            ]))
        );

        // Unknown key rejected.
        let unknown = "schema_version: 1\ngpu:\n  mode: render\n  extra: true\n";
        assert!(parse_policy_yaml(unknown, "u.yaml", FileKind::Profile).is_err());

        // Invalid mode / selector / if_missing / headless_gui rejected.
        for bad in [
            "schema_version: 1\ngpu:\n  mode: full\n",
            "schema_version: 1\ngpu:\n  device: card0\n",
            "schema_version: 1\ngpu:\n  device: auto\n",
            "schema_version: 1\ngpu:\n  primary: all\n",
            "schema_version: 1\ngpu:\n  primary: 0000:00:02.9\n",
            "schema_version: 1\ngpu:\n  if_missing: reserve\n",
            "schema_version: 1\ngpu:\n  headless_gui: relative/script\n",
            "schema_version: 1\ngpu:\n  headless_gui: []\n",
            "schema_version: 1\ngpu:\n  headless_gui: [builtin]\n",
        ] {
            assert!(parse_policy_yaml(bad, "bad.yaml", FileKind::Profile).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn validates_audio_section_and_rejects_invalid_values() {
        let ok = "schema_version: 1\naudio:\n  mode: virtual\n";
        let raw = parse_policy_yaml(ok, "ok.yaml", FileKind::Profile).unwrap();
        assert_eq!(raw.audio.mode, Some(AudioMode::Virtual));

        let none = "schema_version: 1\naudio:\n  mode: none\n";
        let raw_none = parse_policy_yaml(none, "none.yaml", FileKind::Profile).unwrap();
        assert_eq!(raw_none.audio.mode, Some(AudioMode::None));

        for bad in [
            "schema_version: 1\naudio:\n  mode: host\n",
            "schema_version: 1\naudio:\n  mode: virtual\n  extra: true\n",
        ] {
            assert!(
                parse_policy_yaml(bad, "bad.yaml", FileKind::Profile).is_err(),
                "expected error for: {bad}"
            );
        }
    }

    #[test]
    fn parses_all_repo_examples() {
        for (file, kind) in [
            ("etc/agentwrap/defaults.yaml", FileKind::SystemDefault),
            ("examples/defaults.yaml", FileKind::UserDefault),
        ] {
            let content = std::fs::read_to_string(file).unwrap();
            parse_policy_yaml(&content, file, kind).unwrap();
        }
        for dir in ["etc/agentwrap/profiles", "examples/profiles"] {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                    continue;
                }
                let content = std::fs::read_to_string(&path).unwrap();
                parse_policy_yaml(&content, &path.display().to_string(), FileKind::Profile).unwrap();
            }
        }
    }
}
