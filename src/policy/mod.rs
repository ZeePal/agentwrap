pub mod loader;
pub mod merge;
pub mod protected;
pub mod render;
mod strict_yaml;
pub mod yaml;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use crate::audio::{AudioConfig, AudioMode};
use crate::error::{Error, Result};
pub use crate::gpu::{
    GpuConfig, GpuDeviceSelector, GpuMissing, GpuMode, GpuPrimarySelector, GpuSelector, GpuVendor,
    HeadlessGui, PciBdf, RenderNodeName,
};
use crate::paths::normalize_lexical;

/// Default size cap for `mode: tmpfs` mounts when `size` is omitted (`64 MiB`).
pub const DEFAULT_TMPFS_SIZE_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum allowed explicit `tmpfs` size (`4 KiB`).
pub const MIN_TMPFS_SIZE_BYTES: u64 = 4096;
/// Default maximum matched entries allowed across glob expansion.
pub const DEFAULT_GLOB_MAX_MATCHES: usize = 8192;

/// Paths managed by the synthetic rootfs / kernel that cannot be mounted or masked wholesale.
const RESERVED_SYSTEM_MOUNTS: &[&str] = &["/", "/proc", "/sys", "/dev", "/etc", "/home"];

/// Broad host runtime/temp/shm directories forbidden for host binds (`read` / `write`);
/// use `ephemeral`, `tmpfs`, `cache`, `deny`, or mount a specific sub-path instead.
const FORBIDDEN_BROAD_HOST_BINDS: &[&str] = &["/run", "/var/run", "/tmp", "/dev/shm"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMode {
    Read,
    Write,
    Dev,
    Deny,
    Tmpfs,
    Ephemeral,
    Cache,
}

impl PathMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Dev => "dev",
            Self::Deny => "deny",
            Self::Tmpfs => "tmpfs",
            Self::Ephemeral => "ephemeral",
            Self::Cache => "cache",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmpfsSize {
    Bytes(u64),
    Unlimited,
}

impl Default for TmpfsSize {
    fn default() -> Self {
        Self::Bytes(DEFAULT_TMPFS_SIZE_BYTES)
    }
}

impl TmpfsSize {
    /// Parses a tmpfs size string (`unlimited`, integer bytes, or `k`/`m`/`g` suffixes).
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("unlimited") {
            return Ok(Self::Unlimited);
        }
        let lower = trimmed.to_ascii_lowercase();
        let (num_part, mult): (&str, u64) = if let Some(n) = lower.strip_suffix("gib").or_else(|| lower.strip_suffix("gb")).or_else(|| lower.strip_suffix('g')) {
            (n, 1024 * 1024 * 1024)
        } else if let Some(n) = lower.strip_suffix("mib").or_else(|| lower.strip_suffix("mb")).or_else(|| lower.strip_suffix('m')) {
            (n, 1024 * 1024)
        } else if let Some(n) = lower.strip_suffix("kib").or_else(|| lower.strip_suffix("kb")).or_else(|| lower.strip_suffix('k')) {
            (n, 1024)
        } else if let Some(n) = lower.strip_suffix('b') {
            (n, 1)
        } else {
            (lower.as_str(), 1)
        };
        let count: u64 = num_part.parse().map_err(|_| {
            Error::usage(format!(
                "invalid tmpfs size '{raw}' (expected positive size like 64m, 512m, 1g, or 'unlimited')"
            ))
        })?;
        let bytes = count
            .checked_mul(mult)
            .ok_or_else(|| Error::usage(format!("tmpfs size '{raw}' overflows u64")))?;
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: u64) -> Result<Self> {
        if bytes < MIN_TMPFS_SIZE_BYTES {
            return Err(Error::usage(format!(
                "tmpfs size {bytes} bytes is below minimum {MIN_TMPFS_SIZE_BYTES} bytes"
            )));
        }
        Ok(Self::Bytes(bytes))
    }

    pub fn describe(self) -> String {
        match self {
            Self::Unlimited => "unlimited".to_string(),
            Self::Bytes(b) if b % (1024 * 1024 * 1024) == 0 => format!("{}g", b / (1024 * 1024 * 1024)),
            Self::Bytes(b) if b % (1024 * 1024) == 0 => format!("{}m", b / (1024 * 1024)),
            Self::Bytes(b) if b % 1024 == 0 => format!("{}k", b / 1024),
            Self::Bytes(b) => format!("{b}b"),
        }
    }
}

/// Validated single-segment mount name (`^[a-z0-9][a-z0-9_-]*$`) for `ephemeral` and `cache` mounts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MountName(String);

impl MountName {
    pub fn parse(raw: impl Into<String>) -> Result<Self> {
        let name = raw.into();
        if !is_valid_profile_name(&name) {
            return Err(Error::usage(format!(
                "invalid mount name '{name}' (expected ^[a-z0-9][a-z0-9_-]*$)"
            )));
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MountName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MountName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<MountName> for String {
    fn from(value: MountName) -> Self {
        value.0
    }
}

impl TryFrom<String> for MountName {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(value)
    }
}

/// Raw `if_missing` value parsed from YAML before normalization into [`MissingPolicy`] / [`WriteMissing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfMissing {
    Skip,
    Reserve,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Dir,
    File,
}

/// Validated missing-path behavior for `read` and `deny` rules (`kind` exists only for `Reserve`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingPolicy {
    Skip,
    Error,
    Reserve(EntryKind),
}

/// Validated missing-path behavior for `write` and `dev` rules (`reserve` is unrepresentable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMissing {
    Skip,
    Error,
}

/// Modes permitted on glob path patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobMode {
    Read,
    Deny,
}

/// Unnormalized YAML inputs for [`PathRule::normalized`].
#[derive(Debug, Clone, Default)]
pub struct PathRuleInput {
    pub if_missing: Option<IfMissing>,
    pub kind: Option<EntryKind>,
    pub tmpfs_size: Option<TmpfsSize>,
    pub mount_name: Option<String>,
}

/// Canonical validated filesystem path rule with mode-specific fields enforced by the type system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PathRule {
    Read { missing: MissingPolicy },
    Write { missing: WriteMissing },
    Dev { missing: WriteMissing },
    Deny { missing: MissingPolicy },
    Tmpfs { size: TmpfsSize },
    Ephemeral { name: MountName },
    Cache { name: MountName },
}

impl PathRule {
    pub fn mode(&self) -> PathMode {
        match self {
            Self::Read { .. } => PathMode::Read,
            Self::Write { .. } => PathMode::Write,
            Self::Dev { .. } => PathMode::Dev,
            Self::Deny { .. } => PathMode::Deny,
            Self::Tmpfs { .. } => PathMode::Tmpfs,
            Self::Ephemeral { .. } => PathMode::Ephemeral,
            Self::Cache { .. } => PathMode::Cache,
        }
    }

    pub fn glob_mode(&self) -> Option<GlobMode> {
        match self {
            Self::Read { .. } => Some(GlobMode::Read),
            Self::Deny { .. } => Some(GlobMode::Deny),
            _ => None,
        }
    }

    /// Normalizes short/partial YAML forms into a canonical rule, enforcing schema constraints.
    pub fn normalized(key: &str, mode: PathMode, input: PathRuleInput) -> Result<Self> {
        if !is_glob_pattern(key) {
            validate_static_path_key(key, mode)?;
        }
        match mode {
            PathMode::Tmpfs => Self::normalize_tmpfs(key, input),
            PathMode::Ephemeral | PathMode::Cache => Self::normalize_named_mount(key, mode, input),
            PathMode::Read | PathMode::Write | PathMode::Dev | PathMode::Deny => {
                Self::normalize_bind_or_deny(key, mode, input)
            }
        }
    }

    fn normalize_bind_or_deny(key: &str, mode: PathMode, input: PathRuleInput) -> Result<Self> {
        if input.tmpfs_size.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'size' is only valid when mode is 'tmpfs'"
            )));
        }
        if input.mount_name.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'name' is only valid when mode is 'ephemeral' or 'cache'"
            )));
        }
        if is_glob_pattern(key) {
            return Self::normalize_glob(key, mode, input.if_missing, input.kind);
        }

        if matches!(mode, PathMode::Write | PathMode::Dev) {
            if input.kind.is_some() {
                return Err(Error::usage(format!(
                    "path '{key}': 'kind' is only valid when if_missing is 'reserve'"
                )));
            }
            let missing = match input.if_missing {
                None | Some(IfMissing::Skip) => WriteMissing::Skip,
                Some(IfMissing::Error) => WriteMissing::Error,
                Some(IfMissing::Reserve) => {
                    return Err(Error::usage(format!(
                        "path '{key}': mode '{}' cannot use if_missing: reserve",
                        mode.as_str()
                    )));
                }
            };
            return Ok(match mode {
                PathMode::Write => Self::Write { missing },
                PathMode::Dev => Self::Dev { missing },
                _ => unreachable!(),
            });
        }

        let resolved_missing = match (mode, input.if_missing) {
            (PathMode::Deny, None) => IfMissing::Reserve,
            (_, None) => IfMissing::Skip,
            (_, Some(m)) => m,
        };
        let missing = match (resolved_missing, input.kind) {
            (IfMissing::Reserve, k) => MissingPolicy::Reserve(k.unwrap_or(EntryKind::Dir)),
            (IfMissing::Skip, None) => MissingPolicy::Skip,
            (IfMissing::Error, None) => MissingPolicy::Error,
            (_, Some(_)) => {
                return Err(Error::usage(format!(
                    "path '{key}': 'kind' is only valid when if_missing is 'reserve'"
                )));
            }
        };

        Ok(match mode {
            PathMode::Read => Self::Read { missing },
            PathMode::Deny => Self::Deny { missing },
            _ => unreachable!(),
        })
    }

    fn normalize_tmpfs(key: &str, input: PathRuleInput) -> Result<Self> {
        if is_glob_pattern(key) {
            return Err(Error::usage(format!(
                "glob path '{key}': mode 'tmpfs' is not allowed on globs"
            )));
        }
        if input.if_missing.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'if_missing' is not valid with mode 'tmpfs'"
            )));
        }
        if input.kind.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'kind' is not valid with mode 'tmpfs'"
            )));
        }
        if input.mount_name.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'name' is not valid with mode 'tmpfs'"
            )));
        }
        Ok(Self::Tmpfs {
            size: input.tmpfs_size.unwrap_or_default(),
        })
    }

    fn normalize_named_mount(key: &str, mode: PathMode, input: PathRuleInput) -> Result<Self> {
        let mode_label = match mode {
            PathMode::Ephemeral => "ephemeral",
            PathMode::Cache => "cache",
            _ => unreachable!(),
        };
        if is_glob_pattern(key) {
            return Err(Error::usage(format!(
                "glob path '{key}': mode '{mode_label}' is not allowed on globs"
            )));
        }
        if input.if_missing.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'if_missing' is not valid with mode '{mode_label}'"
            )));
        }
        if input.kind.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'kind' is not valid with mode '{mode_label}'"
            )));
        }
        if input.tmpfs_size.is_some() {
            return Err(Error::usage(format!(
                "path '{key}': 'size' is not valid with mode '{mode_label}'"
            )));
        }
        let raw_name = input.mount_name.ok_or_else(|| {
            Error::usage(format!(
                "path '{key}': mode '{mode_label}' requires 'name' (e.g. {{ mode: {mode_label}, name: my-mount }})"
            ))
        })?;
        let name = MountName::parse(raw_name).map_err(|e| Error::usage(format!("path '{key}': {e}")))?;
        Ok(match mode {
            PathMode::Ephemeral => Self::Ephemeral { name },
            PathMode::Cache => Self::Cache { name },
            _ => unreachable!(),
        })
    }

    fn normalize_glob(
        key: &str,
        mode: PathMode,
        if_missing: Option<IfMissing>,
        kind: Option<EntryKind>,
    ) -> Result<Self> {
        if matches!(mode, PathMode::Write | PathMode::Dev) {
            return Err(Error::usage(format!(
                "glob path '{key}': mode '{}' is not allowed on globs",
                mode.as_str()
            )));
        }
        if let Some(m) = if_missing {
            if m != IfMissing::Skip {
                return Err(Error::usage(format!(
                    "glob path '{key}': only if_missing: skip is allowed on globs"
                )));
            }
        }
        if kind.is_some() {
            return Err(Error::usage(format!(
                "glob path '{key}': 'kind' is not allowed on globs"
            )));
        }
        Ok(match mode {
            PathMode::Read => Self::Read {
                missing: MissingPolicy::Skip,
            },
            PathMode::Deny => Self::Deny {
                missing: MissingPolicy::Skip,
            },
            _ => unreachable!(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Isolated,
    None,
    Host,
}

impl NetworkMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "isolated" => Ok(Self::Isolated),
            "none" => Ok(Self::None),
            "host" => Ok(Self::Host),
            _ => Err(Error::usage(format!(
                "invalid network mode '{raw}' (expected isolated, none, or host)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::None => "none",
            Self::Host => "host",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePrimary {
    Git,
    Cwd,
    Path(String),
    Command(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub primary: WorkspacePrimary,
    pub additional: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobScanConfig {
    pub max_depth: Option<usize>,
    pub max_matches: usize,
}

impl Default for GlobScanConfig {
    fn default() -> Self {
        Self {
            max_depth: None,
            max_matches: DEFAULT_GLOB_MAX_MATCHES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemConfig {
    #[serde(default)]
    pub glob_scan: GlobScanConfig,
    pub paths: BTreeMap<String, PathRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandFormat {
    Text,
    Json,
    Env,
}

impl CommandFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Env => "env",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandExec {
    Argv(Vec<String>),
    Shell(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub exec: CommandExec,
    pub format: CommandFormat,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvVarSpec {
    Pass {
        required: bool,
    },
    Drop,
    Set {
        value: String,
        #[serde(default)]
        expand_tilde: bool,
    },
    File {
        path: String,
        trim: bool,
        required: bool,
    },
    CommandOutput {
        source: String,
        key: Option<String>,
        required: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentConfig {
    pub path: Vec<String>,
    pub env_files: Vec<String>,
    pub variables: BTreeMap<String, EnvVarSpec>,
    pub commands: BTreeMap<String, CommandSpec>,
}

/// Fully merged, validated policy ready for workspace/environment/mount resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub workspace: WorkspaceConfig,
    pub filesystem: FilesystemConfig,
    pub network: NetworkConfig,
    #[serde(default)]
    pub gpu: GpuConfig,
    #[serde(default)]
    pub audio: AudioConfig,
    pub environment: EnvironmentConfig,
    /// Canonical backing directories of loaded config files (protected from sandbox write access).
    pub protected_config_dirs: Vec<PathBuf>,
}

/// Scope for a profile reference (`<name>` resolves user-first, `system:<name>` forces `/etc/agentwrap/profiles/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProfileScope {
    Resolved,
    System,
}

/// Validated profile reference (`<name>` or `system:<name>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileRef {
    pub scope: ProfileScope,
    pub name: String,
}

impl ProfileRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let (scope, name) = match raw.strip_prefix("system:") {
            Some(rest) => (ProfileScope::System, rest),
            None => (ProfileScope::Resolved, raw),
        };
        if !is_valid_profile_name(name) {
            return Err(Error::usage(format!(
                "invalid profile name '{raw}' (expected ^[a-z0-9][a-z0-9_-]*$, optionally prefixed with 'system:')"
            )));
        }
        Ok(Self {
            scope,
            name: name.to_string(),
        })
    }
}

impl fmt::Display for ProfileRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.scope {
            ProfileScope::Resolved => f.write_str(&self.name),
            ProfileScope::System => write!(f, "system:{}", self.name),
        }
    }
}

/// Validates a single-segment profile name (`^[a-z0-9][a-z0-9_-]*$`).
pub fn is_valid_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Validates an environment variable key (`^[A-Za-z_][A-Za-z0-9_]*$`).
pub fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !matches!(first, b'A'..=b'Z' | b'a'..=b'z' | b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Returns true for reserved environment variable names forbidden in profiles/env-files/CLI `-e`.
pub fn is_reserved_env_name(name: &str) -> bool {
    matches!(name, "AGENTWRAP_SANDBOX" | "AGENTWRAP_PROFILES" | "PATH")
}

/// Returns true if a path key starts with `/`, `~`, `~/`, `:workspace`, or `:workspace/`.
pub fn is_valid_path_key(key: &str) -> bool {
    key.starts_with('/')
        || key == "~"
        || key.starts_with("~/")
        || key == ":workspace"
        || key.starts_with(":workspace/")
}

/// Returns true if a path key contains glob metacharacters (`*`, `?`, `[`, `]`).
pub fn is_glob_pattern(path: &str) -> bool {
    path.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b']'))
}

/// Validates a normalized absolute target path against reserved sandbox mounts and forbidden broad host binds.
pub fn validate_path_target(display_key: &str, normalized_path: &Path, mode: PathMode) -> Result<()> {
    let Some(path_str) = normalized_path.to_str() else {
        return Ok(());
    };
    if RESERVED_SYSTEM_MOUNTS.contains(&path_str) {
        if path_str == "/" {
            return Err(Error::usage(format!(
                "path '{display_key}': mode '{}' cannot mount over '/'",
                mode.as_str()
            )));
        }
        return Err(Error::usage(format!(
            "path '{display_key}': mode '{}' cannot mount over reserved sandbox path '{path_str}' (mount specific sub-paths instead)",
            mode.as_str()
        )));
    }
    if matches!(mode, PathMode::Read | PathMode::Write | PathMode::Dev)
        && FORBIDDEN_BROAD_HOST_BINDS.contains(&path_str)
    {
        return Err(Error::usage(format!(
            "path '{display_key}': broad host bind (mode '{}') on '{path_str}' is forbidden (use mode 'ephemeral'/'tmpfs' or mount a specific sub-path)",
            mode.as_str()
        )));
    }
    if mode == PathMode::Dev
        && (!path_str.starts_with("/dev/") || path_str.starts_with("/dev/shm/"))
    {
        return Err(Error::usage(format!(
            "path '{display_key}': mode 'dev' only supports sub-paths under '/dev/' (excluding '/dev/shm')"
        )));
    }
    Ok(())
}

/// Lexically validates literal absolute keys at policy parse/merge time.
pub fn validate_static_path_key(key: &str, mode: PathMode) -> Result<()> {
    if !key.starts_with('/') {
        if mode == PathMode::Dev {
            return Err(Error::usage(format!(
                "path '{key}': mode 'dev' only supports sub-paths under '/dev/' (excluding '/dev/shm')"
            )));
        }
        return Ok(());
    }
    let norm = normalize_lexical(Path::new(key))?;
    validate_path_target(key, &norm, mode)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// Recursively sets `0755` on directories and `0644` on regular files under `root`
    /// so config-loading tests do not depend on the host `umask` (e.g. `0002` -> `0664`/`0775`).
    pub(crate) fn harden_config_tree(root: &Path) {
        let meta = std::fs::symlink_metadata(root).unwrap();
        if meta.file_type().is_dir() {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
            for entry in std::fs::read_dir(root).unwrap() {
                harden_config_tree(&entry.unwrap().path());
            }
        } else if meta.file_type().is_file() {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    /// Stages a repo config directory (`etc/agentwrap` or `examples`) into `dst_dir`
    /// with `0755`/`0644` modes matching `Makefile` `install`.
    pub(crate) fn stage_config_dir(src_dir: &Path, dst_dir: &Path) {
        std::fs::create_dir_all(dst_dir).unwrap();
        std::fs::set_permissions(dst_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        for entry in std::fs::read_dir(src_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = dst_dir.join(entry.file_name());
            if path.is_dir() {
                stage_config_dir(&path, &target);
            } else if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
                std::fs::copy(&path, &target).unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }

    /// Writes a synthetic YAML config file with non-group/world-writable `0644` mode.
    pub(crate) fn write_config_file(path: &Path, content: &str) {
        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_profile_and_env_names() {
        assert!(is_valid_profile_name("pi"));
        assert!(is_valid_profile_name("git-write"));
        assert!(is_valid_profile_name("a_1-b"));
        assert!(!is_valid_profile_name(""));
        assert!(!is_valid_profile_name("-bad"));
        assert!(!is_valid_profile_name("Bad"));
        assert!(!is_valid_profile_name("../escape"));
        assert!(!is_valid_profile_name("a/b"));

        assert!(is_valid_env_name("AWS_REGION"));
        assert!(is_valid_env_name("_FOO1"));
        assert!(!is_valid_env_name("1FOO"));
        assert!(!is_valid_env_name("FOO-BAR"));
        assert!(is_reserved_env_name("AGENTWRAP_SANDBOX"));
        assert!(is_reserved_env_name("AGENTWRAP_PROFILES"));
        assert!(is_reserved_env_name("PATH"));
        assert!(!is_reserved_env_name("HOME"));

        assert_eq!(
            ProfileRef::parse("pi").unwrap(),
            ProfileRef {
                scope: ProfileScope::Resolved,
                name: "pi".to_string(),
            }
        );
        assert_eq!(
            ProfileRef::parse("system:pi").unwrap(),
            ProfileRef {
                scope: ProfileScope::System,
                name: "pi".to_string(),
            }
        );
        assert!(ProfileRef::parse("system:").is_err());
        assert!(ProfileRef::parse("system:../bad").is_err());
        assert!(ProfileRef::parse("other:pi").is_err());
    }

    #[test]
    fn normalizes_path_rules() {
        let deny = PathRule::normalized(":workspace/.env", PathMode::Deny, PathRuleInput::default()).unwrap();
        assert_eq!(deny, PathRule::Deny { missing: MissingPolicy::Reserve(EntryKind::Dir) });

        let deny_file = PathRule::normalized(
            ":workspace/.env",
            PathMode::Deny,
            PathRuleInput {
                kind: Some(EntryKind::File),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(deny_file, PathRule::Deny { missing: MissingPolicy::Reserve(EntryKind::File) });

        let glob_deny = PathRule::normalized(":workspace/**/*.env", PathMode::Deny, PathRuleInput::default()).unwrap();
        assert_eq!(glob_deny, PathRule::Deny { missing: MissingPolicy::Skip });

        let shm = PathRule::normalized(
            "/dev/shm",
            PathMode::Tmpfs,
            PathRuleInput {
                tmpfs_size: Some(TmpfsSize::parse("512m").unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(shm, PathRule::Tmpfs { size: TmpfsSize::Bytes(512 * 1024 * 1024) });

        let unlim = PathRule::normalized(
            "/dev/shm",
            PathMode::Tmpfs,
            PathRuleInput {
                tmpfs_size: Some(TmpfsSize::parse("unlimited").unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(unlim, PathRule::Tmpfs { size: TmpfsSize::Unlimited });

        let eph = PathRule::normalized(
            "/tmp",
            PathMode::Ephemeral,
            PathRuleInput {
                mount_name: Some("tmp".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(eph, PathRule::Ephemeral { name: MountName::parse("tmp").unwrap() });

        let cache = PathRule::normalized(
            "/var/cache/agentwrap/go-build",
            PathMode::Cache,
            PathRuleInput {
                mount_name: Some("go-build".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cache, PathRule::Cache { name: MountName::parse("go-build").unwrap() });

        // Deserializing an invalid MountName over IPC fails closed at the serde boundary.
        assert!(serde_json::from_str::<PathRule>(r#"{"mode":"cache","name":"../escape"}"#).is_err());
        assert!(serde_json::from_str::<PathRule>(r#"{"mode":"cache"}"#).is_err());
        assert!(serde_json::from_str::<PathRule>(r#"{"mode":"write","missing":"reserve"}"#).is_err());

        assert!(PathRule::normalized(":workspace/*.txt", PathMode::Write, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized(
            ":workspace/a",
            PathMode::Write,
            PathRuleInput {
                if_missing: Some(IfMissing::Reserve),
                ..Default::default()
            }
        )
        .is_err());
        assert!(PathRule::normalized(
            ":workspace/a",
            PathMode::Read,
            PathRuleInput {
                if_missing: Some(IfMissing::Skip),
                kind: Some(EntryKind::File),
                ..Default::default()
            }
        )
        .is_err());
        assert!(PathRule::normalized(
            "/opt/tool",
            PathMode::Read,
            PathRuleInput {
                tmpfs_size: Some(TmpfsSize::Unlimited),
                ..Default::default()
            }
        )
        .is_err());
        assert!(PathRule::normalized("/", PathMode::Tmpfs, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized("/tmp", PathMode::Ephemeral, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized(
            "/var/cache/agentwrap/x",
            PathMode::Cache,
            PathRuleInput {
                mount_name: Some("../escape".to_string()),
                ..Default::default()
            }
        )
        .is_err());

        let tun = PathRule::normalized("/dev/net/tun", PathMode::Dev, PathRuleInput::default()).unwrap();
        assert_eq!(tun, PathRule::Dev { missing: WriteMissing::Skip });
        let tun_req = PathRule::normalized(
            "/dev/net/tun",
            PathMode::Dev,
            PathRuleInput {
                if_missing: Some(IfMissing::Error),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(tun_req, PathRule::Dev { missing: WriteMissing::Error });
        assert!(PathRule::normalized("/dev/net/tun", PathMode::Dev, PathRuleInput {
            if_missing: Some(IfMissing::Reserve),
            ..Default::default()
        }).is_err());
        assert!(PathRule::normalized("/dev/net/*", PathMode::Dev, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized("/dev", PathMode::Dev, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized("/dev/shm", PathMode::Dev, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized("/dev/shm/foo", PathMode::Dev, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized("/etc/passwd", PathMode::Dev, PathRuleInput::default()).is_err());
        assert!(PathRule::normalized("~/dev/tun", PathMode::Dev, PathRuleInput::default()).is_err());
        assert!(serde_json::from_str::<PathRule>(r#"{"mode":"dev","missing":"reserve"}"#).is_err());
    }

    #[test]
    fn rejects_reserved_and_broad_host_mounts_while_allowing_submounts_and_ephemeral() {
        // Reserved rootfs/kernel paths rejected for every mode.
        for path in ["/", "/proc", "/sys", "/sys/", "/dev", "/etc", "/home", "/etc/"] {
            assert!(PathRule::normalized(path, PathMode::Read, PathRuleInput::default()).is_err(), "{path} read");
            assert!(PathRule::normalized(path, PathMode::Write, PathRuleInput::default()).is_err(), "{path} write");
            assert!(PathRule::normalized(path, PathMode::Deny, PathRuleInput::default()).is_err(), "{path} deny");
            assert!(PathRule::normalized(path, PathMode::Tmpfs, PathRuleInput::default()).is_err(), "{path} tmpfs");
        }

        // Broad host binds on runtime/temp/shm directories rejected for read/write.
        for path in ["/run", "/run/", "/run/.", "/var/run", "/tmp", "/dev/shm"] {
            assert!(PathRule::normalized(path, PathMode::Read, PathRuleInput::default()).is_err(), "{path} read");
            assert!(PathRule::normalized(path, PathMode::Write, PathRuleInput::default()).is_err(), "{path} write");
            // Synthetic / masked modes remain allowed.
            assert!(PathRule::normalized(path, PathMode::Tmpfs, PathRuleInput::default()).is_ok(), "{path} tmpfs");
            assert!(PathRule::normalized(path, PathMode::Deny, PathRuleInput::default()).is_ok(), "{path} deny");
            assert!(
                PathRule::normalized(
                    path,
                    PathMode::Ephemeral,
                    PathRuleInput {
                        mount_name: Some("test-mount".to_string()),
                        ..Default::default()
                    }
                )
                .is_ok(),
                "{path} ephemeral"
            );
        }

        // Specific sub-mounts remain allowed.
        for sub in [
            "/run/user/1000/wayland-0",
            "/run/docker.sock",
            "/tmp/my-socket",
            "/dev/dri",
            "/etc/fonts",
            "/home/alice/project",
        ] {
            assert!(PathRule::normalized(sub, PathMode::Read, PathRuleInput::default()).is_ok(), "{sub} read");
            assert!(PathRule::normalized(sub, PathMode::Write, PathRuleInput::default()).is_ok(), "{sub} write");
        }
    }
}
