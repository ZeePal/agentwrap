//! Hardware GPU render-node isolation, pure-Rust sysfs discovery, and dual-GPU selection.
//!
//! Security & design contract:
//! - Exposes ONLY DRM render nodes (`/dev/dri/renderD*`), NEVER display/KMS nodes (`/dev/dri/card*`).
//! - Resolves each render node through `/sys/dev/char/<maj>:<min>` and fails closed if any symlink
//!   escapes `/sys/devices/`.
//! - Mounts ONLY each selected GPU's canonical PCI sysfs directory plus the three minimal relative
//!   symlinks (`libdrm` / Mesa / Vulkan lookup paths) inside a synthetic RO-sealed `/sys` tmpfs.
//! - For NVIDIA (`0x10de`) GPUs using the proprietary `nvidia` driver, binds only compute/render
//!   device nodes (`/dev/nvidiactl`, `/dev/nvidia<N>`, `/dev/nvidia-uvm`, `/dev/nvidia-uvm-tools`),
//!   NEVER `/dev/nvidia-modeset`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, Metadata};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fs::MountOp;

pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_VENDOR_AMD: u16 = 0x1002;
pub const PCI_VENDOR_NVIDIA: u16 = 0x10de;

const GPU_ETC_ICD_ENTRIES: &[&str] = &["vulkan", "glvnd", "egl", "drirc", "OpenCL"];
const NVIDIA_COMMON_NODES: &[&str] = &["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools"];

/// Top-level GPU isolation mode (`gpu.mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuMode {
    #[default]
    None,
    Render,
}

impl GpuMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "none" => Ok(Self::None),
            "render" => Ok(Self::Render),
            _ => Err(Error::usage(format!(
                "invalid gpu mode '{raw}' (expected none or render)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Render => "render",
        }
    }
}

/// Known GPU vendor selectors (`intel`, `amd`, `nvidia`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuVendor {
    Intel,
    Amd,
    Nvidia,
}

impl GpuVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intel => "intel",
            Self::Amd => "amd",
            Self::Nvidia => "nvidia",
        }
    }

    pub fn pci_vendor_id(self) -> u16 {
        match self {
            Self::Intel => PCI_VENDOR_INTEL,
            Self::Amd => PCI_VENDOR_AMD,
            Self::Nvidia => PCI_VENDOR_NVIDIA,
        }
    }

    pub fn from_pci_vendor_id(id: u16) -> Option<Self> {
        match id {
            PCI_VENDOR_INTEL => Some(Self::Intel),
            PCI_VENDOR_AMD => Some(Self::Amd),
            PCI_VENDOR_NVIDIA => Some(Self::Nvidia),
            _ => None,
        }
    }
}

/// Validated DRM render node name (`renderD<N>` with `N >= 128`, canonical decimal).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RenderNodeName(String);

impl RenderNodeName {
    pub fn parse(raw: &str) -> Result<Self> {
        let Some(num_str) = raw.strip_prefix("renderD") else {
            return Err(Error::usage(format!(
                "invalid render node name '{raw}' (expected renderD<N>, e.g. renderD128)"
            )));
        };
        let minor: u32 = num_str.parse().map_err(|_| {
            Error::usage(format!(
                "invalid render node name '{raw}' (expected renderD<N> with numeric minor >= 128)"
            ))
        })?;
        if minor < 128 || format!("renderD{minor}") != raw {
            return Err(Error::usage(format!(
                "invalid render node name '{raw}' (expected canonical renderD<N> with N >= 128)"
            )));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn minor(&self) -> u32 {
        self.0
            .strip_prefix("renderD")
            .and_then(|n| n.parse().ok())
            .unwrap_or(128)
    }
}

impl fmt::Display for RenderNodeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<RenderNodeName> for String {
    fn from(value: RenderNodeName) -> Self {
        value.0
    }
}

impl TryFrom<String> for RenderNodeName {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

/// Validated lowercase PCI Bus:Device.Function address (`DDDD:BB:DD.F`, e.g. `0000:00:02.0`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PciBdf(String);

impl PciBdf {
    pub fn parse(raw: &str) -> Result<Self> {
        let bytes = raw.as_bytes();
        let valid = bytes.len() == 12
            && bytes[0..4].iter().all(u8::is_ascii_hexdigit)
            && bytes[4] == b':'
            && bytes[5..7].iter().all(u8::is_ascii_hexdigit)
            && bytes[7] == b':'
            && bytes[8..10].iter().all(u8::is_ascii_hexdigit)
            && bytes[10] == b'.'
            && matches!(bytes[11], b'0'..=b'7');
        if !valid {
            return Err(Error::usage(format!(
                "invalid PCI BDF '{raw}' (expected DDDD:BB:DD.F, e.g. 0000:00:02.0)"
            )));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn bus(&self) -> u8 {
        u8::from_str_radix(&self.0[5..7], 16).unwrap_or(0)
    }

    /// Formats `DRI_PRIME` identifier (`pci-0000_01_00_0`).
    pub fn dri_prime_value(&self) -> String {
        format!("pci-{}", self.0.replace([':', '.'], "_"))
    }
}

impl fmt::Display for PciBdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<PciBdf> for String {
    fn from(value: PciBdf) -> Self {
        value.0
    }
}

impl TryFrom<String> for PciBdf {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

/// Specific GPU target selector shared by `gpu.device` and `gpu.primary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuSelector {
    Integrated,
    Discrete,
    Vendor(GpuVendor),
    RenderNode(RenderNodeName),
    PciBdf(PciBdf),
}

impl GpuSelector {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "integrated" => Ok(Self::Integrated),
            "discrete" => Ok(Self::Discrete),
            "intel" => Ok(Self::Vendor(GpuVendor::Intel)),
            "amd" => Ok(Self::Vendor(GpuVendor::Amd)),
            "nvidia" => Ok(Self::Vendor(GpuVendor::Nvidia)),
            _ if raw.starts_with("renderD") => Ok(Self::RenderNode(RenderNodeName::parse(raw)?)),
            _ if raw.contains(':') => Ok(Self::PciBdf(PciBdf::parse(raw)?)),
            _ => Err(Error::usage(format!(
                "invalid GPU selector '{raw}' (expected integrated, discrete, intel, amd, nvidia, renderD<N>, or PCI BDF like 0000:00:02.0)"
            ))),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Integrated => "integrated",
            Self::Discrete => "discrete",
            Self::Vendor(v) => v.as_str(),
            Self::RenderNode(n) => n.as_str(),
            Self::PciBdf(b) => b.as_str(),
        }
    }
}

impl fmt::Display for GpuSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Selector for `gpu.device` (`all` or a specific [`GpuSelector`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuDeviceSelector {
    #[default]
    All,
    Match(GpuSelector),
}

impl GpuDeviceSelector {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw == "all" {
            return Ok(Self::All);
        }
        GpuSelector::parse(raw).map(Self::Match).map_err(|_| {
            Error::usage(format!(
                "invalid gpu.device '{raw}' (expected all, integrated, discrete, intel, amd, nvidia, renderD<N>, or PCI BDF like 0000:00:02.0)"
            ))
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::All => "all",
            Self::Match(sel) => sel.as_str(),
        }
    }
}

impl fmt::Display for GpuDeviceSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Selector for `gpu.primary` (`auto` or a specific [`GpuSelector`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuPrimarySelector {
    #[default]
    Auto,
    Match(GpuSelector),
}

impl GpuPrimarySelector {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw == "auto" {
            return Ok(Self::Auto);
        }
        GpuSelector::parse(raw).map(Self::Match).map_err(|_| {
            Error::usage(format!(
                "invalid gpu.primary '{raw}' (expected auto, integrated, discrete, intel, amd, nvidia, renderD<N>, or PCI BDF like 0000:00:02.0)"
            ))
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Auto => "auto",
            Self::Match(sel) => sel.as_str(),
        }
    }
}

impl fmt::Display for GpuPrimarySelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Missing-GPU policy (`gpu.if_missing`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuMissing {
    #[default]
    Skip,
    Error,
}

impl GpuMissing {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "skip" => Ok(Self::Skip),
            "error" => Ok(Self::Error),
            _ => Err(Error::usage(format!(
                "invalid gpu.if_missing '{raw}' (expected skip or error)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Error => "error",
        }
    }
}

/// Headless GUI compositor/session wrapper used when `gpu.mode == render`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadlessGui {
    /// Built-in Rust Weston (Wayland + Xwayland) + D-Bus supervisor inside `agentwrap`.
    #[default]
    Builtin,
    /// Disable automatic headless GUI wrapping (run target command directly).
    None,
    /// Custom in-sandbox wrapper argv prefixed before `<COMMAND> [COMMAND_ARGS...]`.
    Command(Vec<String>),
}

impl HeadlessGui {
    /// Parses a scalar `gpu.headless_gui` / `--headless-gui` value (`builtin`, `none`, or `/abs` / `~/` path).
    pub fn parse_scalar(raw: &str) -> Result<Self> {
        match raw {
            "builtin" => Ok(Self::Builtin),
            "none" => Ok(Self::None),
            _ => Self::parse_argv(vec![raw.to_string()]),
        }
    }

    /// Parses a custom wrapper argv list (`argv[0]` must be an absolute or `~/` path).
    pub fn parse_argv(argv: Vec<String>) -> Result<Self> {
        let first = argv.first().ok_or_else(|| {
            Error::usage(
                "gpu.headless_gui argv cannot be empty (expected 'builtin', 'none', or ['/path/to/wrapper', ...])",
            )
        })?;
        if !(first.starts_with('/') || first.starts_with("~/")) || first.len() <= 1 || first == "~/" {
            return Err(Error::usage(format!(
                "invalid gpu.headless_gui '{first}' (expected 'builtin', 'none', or an absolute/'~/' wrapper path)"
            )));
        }
        for tok in &argv {
            if tok.bytes().any(|b| b == 0) {
                return Err(Error::usage("gpu.headless_gui argument contains NUL byte"));
            }
        }
        Ok(Self::Command(argv))
    }

    pub fn describe_cli(&self) -> String {
        match self {
            Self::Builtin => "builtin".to_string(),
            Self::None => "none".to_string(),
            Self::Command(argv) => argv.join(" "),
        }
    }
}

/// Validated GPU isolation configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuConfig {
    pub mode: GpuMode,
    pub device: GpuDeviceSelector,
    pub primary: GpuPrimarySelector,
    pub if_missing: GpuMissing,
    #[serde(default)]
    pub headless_gui: HeadlessGui,
}

/// Classification of a discovered PCI GPU as integrated or discrete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuKind {
    Integrated,
    Discrete,
}

impl GpuKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Integrated => "integrated",
            Self::Discrete => "discrete",
        }
    }
}

/// Metadata for one discovered host PCI DRM render device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredGpu {
    pub render_node: RenderNodeName,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub bdf: PciBdf,
    pub host_pci_dir: PathBuf,
    pub sandbox_pci_dir: PathBuf,
    pub rel_devices_path: PathBuf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub boot_vga: bool,
    pub driver: Option<String>,
    pub kind: GpuKind,
}

impl DiscoveredGpu {
    pub fn matches(&self, selector: &GpuSelector) -> bool {
        match selector {
            GpuSelector::Integrated => self.kind == GpuKind::Integrated,
            GpuSelector::Discrete => self.kind == GpuKind::Discrete,
            GpuSelector::Vendor(v) => self.vendor_id == v.pci_vendor_id(),
            GpuSelector::RenderNode(n) => self.render_node == *n,
            GpuSelector::PciBdf(b) => self.bdf == *b,
        }
    }

    pub fn uses_proprietary_nvidia(&self) -> bool {
        self.vendor_id == PCI_VENDOR_NVIDIA && self.driver.as_deref() != Some("nouveau")
    }

    pub fn summary(&self) -> String {
        let vendor = GpuVendor::from_pci_vendor_id(self.vendor_id)
            .map(|v| v.as_str().to_string())
            .unwrap_or_else(|| format!("0x{:04x}", self.vendor_id));
        let drv = self.driver.as_deref().unwrap_or("unknown");
        format!(
            "{} (bdf={}, vendor={}, id={:04x}:{:04x}, driver={}, kind={})",
            self.render_node,
            self.bdf,
            vendor,
            self.vendor_id,
            self.device_id,
            drv,
            self.kind.as_str()
        )
    }
}

/// Resolved GPU mount operations and primary-GPU environment defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuPlan {
    pub mounts: Vec<MountOp>,
    pub primary_env: BTreeMap<String, String>,
}

/// Injectable filesystem roots for GPU discovery (defaults to host `/dev`, `/sys`, `/etc`, `/proc`).
#[derive(Debug, Clone, Copy)]
pub struct GpuRoots<'a> {
    pub dev_root: &'a Path,
    pub sys_root: &'a Path,
    pub etc_root: &'a Path,
    pub proc_root: &'a Path,
}

impl GpuRoots<'static> {
    pub fn host() -> Self {
        Self {
            dev_root: Path::new("/dev"),
            sys_root: Path::new("/sys"),
            etc_root: Path::new("/etc"),
            proc_root: Path::new("/proc"),
        }
    }
}

/// Resolves GPU mounts and primary-GPU env vars against the host `/dev`, `/sys`, `/etc`, `/proc`.
pub fn resolve_gpu_plan(config: &GpuConfig) -> Result<GpuPlan> {
    resolve_gpu_plan_with_roots(config, &GpuRoots::host(), real_char_device_rdev, is_real_char_dev)
}

fn real_char_device_rdev(path: &Path, meta: &Metadata) -> Result<(u32, u32)> {
    if !meta.file_type().is_char_device() {
        return Err(Error::runtime(format!(
            "refusing non-character-device GPU render node '{}'",
            path.display()
        )));
    }
    let rdev = meta.rdev();
    Ok((libc::major(rdev) as u32, libc::minor(rdev) as u32))
}

fn is_real_char_dev(meta: &Metadata) -> bool {
    meta.file_type().is_char_device()
}

/// Pure-Rust GPU discovery & mount/env planning with injectable roots and device-node probe.
pub fn resolve_gpu_plan_with_roots<F, D>(
    config: &GpuConfig,
    roots: &GpuRoots<'_>,
    mut read_rdev: F,
    mut is_dev_node: D,
) -> Result<GpuPlan>
where
    F: FnMut(&Path, &Metadata) -> Result<(u32, u32)>,
    D: FnMut(&Metadata) -> bool,
{
    if config.mode == GpuMode::None {
        return Ok(GpuPlan::default());
    }

    let discovered = discover_gpus_with_roots(roots, &mut read_rdev)?;
    let selected: Vec<&DiscoveredGpu> = match &config.device {
        GpuDeviceSelector::All => discovered.iter().collect(),
        GpuDeviceSelector::Match(sel) => discovered.iter().filter(|g| g.matches(sel)).collect(),
    };

    if selected.is_empty() {
        return match config.if_missing {
            GpuMissing::Skip => Ok(GpuPlan::default()),
            GpuMissing::Error => {
                let found_desc = if discovered.is_empty() {
                    "none found under /dev/dri/renderD*".to_string()
                } else {
                    discovered
                        .iter()
                        .map(DiscoveredGpu::summary)
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                Err(Error::runtime(format!(
                    "no GPU matched gpu.device='{}' (if_missing: error; discovered: {found_desc})",
                    config.device
                )))
            }
        };
    }

    let mut mounts = Vec::new();
    let mut emitted_dev_dests: BTreeSet<PathBuf> = BTreeSet::new();
    let mut has_nvidia = false;

    for gpu in &selected {
        let render_name = gpu.render_node.as_str();
        let dev_dest = PathBuf::from("/dev/dri").join(render_name);
        if emitted_dev_dests.insert(dev_dest.clone()) {
            mounts.push(MountOp::BindDev {
                source: roots.dev_root.join("dri").join(render_name),
                dest: dev_dest,
            });
        }

        mounts.push(MountOp::BindRo {
            source: gpu.host_pci_dir.clone(),
            dest: gpu.sandbox_pci_dir.clone(),
        });

        let drm_rel = PathBuf::from("../../devices")
            .join(&gpu.rel_devices_path)
            .join("drm")
            .join(render_name);
        mounts.push(MountOp::Symlink {
            target: drm_rel.clone(),
            dest: PathBuf::from("/sys/dev/char")
                .join(format!("{}:{}", gpu.dev_major, gpu.dev_minor)),
        });
        mounts.push(MountOp::Symlink {
            target: PathBuf::from("../../../devices").join(&gpu.rel_devices_path),
            dest: PathBuf::from("/sys/bus/pci/devices").join(gpu.bdf.as_str()),
        });
        mounts.push(MountOp::Symlink {
            target: drm_rel,
            dest: PathBuf::from("/sys/class/drm").join(render_name),
        });

        if gpu.uses_proprietary_nvidia() {
            has_nvidia = true;
            emit_nvidia_gpu_node(roots, gpu, &mut is_dev_node, &mut emitted_dev_dests, &mut mounts)?;
        }
    }

    if has_nvidia {
        for name in NVIDIA_COMMON_NODES {
            maybe_emit_dev_node(
                roots.dev_root.join(name),
                PathBuf::from("/dev").join(name),
                &mut is_dev_node,
                &mut emitted_dev_dests,
                &mut mounts,
            )?;
        }
    }

    // Bind optional RO vendor ICD configs under /etc when present on host.
    for entry in GPU_ETC_ICD_ENTRIES {
        let host_path = roots.etc_root.join(entry);
        let sandbox_dest = PathBuf::from("/etc").join(entry);
        match fs::symlink_metadata(&host_path) {
            Ok(meta) if !meta.file_type().is_symlink() => {
                mounts.push(MountOp::BindRo {
                    source: host_path,
                    dest: sandbox_dest,
                });
            }
            Ok(_) => {
                // Follow symlink only if its canonical target stays inside /etc or /usr (or test etc_root).
                if let Ok(canon) = fs::canonicalize(&host_path) {
                    let allowed_prefix = canon.starts_with("/usr/")
                        || canon.starts_with("/etc/")
                        || fs::canonicalize(roots.etc_root)
                            .map(|r| canon.starts_with(&r))
                            .unwrap_or(false);
                    if allowed_prefix {
                        mounts.push(MountOp::BindRo {
                            source: canon,
                            dest: sandbox_dest,
                        });
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }

    let primary_env = resolve_primary_env(config, &selected)?;
    Ok(GpuPlan {
        mounts,
        primary_env,
    })
}

fn resolve_primary_env(
    config: &GpuConfig,
    selected: &[&DiscoveredGpu],
) -> Result<BTreeMap<String, String>> {
    let GpuPrimarySelector::Match(ref sel) = config.primary else {
        return Ok(BTreeMap::new());
    };

    let Some(primary) = selected.iter().copied().find(|g| g.matches(sel)) else {
        return match config.if_missing {
            GpuMissing::Skip => Ok(BTreeMap::new()),
            GpuMissing::Error => {
                let sel_desc = selected
                    .iter()
                    .map(|g| g.summary())
                    .collect::<Vec<_>>()
                    .join("; ");
                Err(Error::runtime(format!(
                    "no selected GPU matched gpu.primary='{}' (if_missing: error; selected: {sel_desc})",
                    config.primary
                )))
            }
        };
    };

    let mut env = BTreeMap::new();
    env.insert("DRI_PRIME".to_string(), primary.bdf.dri_prime_value());
    env.insert(
        "MESA_VK_DEVICE_SELECT".to_string(),
        format!("{:04x}:{:04x}!", primary.vendor_id, primary.device_id),
    );
    if primary.vendor_id == PCI_VENDOR_NVIDIA {
        env.insert("__NV_PRIME_RENDER_OFFLOAD".to_string(), "1".to_string());
        env.insert(
            "__GLX_VENDOR_LIBRARY_NAME".to_string(),
            "nvidia".to_string(),
        );
    }
    Ok(env)
}

fn emit_nvidia_gpu_node<D>(
    roots: &GpuRoots<'_>,
    gpu: &DiscoveredGpu,
    is_dev_node: &mut D,
    emitted: &mut BTreeSet<PathBuf>,
    mounts: &mut Vec<MountOp>,
) -> Result<()>
where
    D: FnMut(&Metadata) -> bool,
{
    if let Some(minor) = read_nvidia_gpu_minor(roots.proc_root, &gpu.bdf) {
        let name = format!("nvidia{minor}");
        maybe_emit_dev_node(
            roots.dev_root.join(&name),
            PathBuf::from("/dev").join(&name),
            is_dev_node,
            emitted,
            mounts,
        )?;
        return Ok(());
    }

    // Fallback when /proc/driver/nvidia/gpus/<bdf>/information is absent: bind existing /dev/nvidia<N>
    // (strictly numeric suffix, never /dev/nvidia-modeset or /dev/nvidia-caps).
    let Ok(entries) = fs::read_dir(roots.dev_root) else {
        return Ok(());
    };
    let mut numeric_nodes: Vec<(u32, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix("nvidia") {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(idx) = rest.parse::<u32>() {
                    numeric_nodes.push((idx, name_str.to_string()));
                }
            }
        }
    }
    numeric_nodes.sort_by_key(|(idx, _)| *idx);
    for (_, name) in numeric_nodes {
        maybe_emit_dev_node(
            roots.dev_root.join(&name),
            PathBuf::from("/dev").join(&name),
            is_dev_node,
            emitted,
            mounts,
        )?;
    }
    Ok(())
}

fn read_nvidia_gpu_minor(proc_root: &Path, bdf: &PciBdf) -> Option<u32> {
    let info_path = proc_root
        .join("driver/nvidia/gpus")
        .join(bdf.as_str())
        .join("information");
    let content = fs::read_to_string(info_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Device Minor:") {
            if let Ok(minor) = rest.trim().parse::<u32>() {
                return Some(minor);
            }
        }
    }
    None
}

fn maybe_emit_dev_node<D>(
    host_path: PathBuf,
    sandbox_dest: PathBuf,
    is_dev_node: &mut D,
    emitted: &mut BTreeSet<PathBuf>,
    mounts: &mut Vec<MountOp>,
) -> Result<()>
where
    D: FnMut(&Metadata) -> bool,
{
    if emitted.contains(&sandbox_dest) {
        return Ok(());
    }
    match fs::symlink_metadata(&host_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Error::runtime(format!(
                    "refusing symlink GPU device node '{}'",
                    host_path.display()
                )));
            }
            if !is_dev_node(&meta) {
                return Ok(());
            }
            emitted.insert(sandbox_dest.clone());
            mounts.push(MountOp::BindDev {
                source: host_path,
                dest: sandbox_dest,
            });
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::runtime(format!(
            "cannot stat GPU device node '{}': {e}",
            host_path.display()
        ))),
    }
}

/// Discovers PCI DRM render GPUs under `roots.dev_root/dri/renderD*` and `roots.sys_root`.
pub fn discover_gpus_with_roots<F>(
    roots: &GpuRoots<'_>,
    read_rdev: &mut F,
) -> Result<Vec<DiscoveredGpu>>
where
    F: FnMut(&Path, &Metadata) -> Result<(u32, u32)>,
{
    let dri_dir = roots.dev_root.join("dri");
    let dri_meta = match fs::symlink_metadata(&dri_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::runtime(format!(
                "cannot stat '{}': {e}",
                dri_dir.display()
            )));
        }
    };
    if dri_meta.file_type().is_symlink() || !dri_meta.file_type().is_dir() {
        return Err(Error::runtime(format!(
            "refusing non-directory or symlink '{}'",
            dri_dir.display()
        )));
    }

    let sys_devices = roots.sys_root.join("devices");
    let canon_sys_devices = match fs::canonicalize(&sys_devices) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(Error::runtime(format!(
                "cannot canonicalize '{}': {e}",
                sys_devices.display()
            )));
        }
    };

    let entries = fs::read_dir(&dri_dir)
        .map_err(|e| Error::runtime(format!("cannot read '{}': {e}", dri_dir.display())))?;
    let mut candidates: Vec<(u32, RenderNodeName, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Error::runtime(format!("dri dir entry error: {e}")))?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str.starts_with("renderD") {
            continue;
        }
        let Ok(render_node) = RenderNodeName::parse(name_str) else {
            continue;
        };
        candidates.push((render_node.minor(), render_node, entry.path()));
    }
    candidates.sort_by_key(|(minor, _, _)| *minor);

    let mut gpus = Vec::new();
    for (_, render_node, node_path) in candidates {
        let meta = fs::symlink_metadata(&node_path).map_err(|e| {
            Error::runtime(format!("cannot stat '{}': {e}", node_path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(Error::runtime(format!(
                "refusing symlink render node '{}'",
                node_path.display()
            )));
        }
        let (dev_major, dev_minor) = read_rdev(&node_path, &meta)?;

        let char_link = roots
            .sys_root
            .join("dev/char")
            .join(format!("{dev_major}:{dev_minor}"));
        match fs::symlink_metadata(&char_link) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(Error::runtime(format!(
                    "cannot stat '{}': {e}",
                    char_link.display()
                )));
            }
        }

        let canon_drm_node = fs::canonicalize(&char_link).map_err(|e| {
            Error::runtime(format!(
                "cannot resolve GPU sysfs symlink '{}': {e}",
                char_link.display()
            ))
        })?;
        if !canon_drm_node.starts_with(&canon_sys_devices) {
            return Err(Error::runtime(format!(
                "refusing GPU sysfs symlink '{}' escaping '{}' (resolved to '{}')",
                char_link.display(),
                canon_sys_devices.display(),
                canon_drm_node.display()
            )));
        }

        let Some(drm_dir) = canon_drm_node.parent() else {
            continue;
        };
        if drm_dir.file_name().and_then(|s| s.to_str()) != Some("drm") {
            continue;
        }
        let Some(pci_dir) = drm_dir.parent() else {
            continue;
        };
        if !pci_dir.starts_with(&canon_sys_devices) || pci_dir == canon_sys_devices {
            continue;
        }
        let Some(bdf_str) = pci_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        // Skip non-PCI software DRM nodes (e.g. vgem under /sys/devices/platform/vgem).
        let Ok(bdf) = PciBdf::parse(bdf_str) else {
            continue;
        };

        let Some(vendor_id) = read_pci_hex_u16(&pci_dir.join("vendor")) else {
            continue;
        };
        let Some(device_id) = read_pci_hex_u16(&pci_dir.join("device")) else {
            continue;
        };
        let boot_vga = fs::read_to_string(pci_dir.join("boot_vga"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let driver = read_uevent_driver(&pci_dir.join("uevent"));

        let rel_devices_path = pci_dir
            .strip_prefix(&canon_sys_devices)
            .map_err(|_| Error::runtime("failed computing relative sysfs PCI path"))?
            .to_path_buf();
        let sandbox_pci_dir = PathBuf::from("/sys/devices").join(&rel_devices_path);

        let initial_kind = if vendor_id == PCI_VENDOR_NVIDIA {
            GpuKind::Discrete
        } else if bdf.bus() == 0 {
            GpuKind::Integrated
        } else {
            GpuKind::Discrete
        };

        gpus.push(DiscoveredGpu {
            render_node,
            dev_major,
            dev_minor,
            bdf,
            host_pci_dir: pci_dir.to_path_buf(),
            sandbox_pci_dir,
            rel_devices_path,
            vendor_id,
            device_id,
            boot_vga,
            driver,
            kind: initial_kind,
        });
    }

    // Refine integrated/discrete classification on multi-GPU platforms where an APU iGPU
    // sits behind an internal PCIe bridge (bus != 00) and carries boot_vga == 1 alongside a dGPU.
    if gpus.len() >= 2 && gpus.iter().all(|g| g.bdf.bus() != 0) {
        let boot_non_nv: Vec<usize> = gpus
            .iter()
            .enumerate()
            .filter(|(_, g)| g.boot_vga && g.vendor_id != PCI_VENDOR_NVIDIA)
            .map(|(idx, _)| idx)
            .collect();
        if boot_non_nv.len() == 1 {
            gpus[boot_non_nv[0]].kind = GpuKind::Integrated;
        }
    }

    Ok(gpus)
}

fn read_pci_hex_u16(path: &Path) -> Option<u16> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u16::from_str_radix(hex, 16).ok()
}

fn read_uevent_driver(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        if let Some(drv) = line.strip_prefix("DRIVER=") {
            let trimmed = drv.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct MockGpuFixture {
        _tmp: tempfile::TempDir,
        dev_root: PathBuf,
        sys_root: PathBuf,
        etc_root: PathBuf,
        proc_root: PathBuf,
        rdevs: BTreeMap<String, (u32, u32)>,
    }

    impl MockGpuFixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let dev_root = tmp.path().join("dev");
            let sys_root = tmp.path().join("sys");
            let etc_root = tmp.path().join("etc");
            let proc_root = tmp.path().join("proc");
            fs::create_dir_all(dev_root.join("dri")).unwrap();
            fs::create_dir_all(sys_root.join("devices")).unwrap();
            fs::create_dir_all(sys_root.join("dev/char")).unwrap();
            fs::create_dir_all(&etc_root).unwrap();
            fs::create_dir_all(&proc_root).unwrap();
            Self {
                _tmp: tmp,
                dev_root,
                sys_root,
                etc_root,
                proc_root,
                rdevs: BTreeMap::new(),
            }
        }

        fn roots(&self) -> GpuRoots<'_> {
            GpuRoots {
                dev_root: &self.dev_root,
                sys_root: &self.sys_root,
                etc_root: &self.etc_root,
                proc_root: &self.proc_root,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn add_pci_gpu(
            &mut self,
            render_name: &str,
            minor: u32,
            rel_pci_path: &str,
            vendor: &str,
            device: &str,
            boot_vga: bool,
            driver: &str,
        ) {
            let node = self.dev_root.join("dri").join(render_name);
            fs::write(&node, "").unwrap();
            self.rdevs.insert(render_name.to_string(), (226, minor));

            let pci_dir = self.sys_root.join("devices").join(rel_pci_path);
            let drm_node = pci_dir.join("drm").join(render_name);
            fs::create_dir_all(&drm_node).unwrap();
            fs::write(pci_dir.join("vendor"), format!("{vendor}\n")).unwrap();
            fs::write(pci_dir.join("device"), format!("{device}\n")).unwrap();
            fs::write(pci_dir.join("boot_vga"), if boot_vga { "1\n" } else { "0\n" }).unwrap();
            fs::write(pci_dir.join("uevent"), format!("DRIVER={driver}\nPCI_ID=0:0\n")).unwrap();

            let char_link = self.sys_root.join("dev/char").join(format!("226:{minor}"));
            let rel_target = PathBuf::from("../../devices")
                .join(rel_pci_path)
                .join("drm")
                .join(render_name);
            symlink(rel_target, char_link).unwrap();
        }

        fn resolve(&self, cfg: &GpuConfig) -> Result<GpuPlan> {
            let rdevs = &self.rdevs;
            resolve_gpu_plan_with_roots(
                cfg,
                &self.roots(),
                |path, _| {
                    let name = path.file_name().unwrap().to_str().unwrap();
                    rdevs
                        .get(name)
                        .copied()
                        .ok_or_else(|| Error::runtime("missing mock rdev"))
                },
                |_| true,
            )
        }
    }

    #[test]
    fn validates_selectors_render_nodes_and_pci_bdfs() {
        assert_eq!(GpuMode::parse("none").unwrap(), GpuMode::None);
        assert_eq!(GpuMode::parse("render").unwrap(), GpuMode::Render);
        assert!(GpuMode::parse("full").is_err());

        assert_eq!(
            RenderNodeName::parse("renderD128").unwrap().as_str(),
            "renderD128"
        );
        assert_eq!(RenderNodeName::parse("renderD129").unwrap().minor(), 129);
        assert!(RenderNodeName::parse("card0").is_err());
        assert!(RenderNodeName::parse("renderD0").is_err());
        assert!(RenderNodeName::parse("renderD127").is_err());
        assert!(RenderNodeName::parse("renderD0128").is_err());
        assert!(RenderNodeName::parse("renderD../128").is_err());

        assert_eq!(
            PciBdf::parse("0000:01:00.0").unwrap().dri_prime_value(),
            "pci-0000_01_00_0"
        );
        assert_eq!(PciBdf::parse("0000:0A:02.7").unwrap().as_str(), "0000:0a:02.7");
        assert!(PciBdf::parse("0000:00:02.8").is_err());
        assert!(PciBdf::parse("00:02.0").is_err());
        assert!(PciBdf::parse("0000:00:02.0/../foo").is_err());

        assert_eq!(GpuDeviceSelector::parse("all").unwrap(), GpuDeviceSelector::All);
        assert_eq!(
            GpuDeviceSelector::parse("discrete").unwrap(),
            GpuDeviceSelector::Match(GpuSelector::Discrete)
        );
        assert_eq!(
            GpuDeviceSelector::parse("intel").unwrap(),
            GpuDeviceSelector::Match(GpuSelector::Vendor(GpuVendor::Intel))
        );
        assert_eq!(
            GpuDeviceSelector::parse("renderD128").unwrap(),
            GpuDeviceSelector::Match(GpuSelector::RenderNode(
                RenderNodeName::parse("renderD128").unwrap()
            ))
        );
        assert_eq!(
            GpuDeviceSelector::parse("0000:00:02.0").unwrap(),
            GpuDeviceSelector::Match(GpuSelector::PciBdf(
                PciBdf::parse("0000:00:02.0").unwrap()
            ))
        );
        assert!(GpuDeviceSelector::parse("auto").is_err());
        assert!(GpuPrimarySelector::parse("all").is_err());
        assert_eq!(GpuPrimarySelector::parse("auto").unwrap(), GpuPrimarySelector::Auto);
    }

    #[test]
    fn single_intel_and_vmwgfx_emit_only_render_node_and_minimal_sysfs() {
        let mut fx = MockGpuFixture::new();
        // Also place /dev/dri/card0 to prove card* is NEVER bound.
        fs::write(fx.dev_root.join("dri/card0"), "").unwrap();
        fs::create_dir_all(fx.etc_root.join("vulkan")).unwrap();
        fs::write(fx.etc_root.join("drirc"), "<driconf/>").unwrap();
        fx.add_pci_gpu(
            "renderD128",
            128,
            "pci0000:00/0000:00:02.0",
            "0x8086",
            "0x9a49",
            true,
            "i915",
        );

        let cfg = GpuConfig {
            mode: GpuMode::Render,
            device: GpuDeviceSelector::All,
            primary: GpuPrimarySelector::Auto,
            if_missing: GpuMissing::Error,
            headless_gui: HeadlessGui::Builtin,
        };
        let plan = fx.resolve(&cfg).unwrap();
        assert!(plan.primary_env.is_empty());
        assert!(!plan.mounts.iter().any(|m| m.dest().ends_with("card0")));
        assert!(plan.mounts.contains(&MountOp::BindDev {
            source: fx.dev_root.join("dri/renderD128"),
            dest: PathBuf::from("/dev/dri/renderD128"),
        }));
        assert!(plan.mounts.contains(&MountOp::Symlink {
            target: PathBuf::from("../../devices/pci0000:00/0000:00:02.0/drm/renderD128"),
            dest: PathBuf::from("/sys/dev/char/226:128"),
        }));
        assert!(plan.mounts.contains(&MountOp::Symlink {
            target: PathBuf::from("../../../devices/pci0000:00/0000:00:02.0"),
            dest: PathBuf::from("/sys/bus/pci/devices/0000:00:02.0"),
        }));
        assert!(plan.mounts.contains(&MountOp::Symlink {
            target: PathBuf::from("../../devices/pci0000:00/0000:00:02.0/drm/renderD128"),
            dest: PathBuf::from("/sys/class/drm/renderD128"),
        }));
        assert!(plan.mounts.contains(&MountOp::BindRo {
            source: fx.etc_root.join("vulkan"),
            dest: PathBuf::from("/etc/vulkan"),
        }));
        assert!(plan.mounts.contains(&MountOp::BindRo {
            source: fx.etc_root.join("drirc"),
            dest: PathBuf::from("/etc/drirc"),
        }));

        // VMware SVGA3D VM GPU (0x15ad) on root bus 00:0f.0 works cleanly.
        let mut vm_fx = MockGpuFixture::new();
        vm_fx.add_pci_gpu(
            "renderD128",
            128,
            "pci0000:00/0000:00:0f.0",
            "0x15ad",
            "0x0405",
            true,
            "vmwgfx",
        );
        let vm_plan = vm_fx.resolve(&cfg).unwrap();
        assert!(vm_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD128")));
        assert!(vm_plan
            .mounts
            .iter()
            .any(|m| m.dest() == Path::new("/sys/devices/pci0000:00/0000:00:0f.0")));
    }

    #[test]
    fn dual_intel_and_nvidia_selects_device_primary_and_excludes_modeset() {
        let mut fx = MockGpuFixture::new();
        fx.add_pci_gpu(
            "renderD128",
            128,
            "pci0000:00/0000:00:02.0",
            "0x8086",
            "0xa7a0",
            true,
            "i915",
        );
        fx.add_pci_gpu(
            "renderD129",
            129,
            "pci0000:00/0000:00:01.0/0000:01:00.0",
            "0x10de",
            "0x2684",
            false,
            "nvidia",
        );
        for dev in [
            "nvidiactl",
            "nvidia0",
            "nvidia1",
            "nvidia-uvm",
            "nvidia-uvm-tools",
            "nvidia-modeset",
        ] {
            fs::write(fx.dev_root.join(dev), "").unwrap();
        }
        let proc_info = fx.proc_root.join("driver/nvidia/gpus/0000:01:00.0");
        fs::create_dir_all(&proc_info).unwrap();
        fs::write(proc_info.join("information"), "Model: RTX\nDevice Minor: \t 0\n").unwrap();

        // 1. device: discrete exposes ONLY NVIDIA renderD129 + nvidia0/ctl/uvm, NEVER modeset or Intel.
        let discrete_plan = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::Match(GpuSelector::Discrete),
                primary: GpuPrimarySelector::Auto,
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap();
        assert!(!discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD128")));
        assert!(discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD129")));
        assert!(discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/nvidiactl")));
        assert!(discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/nvidia0")));
        assert!(!discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/nvidia1")));
        assert!(discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/nvidia-uvm")));
        assert!(discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/nvidia-uvm-tools")));
        assert!(!discrete_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/nvidia-modeset")));

        // 2. device: integrated exposes ONLY Intel renderD128 and zero /dev/nvidia* nodes.
        let igpu_plan = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::Match(GpuSelector::Integrated),
                primary: GpuPrimarySelector::Auto,
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap();
        assert!(igpu_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD128")));
        assert!(!igpu_plan.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD129")));
        assert!(!igpu_plan.mounts.iter().any(|m| m.dest().starts_with("/dev/nvidia")));

        // 3. device: all + primary: nvidia exposes both and sets NVIDIA offload + Mesa/Vulkan env vars.
        let dual_plan = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::All,
                primary: GpuPrimarySelector::Match(GpuSelector::Vendor(GpuVendor::Nvidia)),
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap();
        assert_eq!(
            dual_plan.primary_env.get("DRI_PRIME").map(String::as_str),
            Some("pci-0000_01_00_0")
        );
        assert_eq!(
            dual_plan
                .primary_env
                .get("MESA_VK_DEVICE_SELECT")
                .map(String::as_str),
            Some("10de:2684!")
        );
        assert_eq!(
            dual_plan
                .primary_env
                .get("__NV_PRIME_RENDER_OFFLOAD")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            dual_plan
                .primary_env
                .get("__GLX_VENDOR_LIBRARY_NAME")
                .map(String::as_str),
            Some("nvidia")
        );
    }

    #[test]
    fn dual_intel_and_amd_sets_mesa_and_vk_primary_without_nvidia_vars() {
        let mut fx = MockGpuFixture::new();
        fx.add_pci_gpu(
            "renderD128",
            128,
            "pci0000:00/0000:00:02.0",
            "0x8086",
            "0x46a6",
            true,
            "i915",
        );
        fx.add_pci_gpu(
            "renderD129",
            129,
            "pci0000:00/0000:00:01.0/0000:03:00.0",
            "0x1002",
            "0x73df",
            false,
            "amdgpu",
        );

        let plan = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::All,
                primary: GpuPrimarySelector::Match(GpuSelector::Vendor(GpuVendor::Amd)),
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap();
        assert_eq!(
            plan.primary_env.get("DRI_PRIME").map(String::as_str),
            Some("pci-0000_03_00_0")
        );
        assert_eq!(
            plan.primary_env
                .get("MESA_VK_DEVICE_SELECT")
                .map(String::as_str),
            Some("1002:73df!")
        );
        assert!(!plan.primary_env.contains_key("__NV_PRIME_RENDER_OFFLOAD"));
        assert!(!plan.primary_env.contains_key("__GLX_VENDOR_LIBRARY_NAME"));

        // BDF and renderD selectors work directly too.
        let by_bdf = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::Match(GpuSelector::PciBdf(
                    PciBdf::parse("0000:03:00.0").unwrap(),
                )),
                primary: GpuPrimarySelector::Auto,
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap();
        assert!(by_bdf.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD129")));
        assert!(!by_bdf.mounts.iter().any(|m| m.dest() == Path::new("/dev/dri/renderD128")));
    }

    #[test]
    fn missing_gpu_respects_if_missing_skip_and_error() {
        let fx = MockGpuFixture::new();
        let skip_plan = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::All,
                primary: GpuPrimarySelector::Auto,
                if_missing: GpuMissing::Skip,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap();
        assert!(skip_plan.mounts.is_empty());
        assert!(skip_plan.primary_env.is_empty());

        let err = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                device: GpuDeviceSelector::Match(GpuSelector::Vendor(GpuVendor::Nvidia)),
                primary: GpuPrimarySelector::Auto,
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Builtin,
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("no GPU matched"));
    }

    #[test]
    fn rejects_sysfs_symlink_escape_and_symlink_render_node() {
        let mut fx = MockGpuFixture::new();
        // Create an outside target dir and point /sys/dev/char/226:128 outside /sys/devices/.
        let outside = fx._tmp.path().join("outside/0000:00:02.0/drm/renderD128");
        fs::create_dir_all(&outside).unwrap();
        fs::write(fx.dev_root.join("dri/renderD128"), "").unwrap();
        fx.rdevs.insert("renderD128".to_string(), (226, 128));
        symlink(&outside, fx.sys_root.join("dev/char/226:128")).unwrap();

        let err = fx
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                ..Default::default()
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("escaping"), "unexpected err: {err}");

        // Symlinked /dev/dri/renderD128 fails closed.
        let fx2 = MockGpuFixture::new();
        let real = fx2._tmp.path().join("fake_dev");
        fs::write(&real, "").unwrap();
        symlink(&real, fx2.dev_root.join("dri/renderD128")).unwrap();
        let err2 = fx2
            .resolve(&GpuConfig {
                mode: GpuMode::Render,
                ..Default::default()
            })
            .unwrap_err()
            .to_string();
        assert!(err2.contains("symlink render node"), "unexpected err: {err2}");
    }
}
