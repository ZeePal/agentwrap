//! Bubblewrap (`bwrap`) mount-plan realization, FD hygiene, and sandbox launch.
//!
//! Security & layout contract:
//! - Mount sequence: (1) static root-owned `rootfs` (or `rootfs-usrmerge` on usrmerge hosts) at `/`,
//!   (2) RO system dirs (`/usr`, etc.), (3) `/proc`, `/dev`, and fallback `/dev/shm` + `/run`,
//!   (4) synthetic `16 MiB` `--tmpfs` buckets (`/home`, `/etc`, and any targeted FHS bucket),
//!   (5) minimal `/etc` binds + synthesized `/etc/{passwd,group}` + netns/empty `/etc/resolv.conf`,
//!   (6) depth-sorted profile mounts (`--bind-fd`/`--ro-bind-fd` via `openat2` where pinned),
//!   (7) non-recursive `--remount-ro` sealing on deferred `traverse_only` dirs and synthetic buckets.
//! - Secret split: mount/namespace flags pass via `bwrap --args <memfd>`; sandbox variables pass
//!   exclusively via kernel `envp` (`Command::env_clear().envs(...)`, never `--setenv`).
//! - `pre_exec` closes/marks `FD_CLOEXEC` on all inherited FDs >= 3 except intentional `bwrap` FDs
//!   and restores the caller's soft `RLIMIT_CORE` for sandboxed processes.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nix::unistd::{Gid, Group, Uid, User};

use crate::audio::synthesize_asound_conf;
use crate::env::DryRunEnvPlan;
use crate::error::{Error, Result};
use crate::fs::symlink::pin_path_openat2;
use crate::fs::{MountOp, MountPlan, MAX_PINNED_FDS};
use crate::paths::{
    compiled_netns_resolv_conf_path, current_ids, expand_tilde, verify_root_entry,
    COMPILED_BIN_PATH, COMPILED_BWRAP_PATH, COMPILED_DENY_FILE, COMPILED_EMPTY_FILE,
    COMPILED_NETNS_PATH, COMPILED_ROOTFS_DIR, COMPILED_ROOTFS_USRMERGE_DIR,
};
use crate::policy::{
    AudioMode, EntryKind, GpuMode, HeadlessGui, NetworkMode, Policy, TmpfsSize, WorkspacePrimary,
};
use crate::process::{
    reset_sigchld_default, restore_core_dump_soft_limit, wait_child_with_liveness,
};
use crate::seccomp::{build_seccomp_fd, create_memfd_with_bytes};

/// Size caps for virtual / synthetic tmpfs mounts inside the sandbox.
const FALLBACK_SHM_SIZE: &str = "536870912"; // 512 MiB fallback if /dev/shm omitted from defaults.yaml
const FALLBACK_RUN_SIZE: &str = "67108864"; // 64 MiB fallback if /run omitted from defaults.yaml
const TMPFS_BUCKET_SIZE: &str = "16777216"; // 16 MiB (sealed RO immediately)

const ESSENTIAL_ETC_PATHS: &[&str] = &[
    "/etc/hosts",
    "/etc/localtime",
    "/etc/alternatives",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/ca-certificates.conf",
];

const SYSTEM_RO_BINDS: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin"];

/// Logical token inside `bwrap --args <fd>`, shared by live launch and `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BwrapArg {
    Literal(OsString),
    Memfd { label: &'static str, contents: Vec<u8> },
    OpenAt2 { source: PathBuf, dest: PathBuf },
    SeccompBpf,
}

/// Logical `bwrap` execution plan built identically for live launch and `--dry-run`.
#[derive(Debug, Clone)]
pub struct BwrapPlan {
    pub args: Vec<BwrapArg>,
    pub chdir_target: PathBuf,
}

/// Inputs for formatting `--dry-run` `bwrap` instructions.
pub struct DryRunFormatRequest<'a> {
    pub policy: &'a Policy,
    pub bwrap_plan: &'a BwrapPlan,
    pub env_plan: &'a DryRunEnvPlan,
    pub host_home: &'a Path,
    pub command: Option<&'a str>,
    pub command_args: &'a [String],
    pub already_in_netns: bool,
    pub canon_cwd: &'a Path,
    pub primary_workspace_omitted: bool,
}

/// Inputs for launching `bwrap`.
pub struct BwrapLaunchRequest<'a> {
    pub policy: &'a Policy,
    pub plan: &'a mut MountPlan,
    pub host_home: &'a Path,
    pub cwd: &'a Path,
    pub final_sandbox_env: &'a BTreeMap<String, String>,
    pub command: &'a str,
    pub command_args: &'a [String],
    pub parent_liveness: Option<UnixStream>,
    pub orig_core_rlim_cur: u64,
}

/// Launches `bwrap` using the planned mounts, compiled seccomp BPF, FD-backed `--args`,
/// and cleared `envp` (`Command::env_clear().envs(...)`, zero `--setenv` flags).
pub fn launch_bwrap(req: BwrapLaunchRequest<'_>) -> Result<i32> {
    reset_sigchld_default()?;
    let (rootfs_dir, _) = select_rootfs();
    verify_root_entry(Path::new(COMPILED_BWRAP_PATH), EntryKind::File)?;
    verify_root_entry(Path::new(rootfs_dir), EntryKind::Dir)?;
    verify_root_entry(Path::new(COMPILED_DENY_FILE), EntryKind::File)?;
    verify_root_entry(Path::new(COMPILED_EMPTY_FILE), EntryKind::File)?;
    if req.policy.network.mode == NetworkMode::Isolated {
        verify_root_entry(&compiled_netns_resolv_conf_path(), EntryKind::File)?;
    }
    if needs_internal_session(req.policy) {
        verify_root_entry(Path::new(COMPILED_BIN_PATH), EntryKind::File)?;
    }

    let (exec_program, exec_args) =
        resolve_bwrap_command(req.policy, req.host_home, req.command, req.command_args)?;

    let seccomp_fd = build_seccomp_fd()?;
    let bwrap_plan = build_bwrap_plan(req.policy, req.plan, req.host_home, req.cwd);
    let (args_bytes, pinned_fds) = realize_bwrap_plan(
        &bwrap_plan,
        &mut req.plan.pinned_fds,
        seccomp_fd.as_raw_fd(),
    )?;
    let args_fd = create_memfd_with_bytes("agentwrap-bwrap-args", &args_bytes)?;

    let mut keep_fds = Vec::with_capacity(2 + pinned_fds.len());
    keep_fds.push(args_fd.as_raw_fd());
    keep_fds.push(seccomp_fd.as_raw_fd());
    for fd in &pinned_fds {
        keep_fds.push(fd.as_raw_fd());
    }

    let mut cmd = Command::new(COMPILED_BWRAP_PATH);
    cmd.arg("--args")
        .arg(args_fd.as_raw_fd().to_string())
        .arg("--")
        .arg(&exec_program)
        .args(&exec_args);
    // Pass secrets strictly via kernel envp, never via bwrap --setenv or --args.
    // Always keep PWD synchronized with the actual --chdir mountpoint.
    cmd.env_clear();
    cmd.envs(req.final_sandbox_env);
    cmd.env("PWD", &bwrap_plan.chdir_target);

    // Close/mark FD_CLOEXEC on all inherited FDs >= 3, clear FD_CLOEXEC only on intentional bwrap FDs,
    // and restore caller's soft RLIMIT_CORE so inner sandbox processes can still produce core dumps.
    let keep_clone = keep_fds.clone();
    let orig_core = req.orig_core_rlim_cur;
    unsafe {
        cmd.pre_exec(move || {
            apply_fd_hygiene(&keep_clone)?;
            restore_core_dump_soft_limit(orig_core)
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::runtime(format!("failed to spawn bwrap: {e}")))?;

    // Close our parent copies of FDs once bwrap has inherited them.
    drop(args_fd);
    drop(seccomp_fd);
    drop(pinned_fds);

    // Forward SIGTERM and monitor optional Phase 1 liveness via single-thread pidfd+poll
    // so StubGuard and EphemeralGuard clean up cleanly before exit.
    wait_child_with_liveness(&mut child, req.parent_liveness, "bwrap")
}

/// Builds the logical `bwrap --args` token stream without opening FDs or creating memfds.
pub fn build_bwrap_plan(
    policy: &Policy,
    plan: &MountPlan,
    host_home: &Path,
    cwd: &Path,
) -> BwrapPlan {
    let mut args = Vec::new();
    let mut pinned_count = 0usize;

    // 1. Static root-owned synthetic rootfs skeleton (usrmerge skeleton skips 4 redundant RO binds).
    let (rootfs_dir, is_usrmerge) = select_rootfs();
    push_lit(&mut args, "--ro-bind");
    push_lit(&mut args, rootfs_dir);
    push_lit(&mut args, "/");

    // 2. Read-only system binds.
    let sys_dirs: &[&str] = if is_usrmerge { &["/usr"] } else { SYSTEM_RO_BINDS };
    for sys_dir in sys_dirs {
        if Path::new(sys_dir).exists() {
            push_lit(&mut args, "--ro-bind");
            push_lit(&mut args, sys_dir);
            push_lit(&mut args, sys_dir);
        }
    }

    // 3. Kernel & base virtual mounts (/tmp is ephemeral and /run is tmpfs in defaults.yaml).
    push_lit(&mut args, "--proc");
    push_lit(&mut args, "/proc");
    push_lit(&mut args, "--dev");
    push_lit(&mut args, "/dev");

    let has_explicit_shm = plan.mounts.iter().any(|op| op.dest() == Path::new("/dev/shm"));
    if !has_explicit_shm {
        push_tmpfs(&mut args, "/dev/shm", FALLBACK_SHM_SIZE);
    }

    let (uid, _) = current_ids();
    let has_explicit_run = plan.mounts.iter().any(|op| op.dest() == Path::new("/run"));
    if !has_explicit_run {
        push_tmpfs(&mut args, "/run", FALLBACK_RUN_SIZE);
        push_sandbox_runtime_dir(&mut args, uid);
    }

    // 4. Synthetic top-level FHS buckets (sealed with --remount-ro in step 7).
    for bucket in &plan.synthetic_buckets {
        push_tmpfs(&mut args, bucket, TMPFS_BUCKET_SIZE);
    }
    // Always ensure $HOME directory exists inside synthetic /home (becomes RO when /home is sealed).
    push_lit(&mut args, "--dir");
    push_lit(&mut args, host_home);

    // 5. Minimal essential /etc binds + synthetic passwd/group + mode-appropriate /etc/resolv.conf.
    for etc_path in ESSENTIAL_ETC_PATHS {
        if Path::new(etc_path).exists() {
            push_lit(&mut args, "--ro-bind");
            push_lit(&mut args, etc_path);
            push_lit(&mut args, etc_path);
        }
    }
    let (passwd_content, group_content) = synthesize_passwd_and_group(host_home);
    push_lit(&mut args, "--perms");
    push_lit(&mut args, "0644");
    push_lit(&mut args, "--ro-bind-data");
    args.push(BwrapArg::Memfd {
        label: "agentwrap-passwd",
        contents: passwd_content.into_bytes(),
    });
    push_lit(&mut args, "/etc/passwd");

    push_lit(&mut args, "--perms");
    push_lit(&mut args, "0644");
    push_lit(&mut args, "--ro-bind-data");
    args.push(BwrapArg::Memfd {
        label: "agentwrap-group",
        contents: group_content.into_bytes(),
    });
    push_lit(&mut args, "/etc/group");

    if policy.audio.mode == AudioMode::Virtual {
        push_lit(&mut args, "--perms");
        push_lit(&mut args, "0644");
        push_lit(&mut args, "--ro-bind-data");
        args.push(BwrapArg::Memfd {
            label: "agentwrap-asound-conf",
            contents: synthesize_asound_conf().into_bytes(),
        });
        push_lit(&mut args, "/etc/asound.conf");
    }

    match policy.network.mode {
        NetworkMode::None => {
            push_lit(&mut args, "--ro-bind");
            push_lit(&mut args, COMPILED_EMPTY_FILE);
            push_lit(&mut args, "/etc/resolv.conf");
        }
        NetworkMode::Isolated => {
            let netns_resolv = compiled_netns_resolv_conf_path();
            push_lit(&mut args, "--ro-bind");
            push_lit(&mut args, &netns_resolv);
            push_lit(&mut args, "/etc/resolv.conf");
        }
        NetworkMode::Host => {
            if Path::new("/etc/resolv.conf").exists() {
                push_lit(&mut args, "--ro-bind");
                push_lit(&mut args, "/etc/resolv.conf");
                push_lit(&mut args, "/etc/resolv.conf");
            }
        }
    }

    // 6. Depth-sorted profile/CLI mounts (deferring --remount-ro on traverse_only denied dirs
    //    so bwrap can create mountpoints for reopened children beneath them first).
    let mut deferred_ro_remounts = Vec::new();
    let has_pre_pinned = !plan.pinned_fds.is_empty();
    for op in &plan.mounts {
        append_mount_op(
            &mut args,
            &mut pinned_count,
            &mut deferred_ro_remounts,
            has_pre_pinned,
            &plan.pinned_fds,
            op,
        );
        if op.dest() == Path::new("/run")
            && matches!(op, MountOp::Tmpfs { .. } | MountOp::BindRw { .. })
        {
            push_sandbox_runtime_dir(&mut args, uid);
        }
    }

    // 7. Seal every deferred traverse_only denied dir (deepest-first) and synthetic top-level
    //    bucket non-recursively so $HOME, /etc, /opt, and denied dirs are RO while explicitly
    //    mounted writable children remain writable.
    for dir in deferred_ro_remounts.into_iter().rev() {
        push_lit(&mut args, "--remount-ro");
        push_lit(&mut args, dir);
    }
    for bucket in &plan.synthetic_buckets {
        push_lit(&mut args, "--remount-ro");
        push_lit(&mut args, bucket);
    }

    // 8. Namespace, privilege, session, and seccomp hardening.
    // Keep --unshare-uts without overriding hostname so the sandbox preserves the host hostname
    // (avoiding /etc/hosts self-resolution failures) while blocking hostname mutation.
    push_lit(&mut args, "--unshare-user");
    push_lit(&mut args, "--unshare-pid");
    push_lit(&mut args, "--unshare-ipc");
    push_lit(&mut args, "--unshare-uts");
    push_lit(&mut args, "--unshare-cgroup-try");
    if policy.network.mode == NetworkMode::None {
        push_lit(&mut args, "--unshare-net");
    }
    push_lit(&mut args, "--cap-drop");
    push_lit(&mut args, "ALL");
    push_lit(&mut args, "--die-with-parent");
    push_lit(&mut args, "--new-session");
    push_lit(&mut args, "--seccomp");
    args.push(BwrapArg::SeccompBpf);

    // Enter canonical cwd if covered by a mount; otherwise fallback to $HOME or /.
    let chdir_target = choose_chdir_target(cwd, plan, host_home);
    push_lit(&mut args, "--chdir");
    push_lit(&mut args, &chdir_target);

    BwrapPlan { args, chdir_target }
}

/// Materializes a [`BwrapPlan`] into NUL-separated `--args` bytes and pinned FDs for live launch.
fn realize_bwrap_plan(
    plan: &BwrapPlan,
    pre_pinned: &mut BTreeMap<PathBuf, OwnedFd>,
    seccomp_fd: i32,
) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut payload = Vec::new();
    let mut pinned_fds = Vec::new();

    for token in &plan.args {
        match token {
            BwrapArg::Literal(s) => payload.extend_from_slice(s.as_bytes()),
            BwrapArg::Memfd { label, contents } => {
                let fd = create_memfd_with_bytes(label, contents)?;
                let raw = fd.as_raw_fd().to_string();
                pinned_fds.push(fd);
                payload.extend_from_slice(raw.as_bytes());
            }
            BwrapArg::OpenAt2 { source, dest } => {
                let fd = match pre_pinned.remove(dest) {
                    Some(fd) => fd,
                    None => pin_path_openat2(source)?,
                };
                let raw = fd.as_raw_fd().to_string();
                pinned_fds.push(fd);
                payload.extend_from_slice(raw.as_bytes());
            }
            BwrapArg::SeccompBpf => {
                payload.extend_from_slice(seccomp_fd.to_string().as_bytes());
            }
        }
        payload.push(0);
    }

    Ok((payload, pinned_fds))
}

/// Returns true when the built-in `--internal-session` supervisor will be invoked inside `bwrap`.
fn needs_internal_session(policy: &Policy) -> bool {
    let gui_builtin =
        policy.gpu.mode == GpuMode::Render && policy.gpu.headless_gui == HeadlessGui::Builtin;
    let audio_virtual = policy.audio.mode == AudioMode::Virtual;
    gui_builtin || audio_virtual
}

/// Resolves the command argv passed after `bwrap --args <fd> --`, composing any built-in
/// `--internal-session` supervisor (headless GUI and/or virtual audio) and optional custom
/// `gpu.headless_gui` wrapper across all orthogonal GPU/GUI/audio combinations.
pub fn resolve_bwrap_command(
    policy: &Policy,
    host_home: &Path,
    command: &str,
    command_args: &[String],
) -> Result<(String, Vec<String>)> {
    let prefix = resolve_session_prefix(policy, host_home)?;
    let Some((prog, rest)) = prefix.split_first() else {
        return Ok((command.to_string(), command_args.to_vec()));
    };
    let mut args = Vec::with_capacity(rest.len() + 1 + command_args.len());
    args.extend(rest.iter().cloned());
    args.push(command.to_string());
    args.extend(command_args.iter().cloned());
    Ok((prog.clone(), args))
}

fn resolve_session_prefix(policy: &Policy, host_home: &Path) -> Result<Vec<String>> {
    let gui_builtin =
        policy.gpu.mode == GpuMode::Render && policy.gpu.headless_gui == HeadlessGui::Builtin;
    let audio_virtual = policy.audio.mode == AudioMode::Virtual;

    let mut out = Vec::new();
    if gui_builtin || audio_virtual {
        out.push(COMPILED_BIN_PATH.to_string());
        out.push("--internal-session".to_string());
        if gui_builtin {
            out.push("--gui".to_string());
        }
        if audio_virtual {
            out.push("--audio".to_string());
        }
        out.push("--".to_string());
    }

    if policy.gpu.mode == GpuMode::Render {
        if let HeadlessGui::Command(ref argv) = policy.gpu.headless_gui {
            let expanded = expand_tilde(&argv[0], host_home)?
                .to_string_lossy()
                .into_owned();
            out.push(expanded);
            out.extend(argv[1..].iter().cloned());
        }
    }

    Ok(out)
}

/// Formats `--dry-run` output showing exact `bwrap` argv, `--args` payload, and cleared `envp`.
pub fn format_dry_run_plan(req: &DryRunFormatRequest<'_>) -> String {
    let mut out = String::new();

    let launch_note = match req.policy.network.mode {
        NetworkMode::Isolated if req.already_in_netns => {
            format!("direct launch; network.mode=isolated, already in {COMPILED_NETNS_PATH}")
        }
        NetworkMode::Isolated => {
            format!("Phase 1 -> sudo agentwrap-root -> Phase 2 in {COMPILED_NETNS_PATH}")
        }
        NetworkMode::None => "direct launch; network.mode=none".to_string(),
        NetworkMode::Host => "direct launch; network.mode=host".to_string(),
    };
    let _ = writeln!(out, "# Invocation ({launch_note})");
    if let WorkspacePrimary::Command(ref name) = req.policy.workspace.primary {
        let _ = writeln!(
            out,
            "# Note: workspace.primary command '{name}' not executed in --dry-run; using cwd {}",
            req.canon_cwd.display()
        );
    }
    if req.primary_workspace_omitted {
        let _ = writeln!(
            out,
            "# Note: workspace.primary resolved to $HOME (or ancestor); omitting :workspace (using synthetic RO $HOME)"
        );
    }

    let _ = write!(out, "{COMPILED_BWRAP_PATH} --args <MEMFD:agentwrap-bwrap-args> -- ");
    let prefix = resolve_session_prefix(req.policy, req.host_home).unwrap_or_default();
    let mut parts: Vec<String> = prefix.iter().map(|t| shell_quote(t)).collect();
    match req.command {
        Some(cmd) => {
            parts.push(shell_quote(cmd));
            for arg in req.command_args {
                parts.push(shell_quote(arg));
            }
        }
        None => parts.push("<COMMAND>".to_string()),
    }
    out.push_str(&parts.join(" "));
    out.push_str("\n\n");

    out.push_str("# --args payload (<MEMFD:agentwrap-bwrap-args>, NUL-separated)\n");
    write_bwrap_args_lines(&mut out, &req.bwrap_plan.args);
    out.push('\n');

    out.push_str("# envp (cleared environment passed to bwrap)\n");
    for (k, v) in &req.env_plan.entries {
        let _ = writeln!(out, "{k}={v}");
    }
    if !req.env_plan.env_files.is_empty() {
        out.push_str("# + env_files (not read in --dry-run):\n");
        for path in &req.env_plan.env_files {
            let _ = writeln!(out, "#   <ENV_FILE:{}>", path.display());
        }
        if !req.env_plan.dropped_vars.is_empty() {
            let _ = writeln!(
                out,
                "# - dropped (overrides env_files): {}",
                req.env_plan.dropped_vars.join(", ")
            );
        }
    }

    out
}

fn write_bwrap_args_lines(out: &mut String, args: &[BwrapArg]) {
    let mut i = 0;
    while i < args.len() {
        let mut line_tokens = Vec::new();
        // Keep prefix modifiers (--perms, --size) on the same line as the mount op they modify.
        while i < args.len() {
            let Some(flag) = literal_flag(&args[i]) else {
                line_tokens.push(format_bwrap_arg(&args[i]));
                i += 1;
                break;
            };
            let arity = bwrap_flag_arity(flag);
            let end = (i + 1 + arity).min(args.len());
            for tok in &args[i..end] {
                line_tokens.push(format_bwrap_arg(tok));
            }
            i = end;
            if !matches!(flag, "--perms" | "--size") {
                break;
            }
        }
        let _ = writeln!(out, "{}", line_tokens.join(" "));
    }
}

fn literal_flag(arg: &BwrapArg) -> Option<&str> {
    match arg {
        BwrapArg::Literal(s) => s.to_str().filter(|s| s.starts_with("--")),
        _ => None,
    }
}

fn bwrap_flag_arity(flag: &str) -> usize {
    match flag {
        "--ro-bind" | "--bind" | "--dev-bind" | "--ro-bind-fd" | "--bind-fd" | "--ro-bind-data"
        | "--symlink" => 2,
        "--proc" | "--dev" | "--tmpfs" | "--dir" | "--remount-ro" | "--cap-drop" | "--seccomp"
        | "--chdir" | "--size" | "--perms" => 1,
        _ => 0,
    }
}

fn format_bwrap_arg(arg: &BwrapArg) -> String {
    match arg {
        BwrapArg::Literal(s) => shell_quote(&s.to_string_lossy()),
        BwrapArg::Memfd { label, .. } => format!("<MEMFD:{label}>"),
        BwrapArg::OpenAt2 { source, .. } => format!("<OPENAT2:{}>", source.display()),
        BwrapArg::SeccompBpf => "<MEMFD:seccomp-bpf>".to_string(),
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' | b'+' | b':' | b'=' | b'@' | b','
            )
        })
    {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Synthesizes minimal `/etc/passwd` and `/etc/group` exposing only `root`, the calling
/// user/group, and `nobody`/`nogroup` (when present) to avoid leaking host account metadata.
/// Scans `/etc/passwd` and `/etc/group` once each, falling back to NSS (`getpwuid`/`getgrgid`)
/// only for entries absent from local files (e.g. LDAP/SSSD accounts).
fn synthesize_passwd_and_group(host_home: &Path) -> (String, String) {
    let (uid, gid) = current_ids();
    let root_uid = Uid::from_raw(0);
    let nobody_uid = Uid::from_raw(65534);
    let root_gid = Gid::from_raw(0);
    let nogroup_gid = Gid::from_raw(65534);

    let (pw_root, pw_user, pw_nobody) = scan_etc_passwd(uid);
    let root_pw = pw_root
        .or_else(|| lookup_passwd_line(root_uid))
        .unwrap_or_else(|| "root:x:0:0:root:/root:/usr/sbin/nologin".to_string());
    let mut passwd_lines = vec![root_pw];
    if uid != root_uid {
        let user_pw = pw_user
            .or_else(|| lookup_passwd_line(uid))
            .unwrap_or_else(|| {
                let name = std::env::var("USER").unwrap_or_else(|_| format!("u{}", uid.as_raw()));
                let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
                format!(
                    "{name}:x:{}:{}:{name}:{}:{shell}",
                    uid.as_raw(),
                    gid.as_raw(),
                    host_home.display()
                )
            });
        passwd_lines.push(user_pw);
    }
    if uid != nobody_uid {
        if let Some(nobody_pw) = pw_nobody.or_else(|| lookup_passwd_line(nobody_uid)) {
            passwd_lines.push(nobody_pw);
        }
    }

    let (gr_root, gr_user, gr_nogroup) = scan_etc_group(gid);
    let root_gr = gr_root
        .or_else(|| lookup_group_line(root_gid))
        .unwrap_or_else(|| "root:x:0:".to_string());
    let mut group_lines = vec![root_gr];
    if gid != root_gid {
        let user_gr = gr_user
            .or_else(|| lookup_group_line(gid))
            .unwrap_or_else(|| format!("g{}:x:{}:", gid.as_raw(), gid.as_raw()));
        group_lines.push(user_gr);
    }
    if gid != nogroup_gid {
        if let Some(nogroup_gr) = gr_nogroup.or_else(|| lookup_group_line(nogroup_gid)) {
            group_lines.push(nogroup_gr);
        }
    }

    (
        format!("{}\n", passwd_lines.join("\n")),
        format!("{}\n", group_lines.join("\n")),
    )
}

fn scan_etc_passwd(target_uid: Uid) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(content) = fs::read_to_string("/etc/passwd") else {
        return (None, None, None);
    };
    let target = target_uid.as_raw();
    let (mut root, mut user, mut nobody) = (None, None, None);
    for line in content.lines() {
        let mut fields = line.splitn(7, ':');
        let (Some(name), Some(_pw), Some(uid_s), Some(gid_s), Some(gecos), Some(dir), Some(shell)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Ok(parsed_uid) = uid_s.parse::<u32>() else {
            continue;
        };
        let formatted = || format!("{name}:x:{uid_s}:{gid_s}:{gecos}:{dir}:{shell}");
        if parsed_uid == 0 && root.is_none() {
            root = Some(formatted());
        }
        if parsed_uid == target && user.is_none() {
            user = Some(formatted());
        }
        if parsed_uid == 65534 && nobody.is_none() {
            nobody = Some(formatted());
        }
        if root.is_some() && user.is_some() && nobody.is_some() {
            break;
        }
    }
    (root, user, nobody)
}

fn scan_etc_group(target_gid: Gid) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(content) = fs::read_to_string("/etc/group") else {
        return (None, None, None);
    };
    let target = target_gid.as_raw();
    let (mut root, mut group, mut nogroup) = (None, None, None);
    for line in content.lines() {
        let mut fields = line.splitn(4, ':');
        let (Some(name), Some(_pw), Some(gid_s), Some(_members)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Ok(parsed_gid) = gid_s.parse::<u32>() else {
            continue;
        };
        // Omit group member list to avoid leaking other host account names.
        let formatted = || format!("{name}:x:{gid_s}:");
        if parsed_gid == 0 && root.is_none() {
            root = Some(formatted());
        }
        if parsed_gid == target && group.is_none() {
            group = Some(formatted());
        }
        if parsed_gid == 65534 && nogroup.is_none() {
            nogroup = Some(formatted());
        }
        if root.is_some() && group.is_some() && nogroup.is_some() {
            break;
        }
    }
    (root, group, nogroup)
}

fn lookup_passwd_line(uid: Uid) -> Option<String> {
    let u = User::from_uid(uid).ok().flatten()?;
    Some(format!(
        "{}:x:{}:{}:{}:{}:{}",
        u.name,
        u.uid.as_raw(),
        u.gid.as_raw(),
        u.gecos.to_string_lossy(),
        u.dir.display(),
        u.shell.display()
    ))
}

fn lookup_group_line(gid: Gid) -> Option<String> {
    let g = Group::from_gid(gid).ok().flatten()?;
    // Omit group member list to avoid leaking other host account names.
    Some(format!("{}:x:{}:", g.name, g.gid.as_raw()))
}

fn append_mount_op<'a>(
    args: &mut Vec<BwrapArg>,
    pinned_count: &mut usize,
    deferred_ro_remounts: &mut Vec<&'a Path>,
    has_pre_pinned: bool,
    pre_pinned: &BTreeMap<PathBuf, OwnedFd>,
    op: &'a MountOp,
) {
    match op {
        MountOp::BindRw { source, dest } | MountOp::BindRo { source, dest } => {
            let (fd_flag, path_flag) = match op {
                MountOp::BindRw { .. } => ("--bind-fd", "--bind"),
                _ => ("--ro-bind-fd", "--ro-bind"),
            };
            let use_fd = if has_pre_pinned {
                pre_pinned.contains_key(dest)
            } else {
                *pinned_count < MAX_PINNED_FDS
            };
            if use_fd {
                *pinned_count += 1;
                push_lit(args, fd_flag);
                args.push(BwrapArg::OpenAt2 {
                    source: source.clone(),
                    dest: dest.clone(),
                });
                push_lit(args, dest);
            } else {
                push_lit(args, path_flag);
                push_lit(args, source);
                push_lit(args, dest);
            }
        }
        MountOp::BindDev { source, dest } => {
            push_lit(args, "--dev-bind");
            push_lit(args, source);
            push_lit(args, dest);
        }
        MountOp::Symlink { target, dest } => {
            push_lit(args, "--symlink");
            push_lit(args, target);
            push_lit(args, dest);
        }
        MountOp::DenyFile { dest } => {
            push_lit(args, "--ro-bind");
            push_lit(args, COMPILED_DENY_FILE);
            push_lit(args, dest);
        }
        MountOp::EmptyFileRo { dest } => {
            push_lit(args, "--ro-bind");
            push_lit(args, COMPILED_EMPTY_FILE);
            push_lit(args, dest);
        }
        MountOp::DenyDir {
            dest,
            traverse_only,
        } => {
            push_lit(args, "--perms");
            push_lit(args, if *traverse_only { "111" } else { "000" });
            push_tmpfs(args, dest, "4096");
            if *traverse_only {
                deferred_ro_remounts.push(dest.as_path());
            } else {
                push_lit(args, "--remount-ro");
                push_lit(args, dest);
            }
        }
        MountOp::EmptyDirRo { dest } => {
            push_lit(args, "--perms");
            push_lit(args, "555");
            push_tmpfs(args, dest, "4096");
            push_lit(args, "--remount-ro");
            push_lit(args, dest);
        }
        MountOp::Tmpfs { dest, size } => {
            if let TmpfsSize::Bytes(bytes) = size {
                push_lit(args, "--size");
                push_lit(args, bytes.to_string());
            }
            push_lit(args, "--tmpfs");
            push_lit(args, dest);
        }
    }
}

/// Selects `COMPILED_ROOTFS_USRMERGE_DIR` when both the packaged usrmerge skeleton and
/// host `/bin`, `/sbin`, `/lib` (plus optional `/lib64`) use standard `usr/*` symlinks.
fn select_rootfs() -> (&'static str, bool) {
    if Path::new(COMPILED_ROOTFS_USRMERGE_DIR).is_dir() && host_is_usrmerge() {
        (COMPILED_ROOTFS_USRMERGE_DIR, true)
    } else {
        (COMPILED_ROOTFS_DIR, false)
    }
}

fn host_is_usrmerge() -> bool {
    let required = [("bin", "usr/bin"), ("sbin", "usr/sbin"), ("lib", "usr/lib")];
    for (name, rel_target) in required {
        if !is_usrmerge_link(Path::new("/").join(name), rel_target) {
            return false;
        }
    }
    let lib64 = Path::new("/lib64");
    match fs::symlink_metadata(lib64) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Ok(_) => is_usrmerge_link(lib64.to_path_buf(), "usr/lib64"),
        Err(_) => false,
    }
}

fn is_usrmerge_link(path: PathBuf, rel_target: &str) -> bool {
    let Ok(target) = fs::read_link(path) else {
        return false;
    };
    let abs_target = format!("/{rel_target}");
    target == Path::new(rel_target) || target == Path::new(&abs_target)
}

fn choose_chdir_target(cwd: &Path, plan: &MountPlan, host_home: &Path) -> PathBuf {
    let cwd_mounted = plan.mounts.iter().any(|op| match op {
        MountOp::BindRw { source, dest } | MountOp::BindRo { source, dest } => {
            cwd == dest || (source == dest && cwd.starts_with(dest))
        }
        _ => false,
    });
    if cwd_mounted {
        cwd.to_path_buf()
    } else {
        host_home.to_path_buf()
    }
}

fn push_sandbox_runtime_dir(args: &mut Vec<BwrapArg>, uid: Uid) {
    push_lit(args, "--perms");
    push_lit(args, "0755");
    push_lit(args, "--dir");
    push_lit(args, "/run/user");
    push_lit(args, "--perms");
    push_lit(args, "0700");
    push_lit(args, "--dir");
    push_lit(args, format!("/run/user/{}", uid.as_raw()));
}

fn push_tmpfs(args: &mut Vec<BwrapArg>, dest: impl AsRef<OsStr>, size: &str) {
    push_lit(args, "--size");
    push_lit(args, size);
    push_lit(args, "--tmpfs");
    push_lit(args, dest);
}

fn push_lit(args: &mut Vec<BwrapArg>, arg: impl AsRef<OsStr>) {
    args.push(BwrapArg::Literal(arg.as_ref().to_os_string()));
}

/// Marks all FDs >= 3 `FD_CLOEXEC` (via `close_range` or `/proc/self/fd`),
/// then clears `FD_CLOEXEC` strictly on `keep_fds`.
fn apply_fd_hygiene(keep_fds: &[i32]) -> std::io::Result<()> {
    const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc != 0 {
        mark_all_proc_fds_cloexec()?;
    }

    for &fd in keep_fds {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn mark_all_proc_fds_cloexec() -> std::io::Result<()> {
    let entries = fs::read_dir("/proc/self/fd")?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(fd) = name.parse::<i32>() {
                if fd >= 3 {
                    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                    if flags >= 0 {
                        unsafe {
                            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_minimal_passwd_and_group() {
        let (uid, gid) = current_ids();
        let (passwd, group) = synthesize_passwd_and_group(Path::new("/home/testuser"));
        let pw_lines: Vec<&str> = passwd.lines().collect();
        let gr_lines: Vec<&str> = group.lines().collect();

        assert!(pw_lines.len() <= 3, "expected <=3 passwd entries: {pw_lines:?}");
        assert!(gr_lines.len() <= 3, "expected <=3 group entries: {gr_lines:?}");
        assert!(pw_lines.iter().any(|l| l.starts_with("root:x:0:0:")));
        assert!(pw_lines.iter().any(|l| l.contains(&format!(":x:{}:{}:", uid.as_raw(), gid.as_raw()))));
        assert!(gr_lines.iter().any(|l| l.starts_with("root:x:0:")));
        assert!(gr_lines.iter().any(|l| l.ends_with(&format!(":x:{}:", gid.as_raw()))));
    }

    #[test]
    fn formats_dry_run_plan_with_bwrap_args_and_envp() {
        use crate::policy::{
            EnvironmentConfig, FilesystemConfig, GpuConfig, NetworkConfig, WorkspaceConfig,
        };

        let policy = Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Git,
                additional: vec![],
            },
            filesystem: FilesystemConfig {
                glob_scan: crate::policy::GlobScanConfig::default(),
                paths: BTreeMap::new(),
            },
            network: NetworkConfig {
                mode: NetworkMode::None,
            },
            gpu: GpuConfig::default(),
            audio: crate::policy::AudioConfig::default(),
            environment: EnvironmentConfig {
                path: vec!["/usr/bin".to_string()],
                env_files: vec![],
                variables: BTreeMap::new(),
                commands: BTreeMap::new(),
            },
            protected_config_dirs: vec![],
        };
        let home = PathBuf::from("/home/alice");
        let ws = PathBuf::from("/home/alice/repo");
        let mount_plan = MountPlan {
            synthetic_buckets: vec![PathBuf::from("/etc"), PathBuf::from("/home")],
            mounts: vec![
                MountOp::BindRw {
                    source: ws.clone(),
                    dest: ws.clone(),
                },
                MountOp::DenyDir {
                    dest: ws.join("secret"),
                    traverse_only: false,
                },
            ],
            pinned_fds: BTreeMap::new(),
            gpu_primary_env: BTreeMap::new(),
            live_guards: None,
        };
        let bwrap_plan = build_bwrap_plan(&policy, &mount_plan, &home, &ws);
        let env_plan = DryRunEnvPlan {
            entries: BTreeMap::from([
                ("AGENTWRAP_SANDBOX".to_string(), "true".to_string()),
                ("HOME".to_string(), "<PASSTHROUGH>".to_string()),
                ("PWD".to_string(), ws.display().to_string()),
            ]),
            env_files: vec![ws.join(".env")],
            dropped_vars: vec!["SECRET".to_string()],
        };
        let rendered = format_dry_run_plan(&DryRunFormatRequest {
            policy: &policy,
            bwrap_plan: &bwrap_plan,
            env_plan: &env_plan,
            host_home: &home,
            command: Some("/usr/bin/pi"),
            command_args: &["-p".to_string(), "hello world".to_string()],
            already_in_netns: false,
            canon_cwd: &ws,
            primary_workspace_omitted: false,
        });
        assert!(rendered.contains(&format!(
            "{COMPILED_BWRAP_PATH} --args <MEMFD:agentwrap-bwrap-args> -- /usr/bin/pi -p 'hello world'"
        )));
        assert!(rendered.contains("--perms 0644 --ro-bind-data <MEMFD:agentwrap-passwd> /etc/passwd"));
        assert!(rendered.contains("--bind-fd <OPENAT2:/home/alice/repo> /home/alice/repo"));
        assert!(rendered.contains("--perms 000 --size 4096 --tmpfs /home/alice/repo/secret"));
        assert!(rendered.contains("--unshare-net"));
        assert!(rendered.contains("--seccomp <MEMFD:seccomp-bpf>"));
        assert!(rendered.contains("--chdir /home/alice/repo"));
        assert!(rendered.contains("HOME=<PASSTHROUGH>"));
        assert!(rendered.contains("<ENV_FILE:/home/alice/repo/.env>"));
        assert!(rendered.contains("# - dropped (overrides env_files): SECRET"));
        // Omitting /run from mounts falls back to bounded tmpfs and creates 0700 /run/user/<uid>.
        let uid = current_ids().0.as_raw();
        assert!(rendered.contains("--size 67108864 --tmpfs /run"));
        assert!(rendered.contains(&format!("--perms 0700 --dir /run/user/{uid}")));

        // Explicit /run mount suppresses fallback tmpfs and creates 0700 /run/user/<uid> after /run.
        let mut mount_plan_with_run = mount_plan;
        mount_plan_with_run.mounts.insert(
            0,
            MountOp::BindRw {
                source: PathBuf::from("/tmp/agentwrap/1000/session-x/run"),
                dest: PathBuf::from("/run"),
            },
        );
        let bwrap_with_run = build_bwrap_plan(&policy, &mount_plan_with_run, &home, &ws);
        let rendered_with_run = format_dry_run_plan(&DryRunFormatRequest {
            policy: &policy,
            bwrap_plan: &bwrap_with_run,
            env_plan: &env_plan,
            host_home: &home,
            command: Some("/usr/bin/pi"),
            command_args: &[],
            already_in_netns: false,
            canon_cwd: &ws,
            primary_workspace_omitted: false,
        });
        assert!(!rendered_with_run.contains("--tmpfs /run"));
        let run_pos = rendered_with_run
            .find("--bind-fd <OPENAT2:/tmp/agentwrap/1000/session-x/run> /run")
            .unwrap();
        let xdg_pos = rendered_with_run
            .find(&format!("--perms 0700 --dir /run/user/{uid}"))
            .unwrap();
        assert!(run_pos < xdg_pos);
    }

    #[test]
    fn defers_remount_ro_for_traverse_only_denied_dir_until_after_children() {
        use crate::policy::{
            EnvironmentConfig, FilesystemConfig, GpuConfig, NetworkConfig, WorkspaceConfig,
        };

        let policy = Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Cwd,
                additional: vec![],
            },
            filesystem: FilesystemConfig {
                glob_scan: crate::policy::GlobScanConfig::default(),
                paths: BTreeMap::new(),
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
        let home = PathBuf::from("/home/alice");
        let ws = PathBuf::from("/home/alice/repo");
        let secret = ws.join("secret");
        let allowed = secret.join("nested/allowed.txt");
        let mount_plan = MountPlan {
            synthetic_buckets: vec![PathBuf::from("/etc"), PathBuf::from("/home")],
            mounts: vec![
                MountOp::BindRw {
                    source: ws.clone(),
                    dest: ws.clone(),
                },
                MountOp::DenyDir {
                    dest: secret.clone(),
                    traverse_only: true,
                },
                MountOp::BindRo {
                    source: allowed.clone(),
                    dest: allowed.clone(),
                },
                MountOp::BindDev {
                    source: PathBuf::from("/dev/net/tun"),
                    dest: PathBuf::from("/dev/net/tun"),
                },
                MountOp::Symlink {
                    target: PathBuf::from("../../devices/pci0000:00/0000:00:02.0/drm/renderD128"),
                    dest: PathBuf::from("/sys/class/drm/renderD128"),
                },
            ],
            pinned_fds: BTreeMap::new(),
            gpu_primary_env: BTreeMap::new(),
            live_guards: None,
        };

        let bwrap_plan = build_bwrap_plan(&policy, &mount_plan, &home, &ws);
        let env_plan = DryRunEnvPlan {
            entries: BTreeMap::new(),
            env_files: vec![],
            dropped_vars: vec![],
        };
        let rendered = format_dry_run_plan(&DryRunFormatRequest {
            policy: &policy,
            bwrap_plan: &bwrap_plan,
            env_plan: &env_plan,
            host_home: &home,
            command: Some("/bin/true"),
            command_args: &[],
            already_in_netns: false,
            canon_cwd: &ws,
            primary_workspace_omitted: false,
        });

        let tmpfs_pos = rendered
            .find("--perms 111 --size 4096 --tmpfs /home/alice/repo/secret")
            .expect("missing traverse_only tmpfs line");
        let child_pos = rendered
            .find("--ro-bind-fd <OPENAT2:/home/alice/repo/secret/nested/allowed.txt> /home/alice/repo/secret/nested/allowed.txt")
            .expect("missing reopened child mount");
        let remount_pos = rendered
            .find("--remount-ro /home/alice/repo/secret")
            .expect("missing deferred remount-ro");
        assert!(tmpfs_pos < child_pos && child_pos < remount_pos);
        assert!(rendered.contains("--dev-bind /dev/net/tun /dev/net/tun\n"));
        assert!(rendered.contains(
            "--symlink ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 /sys/class/drm/renderD128\n"
        ));
    }

    #[test]
    fn choose_chdir_target_skips_nonexistent_ephemeral_subdirs() {
        let home = PathBuf::from("/home/alice");
        let plan = MountPlan {
            synthetic_buckets: vec![],
            mounts: vec![
                MountOp::BindRw {
                    source: PathBuf::from("/tmp/agentwrap/1000/session-x/tmp"),
                    dest: PathBuf::from("/tmp"),
                },
                MountOp::BindRw {
                    source: PathBuf::from("/home/alice/repo"),
                    dest: PathBuf::from("/home/alice/repo"),
                },
            ],
            pinned_fds: BTreeMap::new(),
            gpu_primary_env: BTreeMap::new(),
            live_guards: None,
        };
        assert_eq!(
            choose_chdir_target(Path::new("/tmp/host-sub"), &plan, &home),
            home
        );
        assert_eq!(
            choose_chdir_target(Path::new("/tmp"), &plan, &home),
            PathBuf::from("/tmp")
        );
        assert_eq!(
            choose_chdir_target(Path::new("/home/alice/repo/sub"), &plan, &home),
            PathBuf::from("/home/alice/repo/sub")
        );
    }

    #[test]
    fn resolve_bwrap_command_handles_all_gpu_gui_and_audio_combinations() {
        use crate::policy::{
            AudioConfig, EnvironmentConfig, FilesystemConfig, GpuConfig, NetworkConfig,
            WorkspaceConfig,
        };

        let mut policy = Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Cwd,
                additional: vec![],
            },
            filesystem: FilesystemConfig {
                glob_scan: crate::policy::GlobScanConfig::default(),
                paths: BTreeMap::new(),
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
        let home = Path::new("/home/alice");
        let cmd_args = vec!["--acp".to_string(), "--stdio".to_string()];

        // 1. gpu=none, audio=none -> direct command.
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, "/usr/bin/agy");
        assert_eq!(args, cmd_args);

        // 2. gpu=none, audio=virtual -> internal session with --audio only.
        policy.audio.mode = AudioMode::Virtual;
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, COMPILED_BIN_PATH);
        assert_eq!(
            args,
            vec!["--internal-session", "--audio", "--", "/usr/bin/agy", "--acp", "--stdio"]
        );

        // 3. gpu=render + builtin, audio=none -> internal session with --gui only.
        policy.audio.mode = AudioMode::None;
        policy.gpu.mode = GpuMode::Render;
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, COMPILED_BIN_PATH);
        assert_eq!(
            args,
            vec!["--internal-session", "--gui", "--", "/usr/bin/agy", "--acp", "--stdio"]
        );

        // 4. gpu=render + builtin, audio=virtual -> single internal session with --gui --audio.
        policy.audio.mode = AudioMode::Virtual;
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, COMPILED_BIN_PATH);
        assert_eq!(
            args,
            vec![
                "--internal-session",
                "--gui",
                "--audio",
                "--",
                "/usr/bin/agy",
                "--acp",
                "--stdio"
            ]
        );

        // 5. gpu=render + headless_gui=none, audio=none -> direct command.
        policy.audio.mode = AudioMode::None;
        policy.gpu.headless_gui = HeadlessGui::None;
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, "/usr/bin/agy");
        assert_eq!(args, cmd_args);

        // 6. gpu=render + headless_gui=none, audio=virtual -> internal session with --audio only.
        policy.audio.mode = AudioMode::Virtual;
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, COMPILED_BIN_PATH);
        assert_eq!(
            args,
            vec!["--internal-session", "--audio", "--", "/usr/bin/agy", "--acp", "--stdio"]
        );

        // 7. gpu=render + custom wrapper, audio=none -> custom wrapper directly.
        policy.audio.mode = AudioMode::None;
        policy.gpu.headless_gui = HeadlessGui::Command(vec![
            "~/.local/bin/my-gui-init".to_string(),
            "--xwayland".to_string(),
        ]);
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, "/home/alice/.local/bin/my-gui-init");
        assert_eq!(
            args,
            vec!["--xwayland", "/usr/bin/agy", "--acp", "--stdio"]
        );

        // 8. gpu=render + custom wrapper, audio=virtual -> audio supervisor wraps custom GUI script.
        policy.audio.mode = AudioMode::Virtual;
        let (prog, args) = resolve_bwrap_command(&policy, home, "/usr/bin/agy", &cmd_args).unwrap();
        assert_eq!(prog, COMPILED_BIN_PATH);
        assert_eq!(
            args,
            vec![
                "--internal-session",
                "--audio",
                "--",
                "/home/alice/.local/bin/my-gui-init",
                "--xwayland",
                "/usr/bin/agy",
                "--acp",
                "--stdio"
            ]
        );

        // Virtual audio also emits synthetic /etc/asound.conf memfd in bwrap plan.
        let mount_plan = MountPlan {
            synthetic_buckets: vec![PathBuf::from("/etc"), PathBuf::from("/home")],
            mounts: vec![],
            pinned_fds: BTreeMap::new(),
            gpu_primary_env: BTreeMap::new(),
            live_guards: None,
        };
        let bwrap_plan = build_bwrap_plan(&policy, &mount_plan, home, home);
        let env_plan = DryRunEnvPlan {
            entries: BTreeMap::new(),
            env_files: vec![],
            dropped_vars: vec![],
        };
        let rendered = format_dry_run_plan(&DryRunFormatRequest {
            policy: &policy,
            bwrap_plan: &bwrap_plan,
            env_plan: &env_plan,
            host_home: home,
            command: Some("/bin/true"),
            command_args: &[],
            already_in_netns: false,
            canon_cwd: home,
            primary_workspace_omitted: true,
        });
        assert!(rendered.contains(
            "--perms 0644 --ro-bind-data <MEMFD:agentwrap-asound-conf> /etc/asound.conf"
        ));
    }
}
