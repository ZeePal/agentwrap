use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::unistd::Uid;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::paths::{expand_tilde, normalize_lexical};
use crate::policy::{
    is_reserved_env_name, is_valid_env_name, CommandExec, CommandFormat, CommandSpec, EnvVarSpec,
    Policy,
};
use crate::process::try_pidfd_open;

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
enum CachedCommandOutput {
    Text(String),
    Map(BTreeMap<String, String>),
}

/// Executes referenced `environment.commands` lazily and at most once per launch.
#[derive(Default)]
pub struct CommandCache {
    results: BTreeMap<String, CachedCommandOutput>,
}

impl CommandCache {
    pub fn run_text(&mut self, policy: &Policy, name: &str) -> Result<String> {
        self.ensure_executed(policy, name)?;
        match self.results.get(name) {
            Some(CachedCommandOutput::Text(s)) => Ok(s.clone()),
            _ => Err(Error::runtime(format!(
                "command '{name}' did not produce text output"
            ))),
        }
    }

    pub fn get_key(
        &mut self,
        policy: &Policy,
        name: &str,
        key: Option<&str>,
    ) -> Result<Option<String>> {
        self.ensure_executed(policy, name)?;
        match (self.results.get(name), key) {
            (Some(CachedCommandOutput::Text(s)), None) => {
                if s.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(s.clone()))
                }
            }
            (Some(CachedCommandOutput::Map(m)), Some(k)) => Ok(m.get(k).cloned()),
            _ => Err(Error::usage(format!(
                "mismatched format/key for command '{name}'"
            ))),
        }
    }

    fn ensure_executed(&mut self, policy: &Policy, name: &str) -> Result<()> {
        if self.results.contains_key(name) {
            return Ok(());
        }
        let spec = policy
            .environment
            .commands
            .get(name)
            .ok_or_else(|| Error::usage(format!("unknown environment command '{name}'")))?;
        let raw_stdout = execute_command_spec(name, spec)?;
        let parsed = parse_command_output(name, spec.format, &raw_stdout)?;
        let mut secret_buf = raw_stdout;
        secret_buf.zeroize();
        self.results.insert(name.to_string(), parsed);
        Ok(())
    }
}

impl Drop for CommandCache {
    fn drop(&mut self) {
        for val in self.results.values_mut() {
            match val {
                CachedCommandOutput::Text(s) => s.zeroize(),
                CachedCommandOutput::Map(m) => {
                    for v in m.values_mut() {
                        v.zeroize();
                    }
                }
            }
        }
    }
}

/// Dry-run view of the cleared `envp` passed to `bwrap`, without executing commands or reading files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunEnvPlan {
    pub entries: BTreeMap<String, String>,
    pub env_files: Vec<PathBuf>,
    pub dropped_vars: Vec<String>,
}

/// Plans sandbox `envp` for `--dry-run`, redacting host passthroughs and never running commands or reading secret files.
pub fn plan_dry_run_env(
    policy: &Policy,
    primary_workspace: Option<&Path>,
    chdir_target: &Path,
    host_home: &Path,
    uid: Uid,
    gpu_primary_env: &BTreeMap<String, String>,
) -> Result<DryRunEnvPlan> {
    let mut env_files = Vec::with_capacity(policy.environment.env_files.len());
    for raw_file in &policy.environment.env_files {
        let resolved = resolve_env_file_path(raw_file, primary_workspace, host_home)?.ok_or_else(
            || {
                Error::runtime(format!(
                    "env_file '{raw_file}' requires a workspace, but no primary workspace is mounted"
                ))
            },
        )?;
        env_files.push(resolved);
    }

    let mut entries = BTreeMap::new();
    entries.insert(
        "XDG_RUNTIME_DIR".to_string(),
        format!("/run/user/{}", uid.as_raw()),
    );
    for (k, v) in gpu_primary_env {
        entries.insert(k.clone(), v.clone());
    }
    let mut dropped_vars = Vec::new();

    for (var_name, spec) in &policy.environment.variables {
        match spec {
            EnvVarSpec::Drop => {
                entries.remove(var_name);
                dropped_vars.push(var_name.clone());
            }
            EnvVarSpec::Pass { required } => {
                if std::env::var_os(var_name).is_some() {
                    entries.insert(var_name.clone(), "<PASSTHROUGH>".to_string());
                } else if *required {
                    entries.insert(
                        var_name.clone(),
                        "<PASSTHROUGH:MISSING_REQUIRED>".to_string(),
                    );
                }
            }
            EnvVarSpec::Set {
                value,
                expand_tilde: expand,
            } => {
                let resolved = if *expand {
                    expand_tilde(value, host_home)?
                        .to_string_lossy()
                        .into_owned()
                } else {
                    value.clone()
                };
                entries.insert(var_name.clone(), resolved);
            }
            EnvVarSpec::File { path, required, .. } => {
                let Some(resolved) = resolve_env_file_path(path, primary_workspace, host_home)?
                else {
                    if *required {
                        entries.insert(
                            var_name.clone(),
                            format!("<FILE:{path}:NO_WORKSPACE_REQUIRED>"),
                        );
                    }
                    continue;
                };
                match std::fs::symlink_metadata(&resolved) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if *required {
                            entries.insert(
                                var_name.clone(),
                                format!("<FILE:{}:MISSING_REQUIRED>", resolved.display()),
                            );
                        }
                    }
                    _ => {
                        entries.insert(var_name.clone(), format!("<FILE:{}>", resolved.display()));
                    }
                }
            }
            EnvVarSpec::CommandOutput { source, key, .. } => {
                let placeholder = match key {
                    Some(k) => format!("<COMMAND:{source}.{k}>"),
                    None => format!("<COMMAND:{source}>"),
                };
                entries.insert(var_name.clone(), placeholder);
            }
        }
    }

    let mut path_entries = Vec::new();
    for entry in &policy.environment.path {
        let expanded = expand_tilde(entry, host_home)?;
        path_entries.push(expanded.to_string_lossy().into_owned());
    }
    entries.insert("PATH".to_string(), path_entries.join(":"));

    entries.insert(
        "PWD".to_string(),
        chdir_target.to_string_lossy().into_owned(),
    );
    entries.insert("AGENTWRAP_SANDBOX".to_string(), "true".to_string());
    entries.remove("AGENTWRAP_PROFILES");

    Ok(DryRunEnvPlan {
        entries,
        env_files,
        dropped_vars,
    })
}

/// Resolves `env_files`, `variables`, `PATH`, `PWD`, `XDG_RUNTIME_DIR`, GPU primary env defaults,
/// and `AGENTWRAP_SANDBOX=true` on the host.
pub fn resolve_sandbox_env(
    policy: &Policy,
    primary_workspace: Option<&Path>,
    canon_cwd: &Path,
    host_home: &Path,
    uid: Uid,
    gpu_primary_env: &BTreeMap<String, String>,
    cmd_cache: &mut CommandCache,
) -> Result<BTreeMap<String, String>> {
    let mut env_map = BTreeMap::new();
    // Default sandbox-private XDG_RUNTIME_DIR and GPU primary hints (user env_files / variables override).
    env_map.insert(
        "XDG_RUNTIME_DIR".to_string(),
        format!("/run/user/{}", uid.as_raw()),
    );
    for (k, v) in gpu_primary_env {
        env_map.insert(k.clone(), v.clone());
    }

    for raw_file in &policy.environment.env_files {
        let path = resolve_env_file_path(raw_file, primary_workspace, host_home)?.ok_or_else(
            || {
                Error::runtime(format!(
                    "env_file '{raw_file}' requires a workspace, but no primary workspace is mounted"
                ))
            },
        )?;
        let mut content = read_host_secret_file(&path)?;
        let res = parse_env_file_into(&content, &path.display().to_string(), &mut env_map);
        content.zeroize();
        res?;
    }

    for (var_name, spec) in &policy.environment.variables {
        match spec {
            EnvVarSpec::Drop => {
                env_map.remove(var_name);
            }
            EnvVarSpec::Pass { required } => match std::env::var(var_name) {
                Ok(val) => {
                    env_map.insert(var_name.clone(), val);
                }
                Err(_) if *required => {
                    return Err(Error::runtime(format!(
                        "required host environment variable '{var_name}' is not set"
                    )));
                }
                Err(_) => {}
            },
            EnvVarSpec::Set { value, expand_tilde: expand } => {
                let resolved = if *expand {
                    expand_tilde(value, host_home)?
                        .to_string_lossy()
                        .into_owned()
                } else {
                    value.clone()
                };
                env_map.insert(var_name.clone(), resolved);
            }
            EnvVarSpec::File {
                path,
                trim,
                required,
            } => {
                let Some(resolved) = resolve_env_file_path(path, primary_workspace, host_home)?
                else {
                    if *required {
                        return Err(Error::runtime(format!(
                            "variable '{var_name}': required secret file '{path}' requires a workspace, but no primary workspace is mounted"
                        )));
                    }
                    continue;
                };
                match std::fs::symlink_metadata(&resolved) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if *required {
                            return Err(Error::runtime(format!(
                                "variable '{var_name}': required secret file '{}' not found",
                                resolved.display()
                            )));
                        }
                        continue;
                    }
                    Err(e) => {
                        return Err(Error::runtime(format!(
                            "variable '{var_name}': cannot stat '{}': {e}",
                            resolved.display()
                        )));
                    }
                }
                let mut content = read_host_secret_file(&resolved)?;
                if *trim {
                    let trimmed = content.trim().to_string();
                    content.zeroize();
                    content = trimmed;
                }
                env_map.insert(var_name.clone(), content);
            }
            EnvVarSpec::CommandOutput {
                source,
                key,
                required,
            } => {
                let val = cmd_cache.get_key(policy, source, key.as_deref())?;
                match val {
                    Some(v) => {
                        env_map.insert(var_name.clone(), v);
                    }
                    None if *required => {
                        return Err(Error::runtime(format!(
                            "variable '{var_name}': command '{source}' did not return required value"
                        )));
                    }
                    None => {}
                }
            }
        }
    }

    // Canonical PATH from environment.path.
    let mut path_entries = Vec::new();
    for entry in &policy.environment.path {
        let expanded = expand_tilde(entry, host_home)?;
        path_entries.push(expanded.to_string_lossy().into_owned());
    }
    env_map.insert("PATH".to_string(), path_entries.join(":"));

    // Compiled-in invariants: canonical PWD, AGENTWRAP_SANDBOX=true, never AGENTWRAP_PROFILES.
    env_map.insert("PWD".to_string(), canon_cwd.to_string_lossy().into_owned());
    env_map.insert("AGENTWRAP_SANDBOX".to_string(), "true".to_string());
    env_map.remove("AGENTWRAP_PROFILES");

    Ok(env_map)
}

fn resolve_env_file_path(
    raw: &str,
    primary_workspace: Option<&Path>,
    host_home: &Path,
) -> Result<Option<PathBuf>> {
    let path = if raw == ":workspace" {
        let Some(ws) = primary_workspace else {
            return Ok(None);
        };
        ws.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix(":workspace/") {
        let Some(ws) = primary_workspace else {
            return Ok(None);
        };
        ws.join(rest)
    } else {
        expand_tilde(raw, host_home)?
    };
    normalize_lexical(&path).map(Some)
}

/// Reads a host secret/env file with `O_NOFOLLOW` and `64 KiB` cap, failing closed on any symlink component.
fn read_host_secret_file(path: &Path) -> Result<String> {
    reject_any_symlink_component(path)?;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| Error::runtime(format!("cannot open '{}' (O_NOFOLLOW): {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| Error::runtime(format!("cannot stat '{}': {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Error::runtime(format!(
            "'{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() as usize > MAX_SECRET_FILE_BYTES {
        return Err(Error::runtime(format!(
            "'{}' exceeds {MAX_SECRET_FILE_BYTES} byte cap",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    if let Err(e) = file
        .take((MAX_SECRET_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
    {
        buf.zeroize();
        return Err(Error::runtime(format!(
            "cannot read '{}': {e}",
            path.display()
        )));
    }
    if buf.len() > MAX_SECRET_FILE_BYTES {
        buf.zeroize();
        return Err(Error::runtime(format!(
            "'{}' exceeds {MAX_SECRET_FILE_BYTES} byte cap",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        let mut raw = e.into_bytes();
        raw.zeroize();
        Error::runtime(format!("'{}' is not valid UTF-8", path.display()))
    })
}

fn reject_any_symlink_component(path: &Path) -> Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if cur == Path::new("/") {
            continue;
        }
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            Error::runtime(format!("cannot stat '{}': {e}", cur.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(Error::runtime(format!(
                "refusing symlink component '{}' while reading host file '{}'",
                cur.display(),
                path.display()
            )));
        }
    }
    Ok(())
}

fn parse_env_file_into(
    content: &str,
    label: &str,
    out: &mut BTreeMap<String, String>,
) -> Result<()> {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, val) = trimmed.split_once('=').ok_or_else(|| {
            Error::usage(format!("{label}:{}: expected KEY=VALUE line", idx + 1))
        })?;
        let key = key.trim();
        if !is_valid_env_name(key) {
            return Err(Error::usage(format!(
                "{label}:{}: invalid environment variable name '{key}'",
                idx + 1
            )));
        }
        if is_reserved_env_name(key) {
            return Err(Error::usage(format!(
                "{label}:{}: reserved environment variable '{key}' is forbidden in env_files",
                idx + 1
            )));
        }
        out.insert(key.to_string(), val.to_string());
    }
    Ok(())
}

fn execute_command_spec(name: &str, spec: &CommandSpec) -> Result<String> {
    let mut cmd = match &spec.exec {
        CommandExec::Argv(argv) => {
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..]);
            c
        }
        CommandExec::Shell(script) => {
            let mut c = Command::new("/bin/bash");
            c.args(["-euo", "pipefail", "-c", script]);
            c
        }
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Put command in its own process group so timeout kills grandchildren holding stdout open.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| {
        Error::runtime(format!("failed to spawn environment command '{name}': {e}"))
    })?;
    let child_pid = child.id() as i32;
    let pidfd = try_pidfd_open(child_pid);

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| Error::runtime(format!("command '{name}': missing stdout pipe")))?;
    let max_bytes = spec.max_output_bytes;
    let reader = std::thread::spawn(move || -> std::io::Result<(Vec<u8>, bool)> {
        let mut buf = Vec::new();
        stdout_pipe
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)?;
        let overflow = buf.len() > max_bytes;
        Ok((buf, overflow))
    });

    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    unsafe {
                        libc::kill(-child_pid, libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Ok(Ok((mut buf, _))) = reader.join() {
                        buf.zeroize();
                    }
                    return Err(Error::runtime(format!(
                        "environment command '{name}' timed out after {}s",
                        spec.timeout_secs
                    )));
                }
                if let Some(ref pfd) = pidfd {
                    let rem_ms = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .min(i32::MAX as u128) as libc::c_int;
                    let mut pollfd = libc::pollfd {
                        fd: pfd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pollfd, 1, rem_ms.max(1)) };
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            Err(e) => {
                unsafe {
                    libc::kill(-child_pid, libc::SIGKILL);
                }
                let _ = child.kill();
                return Err(Error::runtime(format!(
                    "failed waiting for environment command '{name}': {e}"
                )));
            }
        }
    };

    let (mut buf, overflow) = reader
        .join()
        .map_err(|_| Error::runtime(format!("reader thread panicked for command '{name}'")))?
        .map_err(|e| Error::runtime(format!("failed reading stdout of command '{name}': {e}")))?;

    if !status.success() {
        buf.zeroize();
        let reason = match (status.code(), status.signal()) {
            (Some(c), _) => format!("exit code {c}"),
            (None, Some(sig)) => format!("signal {sig}"),
            (None, None) => "unknown status".to_string(),
        };
        return Err(Error::runtime(format!(
            "environment command '{name}' failed ({reason})"
        )));
    }
    if overflow {
        buf.zeroize();
        return Err(Error::runtime(format!(
            "environment command '{name}' stdout exceeded {max_bytes} byte cap"
        )));
    }

    String::from_utf8(buf).map_err(|_| {
        Error::runtime(format!(
            "environment command '{name}' produced non-UTF-8 stdout"
        ))
    })
}

fn parse_command_output(
    name: &str,
    format: CommandFormat,
    stdout: &str,
) -> Result<CachedCommandOutput> {
    match format {
        CommandFormat::Text => Ok(CachedCommandOutput::Text(stdout.trim().to_string())),
        CommandFormat::Json => {
            let val: serde_json::Value = serde_json::from_str(stdout).map_err(|_| {
                Error::runtime(format!(
                    "environment command '{name}' did not produce valid JSON"
                ))
            })?;
            let obj = val.as_object().ok_or_else(|| {
                Error::runtime(format!(
                    "environment command '{name}' JSON output must be a top-level object"
                ))
            })?;
            let mut map = BTreeMap::new();
            for (k, v) in obj {
                // Skip non-string fields (e.g. `"Version": 1` in AWS credential-process JSON).
                if let Some(s) = v.as_str() {
                    map.insert(k.clone(), s.to_string());
                }
            }
            Ok(CachedCommandOutput::Map(map))
        }
        CommandFormat::Env => {
            let mut map = BTreeMap::new();
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let Some((k, v)) = trimmed.split_once('=') else {
                    return Err(Error::runtime(format!(
                        "environment command '{name}' produced malformed KEY=VALUE line"
                    )));
                };
                map.insert(k.trim().to_string(), v.to_string());
            }
            Ok(CachedCommandOutput::Map(map))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        EnvironmentConfig, FilesystemConfig, GpuConfig, NetworkConfig, NetworkMode,
        WorkspaceConfig, WorkspacePrimary,
    };

    fn test_policy(commands: BTreeMap<String, CommandSpec>, variables: BTreeMap<String, EnvVarSpec>) -> Policy {
        Policy {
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
                path: vec!["/usr/bin".to_string(), "/bin".to_string()],
                env_files: vec![],
                variables,
                commands,
            },
            protected_config_dirs: vec![],
        }
    }

    #[test]
    fn command_runs_lazily_and_at_most_once() {
        let tmp = tempfile::tempdir().unwrap();
        let counter_file = tmp.path().join("count");
        let mut commands = BTreeMap::new();
        commands.insert(
            "creds".to_string(),
            CommandSpec {
                exec: CommandExec::Shell(format!(
                    "printf x >> '{}'; printf '{{\"a\":\"1\",\"b\":\"2\"}}'",
                    counter_file.display()
                )),
                format: CommandFormat::Json,
                timeout_secs: 5,
                max_output_bytes: 1024,
            },
        );
        commands.insert(
            "unused".to_string(),
            CommandSpec {
                exec: CommandExec::Shell("exit 1".to_string()),
                format: CommandFormat::Text,
                timeout_secs: 5,
                max_output_bytes: 1024,
            },
        );
        let mut vars = BTreeMap::new();
        vars.insert(
            "A".to_string(),
            EnvVarSpec::CommandOutput {
                source: "creds".to_string(),
                key: Some("a".to_string()),
                required: true,
            },
        );
        vars.insert(
            "B".to_string(),
            EnvVarSpec::CommandOutput {
                source: "creds".to_string(),
                key: Some("b".to_string()),
                required: true,
            },
        );

        let pol = test_policy(commands, vars);
        let mut cache = CommandCache::default();
        let empty_gpu = BTreeMap::new();
        let env = resolve_sandbox_env(&pol, Some(tmp.path()), tmp.path(), tmp.path(), Uid::from_raw(1000), &empty_gpu, &mut cache).unwrap();
        assert_eq!(env.get("A").map(String::as_str), Some("1"));
        assert_eq!(env.get("B").map(String::as_str), Some("2"));
        assert_eq!(env.get("AGENTWRAP_SANDBOX").map(String::as_str), Some("true"));
        assert_eq!(env.get("XDG_RUNTIME_DIR").map(String::as_str), Some("/run/user/1000"));
        assert_eq!(std::fs::read_to_string(&counter_file).unwrap(), "x");
    }

    #[test]
    fn set_var_expands_tilde_only_when_opted_in() {
        let home = Path::new("/home/alice");
        let mut vars = BTreeMap::new();
        vars.insert(
            "LITERAL".to_string(),
            EnvVarSpec::Set {
                value: "~/.terraform.d/plugin-cache".to_string(),
                expand_tilde: false,
            },
        );
        vars.insert(
            "EXPANDED".to_string(),
            EnvVarSpec::Set {
                value: "~/.terraform.d/plugin-cache".to_string(),
                expand_tilde: true,
            },
        );
        let pol = test_policy(BTreeMap::new(), vars);
        let mut cache = CommandCache::default();
        let empty_gpu = BTreeMap::new();
        let env = resolve_sandbox_env(&pol, Some(home), home, home, Uid::from_raw(1000), &empty_gpu, &mut cache).unwrap();
        assert_eq!(env.get("LITERAL").map(String::as_str), Some("~/.terraform.d/plugin-cache"));
        assert_eq!(
            env.get("EXPANDED").map(String::as_str),
            Some("/home/alice/.terraform.d/plugin-cache")
        );
    }

    #[test]
    fn rejects_reserved_key_in_env_file() {
        let mut map = BTreeMap::new();
        assert!(parse_env_file_into("AGENTWRAP_SANDBOX=false\n", "test.env", &mut map).is_err());
        assert!(parse_env_file_into("PATH=/tmp\n", "test.env", &mut map).is_err());
        assert!(parse_env_file_into("FOO=bar\n# comment\n", "test.env", &mut map).is_ok());
        assert_eq!(map.get("FOO").map(String::as_str), Some("bar"));
    }

    #[test]
    fn dry_run_env_omits_unset_optional_pass_and_redacts_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = tmp.path().join("tok");
        std::fs::write(&existing, "super-secret-value\n").unwrap();

        let mut vars = BTreeMap::new();
        vars.insert("HOME".to_string(), EnvVarSpec::Pass { required: false });
        vars.insert(
            "AGENTWRAP_DEFINITELY_UNSET_OPT_VAR".to_string(),
            EnvVarSpec::Pass { required: false },
        );
        vars.insert(
            "AGENTWRAP_DEFINITELY_UNSET_REQ_VAR".to_string(),
            EnvVarSpec::Pass { required: true },
        );
        vars.insert(
            "SET_LIT".to_string(),
            EnvVarSpec::Set {
                value: "~/dir".to_string(),
                expand_tilde: true,
            },
        );
        vars.insert(
            "FROM_FILE".to_string(),
            EnvVarSpec::File {
                path: existing.display().to_string(),
                trim: true,
                required: true,
            },
        );
        vars.insert(
            "FROM_MISSING_OPT_FILE".to_string(),
            EnvVarSpec::File {
                path: tmp.path().join("nope").display().to_string(),
                trim: true,
                required: false,
            },
        );
        vars.insert(
            "FROM_CMD".to_string(),
            EnvVarSpec::CommandOutput {
                source: "aws_creds".to_string(),
                key: Some("AccessKeyId".to_string()),
                required: true,
            },
        );
        vars.insert("DROPPED".to_string(), EnvVarSpec::Drop);

        let mut pol = test_policy(BTreeMap::new(), vars);
        pol.environment.env_files = vec![":workspace/.env".to_string()];

        let empty_gpu = BTreeMap::new();
        let plan = plan_dry_run_env(&pol, Some(tmp.path()), tmp.path(), tmp.path(), Uid::from_raw(1000), &empty_gpu).unwrap();
        if std::env::var_os("HOME").is_some() {
            assert_eq!(plan.entries.get("HOME").map(String::as_str), Some("<PASSTHROUGH>"));
        }
        assert!(!plan.entries.contains_key("AGENTWRAP_DEFINITELY_UNSET_OPT_VAR"));
        assert_eq!(
            plan.entries.get("AGENTWRAP_DEFINITELY_UNSET_REQ_VAR").map(String::as_str),
            Some("<PASSTHROUGH:MISSING_REQUIRED>")
        );
        assert_eq!(
            plan.entries.get("SET_LIT").map(String::as_str),
            Some(tmp.path().join("dir").to_string_lossy().as_ref())
        );
        assert_eq!(
            plan.entries.get("FROM_FILE").map(String::as_str),
            Some(format!("<FILE:{}>", existing.display()).as_str())
        );
        assert!(!plan.entries.contains_key("FROM_MISSING_OPT_FILE"));
        assert_eq!(
            plan.entries.get("FROM_CMD").map(String::as_str),
            Some("<COMMAND:aws_creds.AccessKeyId>")
        );
        assert!(!plan.entries.contains_key("DROPPED"));
        assert_eq!(plan.dropped_vars, vec!["DROPPED".to_string()]);
        assert_eq!(plan.env_files, vec![tmp.path().join(".env")]);
        assert_eq!(plan.entries.get("AGENTWRAP_SANDBOX").map(String::as_str), Some("true"));
    }

    #[test]
    fn file_var_trims_leading_and_trailing_whitespace_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("token");
        std::fs::write(&secret, "  \tmy-secret\r\n  ").unwrap();

        let mut vars = BTreeMap::new();
        vars.insert(
            "TRIMMED".to_string(),
            EnvVarSpec::File {
                path: secret.display().to_string(),
                trim: true,
                required: true,
            },
        );
        vars.insert(
            "RAW".to_string(),
            EnvVarSpec::File {
                path: secret.display().to_string(),
                trim: false,
                required: true,
            },
        );

        let pol = test_policy(BTreeMap::new(), vars);
        let mut cache = CommandCache::default();
        let empty_gpu = BTreeMap::new();
        let env = resolve_sandbox_env(&pol, Some(tmp.path()), tmp.path(), tmp.path(), Uid::from_raw(1000), &empty_gpu, &mut cache).unwrap();
        assert_eq!(env.get("TRIMMED").map(String::as_str), Some("my-secret"));
        assert_eq!(env.get("RAW").map(String::as_str), Some("  \tmy-secret\r\n  "));
    }

    #[test]
    fn command_inherits_caller_env() {
        let spec = CommandSpec {
            exec: CommandExec::Shell("printf '%s' \"$CARGO_PKG_NAME\"".to_string()),
            format: CommandFormat::Text,
            timeout_secs: 5,
            max_output_bytes: 1024,
        };
        let out = execute_command_spec("env_inherit_test", &spec).unwrap();
        assert_eq!(out, env!("CARGO_PKG_NAME"));
    }

    #[test]
    fn env_resolution_without_primary_workspace_handles_workspace_file_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        std::fs::write(home.join("home_secret"), "from-home\n").unwrap();
        // Stray file in $HOME must never be read via :workspace/secret when primary_workspace is None.
        std::fs::write(home.join("secret"), "must-not-read\n").unwrap();

        let mut vars = BTreeMap::new();
        vars.insert(
            "FROM_HOME".to_string(),
            EnvVarSpec::File {
                path: "~/home_secret".to_string(),
                trim: true,
                required: true,
            },
        );
        vars.insert(
            "OPT_WS".to_string(),
            EnvVarSpec::File {
                path: ":workspace/secret".to_string(),
                trim: true,
                required: false,
            },
        );

        let pol = test_policy(BTreeMap::new(), vars);
        let mut cache = CommandCache::default();
        let empty_gpu = BTreeMap::new();
        let env = resolve_sandbox_env(&pol, None, home, home, Uid::from_raw(1000), &empty_gpu, &mut cache).unwrap();
        assert_eq!(env.get("FROM_HOME").map(String::as_str), Some("from-home"));
        assert!(!env.contains_key("OPT_WS"));

        // Required :workspace file fails closed when no primary workspace is mounted.
        let mut req_pol = pol.clone();
        req_pol.environment.variables.insert(
            "REQ_WS".to_string(),
            EnvVarSpec::File {
                path: ":workspace/secret".to_string(),
                trim: true,
                required: true,
            },
        );
        assert!(resolve_sandbox_env(&req_pol, None, home, home, Uid::from_raw(1000), &empty_gpu, &mut cache).is_err());

        let dry = plan_dry_run_env(&req_pol, None, home, home, Uid::from_raw(1000), &empty_gpu).unwrap();
        assert_eq!(
            dry.entries.get("REQ_WS").map(String::as_str),
            Some("<FILE::workspace/secret:NO_WORKSPACE_REQUIRED>")
        );

        // :workspace env_file fails closed when no primary workspace is mounted.
        let mut env_file_pol = pol;
        env_file_pol.environment.env_files = vec![":workspace/.env".to_string()];
        assert!(resolve_sandbox_env(&env_file_pol, None, home, home, Uid::from_raw(1000), &empty_gpu, &mut cache).is_err());
        assert!(plan_dry_run_env(&env_file_pol, None, home, home, Uid::from_raw(1000), &empty_gpu).is_err());
    }

    #[test]
    fn xdg_runtime_dir_and_gpu_primary_env_respect_user_overrides_and_drops() {
        let home = Path::new("/home/alice");
        let gpu_env = BTreeMap::from([
            ("DRI_PRIME".to_string(), "pci-0000_01_00_0".to_string()),
            ("MESA_VK_DEVICE_SELECT".to_string(), "1002:73df!".to_string()),
        ]);

        // Default: XDG_RUNTIME_DIR and GPU primary env vars are injected.
        let pol_default = test_policy(BTreeMap::new(), BTreeMap::new());
        let mut cache = CommandCache::default();
        let env_def = resolve_sandbox_env(
            &pol_default,
            None,
            home,
            home,
            Uid::from_raw(1042),
            &gpu_env,
            &mut cache,
        )
        .unwrap();
        assert_eq!(env_def.get("XDG_RUNTIME_DIR").map(String::as_str), Some("/run/user/1042"));
        assert_eq!(env_def.get("DRI_PRIME").map(String::as_str), Some("pci-0000_01_00_0"));
        assert_eq!(env_def.get("MESA_VK_DEVICE_SELECT").map(String::as_str), Some("1002:73df!"));

        // Explicit user set/drop overrides both XDG_RUNTIME_DIR and GPU primary vars.
        let vars = BTreeMap::from([
            ("XDG_RUNTIME_DIR".to_string(), EnvVarSpec::Drop),
            (
                "DRI_PRIME".to_string(),
                EnvVarSpec::Set {
                    value: "0".to_string(),
                    expand_tilde: false,
                },
            ),
            ("MESA_VK_DEVICE_SELECT".to_string(), EnvVarSpec::Drop),
        ]);
        let pol_override = test_policy(BTreeMap::new(), vars);
        let env_ov = resolve_sandbox_env(
            &pol_override,
            None,
            home,
            home,
            Uid::from_raw(1042),
            &gpu_env,
            &mut cache,
        )
        .unwrap();
        assert!(!env_ov.contains_key("XDG_RUNTIME_DIR"));
        assert_eq!(env_ov.get("DRI_PRIME").map(String::as_str), Some("0"));
        assert!(!env_ov.contains_key("MESA_VK_DEVICE_SELECT"));

        let dry_ov = plan_dry_run_env(
            &pol_override,
            None,
            home,
            home,
            Uid::from_raw(1042),
            &gpu_env,
        )
        .unwrap();
        assert!(!dry_ov.entries.contains_key("XDG_RUNTIME_DIR"));
        assert_eq!(dry_ov.entries.get("DRI_PRIME").map(String::as_str), Some("0"));
        assert!(!dry_ov.entries.contains_key("MESA_VK_DEVICE_SELECT"));
    }

    #[test]
    fn command_timeout_kills_grandchild_holding_stdout() {
        let spec = CommandSpec {
            exec: CommandExec::Shell("sleep 30 & wait".to_string()),
            format: CommandFormat::Text,
            timeout_secs: 1,
            max_output_bytes: 1024,
        };
        let t0 = Instant::now();
        let err = execute_command_spec("hang_test", &spec).unwrap_err();
        assert!(err.to_string().contains("timed out"));
        assert!(
            t0.elapsed() < Duration::from_secs(4),
            "timeout hung waiting for grandchild stdout: {:?}",
            t0.elapsed()
        );
    }
}
