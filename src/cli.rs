use std::collections::HashSet;
use std::fmt;

use crate::error::{Error, Result};
use crate::policy::{
    AudioMode, GpuDeviceSelector, GpuMode, GpuPrimarySelector, HeadlessGui, NetworkMode,
    ProfileRef,
};
use crate::session::SessionFeatures;

/// Validated 32-lowercase-hex Phase 1 -> Phase 2 handoff identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffId(String);

impl HandoffId {
    pub fn parse(raw: &str) -> Result<Self> {
        if !is_valid_handoff_id(raw) {
            return Err(Error::usage(
                "--handoff-id must be exactly 32 lowercase hex characters",
            ));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HandoffId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Closed set of path override modes accepted on the CLI (`-r`, `-w`, `-d`, `--deny-file`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdhocPathMode {
    Read,
    Write,
    Deny,
    DenyFile,
}

/// Ad-hoc CLI override applied left-to-right on top of merged profiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdhocOverride {
    Path { key: String, mode: AdhocPathMode },
    EnvPass(String),
    EnvSet(String, String),
    EnvFile(String),
    WorkspaceRo,
}

/// Command and arguments to execute inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInvocation {
    pub program: String,
    pub args: Vec<String>,
}

/// Parsed CLI mode and options (illegal mode/command combinations are unrepresentable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Run {
        policy: Box<PolicyArgs>,
        command: CommandInvocation,
    },
    HandoffPhase2(HandoffId),
    InternalSession {
        features: SessionFeatures,
        command: CommandInvocation,
    },

    DryRun {
        policy: Box<PolicyArgs>,
        command: Option<CommandInvocation>,
    },
    Show {
        policy: Box<PolicyArgs>,
        full: bool,
    },
    Check(Box<PolicyArgs>),
    List,

    PrintPaths,
    Version,
    Help,
}

/// Policy-selection and ad-hoc override flags shared by `--check`, `--dry-run`, and live runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyArgs {
    pub profiles: Vec<ProfileRef>,
    pub no_env_profiles: bool,
    pub overrides: Vec<AdhocOverride>,
    pub net_mode: Option<NetworkMode>,
    pub gpu_mode: Option<GpuMode>,
    pub gpu_device: Option<GpuDeviceSelector>,
    pub gpu_primary: Option<GpuPrimarySelector>,
    pub headless_gui: Option<HeadlessGui>,
    pub audio_mode: Option<AudioMode>,
    pub workspace_cwd: bool,
}

#[derive(Default)]
struct ParserState {
    policy: PolicyArgs,
    seen_profiles: HashSet<ProfileRef>,
    ro_set: bool,
    check_mode: bool,
    dry_run: bool,
    show_mode: bool,
    full_mode: bool,
}

/// Strict left-to-right CLI parser matching `docs/cli.md`.
pub fn parse_args<I, S>(argv: I) -> Result<CliAction>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = argv.into_iter().map(Into::into).collect();
    if let Some(action) = check_internal_session(&args)? {
        return Ok(action);
    }
    if let Some(action) = check_phase2_handoff(&args)? {
        return Ok(action);
    }

    let mut state = ParserState::default();
    let mut command = None;
    let mut i = 1;

    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') || arg == "-" {
            command = Some(CommandInvocation {
                program: arg.clone(),
                args: args[i + 1..].to_vec(),
            });
            break;
        }
        if arg == "--" {
            return Err(Error::usage(
                "'--' is not an agentwrap delimiter; pass <COMMAND> directly after options",
            ));
        }

        if let Some(early) = match_standalone_flag(arg, &args)? {
            return Ok(early);
        }

        i = parse_option(arg, &args, i, &mut state)?;
    }

    let mode_count = usize::from(state.check_mode)
        + usize::from(state.dry_run)
        + usize::from(state.show_mode);
    if mode_count > 1 {
        return Err(Error::usage(
            "--check, --show, and --dry-run cannot be used together",
        ));
    }
    if state.full_mode && !state.show_mode {
        return Err(Error::usage("--full can only be used with --show"));
    }
    if state.policy.gpu_mode == Some(GpuMode::None)
        && (state.policy.gpu_device.is_some()
            || state.policy.gpu_primary.is_some()
            || matches!(
                state.policy.headless_gui,
                Some(HeadlessGui::Builtin | HeadlessGui::Command(_))
            ))
    {
        return Err(Error::usage(
            "--gpu none cannot be combined with --gpu-device, --gpu-primary, or active --headless-gui",
        ));
    }
    if state.check_mode {
        if command.is_some() {
            return Err(Error::usage("--check does not accept a <COMMAND>"));
        }
        return Ok(CliAction::Check(Box::new(state.policy)));
    }
    if state.show_mode {
        if command.is_some() {
            return Err(Error::usage("--show does not accept a <COMMAND>"));
        }
        return Ok(CliAction::Show {
            policy: Box::new(state.policy),
            full: state.full_mode,
        });
    }
    if state.dry_run {
        return Ok(CliAction::DryRun {
            policy: Box::new(state.policy),
            command,
        });
    }
    let command = command.ok_or_else(|| Error::usage("missing <COMMAND> (use --help for usage)"))?;
    Ok(CliAction::Run {
        policy: Box::new(state.policy),
        command,
    })
}

fn check_internal_session(args: &[String]) -> Result<Option<CliAction>> {
    if args.get(1).map(String::as_str) != Some("--internal-session") {
        return Ok(None);
    }
    let mut gui = false;
    let mut audio = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--gui" => {
                if gui {
                    return Err(Error::usage("--internal-session: duplicate --gui"));
                }
                gui = true;
                i += 1;
            }
            "--audio" => {
                if audio {
                    return Err(Error::usage("--internal-session: duplicate --audio"));
                }
                audio = true;
                i += 1;
            }
            "--" => {
                i += 1;
                break;
            }
            other => {
                return Err(Error::usage(format!(
                    "--internal-session: unknown flag '{other}' (expected --gui, --audio, or --)"
                )));
            }
        }
    }
    let features = SessionFeatures { gui, audio };
    if !features.any() {
        return Err(Error::usage(
            "--internal-session requires at least one of --gui or --audio",
        ));
    }
    let program = args
        .get(i)
        .ok_or_else(|| Error::usage("--internal-session requires '-- <COMMAND>'"))?
        .clone();
    Ok(Some(CliAction::InternalSession {
        features,
        command: CommandInvocation {
            program,
            args: args[i + 1..].to_vec(),
        },
    }))
}

fn check_phase2_handoff(args: &[String]) -> Result<Option<CliAction>> {
    let has_handoff = args
        .iter()
        .skip(1)
        .take_while(|a| a.starts_with('-'))
        .any(|a| a == "--handoff-id" || a.starts_with("--handoff-id="));

    if !has_handoff {
        return Ok(None);
    }

    if args.len() != 2 {
        return Err(Error::usage(
            "--handoff-id is an internal flag and must be passed as the sole argument",
        ));
    }
    let raw = args[1]
        .strip_prefix("--handoff-id=")
        .ok_or_else(|| Error::usage("invalid --handoff-id format"))?;
    Ok(Some(CliAction::HandoffPhase2(HandoffId::parse(raw)?)))
}

fn is_valid_handoff_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn match_standalone_flag(arg: &str, args: &[String]) -> Result<Option<CliAction>> {
    let action = match arg {
        "-h" | "--help" => CliAction::Help,
        "-V" | "--version" => CliAction::Version,
        "--print-paths" => CliAction::PrintPaths,
        "--list" => CliAction::List,
        _ => return Ok(None),
    };
    if args.len() > 2 && !matches!(action, CliAction::Help | CliAction::Version) {
        return Err(Error::usage(format!(
            "{arg} cannot be combined with other options or commands"
        )));
    }
    Ok(Some(action))
}

fn parse_option(arg: &str, args: &[String], idx: usize, state: &mut ParserState) -> Result<usize> {
    let (flag, inline_val) = arg
        .strip_prefix("--")
        .and_then(|_| arg.split_once('='))
        .map_or((arg, None), |(k, v)| (k, Some(v)));
    match flag {
        "-p" | "--profile" => {
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            append_profile_list(
                &val,
                &mut state.policy.profiles,
                &mut state.seen_profiles,
                "-p/--profile",
            )?;
            Ok(next)
        }
        "--no-env-profiles" => {
            reject_inline(flag, inline_val)?;
            state.policy.no_env_profiles = true;
            Ok(idx + 1)
        }
        "-r" | "--read" | "-w" | "--write" | "-d" | "--deny" | "--deny-file" => {
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            let mode = match flag {
                "-r" | "--read" => AdhocPathMode::Read,
                "-w" | "--write" => AdhocPathMode::Write,
                "-d" | "--deny" => AdhocPathMode::Deny,
                "--deny-file" => AdhocPathMode::DenyFile,
                _ => unreachable!(),
            };
            state
                .policy
                .overrides
                .push(AdhocOverride::Path { key: val, mode });
            Ok(next)
        }
        "-e" | "--env" => {
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            push_env_override(val, &mut state.policy.overrides)?;
            Ok(next)
        }
        "--env-file" => {
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.overrides.push(AdhocOverride::EnvFile(val));
            Ok(next)
        }
        "--net" => {
            if state.policy.net_mode.is_some() {
                return Err(Error::usage("--net may only be specified once"));
            }
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.net_mode = Some(NetworkMode::parse(&val)?);
            Ok(next)
        }
        "--gpu" => {
            if state.policy.gpu_mode.is_some() {
                return Err(Error::usage("--gpu may only be specified once"));
            }
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.gpu_mode = Some(GpuMode::parse(&val)?);
            Ok(next)
        }
        "--gpu-device" => {
            if state.policy.gpu_device.is_some() {
                return Err(Error::usage("--gpu-device may only be specified once"));
            }
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.gpu_device = Some(GpuDeviceSelector::parse(&val)?);
            Ok(next)
        }
        "--gpu-primary" => {
            if state.policy.gpu_primary.is_some() {
                return Err(Error::usage("--gpu-primary may only be specified once"));
            }
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.gpu_primary = Some(GpuPrimarySelector::parse(&val)?);
            Ok(next)
        }
        "--headless-gui" => {
            if state.policy.headless_gui.is_some() {
                return Err(Error::usage("--headless-gui may only be specified once"));
            }
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.headless_gui = Some(HeadlessGui::parse_scalar(&val)?);
            Ok(next)
        }
        "--audio" => {
            if state.policy.audio_mode.is_some() {
                return Err(Error::usage("--audio may only be specified once"));
            }
            let (val, next) = take_value(flag, inline_val, args, idx)?;
            state.policy.audio_mode = Some(AudioMode::parse(&val)?);
            Ok(next)
        }
        "--ro" => {
            reject_inline(flag, inline_val)?;
            if state.ro_set {
                return Err(Error::usage("--ro may only be specified once"));
            }
            state.ro_set = true;
            state.policy.overrides.push(AdhocOverride::WorkspaceRo);
            Ok(idx + 1)
        }
        "--cwd" => {
            reject_inline(flag, inline_val)?;
            if state.policy.workspace_cwd {
                return Err(Error::usage("--cwd may only be specified once"));
            }
            state.policy.workspace_cwd = true;
            Ok(idx + 1)
        }
        "--show" => {
            reject_inline(flag, inline_val)?;
            state.show_mode = true;
            Ok(idx + 1)
        }
        "--full" => {
            reject_inline(flag, inline_val)?;
            state.full_mode = true;
            Ok(idx + 1)
        }
        "--dry-run" => {
            reject_inline(flag, inline_val)?;
            state.dry_run = true;
            Ok(idx + 1)
        }
        "--check" => {
            reject_inline(flag, inline_val)?;
            state.check_mode = true;
            Ok(idx + 1)
        }
        _ => Err(Error::usage(format!("unknown option '{arg}'"))),
    }
}

fn reject_inline(flag: &str, inline_val: Option<&str>) -> Result<()> {
    if inline_val.is_some() {
        return Err(Error::usage(format!("{flag} does not accept a value")));
    }
    Ok(())
}

fn take_value(
    flag: &str,
    inline_val: Option<&str>,
    args: &[String],
    idx: usize,
) -> Result<(String, usize)> {
    if let Some(val) = inline_val {
        if val.is_empty() {
            return Err(Error::usage(format!("{flag} requires a non-empty value")));
        }
        return Ok((val.to_string(), idx + 1));
    }
    let next_idx = idx + 1;
    let val = args
        .get(next_idx)
        .ok_or_else(|| Error::usage(format!("{flag} requires a value")))?;
    if val.is_empty() {
        return Err(Error::usage(format!("{flag} requires a non-empty value")));
    }
    Ok((val.clone(), next_idx + 1))
}

fn push_env_override(raw: String, out: &mut Vec<AdhocOverride>) -> Result<()> {
    let (key, val) = match raw.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (raw.as_str(), None),
    };
    if !crate::policy::is_valid_env_name(key) {
        return Err(Error::usage(format!("invalid environment variable name '{key}'")));
    }
    if crate::policy::is_reserved_env_name(key) {
        return Err(Error::usage(format!(
            "reserved environment variable '{key}' cannot be set via -e/--env"
        )));
    }
    match val {
        Some(v) => out.push(AdhocOverride::EnvSet(key.to_string(), v.to_string())),
        None => out.push(AdhocOverride::EnvPass(raw)),
    }
    Ok(())
}

/// Parses a comma-separated profile list, rejecting empty segments, whitespace, and duplicates.
pub fn append_profile_list(
    raw: &str,
    out: &mut Vec<ProfileRef>,
    seen: &mut HashSet<ProfileRef>,
    source: &str,
) -> Result<()> {
    if raw.is_empty() {
        return Err(Error::usage(format!("{source} cannot be empty")));
    }
    for segment in raw.split(',') {
        if segment.is_empty() || segment.trim() != segment {
            return Err(Error::usage(format!(
                "malformed profile list in {source}: empty segment or whitespace"
            )));
        }
        let pref = ProfileRef::parse(segment).map_err(|_| {
            Error::usage(format!("invalid profile name '{segment}' in {source}"))
        })?;
        if !seen.insert(pref.clone()) {
            return Err(Error::usage(format!(
                "duplicate profile '{pref}' in {source}"
            )));
        }
        out.push(pref);
    }
    Ok(())
}

pub fn usage_text() -> String {
    format!(
        "agentwrap {version}\n\
         \n\
         Usage:\n\
         \x20 agentwrap [OPTIONS] <COMMAND> [COMMAND_ARGS...]\n\
         \x20 agentwrap [OPTIONS] --show [--full]\n\
         \x20 agentwrap [OPTIONS] --dry-run [COMMAND [COMMAND_ARGS...]]\n\
         \x20 agentwrap [OPTIONS] --check\n\
         \x20 agentwrap --list\n\
         \x20 agentwrap --help | --version\n\
         \n\
         Policy Selection:\n\
         \x20 -p, --profile <name[,...]>     Composable profile(s) from profiles/<name>.yaml\n\
         \x20     --no-env-profiles          Ignore host AGENTWRAP_PROFILES\n\
         \n\
         Ad-Hoc Overrides:\n\
         \x20 -r, --read <path>              Add read-only bind (if_missing: skip)\n\
         \x20 -w, --write <path>             Add read-write bind (if_missing: skip)\n\
         \x20 -d, --deny <path>              Add deny mask (exact: reserve dir; glob: skip)\n\
         \x20     --deny-file <path>         Add exact deny mask reserving missing file\n\
         \x20 -e, --env <VAR|VAR=VALUE>      Pass through or set sandbox env variable\n\
         \x20     --env-file <path>          Append KEY=VALUE file loaded on host\n\
         \x20     --net <isolated|none|host> Override network.mode\n\
         \x20     --gpu <none|render>        Override gpu.mode\n\
         \x20     --gpu-device <selector>    Expose specific GPU(s) (implies --gpu render)\n\
         \x20     --gpu-primary <selector>   Select primary GPU env hints (implies --gpu render)\n\
         \x20     --headless-gui <mode|path> Override gpu.headless_gui (builtin, none, or wrapper path)\n\
         \x20     --audio <none|virtual>     Override audio.mode (isolated virtual sink & monitor)\n\
         \x20     --ro                       Mount all workspace roots read-only\n\
         \x20     --cwd                      Use launch cwd without walking up to .git\n\
         \n\
         Introspection:\n\
         \x20     --show                     Print merged policy YAML (compact by default)\n\
         \x20     --full                     With --show, include all defaults and expanded forms\n\
         \x20     --dry-run                  Print exact bwrap args, --args payload, and envp\n\
         \x20     --check                    Validate defaults and selected (or all) configs\n\
         \x20     --list                     List discovered profiles\n\
         \x20     --print-paths              Print compile-time PREFIX-derived paths\n\
         \x20 -h, --help                     Print help and exit\n\
         \x20 -V, --version                  Print version and exit\n",
        version = env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_strictly_at_first_command_token() {
        let action = parse_args([
            "agentwrap",
            "-p",
            "pi",
            "-p",
            "ro,aws,system:rust",
            "/usr/bin/pi",
            "-p",
            "explain",
            "--",
            "--flag",
        ])
        .unwrap();

        match action {
            CliAction::Run { policy, command } => {
                let names: Vec<String> = policy.profiles.iter().map(ToString::to_string).collect();
                assert_eq!(names, vec!["pi", "ro", "aws", "system:rust"]);
                assert_eq!(command.program, "/usr/bin/pi");
                assert_eq!(command.args, vec!["-p", "explain", "--", "--flag"]);
            }
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn rejects_double_dash_before_command() {
        assert!(parse_args(["agentwrap", "--", "/bin/true"]).is_err());
    }

    #[test]
    fn rejects_duplicate_or_malformed_profiles() {
        assert!(parse_args(["agentwrap", "-p", "a", "-p", "a", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "-p", "ro,ro", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "-p", "ro,", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "-p", "ro, aws", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "-o", "ro", "/bin/true"]).is_err());
    }

    #[test]
    fn handoff_id_strictly_sole_arg() {
        let id = "0123456789abcdef0123456789abcdef";
        let ok = parse_args(["agentwrap", &format!("--handoff-id={id}")]).unwrap();
        assert_eq!(ok, CliAction::HandoffPhase2(HandoffId::parse(id).unwrap()));
        assert!(parse_args(["agentwrap", &format!("--handoff-id={id}"), "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--handoff-id=short"]).is_err());
        assert!(parse_args(["agentwrap", "--handoff-id=0123456789ABCDEF0123456789abcdef"]).is_err());
    }

    #[test]
    fn parses_show_full_and_rejects_invalid_combinations() {
        let compact = parse_args(["agentwrap", "-p", "pi", "--show"]).unwrap();
        assert!(matches!(compact, CliAction::Show { full: false, .. }));

        let full = parse_args(["agentwrap", "-p", "pi", "--show", "--full"]).unwrap();
        assert!(matches!(full, CliAction::Show { full: true, .. }));

        assert!(parse_args(["agentwrap", "--full", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--dry-run", "--full"]).is_err());
        assert!(parse_args(["agentwrap", "--show", "--dry-run"]).is_err());
        assert!(parse_args(["agentwrap", "--show", "--check"]).is_err());
        assert!(parse_args(["agentwrap", "--show", "/bin/true"]).is_err());
    }

    #[test]
    fn parses_gpu_flags_and_rejects_invalid_combinations() {
        let ok = parse_args([
            "agentwrap",
            "--gpu",
            "render",
            "--gpu-device",
            "discrete",
            "--gpu-primary",
            "0000:01:00.0",
            "/bin/true",
        ])
        .unwrap();
        match ok {
            CliAction::Run { policy, .. } => {
                assert_eq!(policy.gpu_mode, Some(GpuMode::Render));
                assert_eq!(
                    policy.gpu_device,
                    Some(GpuDeviceSelector::parse("discrete").unwrap())
                );
                assert_eq!(
                    policy.gpu_primary,
                    Some(GpuPrimarySelector::parse("0000:01:00.0").unwrap())
                );
            }
            other => panic!("unexpected action: {other:?}"),
        }

        assert!(parse_args(["agentwrap", "--gpu", "bogus", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--gpu", "render", "--gpu", "none", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--gpu-device", "auto", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--gpu-primary", "all", "/bin/true"]).is_err());
        assert!(
            parse_args(["agentwrap", "--gpu", "none", "--gpu-device", "intel", "/bin/true"]).is_err()
        );
        assert!(
            parse_args(["agentwrap", "--gpu", "none", "--gpu-primary", "discrete", "/bin/true"])
                .is_err()
        );
        assert!(
            parse_args(["agentwrap", "--gpu", "none", "--headless-gui", "builtin", "/bin/true"])
                .is_err()
        );
        assert!(
            parse_args(["agentwrap", "--gpu", "none", "--headless-gui", "none", "/bin/true"])
                .is_ok()
        );

        let custom = parse_args([
            "agentwrap",
            "--headless-gui",
            "~/.local/bin/custom-gui",
            "/bin/true",
        ])
        .unwrap();
        match custom {
            CliAction::Run { policy, .. } => {
                assert_eq!(
                    policy.headless_gui,
                    Some(HeadlessGui::Command(vec![
                        "~/.local/bin/custom-gui".to_string()
                    ]))
                );
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // --audio parsing and duplicate/invalid rejection.
        let aud = parse_args(["agentwrap", "--audio", "virtual", "/bin/true"]).unwrap();
        match aud {
            CliAction::Run { policy, .. } => {
                assert_eq!(policy.audio_mode, Some(AudioMode::Virtual));
            }
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(parse_args(["agentwrap", "--audio", "host", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--audio", "virtual", "--audio", "none", "/bin/true"]).is_err());

        // --internal-session parses orthogonal --gui / --audio and passes target argv verbatim.
        let internal = parse_args([
            "agentwrap",
            "--internal-session",
            "--gui",
            "--audio",
            "--",
            "/usr/bin/agy",
            "--help",
            "--",
            "--flag",
        ])
        .unwrap();
        assert_eq!(
            internal,
            CliAction::InternalSession {
                features: SessionFeatures {
                    gui: true,
                    audio: true,
                },
                command: CommandInvocation {
                    program: "/usr/bin/agy".to_string(),
                    args: vec!["--help".to_string(), "--".to_string(), "--flag".to_string()],
                },
            }
        );
        let audio_only = parse_args([
            "agentwrap",
            "--internal-session",
            "--audio",
            "--",
            "/bin/sh",
            "-c",
            "true",
        ])
        .unwrap();
        assert_eq!(
            audio_only,
            CliAction::InternalSession {
                features: SessionFeatures {
                    gui: false,
                    audio: true,
                },
                command: CommandInvocation {
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "true".to_string()],
                },
            }
        );
        assert!(parse_args(["agentwrap", "--internal-session"]).is_err());
        assert!(parse_args(["agentwrap", "--internal-session", "--", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--internal-session", "--gui"]).is_err());
        assert!(parse_args(["agentwrap", "--internal-session", "--gui", "--gui", "--", "/bin/true"]).is_err());
        assert!(parse_args(["agentwrap", "--internal-session", "--bogus", "--", "/bin/true"]).is_err());
    }
}
