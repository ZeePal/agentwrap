use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nix::unistd::Uid;

use agentwrap::bwrap::{
    build_bwrap_plan, format_dry_run_plan, launch_bwrap, BwrapLaunchRequest, DryRunFormatRequest,
};
use agentwrap::cli::{
    parse_args, usage_text, CliAction, CommandInvocation, HandoffId, PolicyArgs,
};
use agentwrap::env::{plan_dry_run_env, resolve_sandbox_env, CommandCache};
use agentwrap::error::{Error, Result, EXIT_OK};
use agentwrap::fs::{build_mount_plan, MountPlanRequest, PlanMode};
use agentwrap::gpu::resolve_gpu_plan;
use agentwrap::handoff::{receive_phase2_handoff, run_phase1_handoff, Phase2Handoff};
use agentwrap::netns::is_in_netns;
use agentwrap::paths::{
    ensure_user_runtime_dir, env_abs_path, print_compiled_paths, resolve_host_home,
    resolve_user_config_dir, COMPILED_NETNS_PATH,
};
use agentwrap::policy::loader::{
    check_configs, format_list, load_and_merge_policy, load_and_merge_policy_with_provenance,
    ConfigSource,
};
use agentwrap::policy::protected::check_static_write_protection;
use agentwrap::policy::render::{render_policy_yaml, RenderMode};
use agentwrap::policy::{NetworkMode, Policy, WorkspacePrimary};
use agentwrap::process::{
    disable_core_dumps, harden_process_dumpable, is_no_new_privs, reset_sigchld_default,
};
use agentwrap::session::run_internal_session;
use agentwrap::workspace::{
    is_synthetic_home_workspace, resolve_workspaces, ResolvedWorkspaces, WorkspaceRoot,
};

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(err) => {
            eprintln!("agentwrap: {err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

fn run() -> Result<i32> {
    // Reset SIGCHLD so an inherited SIG_IGN never auto-reaps child processes (breaking waitpid).
    reset_sigchld_default()?;

    let action = parse_args(std::env::args())?;
    if let CliAction::InternalSession { features, command } = action {
        return run_internal_session(features, command);
    }

    // Disable core dumps on host agentwrap while preserving rlim_max so bwrap pre_exec can restore
    // caller's soft RLIMIT_CORE for inner sandbox processes.
    let orig_core_rlim_cur = disable_core_dumps()?;

    match action {
        CliAction::Run { policy, command } => {
            harden_process_dumpable()?;
            run_phase1(*policy, command, orig_core_rlim_cur)
        }
        CliAction::HandoffPhase2(handoff_id) => run_phase2(&handoff_id),
        CliAction::InternalSession { .. } => unreachable!("handled above"),

        CliAction::DryRun { policy, command } => {
            harden_process_dumpable()?;
            run_dry_run(*policy, command)
        }
        CliAction::Show { policy, full } => run_show(*policy, full),
        CliAction::Check(args) => run_check(*args),
        CliAction::List => run_list(),

        CliAction::PrintPaths => {
            print_compiled_paths();
            Ok(EXIT_OK)
        }
        CliAction::Version => {
            println!("agentwrap {}", env!("CARGO_PKG_VERSION"));
            Ok(EXIT_OK)
        }
        CliAction::Help => {
            print!("{}", usage_text());
            Ok(EXIT_OK)
        }
    }
}

fn is_root() -> bool {
    nix::unistd::geteuid().as_raw() == 0
}

fn current_user_config_source() -> Result<(ConfigSource, Option<PathBuf>)> {
    if is_root() {
        return Ok((ConfigSource::for_root(), None));
    }
    let home = resolve_host_home()?;
    let xdg = env_abs_path("XDG_CONFIG_HOME");
    let user_dir = resolve_user_config_dir(&home, xdg.as_deref());
    Ok((ConfigSource::for_user(user_dir, &home, Uid::current()), Some(home)))
}

fn run_list() -> Result<i32> {
    let (src, _) = current_user_config_source()?;
    print!("{}", format_list(&src)?);
    Ok(EXIT_OK)
}

fn run_show(args: PolicyArgs, full: bool) -> Result<i32> {
    let env_profiles_raw = std::env::var("AGENTWRAP_PROFILES").ok();
    let (src, host_home) = current_user_config_source()?;
    let loaded = load_and_merge_policy_with_provenance(&src, &args, env_profiles_raw.as_deref())?;
    if let Some(ref home) = host_home {
        check_static_write_protection(&loaded.policy, home)?;
    }
    let mode = if full {
        RenderMode::Full
    } else {
        RenderMode::Compact
    };
    print!("{}", render_policy_yaml(&loaded.policy, &loaded.provenance, mode));
    Ok(EXIT_OK)
}

fn run_check(args: PolicyArgs) -> Result<i32> {
    let env_profiles_raw = std::env::var("AGENTWRAP_PROFILES").ok();
    let (src, host_home) = current_user_config_source()?;
    let msg = check_configs(&src, &args, env_profiles_raw.as_deref(), host_home.as_deref())?;
    println!("agentwrap: {msg}");
    Ok(EXIT_OK)
}

struct UnprivilegedContext {
    uid: Uid,
    host_home: PathBuf,
    xdg_cache_home: Option<PathBuf>,
    policy: Policy,
    canon_cwd: PathBuf,
}

fn load_unprivileged_context(args: &PolicyArgs) -> Result<UnprivilegedContext> {
    // Refuse root and nested sandbox execution for --dry-run and sandbox launch.
    if is_root() {
        return Err(Error::runtime(
            "refusing to launch sandbox as root (run as an unprivileged user)",
        ));
    }
    if std::env::var("AGENTWRAP_SANDBOX").as_deref() == Ok("true") {
        return Err(Error::runtime(
            "refusing nested sandbox execution (AGENTWRAP_SANDBOX=true is already set)",
        ));
    }

    let uid = Uid::current();
    let (src, host_home) = current_user_config_source()?;
    let host_home = host_home.expect("non-root user always resolves host_home");
    let xdg_cache_home = env_abs_path("XDG_CACHE_HOME");
    let env_profiles_raw = std::env::var("AGENTWRAP_PROFILES").ok();

    let policy = load_and_merge_policy(&src, args, env_profiles_raw.as_deref())?;
    check_static_write_protection(&policy, &host_home)?;

    let cwd = std::env::current_dir()
        .map_err(|e| Error::runtime(format!("cannot determine current working directory: {e}")))?;
    let canon_cwd = std::fs::canonicalize(&cwd)
        .map_err(|e| Error::runtime(format!("cannot canonicalize cwd: {e}")))?;

    Ok(UnprivilegedContext {
        uid,
        host_home,
        xdg_cache_home,
        policy,
        canon_cwd,
    })
}

fn run_dry_run(args: PolicyArgs, command: Option<CommandInvocation>) -> Result<i32> {
    let ctx = load_unprivileged_context(&args)?;

    // Never execute environment.commands or read secrets during --dry-run.
    let mut cmd_cache = CommandCache::default();
    let workspaces = match ctx.policy.workspace.primary {
        WorkspacePrimary::Command(_) => {
            let canon_home = std::fs::canonicalize(&ctx.host_home)
                .unwrap_or_else(|_| ctx.host_home.clone());
            if is_synthetic_home_workspace(&ctx.canon_cwd, &canon_home) {
                ResolvedWorkspaces {
                    primary_root: None,
                    roots: Vec::new(),
                }
            } else {
                ResolvedWorkspaces {
                    primary_root: Some(ctx.canon_cwd.clone()),
                    roots: vec![WorkspaceRoot {
                        root: ctx.canon_cwd.clone(),
                        git_common_dir: None,
                    }],
                }
            }
        }
        _ => resolve_workspaces(&ctx.policy, &ctx.canon_cwd, &ctx.host_home, &mut cmd_cache)?,
    };
    let mount_plan = build_mount_plan(&MountPlanRequest {
        policy: &ctx.policy,
        workspaces: &workspaces,
        host_home: &ctx.host_home,
        xdg_cache_home: ctx.xdg_cache_home.as_deref(),
        uid: ctx.uid,
        mode: PlanMode::DryRun,
    })?;
    let bwrap_plan = build_bwrap_plan(&ctx.policy, &mount_plan, &ctx.host_home, &ctx.canon_cwd);
    let env_plan = plan_dry_run_env(
        &ctx.policy,
        workspaces.primary_root.as_deref(),
        &bwrap_plan.chdir_target,
        &ctx.host_home,
        ctx.uid,
        &mount_plan.gpu_primary_env,
    )?;
    let already_in_netns = ctx.policy.network.mode == NetworkMode::Isolated
        && is_in_netns(Path::new(COMPILED_NETNS_PATH), false).unwrap_or(false);
    let (prog, prog_args) = match command {
        Some(ref cmd) => (Some(cmd.program.as_str()), cmd.args.as_slice()),
        None => (None, &[][..]),
    };
    print!(
        "{}",
        format_dry_run_plan(&DryRunFormatRequest {
            policy: &ctx.policy,
            bwrap_plan: &bwrap_plan,
            env_plan: &env_plan,
            host_home: &ctx.host_home,
            command: prog,
            command_args: prog_args,
            already_in_netns,
            canon_cwd: &ctx.canon_cwd,
            primary_workspace_omitted: workspaces.primary_root.is_none(),
        })
    );
    Ok(EXIT_OK)
}

fn run_phase1(
    args: PolicyArgs,
    command: CommandInvocation,
    orig_core_rlim_cur: u64,
) -> Result<i32> {
    let ctx = load_unprivileged_context(&args)?;

    let mut cmd_cache = CommandCache::default();
    let workspaces = resolve_workspaces(&ctx.policy, &ctx.canon_cwd, &ctx.host_home, &mut cmd_cache)?;
    let gpu_plan = resolve_gpu_plan(&ctx.policy.gpu)?;
    let final_sandbox_env = resolve_sandbox_env(
        &ctx.policy,
        workspaces.primary_root.as_deref(),
        &ctx.canon_cwd,
        &ctx.host_home,
        ctx.uid,
        &gpu_plan.primary_env,
        &mut cmd_cache,
    )?;
    drop(cmd_cache);

    let xdg_runtime_dir = ensure_user_runtime_dir(ctx.uid)?;

    let payload = Phase2Handoff {
        policy: ctx.policy,
        workspaces,
        host_home: ctx.host_home,
        xdg_cache_home: ctx.xdg_cache_home,
        xdg_runtime_dir,
        cwd: ctx.canon_cwd,
        final_sandbox_env,
        command: command.program,
        command_args: command.args,
        orig_core_rlim_cur,
    };

    match payload.policy.network.mode {
        NetworkMode::None | NetworkMode::Host => launch_single_phase(payload, None),
        NetworkMode::Isolated => {
            if is_in_netns(Path::new(COMPILED_NETNS_PATH), false)? {
                return launch_single_phase(payload, None);
            }
            if is_no_new_privs()? {
                return Err(Error::runtime(
                    "cannot invoke sudo agentwrap-root because PR_GET_NO_NEW_PRIVS is already set",
                ));
            }
            run_phase1_handoff(payload)
        }
    }
}

fn run_phase2(handoff_id: &HandoffId) -> Result<i32> {
    let (handoff, liveness) = receive_phase2_handoff(handoff_id)?;
    launch_single_phase(handoff, Some(liveness))
}

fn launch_single_phase(
    mut handoff: Phase2Handoff,
    parent_liveness: Option<std::os::unix::net::UnixStream>,
) -> Result<i32> {
    let uid = Uid::current();
    let mut plan = build_mount_plan(&MountPlanRequest {
        policy: &handoff.policy,
        workspaces: &handoff.workspaces,
        host_home: &handoff.host_home,
        xdg_cache_home: handoff.xdg_cache_home.as_deref(),
        uid,
        mode: PlanMode::Live {
            runtime_dir: &handoff.xdg_runtime_dir,
        },
    })?;

    let res = launch_bwrap(BwrapLaunchRequest {
        policy: &handoff.policy,
        plan: &mut plan,
        host_home: &handoff.host_home,
        cwd: &handoff.cwd,
        final_sandbox_env: &handoff.final_sandbox_env,
        command: &handoff.command,
        command_args: &handoff.command_args,
        parent_liveness,
        orig_core_rlim_cur: handoff.orig_core_rlim_cur,
    });

    plan.cleanup();
    handoff.zeroize_secrets();
    res
}
