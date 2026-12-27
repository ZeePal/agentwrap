//! Isolated in-sandbox virtual audio configuration and runtime supervisor.
//!
//! Security & design contract:
//! - Strictly virtual/headless: NEVER exposes `/dev/snd/*`, host PipeWire/PulseAudio sockets,
//!   host microphones, or host speakers.
//! - Runs a sandbox-private audio daemon inside the sandbox's `XDG_RUNTIME_DIR` (`/run/user/<uid>`)
//!   with a virtual null sink (`agentwrap-virtual-sink`) + monitor source for real-time audio
//!   mixing and automated capture/testing (Godot, Blender, SDL, OpenAL, ALSA, PulseAudio, PipeWire).
//! - Prefers PipeWire (`pipewire` with `module-protocol-pulse` + `support.null-audio-sink`) +
//!   minimal `wireplumber` (zero D-Bus, zero `logind`, zero hardware monitors; supports both
//!   WirePlumber 0.4 Lua config and 0.5+ SPA profile config), falling back to standalone
//!   `pulseaudio` when PipeWire/WirePlumber are unavailable.
//! - Provides a synthetic `/etc/asound.conf` via `bwrap --ro-bind-data` so pure ALSA clients route
//!   cleanly to the virtual server without `/dev/snd`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::session::{
    find_in_path, format_log_suffix, is_unix_socket, open_private_log, BackgroundDaemon,
    DAEMON_POLL_INTERVAL,
};

const AUDIO_READY_TIMEOUT: Duration = Duration::from_secs(5);
const WP_READY_TIMEOUT: Duration = Duration::from_secs(3);
const WP_FALLBACK_SETTLE: Duration = Duration::from_millis(250);
const PULSE_COOKIE_BYTES: usize = 256;
const VIRTUAL_SINK_NAME: &str = "agentwrap-virtual-sink";
const PIPEWIRE_SOCKET_NAME: &str = "pipewire-0";

/// Top-level audio isolation mode (`audio.mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioMode {
    #[default]
    None,
    Virtual,
}

impl AudioMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "none" => Ok(Self::None),
            "virtual" => Ok(Self::Virtual),
            _ => Err(Error::usage(format!(
                "invalid audio mode '{raw}' (expected none or virtual)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Virtual => "virtual",
        }
    }
}

/// Validated audio configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioConfig {
    pub mode: AudioMode,
}

/// Synthesizes `/etc/asound.conf` routing ALSA `default` PCM/CTL to the in-sandbox virtual server.
///
/// Uses `type pulse` whenever `libasound_module_pcm_pulse.so` is present (works with both
/// PipeWire's `module-protocol-pulse` and standalone PulseAudio), falling back to `type pipewire`
/// when only `pipewire-alsa` (`libasound_module_pcm_pipewire.so`) is installed.
pub fn synthesize_asound_conf() -> String {
    let plugin = select_alsa_plugin(&[Path::new("/usr/lib"), Path::new("/usr/lib64")]);
    format!(
        "pcm.!default {{\n\
         \x20   type {plugin}\n\
         }}\n\
         ctl.!default {{\n\
         \x20   type {plugin}\n\
         }}\n"
    )
}

fn select_alsa_plugin(lib_roots: &[&Path]) -> &'static str {
    let has_pulse = has_alsa_module(lib_roots, "libasound_module_pcm_pulse.so");
    if has_pulse {
        return "pulse";
    }
    if has_alsa_module(lib_roots, "libasound_module_pcm_pipewire.so") {
        return "pipewire";
    }
    "pulse"
}

fn has_alsa_module(lib_roots: &[&Path], filename: &str) -> bool {
    for root in lib_roots {
        if root.join("alsa-lib").join(filename).is_file() {
            return true;
        }
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.path().join("alsa-lib").join(filename).is_file() {
                return true;
            }
        }
    }
    false
}

/// Running in-sandbox virtual audio daemons + environment variables to expose to `<COMMAND>`.
pub(crate) struct VirtualAudioSession {
    // Drop order: stop session manager (WirePlumber) before PipeWire daemon.
    _session_mgr: Option<BackgroundDaemon>,
    _server: BackgroundDaemon,
    env: Vec<(String, String)>,
}

impl VirtualAudioSession {
    pub(crate) fn env_vars(&self) -> &[(String, String)] {
        &self.env
    }
}

/// Starts an isolated virtual audio sink + monitor inside `runtime_dir` (zero host audio access).
pub(crate) fn start_virtual_audio(runtime_dir: &Path, pid: u32) -> Result<VirtualAudioSession> {
    let pulse_dir = runtime_dir.join("pulse");
    if !pulse_dir.is_dir() {
        fs::create_dir_all(&pulse_dir).map_err(|e| {
            Error::runtime(format!(
                "failed creating sandbox pulse dir '{}': {e}",
                pulse_dir.display()
            ))
        })?;
        fs::set_permissions(&pulse_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            Error::runtime(format!(
                "failed setting 0700 on '{}': {e}",
                pulse_dir.display()
            ))
        })?;
    }

    let cookie_path = pulse_dir.join("cookie");
    write_private_pulse_cookie(&cookie_path)?;

    if let (Some(pw_bin), Some(wp_bin)) = (find_in_path("pipewire"), find_in_path("wireplumber")) {
        return start_pipewire_virtual_audio(&pw_bin, &wp_bin, runtime_dir, &cookie_path, pid);
    }
    if let Some(pa_bin) = find_in_path("pulseaudio") {
        return start_pulseaudio_virtual_audio(&pa_bin, runtime_dir, &cookie_path, pid);
    }

    Err(Error::runtime(
        "virtual audio requires 'pipewire' + 'wireplumber' (with pipewire-pulse) or 'pulseaudio' in PATH \
         (install pipewire wireplumber pipewire-pulse, or disable via audio.mode: none / --audio none)",
    ))
}

fn write_private_pulse_cookie(path: &Path) -> Result<()> {
    let mut bytes = [0u8; PULSE_COOKIE_BYTES];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Error::runtime(format!("failed generating pulse cookie: {e}")))?;
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            Error::runtime(format!(
                "failed creating pulse cookie '{}': {e}",
                path.display()
            ))
        })?;
    file.write_all(&bytes)
        .map_err(|e| Error::runtime(format!("failed writing pulse cookie '{}': {e}", path.display())))?;
    Ok(())
}

fn start_pipewire_virtual_audio(
    pw_bin: &Path,
    wp_bin: &Path,
    runtime_dir: &Path,
    cookie_path: &Path,
    pid: u32,
) -> Result<VirtualAudioSession> {
    let cfg_dir = runtime_dir.join(format!("agentwrap-audio-{pid}"));
    fs::create_dir_all(&cfg_dir).map_err(|e| {
        Error::runtime(format!(
            "failed creating audio config dir '{}': {e}",
            cfg_dir.display()
        ))
    })?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        Error::runtime(format!(
            "failed setting 0700 on audio config dir '{}': {e}",
            cfg_dir.display()
        ))
    })?;

    let pw_conf = cfg_dir.join("pipewire.conf");
    fs::write(&pw_conf, render_pipewire_virtual_conf()).map_err(|e| {
        Error::runtime(format!(
            "failed writing PipeWire config '{}': {e}",
            pw_conf.display()
        ))
    })?;

    let pw_sock = runtime_dir.join(PIPEWIRE_SOCKET_NAME);
    let pulse_sock = runtime_dir.join("pulse").join("native");
    let _ = fs::remove_file(&pw_sock);
    let _ = fs::remove_file(&pulse_sock);

    let pw_log = PathBuf::from(format!("/tmp/.agentwrap-pipewire-{pid}.log"));
    let (pw_out, pw_err) = open_private_log(&pw_log, "pipewire")?;

    let mut pw_cmd = Command::new(pw_bin);
    pw_cmd
        .arg("-c")
        .arg(&pw_conf)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("XDG_CONFIG_HOME", &cfg_dir)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(pw_out))
        .stderr(Stdio::from(pw_err));
    unsafe {
        pw_cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let pw_child = pw_cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(&pw_log);
        let _ = fs::remove_dir_all(&cfg_dir);
        Error::runtime(format!("failed to start pipewire: {e}"))
    })?;
    let pw_pgid = pw_child.id() as i32;
    let mut server = BackgroundDaemon {
        child: pw_child,
        pgid: pw_pgid,
        cleanup_paths: vec![
            pw_sock.clone(),
            runtime_dir.join(format!("{PIPEWIRE_SOCKET_NAME}.lock")),
            runtime_dir.join(format!("{PIPEWIRE_SOCKET_NAME}-manager")),
            runtime_dir.join(format!("{PIPEWIRE_SOCKET_NAME}-manager.lock")),
            pulse_sock.clone(),
            runtime_dir.join("pulse").join("pid"),
            cookie_path.to_path_buf(),
        ],
        cleanup_dirs: vec![cfg_dir.clone()],
        log_path: pw_log,
    };

    wait_for_sockets(
        &mut server,
        &[(&pw_sock, "PipeWire socket"), (&pulse_sock, "PipeWire PulseAudio socket")],
        AUDIO_READY_TIMEOUT,
        "pipewire",
    )?;

    let wp_log = PathBuf::from(format!("/tmp/.agentwrap-wireplumber-{pid}.log"));
    let (wp_out, wp_err) = open_private_log(&wp_log, "wireplumber")?;

    let mut wp_cmd = Command::new(wp_bin);
    if is_wireplumber_v04(Path::new("/usr/share/wireplumber")) {
        let wp_conf = cfg_dir.join("wireplumber.conf");
        fs::write(&wp_conf, render_wireplumber_v04_conf()).map_err(|e| {
            Error::runtime(format!(
                "failed writing WirePlumber config '{}': {e}",
                wp_conf.display()
            ))
        })?;
        wp_cmd.arg("-c").arg(&wp_conf);
    } else {
        let wp_dropin_dir = cfg_dir.join("wireplumber").join("wireplumber.conf.d");
        fs::create_dir_all(&wp_dropin_dir).map_err(|e| {
            Error::runtime(format!(
                "failed creating WirePlumber drop-in dir '{}': {e}",
                wp_dropin_dir.display()
            ))
        })?;
        let dropin = wp_dropin_dir.join("99-agentwrap-virtual.conf");
        fs::write(&dropin, render_wireplumber_v05_dropin()).map_err(|e| {
            Error::runtime(format!(
                "failed writing WirePlumber drop-in '{}': {e}",
                dropin.display()
            ))
        })?;
    }

    wp_cmd
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("XDG_CONFIG_HOME", &cfg_dir)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(wp_out))
        .stderr(Stdio::from(wp_err));
    unsafe {
        wp_cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let wp_child = wp_cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(&wp_log);
        Error::runtime(format!("failed to start wireplumber: {e}"))
    })?;
    let wp_pgid = wp_child.id() as i32;
    let mut session_mgr = BackgroundDaemon {
        child: wp_child,
        pgid: wp_pgid,
        cleanup_paths: Vec::new(),
        cleanup_dirs: Vec::new(),
        log_path: wp_log,
    };

    wait_for_wireplumber_ready(&mut server, &mut session_mgr, runtime_dir)?;

    let env = vec![
        ("PULSE_SERVER".to_string(), format!("unix:{}", pulse_sock.display())),
        ("PULSE_COOKIE".to_string(), cookie_path.display().to_string()),
        ("PIPEWIRE_REMOTE".to_string(), PIPEWIRE_SOCKET_NAME.to_string()),
    ];

    Ok(VirtualAudioSession {
        _session_mgr: Some(session_mgr),
        _server: server,
        env,
    })
}

fn start_pulseaudio_virtual_audio(
    pa_bin: &Path,
    runtime_dir: &Path,
    cookie_path: &Path,
    pid: u32,
) -> Result<VirtualAudioSession> {
    let cfg_dir = runtime_dir.join(format!("agentwrap-audio-{pid}"));
    fs::create_dir_all(&cfg_dir).map_err(|e| {
        Error::runtime(format!(
            "failed creating audio config dir '{}': {e}",
            cfg_dir.display()
        ))
    })?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        Error::runtime(format!(
            "failed setting 0700 on audio config dir '{}': {e}",
            cfg_dir.display()
        ))
    })?;

    let pulse_sock = runtime_dir.join("pulse").join("native");
    let _ = fs::remove_file(&pulse_sock);

    let pa_conf = cfg_dir.join("default.pa");
    fs::write(&pa_conf, render_pulseaudio_virtual_conf(&pulse_sock)).map_err(|e| {
        Error::runtime(format!(
            "failed writing PulseAudio config '{}': {e}",
            pa_conf.display()
        ))
    })?;

    let pa_log = PathBuf::from(format!("/tmp/.agentwrap-pulseaudio-{pid}.log"));
    let (pa_out, pa_err) = open_private_log(&pa_log, "pulseaudio")?;

    let mut pa_cmd = Command::new(pa_bin);
    pa_cmd
        .arg("--daemonize=no")
        .arg("--exit-idle-time=-1")
        .arg("--use-pid-file=no")
        .arg("-n")
        .arg("-F")
        .arg(&pa_conf)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("XDG_CONFIG_HOME", &cfg_dir)
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(pa_out))
        .stderr(Stdio::from(pa_err));
    unsafe {
        pa_cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let pa_child = pa_cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(&pa_log);
        let _ = fs::remove_dir_all(&cfg_dir);
        Error::runtime(format!("failed to start pulseaudio: {e}"))
    })?;
    let pa_pgid = pa_child.id() as i32;
    let mut server = BackgroundDaemon {
        child: pa_child,
        pgid: pa_pgid,
        cleanup_paths: vec![pulse_sock.clone(), cookie_path.to_path_buf()],
        cleanup_dirs: vec![cfg_dir],
        log_path: pa_log,
    };

    wait_for_sockets(
        &mut server,
        &[(&pulse_sock, "PulseAudio socket")],
        AUDIO_READY_TIMEOUT,
        "pulseaudio",
    )?;

    let env = vec![
        ("PULSE_SERVER".to_string(), format!("unix:{}", pulse_sock.display())),
        ("PULSE_COOKIE".to_string(), cookie_path.display().to_string()),
    ];

    Ok(VirtualAudioSession {
        _session_mgr: None,
        _server: server,
        env,
    })
}

fn wait_for_sockets(
    daemon: &mut BackgroundDaemon,
    sockets: &[(&Path, &str)],
    timeout: Duration,
    label: &str,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = daemon
            .child
            .try_wait()
            .map_err(|e| Error::runtime(format!("failed polling {label} status: {e}")))?
        {
            let log = daemon.read_log_tail();
            return Err(Error::runtime(format!(
                "{label} exited prematurely ({status}){}",
                format_log_suffix(&log)
            )));
        }

        if sockets.iter().all(|(sock, _)| is_unix_socket(sock)) {
            return Ok(());
        }

        if Instant::now() >= deadline {
            let missing = sockets
                .iter()
                .find(|(sock, _)| !is_unix_socket(sock))
                .map(|(_, desc)| *desc)
                .unwrap_or("audio socket");
            let log = daemon.read_log_tail();
            let hint = if label == "pipewire" && missing.contains("PulseAudio") {
                " (is pipewire-pulse installed?)"
            } else {
                ""
            };
            return Err(Error::runtime(format!(
                "timed out waiting for {missing}{hint}{}",
                format_log_suffix(&log)
            )));
        }
        std::thread::sleep(DAEMON_POLL_INTERVAL);
    }
}

fn wait_for_wireplumber_ready(
    pw: &mut BackgroundDaemon,
    wp: &mut BackgroundDaemon,
    runtime_dir: &Path,
) -> Result<()> {
    let pw_metadata = find_in_path("pw-metadata");
    let deadline = Instant::now() + WP_READY_TIMEOUT;
    let fallback_deadline = Instant::now() + WP_FALLBACK_SETTLE;

    loop {
        if let Some(status) = pw
            .child
            .try_wait()
            .map_err(|e| Error::runtime(format!("failed polling pipewire status: {e}")))?
        {
            let log = pw.read_log_tail();
            return Err(Error::runtime(format!(
                "pipewire exited prematurely ({status}){}",
                format_log_suffix(&log)
            )));
        }
        if let Some(status) = wp
            .child
            .try_wait()
            .map_err(|e| Error::runtime(format!("failed polling wireplumber status: {e}")))?
        {
            let log = wp.read_log_tail();
            return Err(Error::runtime(format!(
                "wireplumber exited prematurely ({status}){}",
                format_log_suffix(&log)
            )));
        }

        if let Some(ref meta_bin) = pw_metadata {
            if let Ok(out) = Command::new(meta_bin)
                .args(["-n", "default"])
                .env("XDG_RUNTIME_DIR", runtime_dir)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                if out.status.success()
                    && String::from_utf8_lossy(&out.stdout).contains(VIRTUAL_SINK_NAME)
                {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                let wp_log = wp.read_log_tail();
                let pw_log = pw.read_log_tail();
                let combined = [wp_log, pw_log]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                return Err(Error::runtime(format!(
                    "timed out waiting for wireplumber to register default virtual sink '{VIRTUAL_SINK_NAME}'{}",
                    format_log_suffix(&combined)
                )));
            }
        } else if Instant::now() >= fallback_deadline {
            return Ok(());
        }

        std::thread::sleep(DAEMON_POLL_INTERVAL);
    }
}

fn is_wireplumber_v04(share_dir: &Path) -> bool {
    share_dir.join("policy.lua.d").is_dir()
}

fn render_pipewire_virtual_conf() -> String {
    format!(
        "context.properties = {{\n\
         \x20   core.daemon = true\n\
         \x20   core.name = {PIPEWIRE_SOCKET_NAME}\n\
         \x20   support.dbus = false\n\
         \x20   mem.allow-mlock = false\n\
         }}\n\
         context.spa-libs = {{\n\
         \x20   audio.convert.* = audioconvert/libspa-audioconvert\n\
         \x20   support.*       = support/libspa-support\n\
         }}\n\
         context.modules = [\n\
         \x20   {{ name = libpipewire-module-protocol-native }}\n\
         \x20   {{ name = libpipewire-module-access }}\n\
         \x20   {{ name = libpipewire-module-client-node }}\n\
         \x20   {{ name = libpipewire-module-client-device }}\n\
         \x20   {{ name = libpipewire-module-adapter }}\n\
         \x20   {{ name = libpipewire-module-metadata }}\n\
         \x20   {{ name = libpipewire-module-link-factory }}\n\
         \x20   {{ name = libpipewire-module-spa-node-factory }}\n\
         \x20   {{ name = libpipewire-module-session-manager }}\n\
         \x20   {{ name = libpipewire-module-protocol-pulse\n\
         \x20       args = {{\n\
         \x20           server.address = [ \"unix:native\" ]\n\
         \x20       }}\n\
         \x20   }}\n\
         ]\n\
         context.objects = [\n\
         \x20   {{ factory = spa-node-factory\n\
         \x20       args = {{\n\
         \x20           factory.name    = support.node.driver\n\
         \x20           node.name       = Dummy-Driver\n\
         \x20           node.group      = pipewire.dummy\n\
         \x20           priority.driver = 20000\n\
         \x20       }}\n\
         \x20   }}\n\
         \x20   {{ factory = adapter\n\
         \x20       args = {{\n\
         \x20           factory.name            = support.null-audio-sink\n\
         \x20           node.name               = {VIRTUAL_SINK_NAME}\n\
         \x20           node.description        = \"Virtual Audio Sink\"\n\
         \x20           media.class             = Audio/Sink\n\
         \x20           audio.position          = [ FL FR ]\n\
         \x20           monitor.channel-volumes = true\n\
         \x20           monitor.passthrough     = true\n\
         \x20       }}\n\
         \x20   }}\n\
         ]\n"
    )
}

fn render_wireplumber_v04_conf() -> &'static str {
    "context.properties = {\n\
     \x20 application.name = \"WirePlumber Virtual\"\n\
     \x20 log.level = 2\n\
     \x20 wireplumber.script-engine = lua-scripting\n\
     \x20 wireplumber.export-core = false\n\
     \x20 support.dbus = false\n\
     }\n\
     context.spa-libs = {\n\
     \x20 audio.convert.* = audioconvert/libspa-audioconvert\n\
     \x20 support.*       = support/libspa-support\n\
     }\n\
     context.modules = [\n\
     \x20 { name = libpipewire-module-protocol-native }\n\
     \x20 { name = libpipewire-module-client-node }\n\
     \x20 { name = libpipewire-module-client-device }\n\
     \x20 { name = libpipewire-module-adapter }\n\
     \x20 { name = libpipewire-module-metadata }\n\
     \x20 { name = libpipewire-module-session-manager }\n\
     ]\n\
     wireplumber.components = [\n\
     \x20 { name = libwireplumber-module-lua-scripting, type = module }\n\
     \x20 { name = libwireplumber-module-default-nodes, type = module }\n\
     \x20 { name = libwireplumber-module-default-nodes-api, type = module }\n\
     \x20 { name = libwireplumber-module-mixer-api, type = module }\n\
     \x20 { name = libwireplumber-module-metadata, type = module }\n\
     \x20 { name = policy.lua, type = config/lua }\n\
     ]\n"
}

fn render_wireplumber_v05_dropin() -> &'static str {
    "wireplumber.profiles = {\n\
     \x20 main = {\n\
     \x20   support.dbus = disabled\n\
     \x20   support.logind = disabled\n\
     \x20   monitor.alsa = disabled\n\
     \x20   monitor.bluez = disabled\n\
     \x20   monitor.v4l2 = disabled\n\
     \x20   monitor.libcamera = disabled\n\
     \x20   hooks.device.profile.state = disabled\n\
     \x20   hooks.stream.state = disabled\n\
     \x20   hooks.default-nodes.state = disabled\n\
     \x20   hooks.default-routes.state = disabled\n\
     \x20 }\n\
     }\n"
}

fn render_pulseaudio_virtual_conf(pulse_sock: &Path) -> String {
    format!(
        "load-module module-native-protocol-unix auth-anonymous=1 socket={}\n\
         load-module module-null-sink sink_name={VIRTUAL_SINK_NAME} sink_properties=device.description=Virtual_Audio_Sink\n\
         set-default-sink {VIRTUAL_SINK_NAME}\n\
         set-default-source {VIRTUAL_SINK_NAME}.monitor\n",
        pulse_sock.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_audio_mode() {
        assert_eq!(AudioMode::parse("none").unwrap(), AudioMode::None);
        assert_eq!(AudioMode::parse("virtual").unwrap(), AudioMode::Virtual);
        assert!(AudioMode::parse("host").is_err());
        assert!(AudioMode::parse("pulse").is_err());
    }

    #[test]
    fn selects_installed_alsa_plugin() {
        let tmp = tempfile::tempdir().unwrap();
        let lib = tmp.path().join("lib");
        assert_eq!(select_alsa_plugin(&[&lib]), "pulse");

        let pw_dir = lib.join("x86_64-linux-gnu/alsa-lib");
        fs::create_dir_all(&pw_dir).unwrap();
        fs::write(pw_dir.join("libasound_module_pcm_pipewire.so"), b"").unwrap();
        assert_eq!(select_alsa_plugin(&[&lib]), "pipewire");

        fs::write(pw_dir.join("libasound_module_pcm_pulse.so"), b"").unwrap();
        assert_eq!(select_alsa_plugin(&[&lib]), "pulse");
    }

    #[test]
    fn detects_wireplumber_v04_vs_v05_layout() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_wireplumber_v04(tmp.path()));
        fs::create_dir_all(tmp.path().join("policy.lua.d")).unwrap();
        assert!(is_wireplumber_v04(tmp.path()));
    }

    #[test]
    fn writes_private_pulse_cookie() {
        let tmp = tempfile::tempdir().unwrap();
        let cookie = tmp.path().join("cookie");
        write_private_pulse_cookie(&cookie).unwrap();
        let meta = fs::metadata(&cookie).unwrap();
        assert_eq!(meta.len() as usize, PULSE_COOKIE_BYTES);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn renders_headless_virtual_audio_configs_without_dbus_or_hardware() {
        let pw = render_pipewire_virtual_conf();
        assert!(pw.contains("support.dbus = false"));
        assert!(pw.contains("support.null-audio-sink"));
        assert!(pw.contains(VIRTUAL_SINK_NAME));
        assert!(pw.contains("libpipewire-module-protocol-pulse"));

        let wp4 = render_wireplumber_v04_conf();
        assert!(wp4.contains("support.dbus = false"));
        assert!(!wp4.contains("logind"));
        assert!(!wp4.contains("alsa"));

        let wp5 = render_wireplumber_v05_dropin();
        assert!(wp5.contains("support.dbus = disabled"));
        assert!(wp5.contains("support.logind = disabled"));
        assert!(wp5.contains("monitor.alsa = disabled"));

        let pa = render_pulseaudio_virtual_conf(Path::new("/run/user/1000/pulse/native"));
        assert!(pa.contains("module-null-sink"));
        assert!(pa.contains("set-default-source agentwrap-virtual-sink.monitor"));
    }
}
