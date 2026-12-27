# agentwrap Profiles

Profile discovery, layering, and runtime semantics. For full YAML syntax and delta operators, see [docs/profiles-schema.md](./profiles-schema.md).

## Discovery & `system:` References

Profiles load **only** from trusted config directories (never from workspaces), rejecting group/world-writable directories or files:

- User config: `${XDG_CONFIG_HOME:-~/.config}/agentwrap/{defaults.yaml,profiles/<name>.yaml}`
- System config: `/etc/agentwrap/{defaults.yaml,profiles/<name>.yaml}`

Names must match `^[a-z0-9][a-z0-9_-]*$`. Unprefixed `<name>` checks user config first and falls back to `/etc/agentwrap/`. Prefixing `system:<name>` forces `/etc/agentwrap/`, letting a user override extend the packaged profile without duplicating it (e.g., `extends: system:node`).

### `defaults.yaml` Contract

- `/etc/agentwrap/defaults.yaml` (`system:defaults`) is mandatory, `root:root`, verified fail-closed on every run, and forbids `extends`, `allow_from_env`, and delta operators.
- `~/.config/agentwrap/defaults.yaml` (optional) **must** set `extends` explicitly:
  - Include `system:defaults` (directly or transitively) to build on system defaults
  - Include `-system:defaults` to opt out while extending other profiles
  - Use `extends: []` to replace system defaults from scratch
- Pass `-p system:defaults` on the CLI to bypass a user `defaults.yaml`. Neither `defaults` nor `system:defaults` can be loaded via `AGENTWRAP_PROFILES`.

## Composition & Merge Order

Policies merge deterministically from lowest to highest precedence ([src/policy/loader.rs](../src/policy/loader.rs), [src/policy/merge.rs](../src/policy/merge.rs)):

1. **Base `defaults`** (`~/.config/agentwrap/defaults.yaml` or `/etc/agentwrap/defaults.yaml`)
2. **CLI `-p` profiles** (left-to-right; each expands its `extends` DAG root-to-leaf, deduplicated by origin + name)
3. **Host `AGENTWRAP_PROFILES`** (left-to-right unless `--no-env-profiles`; every node in the DAG must have `allow_from_env: true`)
4. **Ad-hoc CLI flags** (`-r`, `-w`, `-d`, `--deny-file`, `-e`, `--env-file`, `--net`, `--gpu`, `--gpu-device`, `--gpu-primary`, `--headless-gui`, `--audio`, `--ro`, `--cwd`)
5. **Compiled-in invariants** (`AGENTWRAP_SANDBOX=true`, canonical `PWD`, strip `AGENTWRAP_PROFILES`, canonical config write-protection guard)

Merge rules:
- Scalars replace; omitted fields inherit.
- Delta operators (`-remove`, then `-add`, or `-remove`/`-prepend`/`-append` for `environment.path`) cannot mix with the base key in the same file and must have disjoint sets within one file.
- Map `-add` replaces an entire key value (no deep merge).

## Section Semantics

### `workspace`
- `primary: git` (default) walks upward in pure Rust for `.git` (never executes `git` or trusts `.git/config`), falling back to `cwd`, and never resolves to `/` or `$HOME` ([src/workspace.rs](../src/workspace.rs)).
- If `workspace.primary` resolves to `$HOME` or an ancestor covering `$HOME` (e.g. `/`, `/home`), no primary `:workspace` is mounted: `:workspace*` rules skip the omitted primary root and the sandbox starts in synthetic read-only `$HOME` (with only explicitly configured profile mounts and ephemeral `/tmp`).
- `additional` roots inherit all `:workspace` path rules (including RO carveouts). All resolved roots must exist.

### `filesystem`
- **Tokens:** `~`, `/abs`, and `:workspace` (expanded once per workspace root). `:workspace/.git` automatically covers the verified linked-worktree git common dir as well.
- **Modes:** `read`, `write`, `dev` (bind-mounts an exact host device node or directory under `/dev/` via `bwrap --dev-bind`, excluding `/dev` and `/dev/shm`; `if_missing: skip | error`, no globs or symlinks; `/dev/net/tun` is forbidden with `network.mode: host`), `deny`, `tmpfs` (RAM-backed, default `64m`), `ephemeral` (per-session dir under `/tmp/agentwrap/<uid>/session-<rand>/<name>`, cleaned on exit), `cache` (persistent `0700` dir under `${XDG_CACHE_HOME:-~/.cache}/agentwrap/<name>`).
- **Globs (`read` / `deny` only):** Startup-time snapshot (`follow_links: false`, hidden/`.gitignore`d files included), bounded by `glob_scan.{max_depth,max_matches}` (default `8192`, fail closed). Exact rules override glob rules on the same expanded path.
- **Stub reservation (`if_missing: reserve`):** Inside a writable ancestor, reserves the first missing component read-only or `000` (using static `empty-file`/`deny-file` for files and `tmpfs` for dirs) and cleans up agentwrap-created empty stubs via ref-counted leases ([src/fs/stubs.rs](../src/fs/stubs.rs)).
- **Precedence & conflicts:** Shallowest-to-deepest (most-specific wins). Distinct exact keys expanding to the same canonical path with conflicting rules fail closed. Symlinks targeting unlisted paths or sitting inside writable roots under `read`/`deny` fail closed ([src/fs/symlink.rs](../src/fs/symlink.rs)).
- **Reserved targets:** Wholesale mounts over `/`, `/proc`, `/sys`, `/dev`, `/etc`, `/home` and broad `read`/`write` host binds on `/run`, `/var/run`, `/tmp`, `/dev/shm` are rejected.

### `network`
- `isolated` (default): enters `agentwrap` netns via `agentwrap-root` (`sudo`); public IPv4 egress only.
- `none`: `bwrap --unshare-net` + empty `/etc/resolv.conf`; no `sudo`.
- `host`: shares host netns; no `sudo`.

### `gpu`
- `mode: none` (default): `/dev/dri` is hidden and `/sys` is empty read-only.
- `mode: render`: discovers host PCI DRM render nodes (`/dev/dri/renderD*` only, never `/dev/dri/card*`) in pure Rust ([src/gpu.rs](../src/gpu.rs)), binds only selected render node(s), their canonical PCI `/sys/devices/.../<bdf>` directories, and minimal relative symlinks under a synthetic RO-sealed `/sys` bucket (plus optional RO `/etc/{vulkan,glvnd,egl,drirc,OpenCL}` and non-modeset `/dev/nvidia*` compute nodes for NVIDIA GPUs).
- `device` (`all` default) filters exposed GPUs (`integrated`, `discrete`, `intel`, `amd`, `nvidia`, `renderD<N>`, or PCI BDF like `0000:01:00.0`). Exposing a single GPU makes it inherently primary across all APIs while minimizing kernel attack surface.
- `primary` (`auto` default) injects primary-GPU hints (`DRI_PRIME`, `MESA_VK_DEVICE_SELECT`, plus `__NV_PRIME_RENDER_OFFLOAD` / `__GLX_VENDOR_LIBRARY_NAME` for NVIDIA) before `environment.variables` (so explicit `set`/`drop` overrides win).
- `if_missing` (`skip` default) falls back cleanly to CPU when no GPU matches; `error` fails fast with discovered GPU details.
- `headless_gui` (`builtin` default, active whenever `mode: render`): automatically wraps the sandbox command in `agentwrap`'s built-in Rust session supervisor ([src/session.rs](../src/session.rs), [src/headless_gui.rs](../src/headless_gui.rs)) running headless Weston (Wayland + Xwayland) + isolated D-Bus while preserving `stdin`/`stdout`/`stderr` untouched for ACP/pipes/TTYs. Set `headless_gui: none` to opt out (pure compute/EGL), or set a mounted wrapper path / argv list (`headless_gui: ~/.local/bin/my-init` or `[/opt/my-init, --flag]`) that sets up the environment and `exec`s `"$@"`.
- Packaged profiles: `gpu` (`gpu.mode: render`), `gui` (extends `gpu`, enlarges `/dev/shm` to `2g` and `/run` to `256m`), `godot` (extends `gui` and `audio`, adds isolated Godot cache mounts), and `blender` (extends `gui`, adds isolated `~/.config/blender` cache mount).

### `audio`
- `mode: none` (default): no audio daemon or ALSA configuration is provided; `/dev/snd` stays hidden.
- `mode: virtual`: starts a strictly isolated in-sandbox virtual audio server ([src/audio.rs](../src/audio.rs)) inside the sandbox's private `XDG_RUNTIME_DIR` (preferring `pipewire` + minimal headless `wireplumber` with `libpipewire-module-protocol-pulse` and `support.null-audio-sink`, falling back to standalone `pulseaudio`), injects a synthetic `/etc/asound.conf` memfd routing ALSA `default` to the virtual server, and sets `PULSE_SERVER`, `PULSE_COOKIE`, and (when PipeWire is active) `PIPEWIRE_REMOTE`.
- Fully orthogonal to `gpu` / `headless_gui`: works standalone (`-p audio` / `--audio virtual`), combined with built-in headless GUI inside a single `--internal-session --gui --audio` supervisor (`-p gui,audio` / `-p godot`), or layered around a custom `gpu.headless_gui` wrapper. Never exposes `/dev/snd/*`, host PipeWire/PulseAudio sockets, microphones, or speakers.
- Exposes virtual null sink `agentwrap-virtual-sink` and its monitor source so automated tests can exercise real PulseAudio/ALSA/PipeWire backends (e.g. Godot without `--audio-driver Dummy`) and capture/verify mixed PCM output (`pw-record`, `parec`, `ffmpeg`).
- Packaged profile: `audio` (`audio.mode: virtual`).

### `environment`
- Sandbox environment always starts **cleared** from the host ([src/env.rs](../src/env.rs)).
- `XDG_RUNTIME_DIR` defaults to a sandbox-private `0700` `/run/user/<uid>` directory on the sandbox `/run` tmpfs (never inherited from host unless explicitly passed; overridable/droppable via `variables`).
- `path` is the sole source of `PATH`; `PATH`, `AGENTWRAP_SANDBOX`, and `AGENTWRAP_PROFILES` are rejected in `variables` and `env_files`.
- `env_files` and `file` variables read on the host (`O_NOFOLLOW`, `64 KiB` cap) before `sudo`; `variables` override `env_files`.
- `commands` run lazily on the host as the calling user (inheriting host env), at most once each, with `timeout_secs` (default `30`) and `max_output_bytes` (default `65536`). Prefer `argv` over `shell`.

## Built-In & Example Profiles

- System defaults & packaged profiles: [etc/agentwrap/](../etc/agentwrap/) (`defaults.yaml` and `profiles/`)
- Personal customization & opt-in bridge examples: [examples/profiles/](../examples/profiles/) ([README](../examples/profiles/README.md))
