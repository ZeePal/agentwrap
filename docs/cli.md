# agentwrap CLI Reference

Command-line interface, strict parsing rules, environment variables, and the `aw` helper. Implementation: [src/cli.rs](../src/cli.rs).

## Invocation & Strict Left-to-Right Parsing

```text
agentwrap [OPTIONS] <COMMAND> [COMMAND_ARGS...]
agentwrap [OPTIONS] --show [--full]
agentwrap [OPTIONS] --dry-run [COMMAND [COMMAND_ARGS...]]
agentwrap [OPTIONS] --check
agentwrap --list | --print-paths | --help | --version
```

`agentwrap` parses `argv[1..]` **strictly left-to-right** and stops at the first non-`-` token:
- Everything before that token is an `agentwrap` option.
- That token is `<COMMAND>`, and all following tokens (including `-*` and `--`) pass verbatim to `<COMMAND>`.
- `--` is **not** an `agentwrap` delimiter (passing `--` before `<COMMAND>` is a usage error, exit `2`).
- Introspection actions (`--show`, `--dry-run`, `--check`, `--list`) are flags, not subcommands, so they never collide with command names.

## Options

### Policy Selection

| Flag | Repeatable | Effect |
| --- | --- | --- |
| `-p`, `--profile <name[,name...]>` | Yes | Apply profile(s) left-to-right (`system:<name>` forces `/etc/agentwrap/`; `-p system:defaults` bypasses user `defaults.yaml`). |
| `--no-env-profiles` | No | Ignore host `AGENTWRAP_PROFILES`. |

### Ad-Hoc Overrides (Highest Precedence; No Env Equivalents)

| Flag | Repeatable | Equivalent Policy Effect |
| --- | --- | --- |
| `-r`, `--read <path>` | Yes | `<path>: read` (`if_missing: skip`) |
| `-w`, `--write <path>` | Yes | `<path>: write` (`if_missing: skip`) |
| `-d`, `--deny <path>` | Yes | `<path>: deny` (exact: `if_missing: reserve, kind: dir`; glob: `skip`) |
| `--deny-file <path>` | Yes | `<path>: { mode: deny, if_missing: reserve, kind: file }` |
| `-e`, `--env <VAR\|VAR=VAL>` | Yes | `pass` or `{ type: set, value: VAL }` (rejects reserved names; avoid secrets in `argv`) |
| `--env-file <path>` | Yes | Append `<path>` to `environment.env_files` |
| `--net <isolated\|none\|host>` | No | Override `network.mode` |
| `--gpu <none\|render>` | No | Override `gpu.mode` |
| `--gpu-device <selector>` | No | Override `gpu.device` (`all`, `integrated`, `discrete`, `intel`, `amd`, `nvidia`, `renderD<N>`, PCI BDF); implies `--gpu render` if `gpu.mode` is `none` |
| `--gpu-primary <selector>` | No | Override `gpu.primary` (`auto` or device selector); implies `--gpu render` if `gpu.mode` is `none` |
| `--headless-gui <builtin\|none\|path>` | No | Override `gpu.headless_gui` (`builtin` auto-starts Weston+Xwayland+D-Bus when `gpu.mode=render`, `none` disables wrapping, or `/abs`/`~/` custom wrapper path; non-`none` implies `--gpu render` if `gpu.mode` is `none`) |
| `--audio <none\|virtual>` | No | Override `audio.mode` (`virtual` starts an isolated in-sandbox PipeWire/PulseAudio null sink + monitor and synthetic `/etc/asound.conf` with zero host audio exposure) |
| `--ro` | No | Shorthand for `:workspace: read` |
| `--cwd` | No | Shorthand for `workspace.primary: cwd` |

### Introspection & Internal Flags

| Flag | Notes |
| --- | --- |
| `--show [--full]` | Print merged policy as valid YAML with `# Sources:` / `# Merge order:` headers (compact by default; `--full` expands defaults). Never runs commands or `sudo`. |
| `--dry-run [CMD ...]` | Print exact `bwrap` command, `--args` memfd payload, and sandbox `envp` with secret placeholders (`<PASSTHROUGH>`, `<FILE:...>`, `<COMMAND:...>`). Never touches disk or runs commands/`sudo`. |
| `--check` | Validate `system:defaults`, user `defaults`, and selected profiles (or all discovered profiles if none given). |
| `--list` | List discovered user/system profiles, descriptions, overrides, and `cli-only` (`allow_from_env: false`) tags. |
| `--print-paths` | Print compile-time `PREFIX`-derived paths for `agentwrap-check` drift verification. |
| `--handoff-id=<32-hex>` | Internal Phase-2 flag passed strictly as sole arg by `agentwrap-root`; fails closed outside verified `agentwrap` netns. |

> Read-only introspection (`--help`, `--version`, `--print-paths`, `--check`, `--show`, `--list`) is allowed as root (inspecting `/etc/agentwrap/*` only). Sandbox launch and `--dry-run` refuse root.

## Host Environment Variables

Only four host variables affect `agentwrap`:

| Variable | Behavior |
| --- | --- |
| `AGENTWRAP_PROFILES` | Comma-separated profiles (`allow_from_env: true`) applied after CLI `-p`; stripped before sandbox entry. |
| `AGENTWRAP_SANDBOX` | Fails fast if `true` on entry (blocks nested launch); always injected as `true` inside sandbox. |
| `XDG_CONFIG_HOME` / `XDG_CACHE_HOME` | Locates user config (`<dir>/agentwrap/`) and `mode: cache` backing dirs (`<dir>/agentwrap/<name>`). |
| `HOME` | Expands `~` and sets synthetic `$HOME` mountpoint (cross-checked against passwd in Phase 2). |

## The `aw` Wrapper Helper

For personal harness wrappers (`~/bin/{pi,codex,agy,claude}`) that invoke `agentwrap` internally, [examples/wrappers/aw](../examples/wrappers/aw) layers extra profiles via `AGENTWRAP_PROFILES` without double-wrapping:

```sh
aw ro pi -p "explain this repo"
aw git-write,aws codex
```

`aw` is shipped only under `templates/wrappers/` (never installed in `bin/`) and refuses to run anything other than an executable `#!` script invoking `agentwrap` (see [examples/wrappers/README.md](../examples/wrappers/README.md)).

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`--help`, `--version`, `--list`, `--check`, `--show`, `--dry-run`, or command exited `0`). |
| `1` | Pre-launch runtime/setup failure (netns missing, symlink violation, failed command, `bwrap` error) or command exited `1`. |
| `2` | CLI usage or YAML/policy validation error (fails before commands or `sudo`). |
| `1..125`, `126`, `127`, `128+N` | Propagated exit status or terminating signal of `<COMMAND>`. |
