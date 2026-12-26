# Example Harness Wrappers & `aw`

Copy desired wrapper scripts into a personal bin directory **ahead of** `~/.local/bin` in your `PATH` (such as `~/bin/`), because the official vendor/native installers for `claude`, `codex`, `agy`, and `pi` all install into `~/.local/bin/`:

```sh
# Example ~/.bashrc / ~/.zshrc PATH order:
# ~/bin MUST precede ~/.local/bin, ~/.npm-global/bin, and /usr/local/bin so typing `pi`,
# `codex`, `agy`, or `claude` invokes your sandboxed wrapper rather than the unwrapped binary.
export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin"
```

Verify shadowing after installation:

```sh
which -a pi codex agy claude
```

## Included Templates

- **`aw`**: Convenience helper that appends profile names to `AGENTWRAP_PROFILES` and `exec`s the target wrapper (e.g. `aw ro pi -p "explain this repo"`, `aw git-write,aws codex`).
  - **Failsafe & security note:** `aw` verifies that the resolved `<command>` is an executable `#!` wrapper script invoking `agentwrap` and refuses to run unwrapped binaries, builtins, or `*-insecure` scripts. Even with this check, `aw` is intentionally shipped only as a template (never installed into `/usr/bin` or `/usr/local/bin`); install it deliberately alongside your personal harness wrappers.
- **`pi` / `codex` / `agy` / `claude`**: Sandboxed wrappers invoking `agentwrap -p <profile> ~/.local/bin/<harness> "$@"` (matching each harness's official native installer; adjust the target path if you installed via npm or `/usr/local/bin`). Your `~/.config/agentwrap/defaults.yaml` baseline applies automatically unless `-p system:defaults` is passed.
- **`headless-gui`**: Reference custom wrapper template for `gpu.headless_gui: /path/to/script` overrides (note: `agentwrap` already includes a built-in Rust headless Weston + Xwayland + D-Bus supervisor automatically enabled whenever `gpu.mode: render` is active).
- **`*-insecure`**: Reference bypass wrappers (explicitly named so running unsandboxed is always deliberate; rejected by `aw`).
