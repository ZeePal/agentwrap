# Example Profiles

Copy or customize profiles into your user config directory:

```text
${XDG_CONFIG_HOME:-~/.config}/agentwrap/defaults.yaml
${XDG_CONFIG_HOME:-~/.config}/agentwrap/profiles/<name>.yaml
```

Ensure private, non-group/world-writable permissions (`agentwrap` fails closed otherwise):

```sh
chmod 0700 ~/.config/agentwrap ~/.config/agentwrap/profiles
chmod 0600 ~/.config/agentwrap/defaults.yaml ~/.config/agentwrap/profiles/*.yaml
```

## Behavior & Precedence

- Composed left-to-right via repeatable CLI `-p <name[,name...]>` and host `AGENTWRAP_PROFILES` (unless `--no-env-profiles` is passed):
  1. `defaults` baseline (`~/.config/agentwrap/defaults.yaml` if present, else `/etc/agentwrap/defaults.yaml`; bypass user override with `-p system:defaults`)
  2. CLI `-p` profiles (expanding each `extends` DAG)
  3. `AGENTWRAP_PROFILES` (profiles with `allow_from_env: true`, the default)
  4. Ad-hoc CLI flags (`-r`, `-w`, `-d`, `--deny-file`, `-e`, `--env-file`, `--net`, `--ro`, `--cwd`)
- User profiles under `~/.config/agentwrap/profiles/` override system profiles of the same name under `/etc/agentwrap/profiles/`.
- A personal `~/.config/agentwrap/defaults.yaml` must explicitly declare `extends` (include `system:defaults` to extend system defaults, include `-system:defaults` to opt out while extending other profiles, or use `extends: []` to replace them from scratch).
- Use `extends: system:<name>` (or `-p system:<name>`) to explicitly reference the packaged `/etc/agentwrap/profiles/<name>.yaml` (or `/etc/agentwrap/defaults.yaml` via `system:defaults`) when extending a same-named config without duplicating it.
- Set `allow_from_env: false` to restrict sensitive or base harness profiles to explicit CLI `-p` only.
- Validate anytime with `agentwrap --check`, render effective YAML with `agentwrap --show`, and inspect with `agentwrap --list`.

## Included Profiles

### Packaged Defaults & Profiles (`/etc/agentwrap/`)
Shipped out of the box as system defaults and profiles (build on them via `-p` composition or `extends: system:<name>`):

- **Base:** `defaults` (`/etc/agentwrap/defaults.yaml`, root-owned mandatory system baseline)
- **Toggles:** `ro`, `git-write`, `offline`, `deny-secrets`, `host-net` (`allow_from_env: false`)
- **Toolchains:** `rust`, `go`, `node` (isolated npm cache; omits `~/.npmrc` by default), `python` (pip/uv/pipx), `terraform`, `playwright` (RO browser cache & `/etc/fonts`)
- **GPU & GUI:** `gpu` (DRM render-node isolation + built-in headless Weston/Xwayland), `gui` (extends `gpu`, enlarges `/dev/shm` to `2g` and `/run` to `256m`), `godot` (extends `gui`, isolated Godot data/config caches), `blender` (extends `gui`, isolated `~/.config/blender` cache)
- **Cloud credentials:** `aws`, `gcp`
- **Harnesses (`allow_from_env: false`):** `pi`, `codex`, `agy`, `claude`

### Personal Customization Examples (`examples/`)
Copy and adapt into `~/.config/agentwrap/` (or a GNU Stow package such as `~/.dotfiles/agentwrap/.config/agentwrap/`) only if you need personal customizations beyond `/etc/agentwrap/`:

- `examples/defaults.yaml` -> `~/.config/agentwrap/defaults.yaml`: Extends `[system:defaults, rust, node, python, go, terraform, playwright]` (picking up personal overrides automatically), adds read-only `~/git`, `~/.dotfiles` (for public GNU Stow dotfiles; use per-package mounts instead if `~/.dotfiles` holds private files), and `~/.config/git/ignore`, and sets personal `PATH` order via `path-prepend` / `path-append`.
- `node.yaml`: Extends `system:node` to add a personal `~/.npm-global` prefix via `npm_config_prefix` (keeping `~/.npmrc` unmounted to avoid registry auth-token leaks).
- `python.yaml`: Extends `system:python` to add personal `~/.config/black` and `~/.config/pylintrc`.
- `gamedev.yaml`: Composes `godot`, `blender`, `python`, and `audio` (transitively pulling in `gui`, `gpu`, and isolated virtual audio) for end-to-end 3D game dev, procedural asset generation, and headless visual/audio testing.
- `t3code-common.yaml` / `t3code.yaml` / `t3code-dev.yaml`: Opt-in T3 Code MCP bridge and provider state. `t3code` (`~/.t3/userdata/*`) and `t3code-dev` (`~/.t3/dev/*`) both extend `t3code-common` so dev sandboxes stay isolated from production data unless both are enabled together. Intentionally kept in `examples/` (not `/etc/agentwrap/profiles/`) because bridging a sandboxed agent to T3 Code's host MCP listener is a sandbox escape unless `/mcp` is locked down (and requires host `nftables` port allowlisting).
