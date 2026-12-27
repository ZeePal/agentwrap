# Profiles YAML Schema Reference

> YAML-form reference for `agentwrap` profiles. Full spec & semantics: [docs/profiles.md](./profiles.md).

- Any expanded mapping can also be written inline (`{ mode: deny, kind: file }`).
- Entries with a shorthand scalar show `# Shorthand: <val> (= <defaults>)` on the key line.
- Fields with merge deltas show `# Ops: ...` (see [Delta Operators](#delta-operators)).

## Full Schema

```yaml
schema_version: 1              # Required: only 1 is supported
description: Profile note      # Optional: string

extends:                       # Optional: defaults is implicit; string or list (<name> | system:<name>)
  - rust
  - node

allow_from_env: true           # Optional: bool (default: true)
                               # false restricts loading to explicit CLI -p (blocks AGENTWRAP_PROFILES)

workspace:
  primary: git                 # Optional: git (default) | cwd | /abs/path | ~/path | { command: CMD }
                               #   git              -> upward .git walk from cwd (fallback: cwd)
                               #   { command: CMD } -> environment.commands.<CMD> (format: text)

  additional:                  # Optional list; Ops: additional | additional-add | additional-remove
    - ~/Documents/banana       # /abs/path | ~/path (must exist; inherits :workspace rules)

filesystem:
  glob_scan:                   # Optional glob scan limits
    max_depth: null            # Optional: int >= 0 | null (default: null, uncapped depth)
    max_matches: 8192          # Optional: int > 0 (default: 8192); fail closed if exceeded

  paths:                       # Ops: paths | paths-add | paths-remove ([keys])
                               # Keys: /abs, ~/..., :workspace[/...] (exact or glob: *, **, ?, [...])

    # read (exact or glob)
    ":workspace/.gemini":      # Shorthand: read  (= if_missing: skip)
      mode: read
      if_missing: reserve      # Optional: skip (default) | reserve | error  (globs: skip only)
      kind: dir                # Optional: dir (default) | file  (only with if_missing: reserve)

    # write (exact only)
    ":workspace":              # Shorthand: write  (= if_missing: skip)
      mode: write
      if_missing: skip         # Optional: skip (default) | error  (reserve/kind forbidden)

    # dev (exact sub-paths under /dev/ excluding /dev/shm; emits bwrap --dev-bind)
    "/dev/net/tun":            # Shorthand: dev  (= if_missing: skip; forbidden with network.mode: host)
      mode: dev
      if_missing: skip         # Optional: skip (default) | error  (reserve/kind/globs/symlinks forbidden)

    # deny (exact or glob)
    ":workspace/.env":         # Shorthand: deny  (= if_missing: reserve, kind: dir; globs: skip)
      mode: deny
      if_missing: reserve      # Optional: reserve (default; globs: skip) | skip | error
      kind: file               # Optional: dir (default) | file  (only with if_missing: reserve)

    # glob example (read or deny only; non-root static prefix)
    ":workspace/**/*.env": deny

    # tmpfs (exact only; RAM-backed, ephemeral)
    "/dev/shm":                # Shorthand: tmpfs  (= size: 64m)
      mode: tmpfs
      size: 512m               # Optional: <n>[b|k|m|g] | <bytes >= 4096> | unlimited (default: 64m)

    # ephemeral (exact only; disk-backed per-session dir)
    "/tmp":
      mode: ephemeral
      name: tmp                # Required: ^[a-z0-9][a-z0-9_-]*$ (unique per mode)

    # cache (exact only; persistent per-user dir)
    "~/.cache":
      mode: cache
      name: xdg-cache          # Required: ^[a-z0-9][a-z0-9_-]*$ (unique per mode)

network:
  mode: isolated               # Optional: isolated (default) | none | host

gpu:
  mode: none                   # Optional: none (default) | render
  device: all                  # Optional: all (default) | integrated | discrete | intel | amd | nvidia | renderD<N> | <PCI BDF>
  primary: auto                # Optional: auto (default) | integrated | discrete | intel | amd | nvidia | renderD<N> | <PCI BDF>
  if_missing: skip             # Optional: skip (default) | error
  headless_gui: builtin        # Optional: builtin (default, active when mode: render) | none | /path/to/wrapper | [/path, arg...]

audio:
  mode: none                   # Optional: none (default) | virtual (isolated in-sandbox null sink & monitor)

environment:
  path:                        # Ordered PATH list (supports ~); deduplicated
                               # Ops: path | path-prepend | path-append | path-remove (no path-add)
    - ~/.cargo/bin
    - /usr/local/bin
    - /usr/bin
    - /bin

  env_files:                   # KEY=VALUE files (supports /abs, ~/..., :workspace/... primary root)
                               # Ops: env_files | env_files-add | env_files-remove
    - ~/.config/mytool/env

  variables:                   # Ops: variables | variables-add | variables-remove ([names])
                               # Keys: ^[A-Za-z_][A-Za-z0-9_]*$ (reserved: PATH, AGENTWRAP_SANDBOX, AGENTWRAP_PROFILES)

    TERM:                      # Shorthand: pass  (= required: false)
      type: pass               # Pass through from host env
      required: false          # Optional: bool (default: false); fail if unset on host

    LANG:                      # Shorthand: drop
      type: drop               # Removes inherited var or blocks an env_files key

    EDITOR:
      type: set
      value: nvim              # Required: literal string (no shell/env interpolation)
      expand_tilde: false      # Optional: bool (default: false); expand leading ~/ via $HOME

    SECRET_TOKEN:
      type: file
      path: ~/.config/mytool/token # Required: /abs, ~/..., or :workspace/... (primary root)
      trim: true                   # Optional: bool (default: true); strip leading/trailing whitespace
      required: true               # Optional: bool (default: true); fail if missing

    AWS_ACCESS_KEY_ID:
      type: command_output
      source: aws_creds        # Required: key in environment.commands
      key: AccessKeyId         # Required for format: json|env; forbidden for format: text
      required: true           # Optional: bool (default: true); fail if missing/empty

    GIT_TOKEN:                 # command_output with format: text (no key)
      type: command_output
      source: git_token
      required: false

  commands:                    # Pre-sandbox host commands (lazy, run at most once)
                               # Ops: commands | commands-add | commands-remove ([names])

    aws_creds:
      argv:                    # Required (exclusive with shell; preferred)
        - aws
        - configure
        - export-credentials
        - --format
        - json
      format: json             # Optional: text (default) | json | env
      timeout_secs: 30         # Optional: int > 0 (default: 30)
      max_output_bytes: 65536  # Optional: int > 0 (default: 65536)

    git_token:
      shell: "pass show git/token" # Exclusive with argv; runs via /bin/bash -euo pipefail -c
      format: text
```

## Delta Operators

Never combine a base key (`paths`) with a delta key (`paths-add` / `paths-remove`) in the same file, and keep delta key/item sets disjoint within one file.

```yaml
schema_version: 1
description: Example using delta inheritance operators

workspace:
  additional-add: [~/work/shared-lib]
  additional-remove: [~/Documents/banana]

filesystem:
  paths-add:
    ":workspace/.git": write
    "~/.dotfiles/pi": read
  paths-remove:
    - ":workspace/.gemini"

environment:
  path-prepend: [~/.cargo/bin, ~/.local/bin] # Move-on-duplicate to front
  path-append: [~/tools/bin]                 # Move-on-duplicate to end
  path-remove: [/sbin]

  env_files-add: [~/.config/mytool/extra.env]
  env_files-remove: [~/.config/mytool/env]

  variables-add:
    RUST_BACKTRACE: { type: set, value: "1" }
    AWS_REGION: pass
  variables-remove: [TERMINFO]

  commands-add:
    vault_token:
      argv: [vault, print, token]
  commands-remove: [git_token]
```

## Notes

- **`defaults.yaml` special cases:** omitted above for brevity. User `defaults.yaml` requires explicit `extends` (include `system:defaults`, include `-system:defaults` to opt out while extending other profiles, or use `[]` to replace with no parents); system `defaults.yaml` forbids `extends` and delta operators; both forbid `allow_from_env`.
- **Strict YAML:** single document, `<= 256 KiB`, depth `<= 32`; no anchors (`&`), aliases (`*`), merge keys (`<<`), tags (`!`), duplicate keys, or unknown keys. Quote path keys starting with `:` or containing globs.
- **Merge rules:** apply order is `-remove`, then `-add` (`-remove`, `-prepend`, `-append` for `path`); map `-add` replaces a key's entire value (no deep merge). `gpu.*` fields merge per-scalar (omitted fields inherit, so profiles or user `defaults.yaml` can pre-select `device`/`primary` while keeping `mode: none` until `-p gpu` or `--gpu render` enables it).
- **Limits & reserved targets:** `extends` max depth `16` / `64` nodes; wholesale mounts over `/`, `/proc`, `/sys`, `/dev`, `/etc`, `/home` and broad `read`/`write` binds on `/run`, `/var/run`, `/tmp`, `/dev/shm` are rejected; `:workspace/.git` also covers linked-worktree git common dirs.
