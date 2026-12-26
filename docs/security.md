# agentwrap Security Model & Controls

Detailed security controls, TCB invariants, and audit gates for `agentwrap` v3. High-level overview and threat model: [SECURITY.md](../SECURITY.md) · [ARCHITECTURE.md](../ARCHITECTURE.md).

## 1. Trusted Computing Base (TCB)

| Component | Owner / Mode | Role |
| --- | --- | --- |
| `$(PREFIX)/libexec/agentwrap/agentwrap-root` | `root:root` (`0755`) | Minimal POSIX `sh` netns + privilege-drop wrapper ([libexec/agentwrap-root.in](../libexec/agentwrap-root.in)). Never reads configs or user YAML. |
| `/etc/sudoers.d/agentwrap` | `root:root` (`0440`) | Single-line `NOPASSWD` rule for `%agentwrap` -> `agentwrap-root` ([templates/sudoers.d/agentwrap.in](../templates/sudoers.d/agentwrap.in)). |
| `/etc/nftables.d/agentwrap.nft` | `root:root` (`0644`) | Self-contained `table inet agentwrap` + `table ip agentwrap_nat` ([templates/nftables/agentwrap.nft.tmpl](../templates/nftables/agentwrap.nft.tmpl)). |
| `/etc/agentwrap/{agentwrap.conf,defaults.yaml}` | `root:root` (`0644`) | Static host constants (strict `KEY="VALUE"` parsed, never sourced) and mandatory system baseline. |
| `/etc/netns/agentwrap/resolv.conf` | `root:root` (`0644`) | Strictly the sole file in `/etc/netns/agentwrap/` (no symlinks or extra files); verified before RO-binding into `isolated` sandboxes. |
| `$(PREFIX)/share/agentwrap/{rootfs,rootfs-usrmerge}` & `{deny-file,empty-file}` | `root:root` (`0755` / `0000` / `0444`) | Static empty FHS skeletons and 0-byte static stub files; never user-writable or modified at runtime. |
| `$(PREFIX)/bin/agentwrap` | `root:root` (`0755`) | Unprivileged Rust binary (never setuid; refuses sandbox launch as root). |
| `${XDG_CONFIG_HOME:-~/.config}/agentwrap/` | user (`0700` dir, non-`g+w`/`o+w`) | User profiles; never loaded from workspaces and never writable inside sandboxes. |

## 2. Privilege Boundary & Kernel-Verified Netns

- **Provably privilege-lowering `agentwrap-root`:** Validates numeric `SUDO_UID != 0`, `SUDO_GID != 0`, and a single 32-hex handoff ID, enters `/run/netns/agentwrap` via `nsenter`, and immediately drops to `SUDO_UID:SUDO_GID` + supplementary groups + `PR_SET_NO_NEW_PRIVS` via `setpriv` before `exec`ing compiled `@BINDIR@/agentwrap` ([libexec/agentwrap-root.in](../libexec/agentwrap-root.in)). Even an arbitrary binary after `setpriv` would hold strictly fewer privileges than the caller already had.
- **Kernel netns attestation:** Phase 2 never trusts `--handoff-id` alone. It verifies `euid != 0`, `PR_GET_NO_NEW_PRIVS == 1`, `statfs("/run/netns/agentwrap") == NSFS_MAGIC`, and `(st_dev, st_ino)` equality between `/proc/self/ns/net` and `/run/netns/agentwrap` ([src/netns.rs](../src/netns.rs)). Spoofing `--handoff-id` outside the netns or with extra flags fails closed.
- **No recursive `sudo`:** Invocations already verified inside the `agentwrap` netns skip `sudo` and run single-phase. Invocations outside the netns with `NoNewPrivs == 1` fail fast.

## 3. Secret & Credential Hygiene

- **Zero secrets across `sudo`:** Host `environment.commands`, `env_files`, and `file`-backed variables resolve in unprivileged Phase 1 before `sudo`. Phase 1 streams the compiled handoff directly to unprivileged Phase 2 over a `0600` pathname `AF_UNIX` socket in `0700` runtime storage, gated on `SO_PEERCRED` (`uid`, `gid`, descendant of the spawned `sudo` PID), kernel netns identity, and `NoNewPrivs == 1`, then immediately unlinks the socket and zeroizes its copy of secrets ([src/handoff.rs](../src/handoff.rs)).
- **Full `sudo` audit logging:** Normal `sudo` `env_reset` and audit logging stay untouched across C `sudo` and `sudo-rs`.
- **Zero secrets in `bwrap` `argv`:** Mount/namespace flags travel via `bwrap --args <memfd>`; sandbox variables are passed exclusively via kernel `envp` (`Command::env_clear().envs(...)`, zero `--setenv` flags) ([src/bwrap.rs](../src/bwrap.rs)).
- **Dump & diagnostic hardening:** `PR_SET_DUMPABLE = 0` and `RLIMIT_CORE = 0` on `agentwrap` (restoring the caller's soft core limit inside `bwrap` `pre_exec`); `--dry-run`, `--show`, and error messages never print secret values or command stdout ([src/process.rs](../src/process.rs), [src/env.rs](../src/env.rs)).

## 4. Filesystem, Workspace & Config-Poisoning Defenses

- **Synthetic RO rootfs & `$HOME`:** Host `/` is never bound. `/` is a static root-owned FHS skeleton (`rootfs` or `rootfs-usrmerge`); `/home`, `/etc`, `/sys` (when GPU render-node isolation is active), and targeted top-level buckets are synthetic `--tmpfs` mounts sealed read-only with `--remount-ro` after child mounts ([src/bwrap.rs](../src/bwrap.rs)). Wholesale `/sys` binds are blocked; `XDG_RUNTIME_DIR` defaults to a sandbox-private `0700` `/run/user/<uid>` directory inside the sandbox `/run` tmpfs.
- **Config-poisoning guard:** Merged policies are rejected if any `write` rule covers canonical (`realpath`) system TCB dirs, the active user config dir, `~/.config/agentwrap`, or any loaded profile's backing directory (e.g., Stow dotfiles), even with child `read`/`deny` carveouts ([src/policy/protected.rs](../src/policy/protected.rs)).
- **Untrusted workspace protection:** Profiles are never loaded from workspaces. `workspace.primary: git` walks upward in pure Rust without executing `git` or reading `.git/config` (`core.worktree`), and `:workspace/.git` verifies the reciprocal worktree back-link before covering a linked worktree's common dir ([src/workspace.rs](../src/workspace.rs)). When `workspace.primary` resolves to `$HOME` or an ancestor covering `$HOME` (e.g. `/`, `/home`), host `$HOME` is never mounted as `:workspace`; the sandbox starts in synthetic read-only `$HOME` with only explicit profile mounts. Default rules protect `:workspace/.git` (`read`) and reserve harness config paths (`.codex`, `.agents`, `.claude`, `.gemini`, `.pi/settings.json`).
- **Symlink & TOCTTOU defenses:**
  - Never implicitly follows symlinks onto unlisted host targets; fails closed naming the symlink and canonical target ([src/fs/symlink.rs](../src/fs/symlink.rs)).
  - Rejects any `read` carveout or `deny` mask (exact or glob) traversing or terminating at a symlink inside a writable root.
  - Pins verified bind sources via `openat2(..., RESOLVE_NO_SYMLINKS | O_PATH)` (`bwrap --bind-fd`/`--ro-bind-fd`) and verifies parent-child containment (`RESOLVE_BENEATH`) to defeat concurrent-sandbox swaps ([src/fs/mod.rs](../src/fs/mod.rs)).
  - Pins intermediate writable ancestor directories above nested RO/deny mounts so in-sandbox `rename(2)` returns `EBUSY`.
  - Tracks `if_missing: reserve` host stubs in a `flock`-locked per-user registry and unlinks only empty, agentwrap-created, inode-verified stubs via anchored `openat`/`unlinkat` when leases drop to zero ([src/fs/stubs.rs](../src/fs/stubs.rs)).
- **Policy boundary controls:** Strict single-document YAML (`<= 256 KiB`, no anchors/aliases/merge keys/duplicates/unknown keys); sensitive and harness profiles set `allow_from_env: false` so `AGENTWRAP_PROFILES` cannot enable them ([src/policy/](../src/policy/)).

## 5. Process, Namespace & Seccomp Hardening

- **Namespaces & flags:** `bwrap` runs with `--unshare-user`, `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--unshare-cgroup-try` (plus `--unshare-net` in `mode: none`), `--cap-drop ALL`, `--die-with-parent`, and `--new-session`. Inherited FDs `>= 3` are marked `FD_CLOEXEC` before `exec` (`close_range` with `/proc/self/fd` fallback) ([src/bwrap.rs](../src/bwrap.rs)).
- **Default-deny seccomp BPF:** Compiles a compact range-BST classic BPF allowlist returning `EPERM` by default (`x86_64` and `aarch64`), enforcing native `AUDIT_ARCH` (blocking 32-bit compat / `int 0x80`), rejecting `x32` on `x86_64`, and argument-filtering `ioctl` (`TIOCSTI`, `TIOCLINUX`), `socket` (`AF_VSOCK`), and `kcmp` (allowing strictly `KCMP_FILE == 0` across all 64 bits of `arg2` for Mesa DRM FD deduplication while returning `EPERM` for all other `KCMP_*` types) ([src/seccomp.rs](../src/seccomp.rs)).
- **Nested userns trade-off:** `clone`/`clone3`/`unshare`/`mount`/`pivot_root` remain allowlisted so inner harness sandboxes (`codex`, `claude`, `agy`) function inside `agentwrap`'s outer mount/net/seccomp/`NoNewPrivs` boundary.
- **Opt-in GPU render-node isolation (`gpu.mode: render`):** Default sandboxes hide `/dev/dri` and expose an empty read-only `/sys`. Enabling `gpu.mode: render` (e.g. `-p gpu` / `-p gui` / `--gpu render`) binds ONLY selected DRM render nodes (`/dev/dri/renderD*`, never display/KMS `/dev/dri/card*`), pins each selected GPU's canonical PCI `/sys/devices/.../<bdf>` directory via `openat2(RESOLVE_NO_SYMLINKS)` (failing closed if `/sys/dev/char/<maj>:<min>` escapes `/sys/devices/`), creates only the three minimal relative symlinks under a RO-sealed `/sys` tmpfs (keeping `/sys/class/net`, `/sys/block`, `/sys/firmware`, etc. hidden), and excludes `/dev/nvidia-modeset` on NVIDIA systems ([src/gpu.rs](../src/gpu.rs)). When `gpu.headless_gui` is `builtin` (default), `bwrap` invokes verified `$(PREFIX)/bin/agentwrap --internal-headless-gui` inside the sandbox to supervise headless Weston (isolated in its own session with `/dev/null` stdin and temp log) + `dbus-run-session` without touching the target command's `stdin`/`stdout`/`stderr` ([src/headless_gui.rs](../src/headless_gui.rs)).
- **Opt-in device binds (`mode: dev`):** `/dev` uses `bwrap --dev /dev` (minimal synthetic device nodes only); additional exact sub-paths under `/dev/` (such as `/dev/net/tun` in `codex.yaml`) are opt-in via `mode: dev` (`bwrap --dev-bind`, non-symlink exact paths only, excluding `/dev` and `/dev/shm`). In `network.mode: isolated` and `none`, `TUNSETIFF` in the outer netns fails with `EPERM` (`--cap-drop ALL` and zero user-owned persistent TUN devices); a nested `CLONE_NEWUSER|CLONE_NEWNET` TUN interface exists strictly inside the inner netns and remains subject to `agentwrap`'s outer netns/nftables boundary (adding `drivers/net/tun.c` to the reachable kernel surface). Policy validation fails closed if `mode: dev` exposes `/dev/net/tun` (directly or via `/dev/net`) under `network.mode: host` (preventing attachment to host persistent TUN/TAP interfaces via `tun_permitted`).
- **Verified absolute binaries:** `bwrap` and `sudo` use compiled-in absolute paths verified `root:root` non-writable, never resolved from `PATH` ([src/paths.rs](../src/paths.rs)).

## 6. Network Isolation & Host Posture Controls

- **Isolated netns firewall:** Dedicated `table inet agentwrap` + `table ip agentwrap_nat` unconditionally drop non-IPv4 (all IPv6) and `ct state invalid` packets from `awhost0`, restrict host input to `169.254.100.2 -> 169.254.100.1` on allowlisted ports (DNS `53` + explicit authenticated bridges), block RFC1918/loopback/link-local/CGNAT/multicast/reserved ranges, and masquerade public IPv4 via approved uplinks ([templates/nftables/agentwrap.nft.tmpl](../templates/nftables/agentwrap.nft.tmpl)).
- **Interface sysctls:** Disables IPv6 in the netns and on `awhost0` before bringing links up; sets `rp_filter=1`, `route_localnet=0`, and disables ICMP redirects on `awhost0` without mutating host-global IPv6 forwarding ([libexec/agentwrap-netns-init](../libexec/agentwrap-netns-init)).
- **Open-router guard:** Enabling `net.ipv4.ip_forward=1` requires a host `hook forward` base chain with `policy drop`; `agentwrap-check` fails closed if missing.
- **Shared netns caveat:** All `isolated` sandboxes share the `agentwrap` netns and any host bridge ports opened on `awhost0`; expose only strongly authenticated bridges (see [examples/profiles/](../examples/profiles/) for bridge profile examples).

## 7. Security Verification Gates

Passing both commands certifies the exact same security guarantees regardless of deploy method (`.deb` + `agentwrap-setup` or manual host setup):

- **`sudo agentwrap-check`** ([libexec/agentwrap_tools/check.py](../libexec/agentwrap_tools/check.py)): Audits TCB ownership/perms, compiled-vs-config drift (`agentwrap --print-paths`, `agentwrap-root`, `sudoers`, `nftables`), host-posture guards (open-router `forward policy drop`, `sudo` `env_reset`/audit hygiene, DNS exposure, veth sysctls), and live netns/persistence state. Pass `--strict` in CI/automation gates to fail on warnings.
- **`agentwrap-test`** ([libexec/agentwrap_tools/suites/](../libexec/agentwrap_tools/suites/)): Unprivileged live bypass suite proving synthetic rootfs/RO carveouts/symlink/TOCTTOU/config-write protections (`fs`), blocked private/host-port/IPv6/offline egress (`net`), `NoNewPrivs`/seccomp/FD-leak/spoofed-handoff blocks (`hardening`), zero-secret cmdline/socket-unlink/sudo-audit-log checks (`secrets`, `sudolog`), and runtime/inner-harness probes (`runtime`, opt-in `live`).
