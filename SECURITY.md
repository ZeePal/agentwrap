# Security Policy

`agentwrap` is a Linux defense-in-depth sandbox boundary for semi-trusted AI coding agents.

## Security Documentation

Start high-level and drill down as needed:

1. **Overview & diagrams:** [ARCHITECTURE.md](./ARCHITECTURE.md) — trust boundaries, two-phase lifecycle, network topology
2. **Security controls & invariants:** [docs/security.md](./docs/security.md) — TCB ownership, privilege-lowering proof, secret hygiene, filesystem/seccomp/network controls, verification gates
3. **Host hardening & contracts:** [docs/host-setup.md](./docs/host-setup.md) — `sudoers`, `nftables`, DNS, AppArmor, `agentwrap-check` & `agentwrap-test`
4. **Policy & CLI boundaries:** [docs/profiles.md](./docs/profiles.md) · [docs/cli.md](./docs/cli.md)

## Threat Model Summary

| Threat | Primary Mitigation |
| --- | --- |
| Compromised / prompt-injected agent inside sandbox | `bwrap` user/pid/ipc/uts/cgroup namespaces, synthetic RO rootfs & `$HOME`, cleared env, `NoNewPrivs`, default-deny seccomp BPF, `agentwrap` netns + `nftables` dropping LAN/private/loopback/IPv6 |
| Malicious repo (`.git` hooks/config, harness dirs, symlinks) | Never loads profiles from workspaces; pure-Rust `.git`/worktree walk; RO `.git` and reserved harness config paths; fail-closed symlink, `openat2` FD-pin, & writable-ancestor checks |
| Sandbox persistence via `~/.config/agentwrap` poisoning | `$HOME` sealed RO; merged policy rejects any `write` covering canonical config dirs or loaded profile backing dirs |
| Abuse of `sudo agentwrap-root` or spoofed `--handoff-id` | `agentwrap-root` only enters restricted netns and drops back to `SUDO_UID:SUDO_GID` + `NoNewPrivs`; Phase 2 verifies kernel `nsfs` inode + `NoNewPrivs` |
| Secret leakage via `sudo`, logs, `argv`, or core dumps | Secrets never cross `sudo` (`0600` `AF_UNIX` handoff verified via `SO_PEERCRED`), never enter `bwrap` `argv` (kernel `envp` only), `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0`, zeroized after handoff |
| Host posture regression (open router, sudo log suppression) | `sudo agentwrap-check` enforces `forward policy drop`, `sudo` `env_reset`/audit hygiene, TCB perms, and config-drift checks |

### Explicit Non-Goals

- **Kernel exploits / VM isolation:** Container-class Linux isolation (namespaces, seccomp, `nftables`), not a hypervisor.
- **Public internet exfiltration in `network.mode: isolated`:** Isolated mode permits public internet egress for LLM APIs/registries; use `-p offline` / `--net none` when no egress is permitted.
- **Already-compromised host user:** A process running unsandboxed as the user already holds full user privileges.
- **Cross-sandbox isolation inside `isolated` netns:** Concurrent sandboxes share the single `agentwrap` netns (`127.0.0.1`, `169.254.100.2`, abstract Unix sockets) and any host ports opened on `awhost0`. Every host bridge exposed on `169.254.100.1:<port>` must enforce strong authentication.

## Supported Versions

v3 is in pre-release (`3.0.0-alpha.1`). Security fixes apply to the latest commit on the default branch.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Report privately via **GitHub Security Advisories** (**Security -> Report a vulnerability**) with:

- Affected component (`agentwrap`, `agentwrap-root`, `nftables`, `sudoers`, policy/FS planner, or host tools)
- Minimal reproduction (profile YAML, command, distro/kernel/`bwrap` versions)
- Expected vs actual boundary behavior
