# agentwrap

Defense-in-depth Linux sandbox launcher for AI coding agents. Wraps unprivileged tools (`codex`, `claude`, `pi`, `agy`, etc.) in Bubblewrap (`bwrap`) with a synthetic read-only rootfs, default-deny seccomp BPF, composable YAML profiles, and a root-isolated network namespace (`nftables` drops LAN/private/loopback egress while allowing public internet).

> **Status:** v3 alpha (`3.0.0-alpha.4`). Passive `.deb` / `make install`; `network.mode: isolated` is opt-in via `agentwrap-setup` or manual host setup.

## Quick Start

```sh
# 1. Build & install (.deb uses PREFIX=/usr; `make install` defaults to /usr/local)
make deb && sudo dpkg -i dist/agentwrap_*.deb

# 2. Activate isolated netns + nftables + DNS (or configure manually; see docs/host-setup.md)
sudo agentwrap-setup

# 3. Verify host security posture (root) and live sandbox enforcement (user in group `agentwrap`)
sudo agentwrap-check
agentwrap-test
```

Offline (`--net none`) and host-network (`--net host`) modes work immediately after install without `agentwrap-setup` or `sudo`.

## Common Commands

```sh
# Launch a harness with composable profiles
agentwrap -p codex ~/.local/bin/codex
agentwrap -p pi,ro,aws ~/.local/bin/pi -p "explain this repo"

# Offline read-only sandbox (no sudo)
agentwrap -p claude --net none --ro ~/.local/bin/claude

# Inspect merged policy, dry-run bwrap plan (never leaks secrets), or validate profiles
agentwrap -p pi,rust,ro --show
agentwrap -p pi -r ~/notes --dry-run ~/.local/bin/pi
agentwrap --check
agentwrap --list
```

For personal harness wrappers (`~/bin/{pi,codex,agy,claude}`) and the optional `aw` helper (`aw ro pi ...`), see [examples/wrappers/README.md](./examples/wrappers/README.md).

## Documentation

| Audience | Document | Scope |
| --- | --- | --- |
| **Security review** | [SECURITY.md](./SECURITY.md) | Threat model summary, non-goals, vulnerability reporting |
| **Architecture & design** | [ARCHITECTURE.md](./ARCHITECTURE.md) | Isolation diagrams, two-phase lifecycle, network topology, code map |
| **Security deep dive** | [docs/security.md](./docs/security.md) | TCB ownership, privilege proof, secret hygiene, FS/seccomp/net controls |
| **CLI & wrappers** | [docs/cli.md](./docs/cli.md) | Strict left-to-right parsing, flags, precedence, `aw`, exit codes |
| **Profiles** | [docs/profiles.md](./docs/profiles.md) | Profile layering, inheritance, filesystem/env semantics, packaged profiles |
| **YAML schema** | [docs/profiles-schema.md](./docs/profiles-schema.md) | Full YAML schema & delta operator reference |
| **Host setup & packaging** | [docs/host-setup.md](./docs/host-setup.md) | FHS layout, `agentwrap-setup`, manual setup, `nftables`/DNS, `.deb` |
| **Project context** | [HISTORY.md](./HISTORY.md) · [TODO.md](./TODO.md) | v1 -> v3 evolution and open TODOs |
