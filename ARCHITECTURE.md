# agentwrap Architecture

High-level system design, trust boundaries, and execution flow. For security controls and invariants, see [SECURITY.md](./SECURITY.md) and [docs/security.md](./docs/security.md).

## Isolation Layers & Trust Boundaries

```mermaid
flowchart TB
    subgraph Host["Host User Space"]
        Caller["Caller / Wrapper"]
        P1["Phase 1: policy & env"]
        Cfg["~/.config/agentwrap"]
    end

    subgraph TCB["Root-Owned TCB"]
        Sudo["sudo (audit logged)"]
        RootHelper["agentwrap-root (sh)"]
        Netns["netns: agentwrap"]
        Nft["nftables guard & NAT"]
        Rootfs["static RO rootfs & stubs"]
    end

    subgraph Sandbox["Isolated Netns (NNP=1)"]
        P2["Phase 2: pin & seccomp"]
        subgraph Bwrap["bwrap Sandbox"]
            Agent["Target Agent"]
            FS["RO / & $HOME + :workspace"]
        end
    end

    Caller --> P1
    Cfg --> P1
    P1 -->|"sudo agentwrap-root ID"| Sudo
    Sudo --> RootHelper
    RootHelper -->|"nsenter + setpriv"| P2
    P1 -.->|"0600 AF_UNIX handoff"| P2
    Rootfs --> P2
    P2 --> Bwrap
    Bwrap --> Netns
    Netns --> Nft
```

- **Root-owned TCB is minimal and static:** `agentwrap-root` never reads YAML or user flags; `/etc/agentwrap/defaults.yaml`, `rootfs/`, `sudoers`, and `nftables` are root-owned and verified by `agentwrap-check`.
- **Single-phase shortcut:** `network.mode: none`, `network.mode: host`, and invocations already inside the `agentwrap` netns skip `sudo` and jump straight from host policy resolution to `bwrap`.

## Execution Lifecycle (`network.mode: isolated`)

```mermaid
sequenceDiagram
    autonumber
    participant P1 as agentwrap Phase 1 (Host UID)
    participant Sudo as sudo + agentwrap-root (root)
    participant P2 as agentwrap Phase 2 (Host UID, netns, NNP)
    participant Bwrap as bwrap + seccomp + Target

    P1->>P1: Load profiles, validate policy, resolve workspace & secrets
    P1->>P1: Bind 0600 AF_UNIX handoff socket in 0700 runtime dir
    P1->>Sudo: spawn sudo agentwrap-root HEX_ID (zero secrets/args)
    Sudo->>P2: nsenter netns -> setpriv drop UID/GID + NNP -> exec agentwrap
    P2->>P2: Verify euid != 0, NNP == 1, stat(netns) == /run/netns/agentwrap
    P2->>P1: Connect pathname AF_UNIX socket (crosses netns)
    P1->>P1: Verify SO_PEERCRED (uid, gid, sudo descendant), netns, NNP
    P1-->>P2: Stream Phase2Handoff JSON, unlink socket, zeroize secrets
    P2->>P2: Re-verify invariants, pin FDs (openat2), compile seccomp BPF
    P2->>Bwrap: spawn bwrap (cleared envp, --args memfd, --seccomp memfd)
    Bwrap-->>P2: Exit status / signal
    P2->>P2: Clean up ref-counted stubs & ephemeral session dir
    P2-->>P1: Propagate exit status / signal
```

**Why two-phase over `AF_UNIX`?**
- Secrets and target command arguments never cross `sudo` or touch root processes.
- Keeps full `sudo` audit logging intact (zero `env_keep`, zero `!log_allowed`) and works on both C `sudo` and `sudo-rs`.
- Keeps the socket connection open post-handoff as a liveness sentinel so Phase 2 cleans up if Phase 1 is killed (`src/handoff.rs`, `src/process.rs`).

## Network Topology (`network.mode: isolated`)

```mermaid
flowchart LR
    Agent["awns0 (169.254.100.2)"] -->|veth IPv4| Veth["awhost0 (169.254.100.1)"]
    Veth --> In["nft: input"]
    Veth --> Fwd["nft: forward"]

    In -->|"DNS 53 & allow ports"| HostSvc["Host Services"]
    In -->|"other / IPv6"| DropIn["Drop + log"]

    Fwd -->|"allow private ip:port"| PrivNet["Approved Private"]
    Fwd -->|"LAN / loopback / IPv6"| DropFwd["Drop + log"]
    Fwd -->|"public IPv4 uplinks"| Nat["nft: masquerade"]
    Nat --> Internet["Public Internet"]
```

Dedicated `table inet agentwrap` and `table ip agentwrap_nat` coexist cleanly with UFW, Docker, Tailscale, or custom host firewalls. In `network.mode: none`, `bwrap --unshare-net` isolates the sandbox to loopback only and binds an empty `/etc/resolv.conf`.

## Key Design Decisions

- **Synthetic rootfs, never host `/`:** `/` is a static root-owned FHS skeleton (`rootfs` or `rootfs-usrmerge`); `/home`, `/etc`, `/sys` (when GPU isolation is enabled), and targeted top-level buckets are synthetic `--tmpfs` mounts sealed read-only with `--remount-ro` after child mounts (`src/bwrap.rs`).
- **Opt-in GPU render-node isolation, built-in headless GUI & virtual audio:** Pure-Rust `/dev/dri/renderD*` + `/sys` PCI discovery exposes only selected render nodes and minimal RO-sealed `/sys` subtrees (`src/gpu.rs`), paired with a sandbox-private `0700` `XDG_RUNTIME_DIR` inside `/run` tmpfs and a unified built-in Rust session supervisor (`src/session.rs`) managing headless Weston/Xwayland/D-Bus (`src/headless_gui.rs`) and/or isolated in-sandbox virtual audio (`src/audio.rs`, zero `/dev/snd` or host socket exposure) across all GPU/GUI/audio combinations.
- **Secrets in kernel `envp` only:** `bwrap` receives mounts via `--args <memfd>` and environment via inherited `envp` (`Command::env_clear().envs(...)`), never `--setenv` (`src/bwrap.rs`).
- **Fail-closed filesystem & workspace checks:** Pure-Rust upward `.git` walk (never invokes `git` or trusts `.git/config`), symlink checks + `openat2` FD pinning, writable ancestor pinning, and ref-counted stub cleanup (`src/workspace.rs`, `src/fs/`).
- **Zero-dependency compact seccomp BPF:** Compiles a balanced range-BST classic BPF allowlist (~95 instructions) directly into a `memfd` (`src/seccomp.rs`).
- **Passive packaging:** `.deb` ships zero maintainer scripts; live host networking/firewall activation is explicit via `agentwrap-setup` or manual setup (`packaging/build-deb.sh`).

## Code Map

| Component | Source | Responsibility |
| --- | --- | --- |
| Entry & mode dispatch | [src/main.rs](./src/main.rs), [src/cli.rs](./src/cli.rs) | Left-to-right CLI parser, dumpable/core guards, mode dispatch |
| Policy engine | [src/policy/](./src/policy/) | Strict YAML parser, DAG merge, write-protection guard, `--show` renderer |
| Workspace & env | [src/workspace.rs](./src/workspace.rs), [src/env.rs](./src/env.rs) | Safe `.git`/worktree discovery, host `commands`, `env_files`, `file` vars |
| Netns & handoff | [src/netns.rs](./src/netns.rs), [src/handoff.rs](./src/handoff.rs) | `nsfs` inode verification, `AF_UNIX` + `SO_PEERCRED` Phase 1/2 transfer |
| Filesystem planner | [src/fs/](./src/fs/), [src/gpu.rs](./src/gpu.rs) | Glob walk, symlink/TOCTTOU checks, `openat2` pinning, GPU render-node discovery, ref-counted stubs |
| Sandbox launch | [src/bwrap.rs](./src/bwrap.rs), [src/seccomp.rs](./src/seccomp.rs), [src/session.rs](./src/session.rs), [src/headless_gui.rs](./src/headless_gui.rs), [src/audio.rs](./src/audio.rs), [src/process.rs](./src/process.rs) | Synthetic rootfs layout, `--args` memfd, range-BST seccomp BPF, unified headless GUI & virtual audio supervisor, signal/liveness handling |
| Privileged glue | [libexec/agentwrap-root.in](./libexec/agentwrap-root.in), [libexec/agentwrap-netns-init](./libexec/agentwrap-netns-init) | Minimal `sh` netns + priv-drop wrapper; idempotent netns/veth/sysctl init |
| Host tools | [libexec/agentwrap_tools/](./libexec/agentwrap_tools/) | Stdlib Python `agentwrap-setup`, `agentwrap-check`, and `agentwrap-test` suites |
| Profiles & templates | [etc/agentwrap/](./etc/agentwrap/), [templates/](./templates/) | Packaged defaults/profiles, `nftables`, `sudoers`, `systemd`, `apparmor` |

## Further Reading

- Security controls, TCB invariants, and audit checks: [docs/security.md](./docs/security.md)
- CLI & profile behavior: [docs/cli.md](./docs/cli.md), [docs/profiles.md](./docs/profiles.md), [docs/profiles-schema.md](./docs/profiles-schema.md)
- Host setup, firewall/DNS contracts, and packaging: [docs/host-setup.md](./docs/host-setup.md)
