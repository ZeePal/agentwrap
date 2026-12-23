# agentwrap History

`agentwrap` started as a personal Bash wrapper in `.dotfiles`, grew into a full host-integrated Ansible role in `workstation-kubuntu`, and was split out into this standalone repository for v3.

## Summary

| Version | Dates | Home | First Version | Last Version | Status |
| --- | --- | --- | --- | --- | --- |
| **v1** | 2026-03-03 to 2026-03-30 | [`ZeePal/.dotfiles`](https://github.com/ZeePal/.dotfiles) | [`6756345`](https://github.com/ZeePal/.dotfiles/commit/6756345ccb90b4388ab2548d9430c870f578e850) | [`ff563ca`](https://github.com/ZeePal/.dotfiles/commit/ff563ca107cd490a437e4cdc606c7b8890eddc90) | Retired ([`b9d8c73`](https://github.com/ZeePal/.dotfiles/commit/b9d8c731900a198929595dfc106573be608c9639)) |
| **v2** | 2026-03-30 to 2026-12-23 | [`ZeePal/workstation-kubuntu`](https://github.com/ZeePal/workstation-kubuntu/tree/main/roles/agentwrap) | [`81a2586`](https://github.com/ZeePal/workstation-kubuntu/commit/81a2586bc7010a83c2048bc96d582e12f2c58b24) | [`b1ca41d`](https://github.com/ZeePal/workstation-kubuntu/commit/b1ca41de6dac8fd2d35f6708b5ed6cd0559a9a9d) | Retired ([`08c9e82`](https://github.com/ZeePal/workstation-kubuntu/commit/08c9e82fc43236eef2e66fc43dabf709261d50a9)) |
| **v3** | 2026-12-23 to present | `ZeePal/agentwrap` (this repo) | [`50c996c`](https://github.com/ZeePal/agentwrap/commit/50c996c05b8b9f35ee4c38cf6ca84fbb378eefb0) | [`main`](https://github.com/ZeePal/agentwrap) | Live (alpha) |

---

## v1: Single-script Bubblewrap wrapper (`.dotfiles`)

- **First commit:** [`6756345`](https://github.com/ZeePal/.dotfiles/commit/6756345ccb90b4388ab2548d9430c870f578e850) (2026-03-03, `init`, [`bin/bin/agentwrap`](https://github.com/ZeePal/.dotfiles/blob/6756345ccb90b4388ab2548d9430c870f578e850/bin/bin/agentwrap))
  - **Companion host setup:** `workstation-kubuntu` added the `bwrap` role the same day in [`f49f95d`](https://github.com/ZeePal/workstation-kubuntu/commit/f49f95db6b43f1c2a70fef7f9dfba817ddb24a95) (2026-03-03, `adding bwrap to build sandboxs`).
- **Last v1 commit:** [`ff563ca`](https://github.com/ZeePal/.dotfiles/commit/ff563ca107cd490a437e4cdc606c7b8890eddc90) (2026-03-29, `missed binding from agentwrap`, [`bin/bin/agentwrap`](https://github.com/ZeePal/.dotfiles/blob/ff563ca107cd490a437e4cdc606c7b8890eddc90/bin/bin/agentwrap))
- **Retired in:** [`b9d8c73`](https://github.com/ZeePal/.dotfiles/commit/b9d8c731900a198929595dfc106573be608c9639) (2026-03-30, `updates for agentwrap v2 (see workstation-kubuntu)`)

### What it was & why it evolved

v1 was a ~110-line Bash script in `~/.dotfiles/bin/bin/agentwrap` that wrapped AI coding agents (originally `opencode`) in `bwrap` with hardcoded read-write/read-only bind lists, a filtered environment, and automatic git-repo workspace detection.

Because it ran purely as an unprivileged user script, it had no network isolation (agents could reach LAN/private IPs and host loopback services), no seccomp filtering, and hardcoded tool-specific paths inside the script.

---

## v2: Host-integrated netns + nftables + seccomp (`workstation-kubuntu`)

- **First commit:** [`81a2586`](https://github.com/ZeePal/workstation-kubuntu/commit/81a2586bc7010a83c2048bc96d582e12f2c58b24) (2026-03-30, `adding agentwrap v2`)
- **v2.1 milestone:** [`4552b90`](https://github.com/ZeePal/workstation-kubuntu/commit/4552b90d0cbd77a7d115daa5831b5abff18046be) (2026-03-31, `agentwrap v2.1 with seccomp + general lockdowns`)
- **Last v2 commit:** [`b1ca41d`](https://github.com/ZeePal/workstation-kubuntu/commit/b1ca41de6dac8fd2d35f6708b5ed6cd0559a9a9d) (2026-12-19, `antigravity/agentwrap - install agy to /usr/local/bin with AppArmor userns and simplify seccomp`)
- **Retired in:** [`08c9e82`](https://github.com/ZeePal/workstation-kubuntu/commit/08c9e82fc43236eef2e66fc43dabf709261d50a9) (2026-12-23, `agentwrap - migrate to rust build and remove v2 scripts`)

### What it was & why it evolved

v2 moved `agentwrap` into `workstation-kubuntu` as an Ansible role because locking down egress required root-owned host infrastructure: a dedicated `agentwrap` network namespace (`awhost0`/`awns0`), `nftables` rules blocking LAN/private/loopback traffic, a `systemd` egress service, a narrow `sudoers` rule (`agentwrap-root` / `agentwrap-unroot`), seccomp filtering, and `agentwrap-check` / `agentwrap-test` scripts.

Over time v2 grew to support `codex`, `pi` / `pi-sandbox`, `t3code`, `antigravity`, read-only workspace subfolder protections (`.git/`, `.pi/`), and host-port allowlisting. Maintaining all of that as Bash scripts + a single flat config file tightly coupled to one workstation repo became hard to test, package, and reuse across machines or per-agent profiles.

---

## v3: Standalone Rust launcher & `.deb` package (this repo)

v3 extracts `agentwrap` into its own repository (`ZeePal/agentwrap`), rewriting the launcher in Rust with:

- Composable YAML profiles ([docs/profiles.md](./docs/profiles.md), [docs/profiles-schema.md](./docs/profiles-schema.md))
- Two-phase privilege-lowering handoff over `AF_UNIX` so secrets never cross `sudo` ([ARCHITECTURE.md](./ARCHITECTURE.md), [docs/security.md](./docs/security.md))
- Fail-closed workspace, symlink, and config-poisoning protections
- Reproducible `.deb` packaging and VM-based end-to-end verification ([docs/host-setup.md](./docs/host-setup.md))
