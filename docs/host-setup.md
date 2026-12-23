# agentwrap Host Setup, Verification & Packaging

FHS layout, host activation (`agentwrap-setup` vs manual setup), firewall/DNS contracts, verification gates, and `.deb` packaging. Security rationale: [docs/security.md](./security.md).

## Required Primitives & Host Agnosticism

- **Required primitives:**
  - `bwrap` (`bubblewrap`, non-setuid, unprivileged userns enabled)
  - `nft` (`nftables`; `iptables` is not supported)
  - `sudo` (C `sudo` or `sudo-rs`)
  - `ip` (`iproute2`)
  - `setpriv` (`util-linux`)
  - `python3` (for `agentwrap-setup`, `agentwrap-check`, `agentwrap-test`)
- **No desktop stack lock-in:** Reference templates ship for `systemd-resolved`, `NetworkManager`, and Ubuntu `AppArmor`, but any DNS listener on `169.254.100.1:53`, any network manager, and any host firewall (`UFW`, `firewalld`, `Docker`, custom `/etc/nftables.conf`) satisfy the contract.
- **Security equivalence:** Passing `sudo agentwrap-check` and `agentwrap-test` certifies the exact same security guarantees regardless of install method.

## FHS Install Layout (`PREFIX`)

- `.deb` uses `PREFIX=/usr`; manual `make install` defaults to `PREFIX=/usr/local` ([Makefile](../Makefile)).
- `PREFIX`-derived paths are compiled into `agentwrap` (reported via `agentwrap --print-paths`), stamped into `agentwrap-root`, `/etc/sudoers.d/agentwrap`, `agentwrap-netns.service`, and `/etc/agentwrap/agentwrap.conf`, and drift-checked by `agentwrap-check`.

| Path | Mode | Role |
| --- | --- | --- |
| `$(PREFIX)/bin/agentwrap` | `0755` | Unprivileged Rust sandbox launcher (never setuid) |
| `$(PREFIX)/bin/agentwrap-{setup,check,test}` | `0755` | Thin Python entrypoints loading `$(PREFIX)/libexec/agentwrap/py/agentwrap_tools/` |
| `$(PREFIX)/libexec/agentwrap/agentwrap-root` | `0755` | Minimal `sh` netns + priv-drop helper (outside `PATH`) |
| `$(PREFIX)/libexec/agentwrap/agentwrap-netns-{init,reset}` | `0755` | Idempotent netns/veth/sysctl init & reload helpers |
| `$(PREFIX)/share/agentwrap/{rootfs,rootfs-usrmerge}/` | `0755` | Static empty FHS skeletons (`deny-file` `0000`, `empty-file` `0444`) |
| `$(PREFIX)/share/agentwrap/templates/` | `0644`/`0755` | Reference templates (`nftables`, `resolved`, `NetworkManager`, `apparmor`, `netns`, `wrappers/aw`) |
| `/etc/agentwrap/{agentwrap.conf,defaults.yaml,profiles/*.yaml}` | `0644` | System constants, mandatory baseline, packaged profiles (`.deb` conffiles) |
| `/etc/sudoers.d/agentwrap` | `0440` | Single-line `NOPASSWD` rule for `%agentwrap` (`.deb` conffile) |
| `/usr/lib/systemd/system/agentwrap-netns.service` | `0644` | Disabled systemd unit (`/etc/systemd/system/` for `make install`) |
| `/usr/lib/{sysusers,tmpfiles}.d/agentwrap.conf` | `0644` | Declares group `agentwrap` and `/tmp/agentwrap` `1777 root:root` (`.deb`) |

## Passive Install vs Activation

Installing the `.deb` or running `make install` **never** modifies live networking, firewall rules, DNS, or services (`--net none`, `--net host`, `--check`, `--show`, `--dry-run` work immediately). Activate `network.mode: isolated` via either path:

### Path A: Opt-In CLI Helper (`sudo agentwrap-setup`)

```sh
sudo agentwrap-setup \
  --uplink eth0 \
  --user "$USER" \
  [--host-tcp-port 3773] \
  [--any-host-ip-tcp-port 8080] \
  [--dns auto|resolved|manual] [--nm auto|enable|skip] [--dry-run] [--force] [--non-interactive]
```

Implementation: [libexec/agentwrap_tools/setup.py](../libexec/agentwrap_tools/setup.py). Validates inputs strictly, installs files atomically (`root:root`), ensures `/tmp/agentwrap` (`1777`), installs Ubuntu AppArmor `bwrap` profile when needed, validates `nftables` with `nft -c -f`, refuses to overwrite custom `/etc/nftables.conf` or external firewall managers (printing exact persistent snippets instead), enables `agentwrap-netns.service`, and runs `agentwrap-check`.

### Path B: Manual / Custom Host Setup

1. Install `.deb` or `make install`; create group `agentwrap` and add authorized users (`usermod -aG agentwrap <user>`).
2. Ensure `/tmp/agentwrap` is `root:root 1777` ([templates/tmpfiles.d/agentwrap.conf](../templates/tmpfiles.d/agentwrap.conf)).
3. On Ubuntu 24.04+ with restricted unprivileged userns, ensure `/etc/apparmor.d/bwrap` allows `userns` ([templates/apparmor/bwrap](../templates/apparmor/bwrap)).
4. Deploy `/etc/nftables.d/agentwrap.nft` from [templates/nftables/agentwrap.nft.tmpl](../templates/nftables/agentwrap.nft.tmpl) with host uplinks (and any authenticated `169.254.100.1` bridge ports) and include it persistently from `/etc/nftables.conf` alongside a `hook forward ... policy drop` base chain ([templates/nftables/nftables.conf.example](../templates/nftables/nftables.conf.example)).
5. Install `/etc/netns/agentwrap/resolv.conf` (`nameserver 169.254.100.1`, [templates/netns/resolv.conf](../templates/netns/resolv.conf)) and bind a DNS resolver to `169.254.100.1:53` (UDP + TCP).
   - `systemd-resolved` template: [templates/resolved/agentwrap.conf](../templates/resolved/agentwrap.conf) (`DNSStubListenerExtra=169.254.100.1`; shares host split-DNS/`/etc/hosts`; use a dedicated forwarder like `unbound`/`dnsmasq --no-hosts` if strict public-only DNS is required).
6. If using NetworkManager, install [templates/NetworkManager/agentwrap.conf](../templates/NetworkManager/agentwrap.conf) so `awhost0`/`awns0` stay unmanaged.
7. Enable and start `agentwrap-netns.service` and `nftables.service`; verify with `sudo agentwrap-check` and `agentwrap-test`.

## Verification Gates

### `sudo agentwrap-check [--strict]`
Root-only, offline host audit ([libexec/agentwrap_tools/check.py](../libexec/agentwrap_tools/check.py)):
1. **TCB ownership & perms:** root-owned non-writable dirs/binaries/rootfs/stubs, strict `/etc/netns/agentwrap/resolv.conf`, `/run/netns` `0755`, `/tmp/agentwrap` `1777`, `defaults.yaml` schema check.
2. **Config-drift & upgrade audit:** cross-checks `/etc/agentwrap/agentwrap.conf` against `agentwrap-root`, `agentwrap --print-paths`, `visudo -cf`, `resolv.conf`, and live `nftables` sets/chains.
3. **Host-posture guards:** requires `hook forward ... policy drop` when `ip_forward=1`, checks `sudo` `env_reset` and strict sudoers hygiene, flags wildcard `:53` DNS exposure, verifies IPv6 disabled and veth sysctls hardened, checks NetworkManager unmanaged state.
4. **Live state & persistence:** `nsfs` inode != host netns, veth/route UP, persistent `nft -c -f`, enabled systemd services, `169.254.100.1:53` UDP+TCP listener, non-setuid `bwrap` userns probe, `agentwrap` group members.

### `agentwrap-test [-s SPEC] [--list-suites] [--harness NAME] [--private-url URL]`
Unprivileged live bypass suite ([libexec/agentwrap_tools/test_runner.py](../libexec/agentwrap_tools/test_runner.py)):
- Default suites: `fs`, `net`, `hardening`, `secrets`, `runtime`, `sudolog` (skips `sudolog` if lacking journald perms unless explicitly selected).
- Opt-in suite: `live` (authenticated LLM probes on cheapest models, e.g. `agentwrap-test -s +live` or `-s live --harness codex`).
- Supports `all` and `+`/`-` modifiers (e.g. `-s all,-live`, `-s -runtime`).

## Build & Reproducible `.deb`

- `make build` / `make install [PREFIX=/usr/local]` / `make uninstall`
- `make test` (`cargo test --locked` + Python unit tests), `make clippy`, `make check-python`, `make check-scripts`
- `make deb` ([packaging/build-deb.sh](../packaging/build-deb.sh)): zero maintainer scripts, `SOURCE_DATE_EPOCH` + `--remap-path-prefix` + `fakeroot` (for `0000` `deny-file`) reproducible `dist/agentwrap_<ver>_<arch>.deb` + `.sha256`. `Depends: bubblewrap, util-linux`; `Recommends: iproute2, nftables, python3, sudo, systemd`.
