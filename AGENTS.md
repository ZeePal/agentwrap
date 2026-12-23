# AGENTS.md

## Local Checks
- Rust unit tests: `cargo test --locked`
- Rust lint (zero warnings): `cargo clippy --all-targets -- -D warnings`
- Python tools checks: `make check-python && PYTHONPATH=libexec pytest -q tests/py`
- Shell script checks: `make check-scripts`
- Reproducible `.deb` build (`PREFIX=/usr`): `make deb` (outputs `dist/agentwrap_<ver>_<arch>.deb`)

## Live VM Testing (`.pinhole/` / `pinhole` MCP)
- Full end-to-end tests (`agentwrap-check`, `agentwrap-test`, live `bwrap`/netns/nftables/seccomp/harness probes) run inside the VirtualBox Ubuntu 24.04 VM (`test-agentwrap-24.04`) via the `pinhole` MCP server (`.pinhole/manifest.yaml`).
- `pinhole` MCP tools (`vm_status`, `vm_start`, `vm_exec`, `vm_snapshot`, `vm_savestate`, `vm_poweroff`, `vm_screenshot`) are lazy-loaded; check `<mcp_servers>` / tool schemas and invoke via `call_mcp_tool`.
- This repo is auto-mounted read-only inside the VM at `/mnt/agentwrap`.
- Typical VM test loop:
  1. `make deb` on host
  2. `vm_status` / `vm_start` (wait ~15s for Guest Additions after cold boot)
  3. Install & verify in VM via `vm_exec` (guest `zptest` sudo password is `test`):
     ```sh
     echo test | sudo -S dpkg --force-confnew -i /mnt/agentwrap/dist/agentwrap_*.deb && echo test | sudo -S agentwrap-check && agentwrap-test
     ```
  4. Power off or save state (`vm_poweroff` / `vm_savestate`) when finished if appropriate.
