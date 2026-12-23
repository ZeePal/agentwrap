# agentwrap v3

## 1. Writable Copy-on-Write Overlays (`bwrap --tmp-overlay` / `--overlay`)
- **Context:** Keeping large host caches like `~/.terraform.d/plugin-cache` read-only prevents cache poisoning while avoiding multi-hundred-MB duplicate downloads, but fails `EROFS` if a missing provider is requested (agents currently override `TF_PLUGIN_CACHE_DIR` when needed).
- **Blocker:** Ubuntu 24.04 ships `bubblewrap 0.9.0`, which lacks `--overlay-src` / `--tmp-overlay` (introduced in `bubblewrap 0.10.0`).
- **Next step:** Revisit on Ubuntu 26.04 (or `bwrap >= 0.10.0`) to add a copy-on-write overlay mount mode (e.g., `mode: overlay`) for `~/.terraform.d/plugin-cache` and similar large RO-seeded caches.
