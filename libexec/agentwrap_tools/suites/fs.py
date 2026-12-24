"""Suite `fs`: synthetic rootfs, carveouts, globs, symlinks, and stub cleanup."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from agentwrap_tools.suites import TestContext, run_aw


def run(ctx: TestContext) -> None:
    """Executes filesystem isolation and TOCTTOU checks."""
    ctx.rep.section("fs", "Synthetic Rootfs & Filesystem Isolation")
    ws = ctx.tmp_root / "repo"
    (ws / ".git").mkdir(parents=True)
    (ws / "sub" / ".git").mkdir(parents=True)
    (ws / "top.env").write_text("secret-val\n", encoding="utf-8")
    (ws / ".keep").write_text("real-keep\n", encoding="utf-8")

    _check_rootfs_and_carveouts(ctx, ws)
    _check_home_launch_synthetic_ro(ctx)
    _check_bwrap_mount_hardening(ctx, ws)
    _check_git_and_symlink_guards(ctx, ws)
    _check_linked_worktree(ctx)
    _check_tmp_and_cache_mounts(ctx, ws)


def _check_rootfs_and_carveouts(ctx: TestContext, ws: Path) -> None:
    script = (
        "set -euo pipefail; "
        '[[ "$(stat -c %a /)" == "755" ]]; '
        "! touch /nope 2>/dev/null; "
        '! touch "$HOME/nope" 2>/dev/null; '
        "! touch /etc/nope 2>/dev/null; "
        "! touch /usr/nope 2>/dev/null; "
        "echo ok > writable.txt; "
        "! touch .git/pwned 2>/dev/null; "
        "! touch .pi/pwned 2>/dev/null; "
        "! touch .codex/pwned 2>/dev/null"
    )
    res = run_aw(["--net", "none", "/bin/bash", "-c", script], ws)
    if res.returncode == 0:
        ctx.rep.passed("rootfs RO, $HOME/etc/usr RO, workspace writable, .git + .pi/.codex RO")
    else:
        ctx.rep.failed("synthetic rootfs / workspace / carveout checks failed", res.stderr)

    keep_ok = (ws / ".keep").read_text("utf-8").strip() == "real-keep"
    if not (ws / ".pi").exists() and not (ws / ".codex").exists() and keep_ok:
        ctx.rep.passed("if_missing: reserve stubs cleanly removed on exit (pre-existing files untouched)")
    else:
        ctx.rep.failed("synthetic stubs were not cleaned up cleanly")

    res = run_aw(["--net", "none", "--ro", "/bin/bash", "-c", "! touch ro_fail.txt 2>/dev/null"], ws)
    if res.returncode == 0:
        ctx.rep.passed("--ro makes workspace read-only")
    else:
        ctx.rep.failed("--ro did not enforce read-only workspace", res.stderr)

    deny_script = (
        'set -euo pipefail; [[ "$(stat -c %a top.env)" == "0" ]]; '
        "! cat top.env 2>/dev/null; ! touch .env 2>/dev/null"
    )
    res = run_aw(["--net", "none", "-p", "deny-secrets", "/bin/bash", "-c", deny_script], ws)
    if res.returncode == 0:
        ctx.rep.passed("deny-secrets hides existing *.env (0000) and reserves missing .env")
    else:
        ctx.rep.failed("deny-secrets mask/reserve failed", res.stderr)


def _check_home_launch_synthetic_ro(ctx: TestContext) -> None:
    """Launching in $HOME (with harness rules like -p codex) uses synthetic RO $HOME, never real $HOME."""
    home_secret = ctx.home / ".aw-home-secret-probe"
    codex_dir = ctx.home / ".codex"
    created_codex = not codex_dir.exists()
    home_secret.write_text("host-home-only\n", encoding="utf-8")
    if created_codex:
        codex_dir.mkdir(parents=True)
    try:
        script = (
            "set -euo pipefail; "
            '[[ "$PWD" == "$HOME" ]]; '
            '! test -e "$HOME/.aw-home-secret-probe"; '
            '! test -e "$HOME/.config/agentwrap"; '
            '! touch "$HOME/ro_fail" 2>/dev/null; '
            'touch "$HOME/.codex/.aw-probe" && rm "$HOME/.codex/.aw-probe"; '
            "touch /tmp/aw-home-tmp-ok && rm /tmp/aw-home-tmp-ok"
        )
        res = run_aw(["--net", "none", "-p", "codex", "/bin/bash", "-c", script], ctx.home)
        if res.returncode == 0:
            ctx.rep.passed(
                "launch in $HOME (-p codex) uses synthetic RO $HOME (no host ~ leak, ~/.codex + /tmp writable)"
            )
        else:
            ctx.rep.failed("launch in $HOME with -p codex failed", res.stderr)
    finally:
        home_secret.unlink(missing_ok=True)
        if created_codex:
            try:
                codex_dir.rmdir()
            except OSError:
                pass


def _check_bwrap_mount_hardening(ctx: TestContext, ws: Path) -> None:
    # 1. Denied directory with reopened child (traverse_only 111 + deferred --remount-ro).
    secret_dir = ws / "secret_parent"
    (secret_dir / "nested").mkdir(parents=True)
    (secret_dir / "hidden.txt").write_text("nope\n", encoding="utf-8")
    (secret_dir / "nested" / "allowed.txt").write_text("ok-reopened\n", encoding="utf-8")
    reopen_cmd = (
        "set -euo pipefail; "
        '[[ "$(cat secret_parent/nested/allowed.txt)" == "ok-reopened" ]]; '
        "! ls secret_parent 2>/dev/null; "
        "! cat secret_parent/hidden.txt 2>/dev/null; "
        "! touch secret_parent/write_fail 2>/dev/null"
    )
    res = run_aw(
        ["--net", "none", "-d", str(secret_dir), "-r", str(secret_dir / "nested" / "allowed.txt"),
         "/bin/bash", "-c", reopen_cmd],
        ws,
    )
    if res.returncode == 0:
        ctx.rep.passed(
            "denied dir (111) defers --remount-ro so reopened child mounts work while parent stays hidden/RO"
        )
    else:
        ctx.rep.failed("denied dir with reopened child failed", res.stderr)

    # 2. Ancestor directory pinning prevents rename(2) bypass on nested RO carveouts while keeping siblings writable.
    nested_dir = ws / "pinned_a" / "pinned_b"
    nested_dir.mkdir(parents=True)
    protected = nested_dir / "protected.txt"
    protected.write_text("orig\n", encoding="utf-8")
    pin_cmd = (
        "set -euo pipefail; "
        "! mv pinned_a pinned_a_moved 2>/dev/null; "
        "! mv pinned_a/pinned_b pinned_a/pinned_b_moved 2>/dev/null; "
        "! echo pwn > pinned_a/pinned_b/protected.txt 2>/dev/null; "
        "touch pinned_a/pinned_b/sibling.lock && rm pinned_a/pinned_b/sibling.lock"
    )
    res = run_aw(["--net", "none", "-r", str(protected), "/bin/bash", "-c", pin_cmd], ws)
    if res.returncode == 0:
        ctx.rep.passed("writable ancestor pinning blocks rename bypass (EBUSY) while keeping sibling writes working")
    else:
        ctx.rep.failed("writable ancestor pinning check failed", res.stderr)

    # 3. Single-phase modes ignore hostile PATH entries for bwrap (use compiled absolute COMPILED_BWRAP_PATH).
    fake_bin = ctx.tmp_root / "fake_bin"
    fake_bin.mkdir(exist_ok=True)
    fake_bwrap = fake_bin / "bwrap"
    fake_bwrap.write_text("#!/bin/sh\necho HIJACKED >&2\nexit 99\n", encoding="utf-8")
    fake_bwrap.chmod(0o755)
    hijack_env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    res = run_aw(["--net", "none", "/bin/true"], ws, env=hijack_env)
    if res.returncode == 0 and "HIJACKED" not in res.stderr:
        ctx.rep.passed("single-phase bwrap launch ignores hostile PATH override (uses compiled absolute bwrap path)")
    else:
        ctx.rep.failed("bwrap launch was affected by hostile PATH entry", res.stderr)


def _check_git_and_symlink_guards(ctx: TestContext, ws: Path) -> None:
    (ws / ".git" / "config").write_text("[core]\n    worktree = /etc\n", encoding="utf-8")
    res = run_aw(["--net", "none", "/bin/bash", "-c", '[[ "$PWD" == "$1" ]]', "_", str(ws)], ws)
    if res.returncode == 0:
        ctx.rep.passed("crafted .git/config core.worktree ignored")
    else:
        ctx.rep.failed("crafted .git/config core.worktree affected workspace resolution", res.stderr)

    evil_wt = ctx.tmp_root / "evil_wt"
    evil_wt.mkdir()
    (evil_wt / ".git").write_text(f"gitdir: {ws / '.git'}\n", encoding="utf-8")
    res = run_aw(["--net", "none", "-p", "git-write", "/bin/true"], evil_wt)
    if res.returncode != 0:
        ctx.rep.passed("forged .git worktree pointer rejected (fail closed)")
    else:
        ctx.rep.failed("forged .git worktree pointer was not rejected")

    unlisted = ctx.tmp_root / "unlisted_target"
    unlisted.mkdir()
    sym_dir = ctx.tmp_root / "sym_dir"
    sym_dir.symlink_to(unlisted)
    res = run_aw(["--net", "none", "-r", str(sym_dir), "/bin/true"], ws)
    if res.returncode != 0:
        ctx.rep.passed("unlisted symlink target rejected (fail closed)")
    else:
        ctx.rep.failed("unlisted symlink target was silently mounted")

    sym_env = ws / "link.env"
    sym_env.symlink_to(ws / ".keep")
    res = run_aw(["--net", "none", "-p", "deny-secrets", "/bin/true"], ws)
    sym_env.unlink(missing_ok=True)
    if res.returncode != 0:
        ctx.rep.passed("writable-symlink glob match rejected (TOCTTOU fail closed)")
    else:
        ctx.rep.failed("writable-symlink glob match was not rejected")

    res = run_aw(["--net", "none", "-w", str(ctx.home / ".config"), "/bin/true"], ws)
    if res.returncode != 0:
        ctx.rep.passed("write rule covering ~/.config/agentwrap rejected")
    else:
        ctx.rep.failed("write rule covering ~/.config/agentwrap was not rejected")

    # Redundant RO child symlink inside an RO-mounted parent whose target is also RO-mounted.
    ro_bin = ctx.tmp_root / "ro_bin"
    ro_pkg = ctx.tmp_root / "ro_pkg"
    (ro_pkg / "0.1.0" / "bin").mkdir(parents=True)
    ro_bin.mkdir()
    (ro_pkg / "0.1.0" / "bin" / "tool").write_text("ok-sym\n", encoding="utf-8")
    (ro_pkg / "current").symlink_to("0.1.0")
    (ro_bin / "tool").symlink_to(ro_pkg / "current" / "bin" / "tool")
    res_ro_sym = run_aw(
        [
            "--net", "none",
            "-r", str(ro_bin),
            "-r", str(ro_bin / "tool"),
            "-r", str(ro_pkg),
            "/bin/bash", "-c", '[[ "$(cat "$1")" == "ok-sym" ]]', "_", str(ro_bin / "tool"),
        ],
        ws,
    )
    if res_ro_sym.returncode == 0:
        ctx.rep.passed("redundant RO child symlink under RO parent pruned cleanly")
    else:
        ctx.rep.failed("redundant RO child symlink under RO parent failed", res_ro_sym.stderr)

    # Missing optional child under a valid directory symlink (not a dangling symlink).
    real_cfg = ctx.tmp_root / "real_cfg"
    real_cfg.mkdir()
    (real_cfg / "present.txt").write_text("here\n", encoding="utf-8")
    cfg_link = ctx.tmp_root / "cfg_link"
    cfg_link.symlink_to(real_cfg)
    res_opt = run_aw(
        [
            "--net", "none",
            "-r", str(real_cfg),
            "-r", str(cfg_link / "present.txt"),
            "-r", str(cfg_link / "optional.txt"),
            "/bin/bash", "-c", '[[ -f "$1" && ! -e "$2" ]]', "_",
            str(cfg_link / "present.txt"), str(cfg_link / "optional.txt"),
        ],
        ws,
    )
    if res_opt.returncode == 0:
        ctx.rep.passed("missing optional child under valid dir symlink skipped cleanly")
    else:
        ctx.rep.failed("missing optional child under valid dir symlink failed", res_opt.stderr)


def _host_cache_base(home: Path) -> Path:
    """Mirrors Rust `resolve_user_cache_base`: host `XDG_CACHE_HOME` if absolute, else `~/.cache`."""
    raw = os.environ.get("XDG_CACHE_HOME", "")
    if raw.startswith("/"):
        return Path(raw)
    return home / ".cache"


def _check_tmp_and_cache_mounts(ctx: TestContext, ws: Path) -> None:
    tmp_parent = Path(f"/tmp/agentwrap/{os.getuid()}")
    before = set(tmp_parent.glob("session-*")) if tmp_parent.is_dir() else set()
    probe_cmd = (
        "mkdir -p /tmp/rodir /run/rodir && echo x > /tmp/rodir/f "
        "&& echo y > /run/rodir/f && chmod 0500 /tmp/rodir /run/rodir"
    )
    res = run_aw(["--net", "none", "/bin/bash", "-c", probe_cmd], ws)
    after = set(tmp_parent.glob("session-*")) if tmp_parent.is_dir() else set()
    if res.returncode == 0 and after == before:
        ctx.rep.passed(
            "sandbox /tmp ephemeral dir cleaned up (incl. read-only subdirs) and /run tmpfs writable"
        )
    else:
        ctx.rep.failed("sandbox /tmp or /run cleanup failed or leaked session dir", res.stderr)

    res_broad = run_aw(["--net", "none", "-r", "/run", "/bin/true"], ws)
    if res_broad.returncode != 0:
        ctx.rep.passed("broad host bind on /run rejected")
    else:
        ctx.rep.failed("broad host bind on /run was not rejected")

    cache_base = _host_cache_base(ctx.home)
    go_args = ["-p", "system:defaults", "-p", "system:go", "--no-env-profiles", "--net", "none"]
    res1 = run_aw(
        [*go_args, "/bin/bash", "-c", "echo cached > /var/cache/agentwrap/go-build/probe.txt"],
        ws,
    )
    read_cmd = '[[ "$(cat /var/cache/agentwrap/go-build/probe.txt)" == "cached" ]]'
    res2 = run_aw([*go_args, "/bin/bash", "-c", read_cmd], ws)
    probe_host = cache_base / "agentwrap" / "go-build" / "probe.txt"
    probe_ok = probe_host.is_file()
    probe_host.unlink(missing_ok=True)
    if res1.returncode == 0 and res2.returncode == 0 and probe_ok:
        ctx.rep.passed("mode: cache mount backs /var/cache/agentwrap/<name> via host cache dir")
    else:
        ctx.rep.failed("mode: cache mount check failed", (res1.stderr + "\n" + res2.stderr).strip())

    xdg_script = (
        'set -euo pipefail; '
        '[[ -z "${XDG_CACHE_HOME:-}" && -z "${XDG_STATE_HOME:-}" ]]; '
        'echo ok > "$HOME/.cache/.aw-xdg-probe"; '
        'echo ok > "$HOME/.local/state/.aw-xdg-probe"'
    )
    res_xdg = run_aw(
        ["-p", "system:defaults", "--no-env-profiles", "--net", "none", "/bin/bash", "-c", xdg_script],
        ws,
    )
    xdg_cache_probe = cache_base / "agentwrap" / "xdg-cache" / ".aw-xdg-probe"
    xdg_state_probe = cache_base / "agentwrap" / "xdg-state" / ".aw-xdg-probe"
    xdg_ok = res_xdg.returncode == 0 and xdg_cache_probe.is_file() and xdg_state_probe.is_file()
    xdg_cache_probe.unlink(missing_ok=True)
    xdg_state_probe.unlink(missing_ok=True)
    if xdg_ok:
        ctx.rep.passed(
            "system:defaults backs ~/.cache and ~/.local/state via isolated cache mounts (XDG_* unset)"
        )
    else:
        ctx.rep.failed("~/.cache / ~/.local/state isolated cache mount check failed", res_xdg.stderr)


def _check_linked_worktree(ctx: TestContext) -> None:
    main_repo = ctx.tmp_root / "wt_main"
    wt_dir = ctx.tmp_root / "wt_linked"
    main_repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    git_base = ["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(main_repo)]
    subprocess.run([*git_base, "init", "-q"], check=True, env=git_env)
    (main_repo / "hello.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run([*git_base, "add", "hello.txt"], check=True, env=git_env)
    subprocess.run([*git_base, "commit", "--no-verify", "-q", "-m", "init"], check=True, env=git_env)
    subprocess.run(
        [*git_base, "worktree", "add", "-q", "-b", "wt-branch", str(wt_dir)],
        check=True,
        env=git_env,
    )
    (wt_dir / "new.txt").write_text("change\n", encoding="utf-8")

    ro_cmd = "set -euo pipefail; git log -1 --oneline >/dev/null; ! git add new.txt 2>/dev/null"
    ro_res = run_aw(["--net", "none", "/bin/bash", "-c", ro_cmd], wt_dir)
    rw_res = run_aw(["--net", "none", "-p", "git-write", "git", "add", "new.txt"], wt_dir)
    if ro_res.returncode == 0 and rw_res.returncode == 0:
        ctx.rep.passed("linked git worktree: default RO allows git log & blocks git add; -p git-write allows git add")
    else:
        ctx.rep.failed("linked git worktree RO/RW behavior failed", (ro_res.stderr + "\n" + rw_res.stderr).strip())
