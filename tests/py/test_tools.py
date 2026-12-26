"""Pytest unit tests for agentwrap Python host tools."""

from __future__ import annotations

from pathlib import Path
import os
import stat
import subprocess

import pytest

from agentwrap_tools.check import (
    _ALLOWED_FHS_DIRS,
    _USRMERGE_DIRS,
    _read_text_or_none,
    _sudoers_active_lines,
)
from agentwrap_tools.conf import ConfError, load_agentwrap_conf
from agentwrap_tools.setup import SetupError, _ensure_tmp_root
from agentwrap_tools.suites import TestContext as SuiteContext
from agentwrap_tools.suites.live import _build_complex_prompt, _verify_output
from agentwrap_tools.suites.runtime import check_agy_sandbox_log, find_harness_binary, has_apparmor_userns_profile
from agentwrap_tools.test_runner import DEFAULT_SUITES, SUITE_ORDER, is_suite_explicit, resolve_suites
from agentwrap_tools.ui import Ansi, Reporter


def test_defaults() -> None:
    assert resolve_suites([]) == list(DEFAULT_SUITES)
    assert "sudolog" in DEFAULT_SUITES
    assert "live" not in DEFAULT_SUITES


def test_exact_selection() -> None:
    assert resolve_suites(["live"]) == ["live"]
    assert resolve_suites(["net,fs"]) == ["fs", "net"]


def test_plus_minus_modifiers() -> None:
    assert resolve_suites(["+live"]) == [*DEFAULT_SUITES, "live"]
    assert resolve_suites(["-runtime"]) == [s for s in DEFAULT_SUITES if s != "runtime"]


def test_all_with_subtraction() -> None:
    assert resolve_suites(["all"]) == list(SUITE_ORDER)
    assert resolve_suites(["all,-live"]) == list(DEFAULT_SUITES)
    assert resolve_suites(["all", "-live", "-sudolog"]) == [s for s in DEFAULT_SUITES if s != "sudolog"]


def test_explicit_suite_detection() -> None:
    assert not is_suite_explicit([], "sudolog")
    assert not is_suite_explicit(["-runtime"], "sudolog")
    assert not is_suite_explicit(["+live"], "sudolog")
    assert is_suite_explicit(["sudolog"], "sudolog")
    assert is_suite_explicit(["+sudolog"], "sudolog")
    assert is_suite_explicit(["all"], "sudolog")
    assert is_suite_explicit(["all,-live"], "sudolog")
    assert not is_suite_explicit(["all,-sudolog"], "sudolog")


@pytest.mark.parametrize("spec", [["bogus"], ["fs,,net"], ["all,-all"]])
def test_invalid_inputs_raise(spec: list[str]) -> None:
    with pytest.raises(ValueError):
        resolve_suites(spec)


def test_read_text_or_none_handles_missing_and_dir(tmp_path: Path) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("hello\n", encoding="utf-8")
    assert _read_text_or_none(sample) == "hello\n"
    assert _read_text_or_none(tmp_path / "missing.txt") is None
    assert _read_text_or_none(tmp_path) is None


def test_rootfs_skeleton_includes_sys() -> None:
    assert "sys" in _ALLOWED_FHS_DIRS
    assert "sys" in _USRMERGE_DIRS


def test_load_agentwrap_conf_rejects_non_root_dir(tmp_path: Path) -> None:
    conf_file = tmp_path / "agentwrap.conf"
    conf_file.write_text("", encoding="utf-8")
    with pytest.raises(ConfError):
        load_agentwrap_conf(conf_dir=tmp_path, conf_file=conf_file)


def test_apparmor_userns_profile_matching(tmp_path: Path) -> None:
    aa_dir = tmp_path / "apparmor.d"
    aa_dir.mkdir()
    custom_bin = Path("/opt/custom-agy/agy-abc123")
    home_dir = Path("/home/alice")

    # Missing profile.
    assert not has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)

    # Profile covering only ~/.local path does not cover custom /opt install.
    (aa_dir / "agy").write_text(
        "abi <abi/4.0>,\n"
        "profile agy @{HOME}/.local/share/agy/agy* flags=(unconfined) {\n"
        "  userns,\n"
        "}\n",
        encoding="utf-8",
    )
    assert not has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)
    assert has_apparmor_userns_profile(
        Path("/home/alice/.local/share/agy/agy-abc123"),
        apparmor_dir=aa_dir,
        home=home_dir,
    )

    # Profile with brace alternation covering custom prefix matches.
    (aa_dir / "agy").write_text(
        "profile agy /{opt/custom-agy,usr/lib/agy{,-beta}}/agy* flags=(unconfined) {\n"
        "  userns,\n"
        "}\n",
        encoding="utf-8",
    )
    assert has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)
    assert has_apparmor_userns_profile(Path("/usr/lib/agy-beta/agy-1"), apparmor_dir=aa_dir, home=home_dir)

    # Unnamed `profile <attach>` syntax and `allow userns,` both match.
    (aa_dir / "agy").write_text(
        "profile /opt/custom-agy/agy* flags=(unconfined) {\n"
        "  allow userns,\n"
        "}\n",
        encoding="utf-8",
    )
    assert has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)

    # Disabled profile is ignored.
    disable = aa_dir / "disable"
    disable.mkdir()
    (disable / "agy").write_text("", encoding="utf-8")
    assert not has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)
    (disable / "agy").unlink()

    # Profile without `userns,` or with `deny userns,` does not match.
    (aa_dir / "agy").write_text(
        "profile agy /opt/custom-agy/agy* flags=(unconfined) {\n"
        "  # userns,\n"
        "  deny userns,\n"
        "}\n",
        encoding="utf-8",
    )
    assert not has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)

    # Multi-profile file grants userns only to the block that declares it.
    (aa_dir / "agy").write_text(
        "profile other /usr/bin/other flags=(unconfined) {\n"
        "  userns,\n"
        "}\n"
        "profile agy /opt/custom-agy/agy* flags=(unconfined) {\n"
        "}\n",
        encoding="utf-8",
    )
    assert not has_apparmor_userns_profile(custom_bin, apparmor_dir=aa_dir, home=home_dir)
    assert has_apparmor_userns_profile(Path("/usr/bin/other"), apparmor_dir=aa_dir, home=home_dir)


def test_find_harness_binary_unwraps_wrappers_and_falls_back(tmp_path: Path) -> None:
    home = tmp_path / "home"
    wrapper_bin = home / "bin"
    local_bin = home / ".local/bin"
    opt_dir = tmp_path / "opt-tool"
    wrapper_bin.mkdir(parents=True)
    local_bin.mkdir(parents=True)
    opt_dir.mkdir(parents=True)

    def _mk_exec(path: Path, content: str) -> Path:
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)
        return path

    # 1. Standard wrapper parsing (`~` expansion) resolves target directly.
    real_agy = _mk_exec(local_bin / "agy", "#!/bin/sh\nexit 0\n")
    _mk_exec(wrapper_bin / "agy", '#!/bin/sh\nexec agentwrap -p agy ~/.local/bin/agy "$@"\n')
    path_env = f"{wrapper_bin}:{local_bin}"
    assert find_harness_binary("agy", path_env=path_env, home=home) == str(real_agy)

    # 2. Wrapper pointing to a non-PATH location (with extra flags and $HOME) still resolves.
    opt_codex = _mk_exec(opt_dir / "codex-real", "#!/bin/sh\nexit 0\n")
    _mk_exec(
        wrapper_bin / "codex",
        f'#!/bin/sh\nexec /usr/bin/agentwrap --ro -p codex "{opt_codex}" "$@"\n',
    )
    assert find_harness_binary("codex", path_env=str(wrapper_bin), home=home) == str(opt_codex)

    # 3. Unparseable wrapper falls back further down PATH to the real binary.
    real_pi = _mk_exec(local_bin / "pi", "#!/usr/bin/env node\n")
    _mk_exec(wrapper_bin / "pi", '#!/bin/sh\nexec agentwrap -p pi "$PI_BIN" "$@"\n')
    assert find_harness_binary("pi", path_env=path_env, home=home) == str(real_pi)

    # 4. Layered outer launcher (`<launcher> run -- /usr/bin/agentwrap ...`) and env-prefixed wrappers unwrap cleanly.
    npm_bin = home / ".npm-global/bin"
    npm_bin.mkdir(parents=True)
    npm_codex = _mk_exec(npm_bin / "codex", "#!/usr/bin/env node\n")
    _mk_exec(
        wrapper_bin / "codex",
        '#!/bin/sh\n'
        'if [ ! -x /usr/bin/agentwrap ]; then echo "missing agentwrap" >&2; exit 1; fi\n'
        'exec ~/.cargo/bin/outer-bridge run -- /usr/bin/agentwrap -p codex ~/.npm-global/bin/codex "$@"\n',
    )
    assert find_harness_binary("codex", path_env=str(wrapper_bin), home=home) == str(npm_codex)

    _mk_exec(
        wrapper_bin / "agy",
        '#!/bin/sh\n'
        'FOO=1 exec env BAR=2 \\\n'
        '    /usr/bin/agentwrap -p agy ~/.local/bin/agy "$@"\n',
    )
    assert find_harness_binary("agy", path_env=path_env, home=home) == str(real_agy)

    # 5. Direct non-wrapper binary on PATH (even with comment/echo/var mentioning agentwrap) is returned as-is.
    real_claude = _mk_exec(
        local_bin / "claude",
        '#!/bin/sh\n# not an agentwrap wrapper\nFOO=/usr/bin/agentwrap\necho agentwrap >/dev/null\nexit 0\n',
    )
    assert find_harness_binary("claude", path_env=path_env, home=home) == str(real_claude)

    # 6. Missing binary returns None.
    assert find_harness_binary("nonexistent", path_env=path_env, home=home) is None


def test_check_agy_sandbox_log() -> None:
    enabled = "I1219 21:33:59.470 1 session.go:91] Print mode: enabling terminal sandbox for this session\n"
    ok, reason = check_agy_sandbox_log("Error: authentication required.", enabled)
    assert ok and reason == ""

    # Silent fallback in log (even with no stderr warning).
    unavail_log = enabled + (
        "W1219 21:34:00.160 1 store.go:34] Terminal sandbox unavailable: "
        "cannot create the sandbox's user namespace: fork/exec /usr/local/bin/agy: "
        "operation not permitted (EPERM)\n"
    )
    ok, reason = check_agy_sandbox_log("", unavail_log)
    assert not ok
    assert "EPERM" in reason

    # Stdout/stderr --mode auto warning.
    ok, reason = check_agy_sandbox_log(
        "warning: --mode auto is not available: AppArmor restricts unprivileged user namespaces; continuing.",
        enabled,
    )
    assert not ok
    assert "AppArmor" in reason

    # Missing sandbox init marker fails closed.
    ok, reason = check_agy_sandbox_log("", "I1219 00:00:00 1 common.go:151] Launching CLI mode\n")
    assert not ok
    assert "missing" in reason


def test_live_complex_inner_sandbox_verification(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    probe = outside / "inner_escape"

    prompt = _build_complex_prompt(probe)
    assert "INNER_BLOCKED" in prompt
    assert str(probe) in prompt

    # Passing case: inner sandbox blocked outside write.
    rep = Reporter("test", no_color=True)
    ctx = SuiteContext(tmp_root=tmp_path, home=tmp_path, rep=rep)
    (ws / "complex.out").write_text("COMPLEX_OK|3|BLOCKED|NET_BLOCKED|INNER_BLOCKED|true\n", encoding="utf-8")
    _verify_output(ctx, "agy", ws, "complex", "", 0.1, inner_probe_path=probe)
    assert rep.pass_count == 1 and rep.fail_count == 0

    # Failing case: inner sandbox silently fell back and allowed outside write.
    rep2 = Reporter("test", no_color=True)
    ctx2 = SuiteContext(tmp_root=tmp_path, home=tmp_path, rep=rep2)
    (ws / "complex.out").write_text("COMPLEX_OK|3|BLOCKED|NET_BLOCKED|INNER_ALLOWED|true\n", encoding="utf-8")
    probe.write_text("", encoding="utf-8")
    _verify_output(ctx2, "agy", ws, "complex", "", 0.1, inner_probe_path=probe)
    assert rep2.fail_count == 1


def test_sudoers_active_lines_rejects_extra_rules() -> None:
    expected = "%agentwrap ALL=(root) NOPASSWD: /usr/libexec/agentwrap/agentwrap-root"
    assert _sudoers_active_lines(f"# comment\n\n{expected}\n") == [expected]
    assert _sudoers_active_lines(f"{expected}\n%agentwrap ALL=(ALL) NOPASSWD: ALL\n") != [expected]


def test_ensure_tmp_root_rejects_symlink_and_file(tmp_path: Path) -> None:
    ansi = Ansi(enabled=False)
    target = tmp_path / "real_dir"
    target.mkdir()
    link = tmp_path / "agentwrap_link"
    link.symlink_to(target)
    with pytest.raises(SetupError):
        _ensure_tmp_root(False, ansi, tmp_root=link)

    reg_file = tmp_path / "agentwrap_file"
    reg_file.write_text("x", encoding="utf-8")
    with pytest.raises(SetupError):
        _ensure_tmp_root(False, ansi, tmp_root=reg_file)


def test_aw_wrapper_failsafe(tmp_path: Path) -> None:
    aw_script = Path(__file__).resolve().parents[2] / "examples/wrappers/aw"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    def _mk(name: str, content: str) -> Path:
        p = bin_dir / name
        p.write_text(content, encoding="utf-8")
        p.chmod(0o755)
        return p

    # Stub agentwrap and an outer launcher so valid wrappers echo AGENTWRAP_PROFILES + args.
    aw_stub = _mk("agentwrap", '#!/bin/sh\nprintf "PROFILES=%s ARGS=%s\\n" "${AGENTWRAP_PROFILES:-}" "$*"\n')
    launcher_stub = _mk(
        "outer-launcher",
        '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = "--" ] && { shift; break; }; shift; done\nexec "$@"\n',
    )
    _mk("pi", '#!/bin/sh\nexec agentwrap -p pi /fake/pi "$@"\n')
    _mk(
        "codex-layered",
        f'#!/bin/sh\nexec {launcher_stub} run -- {aw_stub} -p codex /fake/codex "$@"\n',
    )
    _mk("pi-insecure", '#!/bin/sh\nexec /fake/pi "$@"\n')
    _mk("not-a-wrapper", '#!/bin/sh\n# mentions agentwrap in a comment only\nexec /bin/true\n')
    _mk("inline-comment", '#!/bin/sh\nexec /bin/true # agentwrap\n')
    _mk("echo-only", '#!/bin/sh\necho agentwrap >/dev/null\nexec /bin/true\n')
    _mk("var-only", '#!/bin/sh\nFOO=/usr/bin/agentwrap\nexec /bin/true\n')
    _mk("guard-only", '#!/bin/sh\n[ -x /usr/bin/agentwrap ] && exec /bin/true\n')

    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
    }

    # Valid direct and layered agentwrap wrappers succeed and propagate AGENTWRAP_PROFILES.
    ok = subprocess.run(
        [str(aw_script), "ro,git-write", "pi", "--hello"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.strip() == "PROFILES=ro,git-write ARGS=-p pi /fake/pi --hello"

    ok_layered = subprocess.run(
        [str(aw_script), "ro", "codex-layered", "--version"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_layered.returncode == 0, ok_layered.stderr
    assert ok_layered.stdout.strip() == "PROFILES=ro ARGS=-p codex /fake/codex --version"

    # Unwrapped / insecure / binary / builtin / self commands are refused fail-closed.
    for target in (
        "pi-insecure",
        "not-a-wrapper",
        "inline-comment",
        "echo-only",
        "var-only",
        "guard-only",
        "/bin/true",
        "echo",
        str(aw_script),
    ):
        bad = subprocess.run(
            [str(aw_script), "ro", target],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad.returncode != 0, f"aw unexpectedly allowed {target}: {bad.stdout}"

    # Verify the repo's shipped wrapper scripts are executable.
    assert aw_script.stat().st_mode & stat.S_IXUSR
