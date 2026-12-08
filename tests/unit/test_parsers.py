import dataclasses
import json
from pathlib import Path

import pytest

from packagealert.parsers.lockfiles import (
    _is_pylock_filename,
    collect_requirements_packages,
)
from packagealert.parsers.process_args import (
    parse_composer_args,
    parse_npm_args,
    parse_package_spec,
    parse_pip_args,
    parse_pnpm_args,
    parse_uv_args,
    parse_yarn_args,
)


def test_pip_install_single():
    result = parse_pip_args(["pip", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_pip_install_with_version():
    result = parse_pip_args(["pip", "install", "requests==2.31.0"])
    assert result is not None
    assert result.packages == ["requests==2.31.0"]


def test_pip_install_multiple():
    result = parse_pip_args(["pip", "install", "requests", "flask", "django==4.0"])
    assert result is not None
    assert len(result.packages) == 3


def test_pip_non_install_passthrough():
    # Only install modifies the package set — everything else passes through directly.
    assert parse_pip_args(["pip", "list"]) is None
    assert parse_pip_args(["pip", "show", "requests"]) is None
    assert parse_pip_args(["pip", "freeze"]) is None
    assert parse_pip_args(["pip", "some-future-subcommand"]) is None


def test_pip_global_flags_before_install_subcommand():
    # Global flags before the subcommand must not prevent install detection.
    result = parse_pip_args(["pip", "-q", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]

    result = parse_pip_args(["pip", "--disable-pip-version-check", "install", "flask"])
    assert result is not None
    assert result.packages == ["flask"]

    result = parse_pip_args(["pip", "-q", "--no-input", "install", "-r", "requirements.txt"])
    assert result is not None
    assert result.req_files == ["requirements.txt"]

    # Value-consuming flags must not cause the value to be mistaken for the subcommand.
    result = parse_pip_args(["pip", "--cache-dir", "/tmp/sjsh", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]

    result = parse_pip_args(["pip", "--cache-dir=/tmp/sjsh", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]

    # Boolean global flags must not consume the next token (which is the subcommand).
    result = parse_pip_args(["pip", "--isolated", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]

    result = parse_pip_args(["pip", "--no-deps", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_pip_global_flags_before_non_install_subcommand():
    # Global flags before a non-install subcommand still pass through.
    assert parse_pip_args(["pip", "-q", "list"]) is None
    assert parse_pip_args(["pip", "--disable-pip-version-check", "show", "requests"]) is None
    assert parse_pip_args(["pip", "--cache-dir", "/tmp", "list"]) is None


def test_pip_install_from_requirements_parses_req_files():
    result = parse_pip_args(["pip", "install", "-r", "requirements.txt"])
    assert result is not None
    assert result.manager == "pip"
    assert result.packages == []
    assert result.req_files == ["requirements.txt"]


def test_pip_install_requirement_inline_concatenated():
    result = parse_pip_args(["pip", "install", "-rcustom.txt"])
    assert result is not None
    assert result.req_files == ["custom.txt"]


def test_pip_install_requirement_equals_form():
    result = parse_pip_args(["pip", "install", "--requirement=custom.txt"])
    assert result is not None
    assert result.req_files == ["custom.txt"]


def test_pip_install_editable_vcs_space_separated():
    result = parse_pip_args(["pip", "install", "-e", "git+ssh://git@github.com/org/repo.git"])
    assert result is not None
    assert result.packages == ["git+ssh://git@github.com/org/repo.git"]


def test_pip_install_editable_vcs_equals_form():
    result = parse_pip_args(["pip", "install", "--editable=git+ssh://git@github.com/org/repo.git"])
    assert result is not None
    assert result.packages == ["git+ssh://git@github.com/org/repo.git"]


def test_pip_install_editable_local_path_not_in_packages():
    # Local path editables are dropped from packages so _preflight falls
    # through to the lock-file scan rather than finding no OSV queries.
    result = parse_pip_args(["pip", "install", "-e", "."])
    assert result is not None
    assert result.packages == []


def test_pip_install_editable_absolute_path_not_in_packages():
    result = parse_pip_args(["pip", "install", "-e", "/home/user/myproject"])
    assert result is not None
    assert result.packages == []


def test_pip_install_editable_relative_path_not_in_packages():
    result = parse_pip_args(["pip", "install", "--editable=../sibling"])
    assert result is not None
    assert result.packages == []


class TestUvProjectSubcommands:
    """Parametrized coverage of uv add/remove positional extraction.

    `remove` never populates `packages`: removal is not an install, and
    letting the removed names flow into `packages` would make the
    risk/cooldown gates and OSV pre-flight query them as if they were about
    to be installed — see the `remove` branch in `parse_uv_args` and
    `TestUvRemoveNeverPopulatesQueries` below for the end-to-end regression
    coverage. Only `add` extracts positionals into `packages`.

    All cases assert manager=="uv-project".  Structural edge cases that need
    their own assertion (end-of-options marker, sync/lock empty packages) are
    kept as dedicated test methods below the parametrized matrix.
    """

    @pytest.mark.parametrize("argv_suffix,expected", [
        # --- basic positionals ---
        (["add", "httpx"],                                                        ["httpx"]),
        (["add", "httpx", "rich"],                                                ["httpx", "rich"]),
        # --- boolean flags stripped ---
        (["add", "--dev", "httpx"],                                               ["httpx"]),
        (["add", "httpx", "--dev"],                                               ["httpx"]),
        # --- value-consuming flags (space-separated form) ---
        (["add", "--index-url", "https://pypi.org/simple", "httpx"],             ["httpx"]),
        (["add", "httpx", "--extra", "security"],                                 ["httpx"]),
        (["add", "--group", "dev", "httpx"],                                      ["httpx"]),
        (["add", "--marker", "python_version>='3.11'", "httpx"],                  ["httpx"]),
        (["add", "-r", "requirements.txt", "httpx"],                              ["httpx"]),
        (["add", "--script", "myscript.py", "httpx"],                             ["httpx"]),
        (["add", "--upgrade-package", "rich", "httpx"],                           ["httpx"]),
        # --- equals-form flags (single token, value must not bleed) ---
        (["add", "--index-url=https://pypi.org/simple", "httpx"],                 ["httpx"]),
        # --- combined short flag (single token, no value consumed) ---
        (["add", "-p3.12", "httpx"],                                              ["httpx"]),
        # --- package sandwiched between flags ---
        (["add", "--dev", "httpx", "--index-url=https://pypi.org/simple"],        ["httpx"]),
    ])
    def test_packages_extracted(self, argv_suffix, expected):
        result = parse_uv_args(["uv"] + argv_suffix)
        assert result is not None
        assert result.manager == "uv-project"
        assert result.packages == expected

    @pytest.mark.parametrize("argv_suffix", [
        ["remove", "httpx"],
        ["remove", "httpx", "rich"],
        ["remove", "--dev", "httpx"],
        ["remove", "httpx", "--dev"],
        ["remove", "--package", "mylib", "httpx"],
        ["remove", "httpx", "--package", "mylib"],
        ["remove", "--group", "dev", "httpx"],
        ["remove", "--python=3.12", "httpx"],
        ["remove", "--", "httpx"],
    ])
    def test_remove_never_populates_packages(self, argv_suffix):
        # Removal is not an install: the removed names must never surface in
        # `packages`, regardless of how they're positioned among flags.
        result = parse_uv_args(["uv"] + argv_suffix)
        assert result is not None
        assert result.manager == "uv-project"
        assert result.packages == []
        assert result.is_lockfile_install is False

    def test_add_end_of_options_marker(self):
        # Tokens after -- are positionals even if they look like flags.
        result = parse_uv_args(["uv", "add", "--dev", "--", "httpx", "--not-a-flag"])
        assert result is not None
        assert result.manager == "uv-project"
        assert result.packages == ["httpx", "--not-a-flag"]

    def test_sync_returns_empty_packages(self):
        result = parse_uv_args(["uv", "sync"])
        assert result is not None
        assert result.manager == "uv-project"
        assert result.packages == []
        assert result.is_lockfile_install is True

    def test_lock_returns_empty_packages(self):
        result = parse_uv_args(["uv", "lock"])
        assert result is not None
        assert result.manager == "uv-project"
        assert result.packages == []

    def test_lock_is_not_a_lockfile_install(self):
        """REGRESSION: `uv lock` only regenerates uv.lock from pyproject.toml
        (a fresh resolution) — it installs nothing and doesn't even read the
        existing lock file. It was grouped with `sync` and marked
        is_lockfile_install=True, so the pre-flight gates scanned the
        current (about-to-be-replaced) uv.lock as if its contents were being
        installed."""
        result = parse_uv_args(["uv", "lock"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_add_req_files_captured(self):
        # -r/--requirements value must be recorded in req_files (not treated as a package).
        result = parse_uv_args(["uv", "add", "-r", "requirements.txt"])
        assert result is not None
        assert result.manager == "uv-project"
        assert result.req_files == ["requirements.txt"]
        assert result.packages == []

    def test_add_req_files_and_explicit_package(self):
        result = parse_uv_args(["uv", "add", "-r", "requirements.txt", "httpx"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]
        assert result.packages == ["httpx"]

    def test_add_req_files_end_of_options_not_collected(self):
        # Values after -- are positionals, not flag values; req_files stops at --.
        result = parse_uv_args(["uv", "add", "--", "httpx"])
        assert result is not None
        assert result.req_files == []
        assert result.packages == ["httpx"]

    def test_add_req_files_equals_form(self):
        # --requirements=file.txt must populate req_files.
        result = parse_uv_args(["uv", "add", "--requirements=requirements.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]

    def test_add_req_files_concatenated_short(self):
        # -rrequirements.txt (no space) must populate req_files.
        result = parse_uv_args(["uv", "add", "-rrequirements.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]


def test_uv_non_install_recognised():
    # uv run and other non-install subcommands are recognised with no packages.
    result = parse_uv_args(["uv", "run", "python"])
    assert result is not None
    assert result.packages == []


def test_uv_tool_install_recognised():
    from pathlib import Path
    result = parse_uv_args(["uv", "tool", "install", "ruff"])
    assert result is not None
    assert result.packages == ["ruff"]
    uv_tools = Path.home() / ".local" / "share" / "uv" / "tools"
    assert any(p == uv_tools or p.is_relative_to(uv_tools) for p in result.extra_write_home_dirs)


def test_uv_tool_upgrade_recognised():
    from pathlib import Path
    result = parse_uv_args(["uv", "tool", "upgrade", "ruff"])
    assert result is not None
    uv_tools = Path.home() / ".local" / "share" / "uv" / "tools"
    assert any(p == uv_tools or p.is_relative_to(uv_tools) for p in result.extra_write_home_dirs)


def test_uv_tool_install_skips_python_flag_value():
    result = parse_uv_args(["uv", "tool", "install", "--python", "3.12", "ruff"])
    assert result is not None
    assert result.packages == ["ruff"]


def test_uv_tool_install_skips_short_python_flag_value():
    result = parse_uv_args(["uv", "tool", "install", "-p", "3.12", "ruff"])
    assert result is not None
    assert result.packages == ["ruff"]


def test_uv_tool_install_skips_with_flag_value():
    result = parse_uv_args(["uv", "tool", "install", "--with", "httpx", "ruff"])
    assert result is not None
    assert result.packages == ["ruff"]


def test_uv_tool_run_recognised():
    result = parse_uv_args(["uv", "tool", "run", "ruff", "check", "."])
    assert result is not None
    assert result.extra_write_home_dirs == []


def test_uv_tool_list_not_sandboxed():
    # uv tool list is a read-only query — must not be sandboxed.
    result = parse_uv_args(["uv", "tool", "list"])
    assert result is None


def test_uv_tool_dir_not_sandboxed():
    result = parse_uv_args(["uv", "tool", "dir"])
    assert result is None


def test_uv_tool_uninstall_not_sandboxed():
    result = parse_uv_args(["uv", "tool", "uninstall", "ruff"])
    assert result is None


def test_pipx_install_recognised():
    from pathlib import Path

    from packagealert.parsers.process_args import _pipx_home, parse_pipx_args
    result = parse_pipx_args(["pipx", "install", "httpie"])
    assert result is not None
    assert result.manager == "pipx"
    assert result.packages == ["httpie"]
    pipx_venvs = _pipx_home() / "venvs"
    assert any(p == pipx_venvs or p.is_relative_to(pipx_venvs) for p in result.extra_write_home_dirs)
    assert Path.home() / ".local" / "bin" in result.extra_write_home_dirs


def test_pipx_upgrade_recognised():
    from packagealert.parsers.process_args import _pipx_home, parse_pipx_args
    result = parse_pipx_args(["pipx", "upgrade", "httpie"])
    assert result is not None
    assert result.packages == ["httpie"]
    pipx_venvs = _pipx_home() / "venvs"
    assert any(p == pipx_venvs or p.is_relative_to(pipx_venvs) for p in result.extra_write_home_dirs)


def test_pipx_reinstall_recognised():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "reinstall", "httpie"])
    assert result is not None
    assert result.packages == ["httpie"]


def test_pipx_install_skips_python_flag_value():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "install", "--python", "3.12", "httpie"])
    assert result is not None
    assert result.packages == ["httpie"]


def test_pipx_inject_skips_python_flag_value():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "inject", "--python", "3.12", "httpie", "httpx"])
    assert result is not None
    assert result.target_env_name == "httpie"
    assert result.packages == ["httpx"]


def test_pipx_inject_recognised():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "inject", "httpie", "httpx"])
    assert result is not None
    assert result.packages == ["httpx"]
    assert result.target_env_name == "httpie"


def test_pipx_install_skips_spec_flag_value():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "install", "--spec", "httpie==3.2.1", "httpie"])
    assert result is not None
    assert result.packages == ["httpie"]


def test_pipx_list_not_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "list"])
    assert result is None


def test_pipx_run_not_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "run", "cowsay", "hello"])
    assert result is None


def test_pipx_uninstall_not_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "uninstall", "httpie"])
    assert result is None


def test_pipx_uninstall_all_not_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "uninstall-all"])
    assert result is None


def test_pipx_upgrade_all_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "upgrade-all"])
    assert result is not None
    assert result.manager == "pipx"
    assert result.packages == []
    assert result.extra_write_home_dirs  # venvs dir and bin are writable


def test_pipx_reinstall_all_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "reinstall-all"])
    assert result is not None
    assert result.packages == []
    assert result.extra_write_home_dirs


def test_pipx_install_all_sandboxed():
    from packagealert.parsers.process_args import parse_pipx_args
    result = parse_pipx_args(["pipx", "install-all"])
    assert result is not None
    assert result.packages == []
    assert result.extra_write_home_dirs


# --- _pipx_home() resolution ---

class TestPipxHomeResolution:
    def test_pipx_home_env_var_honoured(self, tmp_path, monkeypatch):
        from packagealert.parsers.process_args import _pipx_home
        target = tmp_path / ".local" / "mypipx"
        target.mkdir(parents=True)
        monkeypatch.setenv("PIPX_HOME", str(target))
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        assert _pipx_home() == target

    def test_pipx_home_env_var_honoured_when_not_yet_created(self, tmp_path, monkeypatch):
        """$PIPX_HOME that doesn't exist yet (first-use) must still be accepted if safe."""
        from packagealert.parsers.process_args import _pipx_home
        target = tmp_path / ".local" / "pipx-new"
        # Intentionally NOT created — pipx creates it on first use.
        monkeypatch.setenv("PIPX_HOME", str(target))
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        assert _pipx_home() == target

    def test_pipx_home_relative_env_var_returns_absolute(self, tmp_path, monkeypatch):
        """A relative $PIPX_HOME that resolves under $HOME must be returned as an absolute path."""
        from packagealert.parsers.process_args import _pipx_home
        # Put cwd inside tmp_path so the relative path resolves to a safe location.
        local_pipx = tmp_path / ".local" / "mypipx"
        local_pipx.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PIPX_HOME", ".local/mypipx")
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert result.is_absolute()

    def test_legacy_path_used_when_exists(self, tmp_path, monkeypatch):
        """~/.local/pipx exists → use it even if the XDG default is different."""
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        legacy = tmp_path / ".local" / "pipx"
        legacy.mkdir(parents=True)
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert result == legacy

    def test_xdg_default_when_no_legacy(self, tmp_path, monkeypatch):
        """No $PIPX_HOME, no legacy ~/.local/pipx → Linux default is XDG_DATA_HOME/pipx."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert result == tmp_path / ".local" / "share" / "pipx"

    def test_xdg_data_home_respected(self, tmp_path, monkeypatch):
        """XDG_DATA_HOME overrides the default data dir."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        xdg = tmp_path / "xdgdata"
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert result == xdg / "pipx"

    def test_xdg_data_home_relative_falls_back_to_default(self, tmp_path, monkeypatch):
        """Relative XDG_DATA_HOME must be rejected — it would resolve relative to cwd."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", "relative/xdg")
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert result == tmp_path / ".local" / "share" / "pipx"

    def test_xdg_data_home_relative_under_home_still_rejected(self, tmp_path, monkeypatch):
        """Relative XDG_DATA_HOME must be rejected even when cwd is under $HOME.

        resolve(strict=False) turns relative paths into absolute ones (relative to cwd).
        If cwd happens to be under $HOME the resolved path would pass is_relative_to($HOME),
        so we must check is_absolute() on the *raw* value before resolving.
        """
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        # "local/share" is relative — if cwd == tmp_path (our fake $HOME),
        # resolve() would produce tmp_path/"local"/"share", which IS under $HOME.
        monkeypatch.setenv("XDG_DATA_HOME", "local/share")
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        monkeypatch.chdir(tmp_path)
        result = _pipx_home()
        assert result == tmp_path / ".local" / "share" / "pipx"

    def test_xdg_data_home_outside_home_falls_back_to_default(self, tmp_path, monkeypatch):
        """XDG_DATA_HOME pointing outside $HOME must be rejected."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", "/tmp/attacker-xdg")
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert result == tmp_path / ".local" / "share" / "pipx"

    def test_pipx_home_dotdot_traversal_rejected(self, tmp_path, monkeypatch):
        """$PIPX_HOME with '..' that escapes home after normalisation must be rejected."""
        from packagealert.parsers.process_args import _pipx_home
        # ~/.local/../.ssh/pipx passes is_relative_to(home/".local") lexically but
        # normalises to ~/.ssh/pipx — outside all safe prefixes.
        traversal = str(tmp_path / ".local" / ".." / ".ssh" / "pipx")
        monkeypatch.setenv("PIPX_HOME", traversal)
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        result = _pipx_home()
        assert ".ssh" not in str(result)

    def test_xdg_data_home_dotdot_traversal_rejected(self, tmp_path, monkeypatch):
        """XDG_DATA_HOME with '..' that escapes home after normalisation must be rejected."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        # /home/user/../etc passes is_relative_to($HOME) lexically but resolves outside $HOME
        traversal = str(tmp_path) + "/../etc"
        monkeypatch.delenv("PIPX_HOME", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", traversal)
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert "etc" not in str(result).split("/")[-3:]
        assert result == tmp_path / ".local" / "share" / "pipx"

    def test_dangerous_pipx_home_falls_back_to_default(self, tmp_path, monkeypatch):
        """$PIPX_HOME pointing outside ~/.local should be rejected and fall back."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.setenv("PIPX_HOME", "/etc/malicious")
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        result = _pipx_home()
        assert str(result) != "/etc/malicious"
        assert "malicious" not in str(result)

    @pytest.mark.parametrize("cred_dir", [".ssh", ".aws", ".gnupg", ".kube", ".docker"])
    def test_xdg_data_home_credential_dir_rejected(self, tmp_path, monkeypatch, cred_dir):
        """XDG_DATA_HOME pointing at a credential directory must be rejected."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / cred_dir))
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        monkeypatch.setattr("packagealert.sandbox.runner.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert cred_dir not in result.parts
        assert result == tmp_path / ".local" / "share" / "pipx"

    @pytest.mark.parametrize("cred_dir", [".ssh", ".aws", ".gnupg"])
    def test_xdg_data_home_subdir_of_credential_dir_rejected(self, tmp_path, monkeypatch, cred_dir):
        """XDG_DATA_HOME pointing inside a credential directory must also be rejected."""
        import sys
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux-specific XDG default")
        from packagealert.parsers.process_args import _pipx_home
        monkeypatch.delenv("PIPX_HOME", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / cred_dir / "subdir"))
        monkeypatch.setattr("packagealert.parsers.process_args.Path.home", lambda: tmp_path)
        monkeypatch.setattr("packagealert.sandbox.runner.Path.home", lambda: tmp_path)
        result = _pipx_home()
        assert cred_dir not in result.parts
        assert result == tmp_path / ".local" / "share" / "pipx"


def test_npm_install_package():
    result = parse_npm_args(["npm", "install", "lodash"])
    assert result is not None
    assert result.packages == ["lodash"]


def test_npm_install_no_args_returns_empty():
    result = parse_npm_args(["npm", "install"])
    assert result is not None
    assert result.packages == []


def test_npm_non_install_returns_none():
    # npm run and other non-install subcommands return None so the daemon doesn't
    # treat them as install events and scan the lockfile unnecessarily.
    assert parse_npm_args(["npm", "run", "build"]) is None
    assert parse_npm_args(["npm", "test"]) is None
    assert parse_npm_args(["npm", "audit"]) is None


def test_npm_uninstall_defers_to_lockfile():
    # Removal subcommands mutate package-lock.json, so they must trigger lockfile scanning.
    for subcmd in ("uninstall", "remove", "rm", "un", "r"):
        result = parse_npm_args(["npm", subcmd, "lodash"])
        assert result is not None, f"npm {subcmd} should not return None"
        assert result.manager == "npm"
        assert result.packages == []


def test_npm_uninstall_keeps_the_registry_settings_it_was_given():
    """The post-run lock scan of `npm uninstall --globalconfig=/dev/null x` judges entries by
    the registry npm used, not by the displaced global config."""
    result = parse_npm_args(["npm", "uninstall", "--globalconfig=/dev/null", "--registry", "https://r.example/", "x"])
    assert result is not None
    assert result.registries == {"globalconfig": "/dev/null", "registry": "https://r.example/"}


def test_npm_audit_fix_defers_to_lockfile():
    # `npm audit fix` can modify package-lock.json, so it must trigger lockfile scanning.
    result = parse_npm_args(["npm", "audit", "fix"])
    assert result is not None
    assert result.manager == "npm"
    assert result.packages == []


def test_npm_audit_without_fix_returns_none():
    # Plain `npm audit` is read-only.
    assert parse_npm_args(["npm", "audit"]) is None
    assert parse_npm_args(["npm", "audit", "--json"]) is None


def test_npm_ci_returns_empty_packages():
    result = parse_npm_args(["npm", "ci"])
    assert result is not None
    assert result.packages == []


def test_pip3_recognized():
    result = parse_pip_args(["pip3", "install", "flask"])
    assert result is not None
    assert result.packages == ["flask"]


def test_uv_pip_install():
    result = parse_uv_args(["uv", "pip", "install", "numpy"])
    assert result is not None
    assert result.packages == ["numpy"]


def test_uv_pip_install_r_space_separated():
    result = parse_uv_args(["uv", "pip", "install", "-r", "requirements.txt"])
    assert result is not None
    assert result.packages == []
    assert result.req_files == ["requirements.txt"]


def test_uv_pip_install_r_concatenated():
    result = parse_uv_args(["uv", "pip", "install", "-rrequirements.txt"])
    assert result is not None
    assert result.req_files == ["requirements.txt"]


def test_uv_pip_install_requirement_equals_form():
    result = parse_uv_args(["uv", "pip", "install", "--requirement=custom.txt"])
    assert result is not None
    assert result.req_files == ["custom.txt"]


def test_uv_pip_install_editable_local_path_excluded():
    result = parse_uv_args(["uv", "pip", "install", "-e", "."])
    assert result is not None
    assert result.packages == []


def test_uv_pip_install_editable_vcs_included():
    result = parse_uv_args(["uv", "pip", "install", "-e", "git+ssh://git@github.com/org/repo.git"])
    assert result is not None
    assert result.packages == ["git+ssh://git@github.com/org/repo.git"]


def test_pip_config_settings_value_not_treated_as_package():
    # --config-settings editable_mode=strict must not be parsed as a package spec
    result = parse_pip_args([
        "pip", "install", "-e", "../../libs/graph",
        "--config-settings", "editable_mode=strict",
    ])
    assert result is not None
    assert result.packages == []


def test_pip_config_settings_short_flag_not_treated_as_package():
    result = parse_pip_args(["pip", "install", "requests", "-C", "editable_mode=compat"])
    assert result is not None
    assert result.packages == ["requests"]


def test_uv_pip_install_config_settings_value_not_treated_as_package():
    result = parse_uv_args([
        "uv", "pip", "install", "-e", "../../libs/graph",
        "--config-settings", "editable_mode=strict",
    ])
    assert result is not None
    assert result.packages == []


def test_uv_pip_install_config_setting_singular_value_not_treated_as_package():
    result = parse_uv_args([
        "uv", "pip", "install", "-e", "../../libs/graph",
        "--config-setting", "editable_mode=strict",
    ])
    assert result is not None
    assert result.packages == []


def test_pip_full_path_recognized():
    result = parse_pip_args(["/home/user/.venv/bin/pip", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


class TestUvPipSync:
    """REGRESSION (P1): `uv pip sync <SRC_FILE>...` installs the packages
    listed in the given requirements/pylock files (uv's own docs) — it used
    to fall through to the `("run", "python", ..., "pip", "venv")` catch-all
    (matched on `subcmd == "pip"` alone, without checking the sub-subcommand)
    and return an empty ParsedInstall with no req_files at all, so risk,
    cooldown, and OSV pre-flight all received zero queries for a real
    install."""

    def test_single_src_file_captured_as_req_file(self):
        result = parse_uv_args(["uv", "pip", "sync", "requirements.txt"])
        assert result is not None
        assert result.manager == "uv"
        assert result.req_files == ["requirements.txt"]
        assert result.packages == []

    def test_multiple_src_files_all_captured(self):
        result = parse_uv_args(["uv", "pip", "sync", "base.txt", "dev.txt"])
        assert result is not None
        assert result.req_files == ["base.txt", "dev.txt"]

    def test_constraints_flag_value_not_treated_as_src_file(self):
        result = parse_uv_args(["uv", "pip", "sync", "requirements.txt", "-c", "constraints.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]

    def test_constraints_long_flag_value_not_treated_as_src_file(self):
        result = parse_uv_args(["uv", "pip", "sync", "--constraints", "constraints.txt", "requirements.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]

    def test_boolean_flags_not_treated_as_src_files(self):
        result = parse_uv_args(["uv", "pip", "sync", "requirements.txt", "--require-hashes"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]

    def test_no_index_before_src_file_does_not_consume_it(self):
        """REGRESSION (P1): `--no-index` is a boolean flag with no value of
        its own (uv's own docs) — it was wrongly listed among
        value-consuming flags, so `uv pip sync --no-index requirements.txt`
        treated "requirements.txt" as --no-index's argument and skipped it,
        producing req_files=[] and bypassing risk/cooldown/OSV checks
        entirely for a valid sync."""
        result = parse_uv_args(["uv", "pip", "sync", "--no-index", "requirements.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]

    def test_no_index_after_src_file_does_not_consume_next_token(self):
        result = parse_uv_args(["uv", "pip", "sync", "requirements.txt", "--no-index", "dev.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt", "dev.txt"]

    def test_should_gate_true_by_default(self):
        result = parse_uv_args(["uv", "pip", "sync", "requirements.txt"])
        assert result is not None
        assert result.should_gate is True

    def test_dry_run_should_not_gate(self):
        """`--dry-run` resolves dependencies and prints the plan without
        actually installing anything (uv's own docs)."""
        result = parse_uv_args(["uv", "pip", "sync", "requirements.txt", "--dry-run"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]
        assert result.should_gate is False


class TestUvSystemPythonTarget:
    """REGRESSION (P1): `uv pip sync`/`uv pip install --system` (or the
    equivalent UV_SYSTEM_PYTHON env var) switches uv's own interpreter
    discovery from "searching in virtual environments" to "searching in
    search path or managed installations" — verified empirically (`uv pip
    sync -v`) that this explicitly ignores an active VIRTUAL_ENV. Without
    detecting this, `_discover_target_python_version` kept prioritizing
    VIRTUAL_ENV, so `uv pip sync --system pylock.toml` with an active venv
    evaluated packages.marker against the wrong (venv, not system) Python
    version entirely."""

    def test_pip_sync_system_flag_sets_is_system_python_target(self):
        result = parse_uv_args(["uv", "pip", "sync", "pylock.toml", "--system"])
        assert result is not None
        assert result.is_system_python_target is True

    def test_pip_install_system_flag_sets_is_system_python_target(self):
        result = parse_uv_args(["uv", "pip", "install", "--system", "requests"])
        assert result is not None
        assert result.is_system_python_target is True

    def test_no_system_flag_defaults_to_false(self):
        result = parse_uv_args(["uv", "pip", "sync", "pylock.toml"])
        assert result is not None
        assert result.is_system_python_target is False

    def test_uv_system_python_env_var_truthy_values(self, monkeypatch):
        """REGRESSION (P1): uv's complete boolean vocabulary for
        UV_SYSTEM_PYTHON, verified empirically against uv 0.12.2 (`uv pip
        sync -v` DEBUG output) — "1"/"true"/"yes"/"on"/"y"/"t" all switch
        interpreter discovery to system mode, case-insensitively. Only
        checking "1"/"true"/"yes" left "on"/"y"/"t" (and their case
        variants) undetected, so is_system_python_target stayed False and
        marker evaluation could fall back to an active venv instead of the
        system target for those forms."""
        for value in (
            "1", "true", "TRUE", "True", "yes", "Yes", "YES",
            "on", "On", "ON", "y", "Y", "t", "T",
        ):
            monkeypatch.setenv("UV_SYSTEM_PYTHON", value)
            result = parse_uv_args(["uv", "pip", "sync", "pylock.toml"])
            assert result is not None
            assert result.is_system_python_target is True, f"failed for {value!r}"

    def test_uv_system_python_env_var_falsy_values(self, monkeypatch):
        for value in (
            "0", "false", "False", "FALSE", "no", "No", "NO",
            "off", "Off", "OFF", "n", "N", "f", "F",
        ):
            monkeypatch.setenv("UV_SYSTEM_PYTHON", value)
            result = parse_uv_args(["uv", "pip", "sync", "pylock.toml"])
            assert result is not None
            assert result.is_system_python_target is False, f"failed for {value!r}"

    def test_uv_system_python_env_var_unset_defaults_to_false(self, monkeypatch):
        monkeypatch.delenv("UV_SYSTEM_PYTHON", raising=False)
        result = parse_uv_args(["uv", "pip", "sync", "pylock.toml"])
        assert result is not None
        assert result.is_system_python_target is False


class TestUvSyncShouldGate:
    """REGRESSION (P2): `uv sync --dry-run` performs a dry run "without
    writing the lockfile or modifying the project environment" (uv's own
    docs) — only `--check` was recognised as report-only, so `--dry-run`
    was still classified as gating a real install."""

    def test_dry_run_should_not_gate(self):
        result = parse_uv_args(["uv", "sync", "--dry-run"])
        assert result is not None
        assert result.is_lockfile_install is True
        assert result.should_gate is False

    def test_check_still_should_not_gate(self):
        result = parse_uv_args(["uv", "sync", "--check"])
        assert result is not None
        assert result.should_gate is False

    def test_bare_sync_should_gate(self):
        result = parse_uv_args(["uv", "sync"])
        assert result is not None
        assert result.should_gate is True


def test_pip3_full_path_recognized():
    result = parse_pip_args(["/usr/bin/pip3", "install", "flask"])
    assert result is not None
    assert result.packages == ["flask"]


def test_python_m_pip_install():
    result = parse_pip_args(["python3", "-m", "pip", "install", "django"])
    assert result is not None
    assert result.packages == ["django"]


def test_python_full_path_m_pip_install():
    result = parse_pip_args(["/usr/bin/python3", "-m", "pip", "install", "numpy"])
    assert result is not None
    assert result.packages == ["numpy"]


def test_uv_full_path_recognized():
    result = parse_uv_args(["/home/user/.cargo/bin/uv", "add", "httpx"])
    assert result is not None
    assert result.packages == ["httpx"]


def test_npm_full_path_recognized():
    result = parse_npm_args(["/usr/local/bin/npm", "install", "lodash"])
    assert result is not None
    assert result.packages == ["lodash"]


# Windows .exe and Node *-cli.js normalisation tests

def test_pip_exe_recognized():
    result = parse_pip_args(["pip.exe", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_pip_versioned_exe_recognized_windows():
    result = parse_pip_args(["pip3.12.exe", "install", "flask"])
    assert result is not None
    assert result.packages == ["flask"]


def test_pip_windows_full_path_backslash():
    result = parse_pip_args([r"C:\Python\Scripts\pip.exe", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_npm_windows_full_path_backslash():
    result = parse_npm_args([r"C:\Program Files\nodejs\npm.exe", "install", "lodash"])
    assert result is not None
    assert result.packages == ["lodash"]


def test_npm_cli_js_recognized():
    result = parse_npm_args(["/usr/lib/node_modules/npm/bin/npm-cli.js", "install", "lodash"])
    assert result is not None
    assert result.packages == ["lodash"]


def test_npx_cli_js_recognized():
    # npx-cli.js is used by some Node.js distributions
    result = parse_npm_args(["npx-cli.js", "install"])
    assert result is None  # npx is not npm — should remain unrecognised by parse_npm_args


# Version-suffix normalisation tests

def test_pip_versioned_exe_recognized():
    result = parse_pip_args(["pip3.12", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_pip_versioned_full_path_recognized():
    result = parse_pip_args(["/usr/bin/pip3.12", "install", "flask"])
    assert result is not None
    assert result.packages == ["flask"]


def test_python_versioned_m_pip_recognized():
    result = parse_pip_args(["python3.11", "-m", "pip", "install", "django"])
    assert result is not None
    assert result.packages == ["django"]


def test_python_versioned_script_pip_recognized():
    result = parse_pip_args(["python3.11", "/usr/bin/pip3.12", "install", "numpy"])
    assert result is not None
    assert result.packages == ["numpy"]


def test_python_script_pip_install():
    # python /path/to/venv/bin/pip install <pkg>  — the exact pattern that was missed
    result = parse_pip_args([
        "/home/aslate/tmp/test/venv/bin/python",
        "/home/aslate/tmp/test/venv/bin/pip",
        "install",
        "opencv-python",
    ])
    assert result is not None
    assert result.packages == ["opencv-python"]


def test_python_flags_before_m_pip():
    # python -O -m pip install foo — flags precede -m pip
    result = parse_pip_args(["python3", "-O", "-m", "pip", "install", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_python_multiple_flags_before_m_pip():
    result = parse_pip_args(["python3", "-W", "ignore", "-I", "-m", "pip", "install", "flask"])
    assert result is not None
    assert result.packages == ["flask"]


def test_python_m_other_module_not_recognised():
    # python -m something_else should not be treated as pip
    result = parse_pip_args(["python3", "-m", "pytest", "tests/"])
    assert result is None


def test_python_script_args_not_misclassified():
    # python3 myscript.py -m pip install evil  — args to the script, not to python
    result = parse_pip_args(["python3", "myscript.py", "-m", "pip", "install", "evil"])
    assert result is None


def test_python_c_not_recognised():
    # python3 -c "..." should not be treated as pip
    result = parse_pip_args(["python3", "-c", "import pip; pip.main()"])
    assert result is None


def test_python_combined_short_flag_m_pip():
    # python3 -Wd -m pip install foo  — -Wd is -W default (combined form)
    result = parse_pip_args(["python3", "-Wd", "-m", "pip", "install", "foo"])
    assert result is not None
    assert result.packages == ["foo"]


def test_python_long_option_m_pip():
    # python3 --check-hash-based-pycs always -m pip install foo
    result = parse_pip_args(["python3", "--check-hash-based-pycs", "always", "-m", "pip", "install", "foo"])
    assert result is not None
    assert result.packages == ["foo"]


def test_python_long_option_equals_m_pip():
    # python3 --check-hash-based-pycs=always -m pip install foo
    result = parse_pip_args(["python3", "--check-hash-based-pycs=always", "-m", "pip", "install", "foo"])
    assert result is not None
    assert result.packages == ["foo"]


# ---------------------------------------------------------------------------
# parse_composer_args
# ---------------------------------------------------------------------------

class TestParseComposerArgs:
    # --- bare composer binary ---

    def test_require_single_package(self):
        result = parse_composer_args(["composer", "require", "vendor/pkg"])
        assert result is not None
        assert result.manager == "composer"
        assert result.ecosystem == "packagist"
        assert result.packages == ["vendor/pkg"]

    def test_require_multiple_packages(self):
        result = parse_composer_args(["composer", "require", "vendor/a", "vendor/b"])
        assert result is not None
        assert result.packages == ["vendor/a", "vendor/b"]

    def test_require_flags_stripped(self):
        result = parse_composer_args(["composer", "require", "--dev", "vendor/pkg", "--no-interaction"])
        assert result is not None
        assert result.packages == ["vendor/pkg"]

    def test_install_returns_empty_packages(self):
        result = parse_composer_args(["composer", "install"])
        assert result is not None
        assert result.manager == "composer"
        assert result.packages == []

    def test_update_returns_empty_packages(self):
        result = parse_composer_args(["composer", "update"])
        assert result is not None
        assert result.packages == []

    def test_upgrade_returns_empty_packages(self):
        result = parse_composer_args(["composer", "upgrade"])
        assert result is not None
        assert result.packages == []

    def test_full_path_composer(self):
        result = parse_composer_args(["/usr/local/bin/composer", "require", "vendor/pkg"])
        assert result is not None
        assert result.packages == ["vendor/pkg"]

    def test_non_install_subcommand_returns_none(self):
        for subcmd in ("dump-autoload", "show", "validate", "run-script", "diagnose", "search"):
            assert parse_composer_args(["composer", subcmd]) is None, (
                f"expected None for read-only composer {subcmd}"
            )

    def test_no_subcommand_ignored(self):
        assert parse_composer_args(["composer"]) is None

    def test_unrelated_binary_ignored(self):
        assert parse_composer_args(["pip", "install", "requests"]) is None
        assert parse_composer_args(["npm", "install"]) is None

    # --- php wrapper invocations ---

    def test_php_composer_phar_require(self):
        result = parse_composer_args(["php", "composer.phar", "require", "vendor/pkg"])
        assert result is not None
        assert result.packages == ["vendor/pkg"]

    def test_php8_composer_phar_install(self):
        result = parse_composer_args(["php8", "/path/to/composer.phar", "install"])
        assert result is not None
        assert result.packages == []

    def test_php7_composer_phar_require(self):
        result = parse_composer_args(["php7", "composer.phar", "require", "vendor/a"])
        assert result is not None
        assert result.packages == ["vendor/a"]

    def test_php_without_composer_in_script_name_ignored(self):
        assert parse_composer_args(["php", "other-script.php", "install"]) is None

    def test_php_no_second_arg_ignored(self):
        assert parse_composer_args(["php"]) is None

    # --- version-suffixed php executables ---

    def test_php_versioned_minor_composer_phar(self):
        result = parse_composer_args(["php8.2", "composer.phar", "require", "vendor/pkg"])
        assert result is not None
        assert result.packages == ["vendor/pkg"]

    def test_php_versioned_full_minor_install(self):
        result = parse_composer_args(["/usr/bin/php8.1", "/usr/local/bin/composer.phar", "install"])
        assert result is not None
        assert result.packages == []

    def test_php_versioned_major_only(self):
        # php8 (no minor) is also valid and was already supported; verify not broken
        result = parse_composer_args(["php8", "composer.phar", "require", "monolog/monolog"])
        assert result is not None
        assert result.packages == ["monolog/monolog"]

    def test_php_versioned_7x(self):
        result = parse_composer_args(["php7.4", "composer.phar", "install"])
        assert result is not None
        assert result.packages == []


# ---------------------------------------------------------------------------
# collect_requirements_packages
# ---------------------------------------------------------------------------


class TestCollectRequirementsPackages:
    def test_parses_pinned_packages(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("requests==2.31.0\nflask==3.0.0\n")
        pinned, _ = collect_requirements_packages(f)
        names = [p.name for p in pinned]
        assert "requests" in names
        assert "flask" in names

    def test_follows_nested_include(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("cryptography==42.0.0\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("requests==2.31.0\n-r inner.txt\n")
        pinned, _ = collect_requirements_packages(outer)
        names = [p.name for p in pinned]
        assert "requests" in names
        assert "cryptography" in names

    def test_follows_include_equals_form(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("cryptography==42.0.0\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("--requirement=inner.txt\n")
        pinned, _ = collect_requirements_packages(outer)
        assert any(p.name == "cryptography" for p in pinned)

    def test_cycle_protection(self, tmp_path):
        a = tmp_path / "a.txt"
        b = tmp_path / "b.txt"
        a.write_text("-r b.txt\nrequests==2.31.0\n")
        b.write_text("-r a.txt\nflask==3.0.0\n")
        pinned, _ = collect_requirements_packages(a)
        names = [p.name for p in pinned]
        assert "requests" in names
        assert "flask" in names

    def test_comments_ignored(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("# requests==1.0.0\nflask==3.0.0\n")
        pinned, _ = collect_requirements_packages(f)
        assert all(p.name != "requests" for p in pinned)
        assert any(p.name == "flask" for p in pinned)

    def test_missing_include_skipped(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("-r nonexistent.txt\nrequests==2.31.0\n")
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "requests" for p in pinned)

    def test_cross_directory_include(self, tmp_path):
        # requirements/base.txt includes ../root.txt — common monorepo pattern.
        # Requires passing the project root as allowed_root.
        reqs_dir = tmp_path / "requirements"
        reqs_dir.mkdir()
        root_req = tmp_path / "root.txt"
        root_req.write_text("flask==3.0.0\n")
        base = reqs_dir / "base.txt"
        base.write_text("-r ../root.txt\ncryptography==42.0.0\n")
        pinned, _ = collect_requirements_packages(base, allowed_root=tmp_path)
        names = {p.name for p in pinned}
        assert "flask" in names
        assert "cryptography" in names

    def test_shared_visited_deduplicates_across_roots(self, tmp_path):
        shared = tmp_path / "shared.txt"
        shared.write_text("requests==2.31.0\n")
        a = tmp_path / "a.txt"
        a.write_text("-r shared.txt\n")
        b = tmp_path / "b.txt"
        b.write_text("-r shared.txt\n")
        visited: set[Path] = set()
        pinned_a, _ = collect_requirements_packages(a, visited)
        pinned_b, _ = collect_requirements_packages(b, visited)
        # shared.txt is only processed once across both calls
        total = [p.name for p in pinned_a + pinned_b]
        assert total.count("requests") == 1

    def test_scheme_vcs_url_not_recorded_as_package(self, tmp_path):
        # git+https://... was matched by _UNPINNED_RE and recorded as name "git"
        f = tmp_path / "reqs.txt"
        f.write_text("git+https://github.com/org/repo.git\nrequests==2.31.0\n")
        pinned, unpinned = collect_requirements_packages(f)
        all_names = [p.name for p in pinned + unpinned]
        assert "git" not in all_names
        assert "requests" in [p.name for p in pinned]

    def test_ssh_vcs_url_not_recorded_as_package(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("git+ssh://git@github.com/org/repo.git\nflask==3.0.0\n")
        pinned, unpinned = collect_requirements_packages(f)
        all_names = [p.name for p in pinned + unpinned]
        assert "git" not in all_names
        assert "flask" in [p.name for p in pinned]

    def test_scp_style_vcs_not_recorded_as_package(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("git@github.com:org/repo.git\ndjango==4.2\n")
        pinned, unpinned = collect_requirements_packages(f)
        all_names = [p.name for p in pinned + unpinned]
        assert "git" not in all_names
        assert "django" in [p.name for p in pinned]

    def test_local_relative_path_not_recorded_as_package(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("./localpkg\n../otherpkg\nrequests==2.31.0\n")
        pinned, unpinned = collect_requirements_packages(f)
        all_names = [p.name for p in pinned + unpinned]
        assert "." not in all_names
        assert ".." not in all_names
        assert "requests" in [p.name for p in pinned]

    def test_absolute_path_not_recorded_as_package(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("/abs/path/pkg\nrequests==2.31.0\n")
        pinned, unpinned = collect_requirements_packages(f)
        all_names = [p.name for p in pinned + unpinned]
        assert not any(n.startswith("/") for n in all_names)
        assert "requests" in [p.name for p in pinned]


class TestIsPylockFilename:
    """REGRESSION (P1): dispatch to the pylock TOML parser must match PEP
    751's exact naming convention (pylock.toml or pylock.<name>.toml with a
    dot-free <name>), not merely a `.toml` suffix — `-r`/`--requirement`
    places no restriction on a requirements file's name or extension, so a
    file like "requirements.toml" must still be read as requirements.txt."""

    @pytest.mark.parametrize("name", [
        "pylock.toml",
        "pylock.dev.toml",
        "pylock.prod.toml",
        "pylock.test123.toml",
    ])
    def test_matches_pep751_names(self, name):
        assert _is_pylock_filename(name) is True

    @pytest.mark.parametrize("name", [
        "requirements.toml",
        "pyproject.toml",
        "uv.toml",
        "mypylock.toml",
        "pylock.toml.bak",
        "pylock.a.b.toml",
        "pylock..toml",
        "pylocktoml",
        "PYLOCK.TOML",
        "pylock.TOML",
    ])
    def test_rejects_non_pep751_names(self, name):
        assert _is_pylock_filename(name) is False


class TestCollectPylockPackages:
    """REGRESSION (P1): `uv pip sync`/`uv pip install` accept a PEP 751
    pylock.toml wherever a requirements.txt is accepted, but
    collect_requirements_packages read every .toml file line-by-line as if
    it were requirements.txt — TOML syntax like `name = "requests"` matched
    the same pinned/unpinned regexes used for requirements lines, producing
    bogus packages literally named "name"/"version"/"lock-version" while
    never surfacing the real packages at all."""

    # Trimmed excerpt of a real `uv pip compile --format pylock.toml` output.
    _REAL_PYLOCK_TOML = '''\
# This file was autogenerated by uv via the following command:
#    uv pip compile requirements.txt --universal --format pylock.toml -o pylock.toml
lock-version = "1.0"
created-by = "uv"
requires-python = ">=3.14"

[[packages]]
name = "certifi"
version = "2026.7.22"
sdist = { url = "https://files.pythonhosted.org/packages/a3/certifi-2026.7.22.tar.gz", hashes = { sha256 = "741e2c3b" } }

[[packages]]
name = "requests"
version = "2.31.0"
sdist = { url = "https://files.pythonhosted.org/packages/9d/requests-2.31.0.tar.gz", hashes = { sha256 = "942c5a75" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/70/requests-2.31.0-py3-none-any.whl", hashes = { sha256 = "58cd2187" } }]
'''

    def test_real_pylock_toml_extracts_actual_packages(self, tmp_path):
        """The exact reported failure mode: before the fix, this file
        produced pinned=[] and unpinned=[name, version, ...] garbage."""
        f = tmp_path / "pylock.toml"
        f.write_text(self._REAL_PYLOCK_TOML)
        pinned, unpinned = collect_requirements_packages(f)
        names_versions = {(p.name, p.version) for p in pinned}
        assert ("certifi", "2026.7.22") in names_versions
        assert ("requests", "2.31.0") in names_versions
        assert unpinned == []

    def test_bogus_toml_key_names_not_recorded_as_packages(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text(self._REAL_PYLOCK_TOML)
        pinned, unpinned = collect_requirements_packages(f)
        all_names = [p.name for p in pinned + unpinned]
        assert "name" not in all_names
        assert "version" not in all_names
        assert "lock-version" not in all_names
        assert "created-by" not in all_names

    def test_pylock_dev_toml_name_variant_also_parsed_as_toml(self, tmp_path):
        # PEP 751 also allows pylock.<name>.toml (e.g. pylock.dev.toml).
        f = tmp_path / "pylock.dev.toml"
        f.write_text(self._REAL_PYLOCK_TOML)
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "requests" and p.version == "2.31.0" for p in pinned)

    def test_package_without_version_is_unpinned(self, tmp_path):
        # A VCS/directory/archive-sourced entry has no PyPI version string.
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "mylocalpkg"\n'
            'directory = { path = "../mylocalpkg" }\n'
        )
        pinned, unpinned = collect_requirements_packages(f)
        assert pinned == []
        assert any(p.name == "mylocalpkg" and p.version is None for p in unpinned)

    def test_malformed_toml_does_not_raise(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text("this is not valid toml [[[\n")
        pinned, unpinned = collect_requirements_packages(f)
        assert pinned == []
        assert unpinned == []

    def test_missing_toml_file_returns_empty(self, tmp_path):
        pinned, unpinned = collect_requirements_packages(tmp_path / "pylock.toml")
        assert pinned == []
        assert unpinned == []

    def test_requirements_txt_still_parsed_as_text_not_toml(self, tmp_path):
        # Regression guard: only a PEP 751 pylock filename is dispatched to
        # the pylock parser — a plain .txt file must still go through the
        # requirements.txt path.
        f = tmp_path / "requirements.txt"
        f.write_text("requests==2.31.0\n")
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "requests" and p.version == "2.31.0" for p in pinned)

    def test_requirements_toml_is_not_treated_as_pylock(self, tmp_path):
        """REGRESSION (P1 follow-up): dispatch was keyed on any `.toml`
        suffix, not the PEP 751 filename convention. `-r`/`--requirement`
        places no restriction on the requirements file's name or extension,
        so a real requirements file merely named "requirements.toml" was
        misrouted to the pylock parser (which found no [[packages]] table
        and returned zero packages), silently bypassing risk/cooldown/OSV
        checks for a valid `pip install -r requirements.toml`."""
        f = tmp_path / "requirements.toml"
        f.write_text("requests==2.31.0\nflask==3.0.0\n")
        pinned, _ = collect_requirements_packages(f)
        names_versions = {(p.name, p.version) for p in pinned}
        assert ("requests", "2.31.0") in names_versions
        assert ("flask", "3.0.0") in names_versions

    def test_similarly_named_toml_file_not_treated_as_pylock(self, tmp_path):
        # "mypylock.toml" / "pylock.toml.bak"-shaped names must not match —
        # only the exact PEP 751 convention should dispatch to the TOML parser.
        f = tmp_path / "mypylock.toml"
        f.write_text("requests==2.31.0\n")
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "requests" and p.version == "2.31.0" for p in pinned)

    def test_pylock_multi_dot_name_not_treated_as_pylock(self, tmp_path):
        # PEP 751 requires the <name> segment to be dot-free; "a.b" has a dot.
        f = tmp_path / "pylock.a.b.toml"
        f.write_text("requests==2.31.0\n")
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "requests" and p.version == "2.31.0" for p in pinned)


class TestCollectPylockPackagesMarkers:
    """REGRESSION (P1): PEP 751's installation algorithm requires "If
    packages.marker is specified, check if it is satisfied; if it isn't,
    skip to the next package." A universal (multi-platform) pylock.toml —
    the common case, e.g. `uv pip compile --universal` — routinely contains
    mutually-exclusive platform variants (verified against a real
    `uv pip compile --universal --format pylock.toml` run: a Windows-only
    dependency like colorama gets `marker = "sys_platform == 'win32'"`).
    Without evaluating packages.marker, every entry was queried regardless
    of platform, so a vulnerable Windows-only package could incorrectly
    block `uv pip sync` on Linux even though uv itself would never install
    it there. Markers below use conditions that are unambiguously
    true/false on every platform (python_version, a nonexistent platform
    name) so these tests are portable across CI runners."""

    def test_unsatisfied_marker_package_is_excluded(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "windows-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "sys_platform == \'nonexistent-platform-xyz\'"\n'
        )
        pinned, unpinned = collect_requirements_packages(f)
        assert pinned == []
        assert unpinned == []

    def test_satisfied_marker_package_is_included(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "always-present-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version >= \'3.0\'"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "always-present-pkg" and p.version == "1.0.0" for p in pinned)

    def test_package_without_marker_is_always_included(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "unconditional-pkg"\n'
            'version = "1.0.0"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "unconditional-pkg" for p in pinned)

    def test_mixed_universal_lockfile_only_returns_satisfied_packages(self, tmp_path):
        """The exact scenario reported: a universal pylock with mutually
        exclusive platform variants must only surface the ones satisfied on
        this environment."""
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "cross-platform-pkg"\n'
            'version = "1.0.0"\n\n'
            '[[packages]]\n'
            'name = "windows-only-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "sys_platform == \'nonexistent-platform-xyz\'"\n\n'
            '[[packages]]\n'
            'name = "always-satisfied-pkg"\n'
            'version = "3.0.0"\n'
            'marker = "python_version >= \'3.0\'"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        names = {p.name for p in pinned}
        assert names == {"cross-platform-pkg", "always-satisfied-pkg"}
        assert "windows-only-pkg" not in names

    def test_malformed_marker_fails_open(self, tmp_path):
        """An unparseable marker must not silently drop the package — fail
        open (still scan it) rather than fail closed (silently skip a real
        dependency and lose OSV/risk coverage on it)."""
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "badmarker-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "this is not [[[ a valid marker"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "badmarker-pkg" and p.version == "1.0.0" for p in pinned)

    def test_undefined_comparison_marker_fails_open_instead_of_crashing(self, tmp_path):
        """REGRESSION (P2): `python_version ~= 'dog'` parses successfully as
        a well-formed marker (InvalidMarker is not raised), but evaluating
        it raises UndefinedComparison — packaging.markers.Marker.evaluate()
        applies `~=` to a value ('dog') that isn't a valid version, and its
        own docstring documents this as a distinct raise from
        UndefinedEnvironmentName. Only the latter was caught, so this
        scenario propagated uncaught and aborted the whole pylock scan
        (collect_requirements_packages and every caller) instead of failing
        open on the one malformed entry, exactly like any other
        unparseable marker."""
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "bad-comparison-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version ~= \'dog\'"\n\n'
            '[[packages]]\n'
            'name = "unaffected-pkg"\n'
            'version = "2.0.0"\n'
        )
        # Must not raise — this call crashing (instead of returning) is the
        # exact reported failure mode.
        pinned, _ = collect_requirements_packages(f)
        names_versions = {(p.name, p.version) for p in pinned}
        assert ("bad-comparison-pkg", "1.0.0") in names_versions
        assert ("unaffected-pkg", "2.0.0") in names_versions

    def test_unpinned_package_with_unsatisfied_marker_is_excluded(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "windows-only-vcs-pkg"\n'
            'marker = "sys_platform == \'nonexistent-platform-xyz\'"\n'
            'directory = { path = "../winpkg" }\n'
        )
        pinned, unpinned = collect_requirements_packages(f)
        assert pinned == []
        assert unpinned == []

    def test_unselected_extra_marker_package_is_excluded(self, tmp_path):
        """REGRESSION (P2): PEP 751 requires evaluating packages.marker in
        the lock_file context, where `extras` defaults to the empty set
        (matching the spec's install algorithm default: "extras SHOULD be
        set to the empty set by default"). Evaluating with packaging's
        default "metadata" context instead left `extras`/`dependency_groups`
        undefined, so this marker raised UndefinedEnvironmentName and the
        fail-open handler incorrectly retained a package that a real `uv
        pip sync pylock.toml` (no --extra flag) would never install."""
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "dev-extra-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "\'dev\' in extras"\n'
        )
        pinned, unpinned = collect_requirements_packages(f)
        assert pinned == []
        assert unpinned == []

    def test_unselected_dependency_group_marker_package_is_excluded(self, tmp_path):
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "testing-group-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "\'testing\' in dependency_groups"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert pinned == []

    def test_package_without_extras_marker_is_still_included(self, tmp_path):
        # Control: an unconditional package alongside extras-gated ones must
        # still surface, confirming the fix doesn't over-exclude.
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "core-pkg"\n'
            'version = "2.0.0"\n\n'
            '[[packages]]\n'
            'name = "dev-extra-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "\'dev\' in extras"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        names = {p.name for p in pinned}
        assert names == {"core-pkg"}

    def test_nonstandard_singular_extra_marker_fails_open(self, tmp_path):
        """`extra == 'dev'` (PEP 508's singular, metadata-only variable) is
        not a valid lock_file-context marker per PEP 751 (which uses the
        plural, set-valued `extras`) — it still raises
        UndefinedEnvironmentName under context="lock_file" and must keep
        failing open (retained, not silently dropped) like any other
        unparseable/unresolvable marker."""
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "legacy-extra-marker-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "extra == \'dev\'"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "legacy-extra-marker-pkg" and p.version == "1.0.0" for p in pinned)

    def test_default_group_marker_package_is_included_on_bare_sync(self, tmp_path):
        """REGRESSION (P1): PEP 751's install algorithm requires
        "dependency_groups SHOULD be the set created from default-groups by
        default" — the top-level default-groups key (not a CLI flag)
        represents what a *bare* sync/install pulls in implicitly (the
        key's own doc: "meant to be used in situations where
        packages.marker necessitates such a group to exist"). Without
        seeding dependency_groups from it, a package marked e.g. `marker =
        "'runtime' in dependency_groups"` was omitted from every gate even
        though a bare `uv pip sync pylock.toml` (no --group flag at all)
        genuinely installs it — contradicting the documented claim that a
        bare sync is fully scanned."""
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n'
            'default-groups = ["runtime"]\n\n'
            '[[packages]]\n'
            'name = "runtime-group-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "\'runtime\' in dependency_groups"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert any(p.name == "runtime-group-pkg" and p.version == "1.0.0" for p in pinned)

    def test_non_default_group_marker_package_still_excluded(self, tmp_path):
        # A group named in default-groups is seeded; one that isn't must
        # still require an explicit --group selection (out of scope here).
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n'
            'default-groups = ["runtime"]\n\n'
            '[[packages]]\n'
            'name = "runtime-group-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "\'runtime\' in dependency_groups"\n\n'
            '[[packages]]\n'
            'name = "dev-group-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "\'dev\' in dependency_groups"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        names = {p.name for p in pinned}
        assert names == {"runtime-group-pkg"}

    def test_absent_default_groups_key_still_excludes_group_marker_package(self, tmp_path):
        # Regression guard: no default-groups key at all must still default
        # dependency_groups to the empty set, not silently include everything.
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "dev-group-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "\'dev\' in dependency_groups"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert pinned == []

    def test_malformed_default_groups_key_falls_back_to_empty_set(self, tmp_path):
        # A default-groups key that isn't an array of strings must not crash
        # or be trusted — fall back to packaging's own empty-set default.
        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n'
            'default-groups = "runtime"\n\n'
            '[[packages]]\n'
            'name = "runtime-group-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "\'runtime\' in dependency_groups"\n'
        )
        pinned, _ = collect_requirements_packages(f)
        assert pinned == []


class TestDiscoverTargetPythonVersion:
    """REGRESSION (P1): a bare `uv pip sync`/`uv pip install` (no
    --python/--python-version flag) does not target package-alert's own
    running interpreter — verified empirically against a real `uv` install
    (`uv pip sync -v`'s own DEBUG output: "Searching for default Python
    interpreter in virtual environments") to resolve, in order,
    VIRTUAL_ENV, then CONDA_PREFIX, then a `.venv` found by walking up from
    cwd. If package-alert runs under a different Python than that target —
    the common case whenever a project's `.venv` pins a version other than
    package-alert's own — a marker like `python_version == '3.12'` must be
    evaluated against the target's version, not package-alert's, or a real
    dependency the sync installs is silently excluded from every gate.

    Every test here explicitly monkeypatches VIRTUAL_ENV/CONDA_PREFIX
    (delenv'd first) since the pytest process itself may be running with
    its own VIRTUAL_ENV set — see feedback_test_patterns for the
    delenv-based env-var isolation this session already uses elsewhere.
    """

    def _write_pyvenv_cfg(self, venv_dir, *, version_info=None, version=None):
        venv_dir.mkdir(parents=True, exist_ok=True)
        lines = []
        if version_info is not None:
            lines.append(f"version_info = {version_info}")
        if version is not None:
            lines.append(f"version = {version}")
        (venv_dir / "pyvenv.cfg").write_text("\n".join(lines) + "\n")

    def _write_conda_meta(self, env_dir, *, python_version, build="h8ab3286_2_cpython", extra_packages=()):
        # Matches the real structure verified against a `micromamba create`
        # environment: no pyvenv.cfg at all, one JSON record per installed
        # package under conda-meta/, each with top-level name/version keys.
        import json

        meta_dir = env_dir / "conda-meta"
        meta_dir.mkdir(parents=True, exist_ok=True)
        (meta_dir / f"python-{python_version}-{build}.json").write_text(
            json.dumps({"name": "python", "version": python_version})
        )
        for name, version in extra_packages:
            (meta_dir / f"{name}-{version}-0.json").write_text(
                json.dumps({"name": name, "version": version})
            )

    def test_virtual_env_pyvenv_cfg_short_version_info_key(self, tmp_path, monkeypatch):
        # uv venv writes the short `version_info` key (e.g. "3.12").
        venv_dir = tmp_path / "target_venv"
        self._write_pyvenv_cfg(venv_dir, version_info="3.12")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py312-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "py312-only-pkg" for p in pinned)

    def test_virtual_env_pyvenv_cfg_full_version_key(self, tmp_path, monkeypatch):
        # stdlib `venv` writes the full `version` key (e.g. "3.13.1").
        venv_dir = tmp_path / "target_venv"
        self._write_pyvenv_cfg(venv_dir, version="3.13.1")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py313-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.13\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "py313-only-pkg" for p in pinned)

    def test_target_version_excludes_package_alert_own_version(self, tmp_path, monkeypatch):
        """The exact reported scenario: package-alert running under one
        Python (simulated here as 3.99, guaranteed not to match) while the
        target venv pins a different version (3.12) — a package gated on
        package-alert's own version must be excluded, since that is not
        what will actually be installed."""
        venv_dir = tmp_path / "target_venv"
        self._write_pyvenv_cfg(venv_dir, version_info="3.12")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "runs-on-3.12-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n\n'
            '[[packages]]\n'
            'name = "runs-on-3.99-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.99\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        names = {p.name for p in pinned}
        assert names == {"runs-on-3.12-pkg"}

    def test_conda_prefix_takes_precedence_when_virtual_env_absent(self, tmp_path, monkeypatch):
        conda_env = tmp_path / "conda_env"
        self._write_conda_meta(conda_env, python_version="3.11.15")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py311-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "py311-only-pkg" for p in pinned)

    def test_virtual_env_takes_precedence_over_conda_prefix(self, tmp_path, monkeypatch):
        virtual_env_dir = tmp_path / "venv_target"
        conda_dir = tmp_path / "conda_target"
        self._write_pyvenv_cfg(virtual_env_dir, version_info="3.12")
        self._write_conda_meta(conda_dir, python_version="3.11.15")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(virtual_env_dir))
        monkeypatch.setenv("CONDA_PREFIX", str(conda_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py312-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n\n'
            '[[packages]]\n'
            'name = "py311-only-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        names = {p.name for p in pinned}
        assert names == {"py312-only-pkg"}

    def test_local_venv_discovered_by_walking_up_from_cwd(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "project"
        self._write_pyvenv_cfg(project_dir / ".venv", version_info="3.12")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)

        f = project_dir / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py312-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=project_dir)
        assert any(p.name == "py312-only-pkg" for p in pinned)

    def test_local_venv_discovered_from_a_subdirectory(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "project"
        subdir = project_dir / "subdir"
        subdir.mkdir(parents=True)
        self._write_pyvenv_cfg(project_dir / ".venv", version_info="3.12")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)

        f = subdir / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py312-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=subdir)
        assert any(p.name == "py312-only-pkg" for p in pinned)

    def test_virtual_env_takes_precedence_over_local_venv(self, tmp_path, monkeypatch):
        project_dir = tmp_path / "project"
        self._write_pyvenv_cfg(project_dir / ".venv", version_info="3.12")
        env_venv = tmp_path / "active_env"
        self._write_pyvenv_cfg(env_venv, version_info="3.13")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(env_venv))

        f = project_dir / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py313-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.13\'"\n\n'
            '[[packages]]\n'
            'name = "py312-only-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=project_dir)
        names = {p.name for p in pinned}
        assert names == {"py313-only-pkg"}

    def test_no_venv_discoverable_anywhere_leaves_marker_environment_unset(self, tmp_path, monkeypatch):
        # No VIRTUAL_ENV/CONDA_PREFIX, no .venv anywhere under tmp_path —
        # must not crash, and must fall back to evaluating without a
        # python_version override (package-alert's own interpreter).
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "unconditional-pkg"\n'
            'version = "1.0.0"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "unconditional-pkg" for p in pinned)

    def test_malformed_pyvenv_cfg_falls_back_gracefully(self, tmp_path, monkeypatch):
        venv_dir = tmp_path / "broken_venv"
        venv_dir.mkdir()
        (venv_dir / "pyvenv.cfg").write_text("not a valid = key = value line\ngarbage\n")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "unconditional-pkg"\n'
            'version = "1.0.0"\n'
        )
        # Must not raise despite the malformed pyvenv.cfg.
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "unconditional-pkg" for p in pinned)

    def test_conda_prefix_read_from_conda_meta_not_pyvenv_cfg(self, tmp_path, monkeypatch):
        """REGRESSION (P1): a real conda/mamba environment has no
        pyvenv.cfg at all (verified against a `micromamba create -p ./env
        python=3.11` environment) — its Python version instead lives in
        conda-meta/python-<version>-<build>.json. The discovery function
        used to call the venv-only pyvenv.cfg reader for CONDA_PREFIX too,
        so an active conda environment's version was never actually read."""
        conda_env = tmp_path / "conda_env"
        self._write_conda_meta(conda_env, python_version="3.11.15")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py311-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "py311-only-pkg" for p in pinned)

    def test_conda_meta_python_dateutil_not_mistaken_for_interpreter(self, tmp_path, monkeypatch):
        """A conda-forge package literally named `python-dateutil` (a real,
        common package) produces a conda-meta/python-*.json file too — the
        filename alone must not be trusted; only a record whose own "name"
        field is exactly "python" may supply the interpreter version."""
        conda_env = tmp_path / "conda_env"
        self._write_conda_meta(
            conda_env, python_version="3.11.15",
            extra_packages=[("python-dateutil", "2.9.0")],
        )
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py311-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "py311-only-pkg" for p in pinned)

    def test_conda_only_has_python_dateutil_no_real_interpreter_record(self, tmp_path, monkeypatch):
        """Defensive: if somehow only the dateutil-shaped file exists (no
        real python package record), "2.9.0" must never be mistaken for the
        interpreter version. CONDA_PREFIX is still positively selected
        here, so the correct outcome per the target-version-unknown fix is
        fail-open retention (see test_unreadable_conda_prefix_...), not
        silent exclusion — package-alert genuinely doesn't know this
        conda environment's real Python version and must not guess."""
        conda_env = tmp_path / "conda_env"
        meta_dir = conda_env / "conda-meta"
        meta_dir.mkdir(parents=True)
        import json
        (meta_dir / "python-dateutil-2.9.0-pyhd8ed1ab_0.json").write_text(
            json.dumps({"name": "python-dateutil", "version": "2.9.0"})
        )
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py-two-nine-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'2.9\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        assert any(p.name == "py-two-nine-only-pkg" for p in pinned)

    def test_active_conda_env_excludes_project_venv_marker(self, tmp_path, monkeypatch):
        """The exact reported scenario: an active conda environment (3.11)
        alongside a project .venv pinning a different version (3.12). uv
        gives CONDA_PREFIX precedence over a discovered .venv, so a package
        marked for the venv's version must NOT be included, and one marked
        for the conda environment's actual version must be."""
        conda_env = tmp_path / "conda_env"
        self._write_conda_meta(conda_env, python_version="3.11.15")
        self._write_pyvenv_cfg(tmp_path / ".venv", version_info="3.12")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py311-conda-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.11\'"\n\n'
            '[[packages]]\n'
            'name = "py312-venv-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        names = {p.name for p in pinned}
        assert names == {"py311-conda-pkg"}

    def test_unreadable_conda_prefix_does_not_fall_through_to_local_venv(self, tmp_path, monkeypatch):
        """REGRESSION (P1): once CONDA_PREFIX is set, its version lookup
        must be terminal — a set-but-unreadable conda environment (no
        conda-meta at all here) must NOT fall through to a lower-priority
        .venv discovery, since uv itself already committed to CONDA_PREFIX
        as the active environment and would never silently prefer a
        different location. Both packages below are gated on a
        python_version marker, so both must be retained by fail-open
        (target version unknown) — if the fallthrough bug were reintroduced
        and the .venv's 3.12 were silently adopted, only the 3.12-marked
        package would survive, distinguishing the two failure modes."""
        broken_conda_env = tmp_path / "broken_conda_env"
        broken_conda_env.mkdir()  # no conda-meta directory at all
        self._write_pyvenv_cfg(tmp_path / ".venv", version_info="3.12")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(broken_conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py312-venv-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n\n'
            '[[packages]]\n'
            'name = "py311-other-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        # Both retained (fail-open, target unknown) — NOT just the 3.12 one,
        # which is what a silent .venv fallthrough would have produced.
        names = {p.name for p in pinned}
        assert names == {"py312-venv-pkg", "py311-other-pkg"}

    def test_unreadable_virtual_env_is_target_version_unknown_not_none(self, tmp_path, monkeypatch):
        """REGRESSION (P1): a set-but-unreadable VIRTUAL_ENV must return the
        _TARGET_VERSION_UNKNOWN sentinel, distinct from None. Conflating
        the two (both previously returned None) let the caller fall back
        to evaluating markers against package-alert's own interpreter —
        an arbitrary, unrelated Python version — instead of recognising
        that a target WAS selected and its version is simply unknown."""
        from packagealert.parsers.lockfiles import (
            _TARGET_VERSION_UNKNOWN,
            _discover_target_python_version,
        )

        broken_venv = tmp_path / "broken_venv"
        broken_venv.mkdir()  # no pyvenv.cfg at all
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(broken_venv))

        result = _discover_target_python_version(tmp_path)
        assert result is _TARGET_VERSION_UNKNOWN
        assert result is not None

    def test_no_target_anywhere_returns_none_not_the_sentinel(self, tmp_path, monkeypatch):
        # The genuine "nothing applies" case must stay distinct from the
        # sentinel too, so the caller keeps its existing safe fallback
        # (package-alert's own interpreter) rather than treating every
        # bare invocation as target-unknown.
        from packagealert.parsers.lockfiles import (
            _TARGET_VERSION_UNKNOWN,
            _discover_target_python_version,
        )

        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)

        result = _discover_target_python_version(tmp_path)
        assert result is None
        assert result is not _TARGET_VERSION_UNKNOWN

    def test_existing_but_unreadable_local_venv_is_terminal_too(self, tmp_path, monkeypatch):
        """A .venv directory found during walk-up IS the target (uv doesn't
        keep searching parent directories for a different one once it
        finds one) — so an unreadable pyvenv.cfg inside it must also
        become target-unknown, not silently continue walking up to a
        parent .venv."""
        project_dir = tmp_path / "project"
        (project_dir / ".venv").mkdir(parents=True)  # exists, but no pyvenv.cfg
        # A parent .venv that IS readable — must NOT be adopted instead.
        self._write_pyvenv_cfg(tmp_path / ".venv", version_info="3.10")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)

        f = project_dir / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py310-parent-venv-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.10\'"\n\n'
            '[[packages]]\n'
            'name = "py311-other-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=project_dir)
        # Both retained (fail-open) — the parent's 3.10 must NOT be
        # silently adopted just because the nearer .venv was unreadable.
        names = {p.name for p in pinned}
        assert names == {"py310-parent-venv-pkg", "py311-other-pkg"}

    def test_target_unknown_still_evaluates_non_version_markers_normally(self, tmp_path, monkeypatch):
        """Only python_version/python_full_version markers must fail open
        when the target's version is unknown — a platform/extras/
        dependency-group marker has nothing to do with the unresolved
        Python version and must still be evaluated for real."""
        broken_conda_env = tmp_path / "broken_conda_env"
        broken_conda_env.mkdir()  # no conda-meta at all
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("CONDA_PREFIX", str(broken_conda_env))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "windows-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "sys_platform == \'nonexistent-platform-xyz\'"\n\n'
            '[[packages]]\n'
            'name = "unconditional-pkg"\n'
            'version = "2.0.0"\n\n'
            '[[packages]]\n'
            'name = "unknown-version-pkg"\n'
            'version = "3.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(f, allowed_root=tmp_path)
        names = {p.name for p in pinned}
        # windows-only-pkg's platform marker is still genuinely evaluated
        # and correctly excludes it; the version-dependent marker fails
        # open instead of guessing.
        assert names == {"unconditional-pkg", "unknown-version-pkg"}

    def test_marker_references_python_version_ignores_string_literal_match(self):
        from packagealert.parsers.lockfiles import _marker_references_python_version

        assert _marker_references_python_version("python_version == '3.12'") is True
        assert _marker_references_python_version("python_full_version >= '3.10'") is True
        assert _marker_references_python_version("sys_platform == 'python_version'") is False
        assert _marker_references_python_version("'dev' in extras") is False

    def test_system_python_target_retains_version_marked_package_despite_active_venv(self, tmp_path, monkeypatch):
        """REGRESSION (P1): the exact reported scenario — an active Python
        3.12 venv (VIRTUAL_ENV set) alongside `uv pip sync --system
        pylock.toml` targeting the system Python (3.11 in the report's
        example). uv's own --system discovery ignores VIRTUAL_ENV entirely
        (verified empirically), so a package marked for the system's real
        version must be retained (fail-open, target unknown) rather than
        excluded by evaluating against the active venv's version."""
        venv_dir = tmp_path / ".venv"
        venv_dir.mkdir()
        (venv_dir / "pyvenv.cfg").write_text("version_info = 3.12\n")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py311-system-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.11\'"\n\n'
            '[[packages]]\n'
            'name = "py312-venv-only-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.12\'"\n'
        )
        pinned, _ = collect_requirements_packages(
            f, allowed_root=tmp_path, is_system_python_target=True
        )
        # Both retained (fail-open, target unknown) — NOT just the 3.12
        # one, which is what evaluating against the active venv would give.
        names = {p.name for p in pinned}
        assert names == {"py311-system-only-pkg", "py312-venv-only-pkg"}

    def test_system_python_target_false_still_uses_venv_discovery(self, tmp_path, monkeypatch):
        # Control: without is_system_python_target, the active venv's
        # version must still be used normally (regression guard for the
        # existing VIRTUAL_ENV-discovery fix).
        venv_dir = tmp_path / ".venv"
        venv_dir.mkdir()
        (venv_dir / "pyvenv.cfg").write_text("version_info = 3.12\n")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.delenv("CONDA_PREFIX", raising=False)
        monkeypatch.setenv("VIRTUAL_ENV", str(venv_dir))

        f = tmp_path / "pylock.toml"
        f.write_text(
            'lock-version = "1.0"\n\n'
            '[[packages]]\n'
            'name = "py312-venv-only-pkg"\n'
            'version = "1.0.0"\n'
            'marker = "python_version == \'3.12\'"\n\n'
            '[[packages]]\n'
            'name = "py311-other-pkg"\n'
            'version = "2.0.0"\n'
            'marker = "python_version == \'3.11\'"\n'
        )
        pinned, _ = collect_requirements_packages(
            f, allowed_root=tmp_path, is_system_python_target=False
        )
        names = {p.name for p in pinned}
        assert names == {"py312-venv-only-pkg"}


class TestCollectRequirementsPackagesTraversal:
    def test_absolute_include_is_rejected(self, tmp_path):
        secret = tmp_path / "secret.txt"
        secret.write_text("evil==1.0.0\n")
        reqs = tmp_path / "requirements.txt"
        reqs.write_text(f"-r {secret}\nrequests==2.31.0\n")
        pinned, _ = collect_requirements_packages(reqs)
        names = {p.name for p in pinned}
        assert "evil" not in names
        assert "requests" in names

    def test_relative_parent_include_is_allowed(self, tmp_path):
        # requirements/base.txt with -r ../root.txt is a normal monorepo pattern
        # when the caller passes the project root as allowed_root.
        reqs_dir = tmp_path / "requirements"
        reqs_dir.mkdir()
        (tmp_path / "root.txt").write_text("flask==3.0.0\n")
        (reqs_dir / "base.txt").write_text("-r ../root.txt\ncryptography==42.0.0\n")
        pinned, _ = collect_requirements_packages(reqs_dir / "base.txt", allowed_root=tmp_path)
        names = {p.name for p in pinned}
        assert "flask" in names
        assert "cryptography" in names

    def test_deep_traversal_outside_root_is_blocked(self, tmp_path):
        # -r ../../../../etc/passwd should be blocked even though it is relative.
        secret = tmp_path.parent / "secret.txt"
        secret.write_text("evil==1.0.0\n")
        reqs = tmp_path / "requirements.txt"
        reqs.write_text("-r ../secret.txt\nrequests==2.31.0\n")
        # Default allowed_root = tmp_path; ../secret.txt resolves outside it.
        pinned, _ = collect_requirements_packages(reqs)
        names = {p.name for p in pinned}
        assert "evil" not in names
        assert "requests" in names


# ---------------------------------------------------------------------------
# parse_package_spec — VCS / non-PyPI token rejection
# ---------------------------------------------------------------------------

class TestParsePackageSpec:
    def test_plain_name(self):
        assert parse_package_spec("requests", "pypi") == ("requests", None)

    def test_pinned_version(self):
        assert parse_package_spec("requests==2.31.0", "pypi") == ("requests", "2.31.0")

    def test_scheme_vcs_url_rejected(self):
        # git+ssh:// and other scheme-based VCS refs must return ("", None)
        assert parse_package_spec("git+ssh://git@github.com/org/repo.git", "pypi") == ("", None)

    def test_https_vcs_url_rejected(self):
        assert parse_package_spec("git+https://github.com/org/repo.git", "pypi") == ("", None)

    def test_scp_style_vcs_rejected(self):
        # git@host:path was previously parsed as package name "git"
        assert parse_package_spec("git@github.com:org/repo.git", "pypi") == ("", None)

    def test_scp_style_with_git_plus_prefix_rejected(self):
        assert parse_package_spec("git+git@github.com:org/repo.git", "pypi") == ("", None)

    def test_https_with_git_at_username_not_rejected(self):
        # HTTPS URL with git@ username — rejected by "://" guard, not scp regex
        assert parse_package_spec("git+https://git@github.com/org/repo.git", "pypi") == ("", None)


class TestScanProject:
    """Tests for scan_project() lockfile dispatch logic."""

    def _setup_registry(self):
        from packagealert.languages import registry as reg
        reg.load()

    def test_scan_project_finds_package_lock(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = tmp_path / "package-lock.json"
        lock.write_text(json.dumps({
            "lockfileVersion": 2,
            "packages": {"node_modules/lodash": {"version": "4.17.21"}},
        }))

        result = scan_project(tmp_path)
        names = [p.name for p in result.pinned]
        assert "lodash" in names

    def test_scan_project_skips_empty_parse_result_and_continues(self, tmp_path):
        """A file that exists but parse_lockfile returns [] must not block
        the scan from trying subsequent lockfile patterns for the same language.

        PythonLanguage patterns start with ["uv.lock", "Pipfile.lock", "requirements.txt", ...].
        A malformed uv.lock (invalid TOML) yields no specs; the scan must fall
        through to requirements.txt and find packages there.
        """
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        # Malformed uv.lock — PythonLanguage.parse_lockfile() will return []
        (tmp_path / "uv.lock").write_text("this is not valid toml [[[\n")

        # requirements.txt is the third pattern — should be reached after uv.lock yields nothing
        (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")

        result = scan_project(tmp_path)
        names = [p.name for p in result.pinned]
        assert "requests" in names

    def test_scan_project_empty_project_returns_empty(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        result = scan_project(tmp_path)
        assert result.pinned == []
        assert result.unpinned == []
        assert result.sources == []

    def test_scan_project_composer_lock_detected_as_source(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = {"packages": [{"name": "vendor/pkg", "version": "1.0.0"}], "packages-dev": []}
        (tmp_path / "composer.lock").write_text(json.dumps(lock))
        result = scan_project(tmp_path)
        assert any("composer.lock" in s for s in result.sources)

    def test_scan_project_composer_lock_packages_in_pinned(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = {
            "packages": [
                {"name": "vendor/alpha", "version": "2.3.4"},
                {"name": "vendor/beta", "version": "v1.0.0"},
            ],
            "packages-dev": [{"name": "vendor/gamma", "version": "0.5.0"}],
        }
        (tmp_path / "composer.lock").write_text(json.dumps(lock))
        result = scan_project(tmp_path)
        names = {p.name for p in result.pinned}
        assert {"vendor/alpha", "vendor/beta", "vendor/gamma"} <= names

    def test_scan_project_composer_lock_v_prefix_stripped(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = {"packages": [{"name": "vendor/pkg", "version": "v3.1.4"}], "packages-dev": []}
        (tmp_path / "composer.lock").write_text(json.dumps(lock))
        result = scan_project(tmp_path)
        pkg = next(p for p in result.pinned if p.name == "vendor/pkg")
        assert pkg.version == "3.1.4"

    def test_scan_project_composer_json_only_returns_empty(self, tmp_path):
        # PhpLanguage declares ["composer.lock"] as its lockfile pattern; composer.json
        # is not a lockfile, so with no composer.lock present the scan returns empty.
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        (tmp_path / "composer.json").write_text(json.dumps({"require": {"vendor/pkg": "1.2.3"}}))
        result = scan_project(tmp_path)
        assert result.sources == []
        assert result.pinned == []

    def test_scan_project_composer_lock_takes_precedence_over_json(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = {"packages": [{"name": "vendor/from-lock", "version": "9.0.0"}], "packages-dev": []}
        (tmp_path / "composer.lock").write_text(json.dumps(lock))
        (tmp_path / "composer.json").write_text(json.dumps({"require": {"vendor/from-json": "1.0.0"}}))
        result = scan_project(tmp_path)
        pinned_names = {p.name for p in result.pinned}
        assert "vendor/from-lock" in pinned_names
        assert "vendor/from-json" not in pinned_names

    def test_scan_project_requirements_subdir_variant(self, tmp_path):
        # Repos without a top-level requirements.txt may use requirements/base.txt etc.
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        reqs_dir = tmp_path / "requirements"
        reqs_dir.mkdir()
        (reqs_dir / "base.txt").write_text("flask==3.0.0\nclick==8.1.7\n")
        result = scan_project(tmp_path)
        names = {p.name for p in result.pinned}
        assert "flask" in names
        assert "click" in names

    def test_scan_project_top_level_requirements_takes_precedence_over_subdir(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
        reqs_dir = tmp_path / "requirements"
        reqs_dir.mkdir()
        (reqs_dir / "base.txt").write_text("flask==3.0.0\n")
        result = scan_project(tmp_path)
        names = {p.name for p in result.pinned}
        assert "requests" in names
        assert "flask" not in names


class TestScanLockfilesExceptionIsolation:
    def _setup_registry(self):
        from packagealert.languages import registry as lang_registry
        lang_registry.load()

    def test_buggy_plugin_skipped_remaining_paths_still_scanned(self, tmp_path):
        from unittest.mock import MagicMock, patch

        from packagealert.parsers.lockfiles import scan_lockfiles

        self._setup_registry()

        good_file = tmp_path / "requirements.txt"
        good_file.write_text("flask==3.0.0\n")
        bad_file = tmp_path / "package-lock.json"
        bad_file.write_text("{}")

        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.parse_lockfile.side_effect = RuntimeError("plugin exploded")

        from packagealert.languages import registry as lang_registry
        real_for_lockfile = lang_registry.for_lockfile

        def patched_for_lockfile(path):
            from pathlib import Path as _Path
            if _Path(path).name == "package-lock.json":
                return bad_lang
            return real_for_lockfile(path)

        with patch("packagealert.languages.registry.for_lockfile", side_effect=patched_for_lockfile):
            result = scan_lockfiles([bad_file, good_file])

        bad_lang.parse_lockfile.assert_called_once()
        names = [p.name for p in result.pinned]
        assert "flask" in names

    def test_buggy_plugin_in_scan_project_continues_to_next_pattern(self, tmp_path):
        from unittest.mock import MagicMock, patch

        from packagealert.parsers.lockfiles import scan_project

        self._setup_registry()

        (tmp_path / "requirements.txt").write_text("flask==3.0.0\n")

        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.ecosystems = ["pypi"]
        bad_lang.lockfile_patterns.return_value = ["requirements.txt"]
        bad_lang.parse_lockfile.side_effect = RuntimeError("plugin exploded")

        from packagealert.languages import registry as lang_registry
        real_all_languages = lang_registry.all_languages

        def patched_all_languages():
            return [bad_lang] + real_all_languages()

        with patch("packagealert.languages.registry.all_languages", side_effect=patched_all_languages):
            result = scan_project(tmp_path)

        bad_lang.parse_lockfile.assert_called_once()
        # Real python language still finds requirements.txt
        names = [p.name for p in result.pinned]
        assert "flask" in names

    def test_buggy_lockfile_patterns_in_scan_project_skips_language(self, tmp_path):
        """scan_project() must skip a language whose lockfile_patterns() raises and keep scanning."""
        from unittest.mock import MagicMock, patch

        from packagealert.parsers.lockfiles import scan_project

        self._setup_registry()

        (tmp_path / "requirements.txt").write_text("flask==3.0.0\n")

        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.lockfile_patterns.side_effect = RuntimeError("patterns boom")

        from packagealert.languages import registry as lang_registry
        real_all_languages = lang_registry.all_languages

        def patched_all_languages():
            return [bad_lang] + real_all_languages()

        with patch("packagealert.languages.registry.all_languages", side_effect=patched_all_languages):
            result = scan_project(tmp_path)

        # Good language still found its lockfile
        names = [p.name for p in result.pinned]
        assert "flask" in names


class TestScanInstalledExceptionIsolation:
    def test_buggy_plugin_skipped_good_lang_still_runs(self, tmp_path):
        from unittest.mock import MagicMock, patch

        from packagealert.languages import registry as lang_registry
        from packagealert.parsers.lockfiles import scan_installed
        lang_registry.load()

        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.detect_installed_packages.side_effect = RuntimeError("plugin exploded")

        real_all_languages = lang_registry.all_languages

        def patched_all_languages():
            return [bad_lang] + real_all_languages()

        with patch("packagealert.languages.registry.all_languages", side_effect=patched_all_languages):
            result = scan_installed(tmp_path)

        bad_lang.detect_installed_packages.assert_called_once()
        # Result should not contain anything from the bad plugin, but should not crash
        assert isinstance(result.pinned, list)


class TestParseYarnArgs:
    def test_yarn_add_single(self):
        result = parse_yarn_args(["yarn", "add", "lodash"])
        assert result is not None
        assert result.manager == "yarn"
        assert result.packages == ["lodash"]

    def test_yarn_add_multiple(self):
        result = parse_yarn_args(["yarn", "add", "react", "react-dom"])
        assert result is not None
        assert result.packages == ["react", "react-dom"]

    def test_yarn_add_strips_flags(self):
        result = parse_yarn_args(["yarn", "add", "--dev", "jest"])
        assert result is not None
        assert result.packages == ["jest"]

    def test_yarn_install_returns_empty_packages(self):
        result = parse_yarn_args(["yarn", "install"])
        assert result is not None
        assert result.manager == "yarn"
        assert result.packages == []

    def test_bare_yarn_returns_empty_packages(self):
        result = parse_yarn_args(["yarn"])
        assert result is not None
        assert result.packages == []

    def test_yarn_remove_defers_to_lockfile(self):
        result = parse_yarn_args(["yarn", "remove", "lodash"])
        assert result is not None
        assert result.manager == "yarn"
        assert result.packages == []

    def test_yarn_non_install_returns_none(self):
        assert parse_yarn_args(["yarn", "run", "test"]) is None
        assert parse_yarn_args(["yarn", "audit"]) is None

    def test_yarn_unknown_subcommand_returns_none(self):
        assert parse_yarn_args(["yarn", "frobnicate"]) is None

    def test_yarn_wrong_exe_returns_none(self):
        assert parse_yarn_args(["npm", "add", "lodash"]) is None

    def test_yarn_empty_returns_none(self):
        assert parse_yarn_args([]) is None

    def test_yarn_full_path(self):
        result = parse_yarn_args(["/usr/local/bin/yarn", "add", "express"])
        assert result is not None
        assert result.packages == ["express"]


class TestParsePnpmArgs:
    def test_pnpm_add_single(self):
        result = parse_pnpm_args(["pnpm", "add", "lodash"])
        assert result is not None
        assert result.manager == "pnpm"
        assert result.packages == ["lodash"]

    def test_pnpm_add_multiple(self):
        result = parse_pnpm_args(["pnpm", "add", "react", "react-dom"])
        assert result is not None
        assert result.packages == ["react", "react-dom"]

    def test_pnpm_add_strips_flags(self):
        result = parse_pnpm_args(["pnpm", "add", "--save-dev", "jest"])
        assert result is not None
        assert result.packages == ["jest"]

    def test_pnpm_install_returns_empty_packages(self):
        result = parse_pnpm_args(["pnpm", "install"])
        assert result is not None
        assert result.manager == "pnpm"
        assert result.packages == []

    def test_pnpm_i_alias(self):
        result = parse_pnpm_args(["pnpm", "i"])
        assert result is not None
        assert result.packages == []

    def test_pnpm_remove_defers_to_lockfile(self):
        for subcmd in ("remove", "rm", "uninstall", "un"):
            result = parse_pnpm_args(["pnpm", subcmd, "lodash"])
            assert result is not None, f"pnpm {subcmd} should not return None"
            assert result.manager == "pnpm"
            assert result.packages == []

    def test_pnpm_non_install_returns_none(self):
        assert parse_pnpm_args(["pnpm", "run", "build"]) is None
        assert parse_pnpm_args(["pnpm", "audit"]) is None

    def test_pnpm_unknown_subcommand_returns_none(self):
        assert parse_pnpm_args(["pnpm", "frobnicate"]) is None

    def test_pnpm_wrong_exe_returns_none(self):
        assert parse_pnpm_args(["npm", "add", "lodash"]) is None

    def test_pnpm_empty_returns_none(self):
        assert parse_pnpm_args([]) is None

    def test_pnpm_no_args_returns_none(self):
        assert parse_pnpm_args(["pnpm"]) is None

    def test_pnpm_full_path(self):
        result = parse_pnpm_args(["/usr/local/bin/pnpm", "add", "express"])
        assert result is not None
        assert result.packages == ["express"]


class TestScanLockfilesSubdirPattern:
    """scan_lockfiles() must recognise lockfiles in subdirectory patterns."""

    def test_subdir_lockfile_is_scanned(self, tmp_path):
        from packagealert.languages import registry as lang_registry
        from packagealert.parsers.lockfiles import scan_lockfiles
        lang_registry.load()

        req_dir = tmp_path / "requirements"
        req_dir.mkdir()
        req_file = req_dir / "base.txt"
        req_file.write_text("flask==3.0.0\n")

        result = scan_lockfiles([req_file])

        names = [p.name for p in result.pinned]
        assert "flask" in names

    def test_bare_filename_matching_subdir_pattern_is_not_misidentified(self, tmp_path):
        from packagealert.languages import registry as lang_registry
        from packagealert.parsers.lockfiles import scan_lockfiles
        lang_registry.load()

        # "base.txt" at the root should NOT match "requirements/base.txt"
        base_txt = tmp_path / "base.txt"
        base_txt.write_text("flask==3.0.0\n")

        result = scan_lockfiles([base_txt])

        assert result.pinned == []
        assert result.sources == []


# ---------------------------------------------------------------------------
# PythonLanguage.prepare_sandbox_argv / sandbox_extra_write_paths
# ---------------------------------------------------------------------------

class TestPythonSandboxArgv:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def test_relative_editable_absolutised(self, tmp_path):
        lang = self._lang()
        result = lang.prepare_sandbox_argv(["pip", "install", "-e", "../../other"], tmp_path)
        assert result[3] == str((tmp_path / "../../other").resolve())

    def test_extras_preserved(self, tmp_path):
        lang = self._lang()
        result = lang.prepare_sandbox_argv(["pip", "install", "-e", ".[dev]"], tmp_path)
        expected = str((tmp_path / ".").resolve()) + "[dev]"
        assert result[3] == expected

    def test_absolute_path_unchanged(self, tmp_path):
        lang = self._lang()
        abs_path = str(tmp_path / "myproject")
        result = lang.prepare_sandbox_argv(["pip", "install", "-e", abs_path], tmp_path)
        assert result[3] == abs_path

    def test_vcs_url_unchanged(self, tmp_path):
        lang = self._lang()
        url = "git+https://github.com/org/repo.git"
        result = lang.prepare_sandbox_argv(["pip", "install", "-e", url], tmp_path)
        assert result[3] == url

    def test_long_form_editable_absolutised(self, tmp_path):
        lang = self._lang()
        result = lang.prepare_sandbox_argv(["pip", "install", "--editable=../other"], tmp_path)
        expected = f"--editable={(tmp_path / '../other').resolve()}"
        assert result[2] == expected


class TestPythonSandboxWritePaths:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def test_external_editable_returned(self, tmp_path):
        lang = self._lang()
        external = tmp_path / "other"
        external.mkdir()
        cwd = tmp_path / "project"
        cwd.mkdir()
        result = lang.sandbox_extra_write_paths(
            ["pip", "install", "-e", str(external)], cwd
        )
        assert external.resolve() in result

    def test_in_project_editable_excluded(self, tmp_path):
        lang = self._lang()
        cwd = tmp_path / "project"
        cwd.mkdir()
        # pip install -e . — inside cwd, should not be returned
        result = lang.sandbox_extra_write_paths(
            ["pip", "install", "-e", str(cwd)], cwd
        )
        assert not result

    def test_nonexistent_path_excluded(self, tmp_path):
        lang = self._lang()
        cwd = tmp_path / "project"
        cwd.mkdir()
        result = lang.sandbox_extra_write_paths(
            ["pip", "install", "-e", str(tmp_path / "nonexistent")], cwd
        )
        assert not result

    def test_vcs_url_excluded(self, tmp_path):
        lang = self._lang()
        result = lang.sandbox_extra_write_paths(
            ["pip", "install", "-e", "git+https://github.com/org/repo.git"], tmp_path
        )
        assert not result


# ---------------------------------------------------------------------------
# prod_only filtering
# ---------------------------------------------------------------------------

class TestProdOnly:
    """Tests for scan_project(prod_only=True) dev dep filtering."""

    def _setup_registry(self):
        from packagealert.languages import registry as reg
        reg.load()

    def test_prod_only_filters_dev_packages(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = tmp_path / "package-lock.json"
        lock.write_text(json.dumps({
            "lockfileVersion": 2,
            "packages": {
                "node_modules/express": {"version": "4.18.0"},
                "node_modules/jest": {"version": "29.0.0", "dev": True},
            },
        }))

        result = scan_project(tmp_path, prod_only=True)
        names = [p.name for p in result.pinned]
        assert "express" in names
        assert "jest" not in names

    def test_prod_only_false_includes_dev_packages(self, tmp_path):
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = tmp_path / "package-lock.json"
        lock.write_text(json.dumps({
            "lockfileVersion": 2,
            "packages": {
                "node_modules/express": {"version": "4.18.0"},
                "node_modules/jest": {"version": "29.0.0", "dev": True},
            },
        }))

        result = scan_project(tmp_path, prod_only=False)
        names = [p.name for p in result.pinned]
        assert "express" in names
        assert "jest" in names

    def test_prod_only_dev_undetectable_for_requirements_txt(self, tmp_path):
        """requirements.txt has no dev/prod concept — dev_undetectable should be populated."""
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        req = tmp_path / "requirements.txt"
        req.write_text("requests==2.31.0\n")

        result = scan_project(tmp_path, prod_only=True)
        assert result.dev_undetectable == ["requirements.txt"]

    def test_prod_only_empty_dev_undetectable_when_source_supports_it(self, tmp_path):
        """package-lock.json supports dev detection — dev_undetectable should be empty."""
        self._setup_registry()
        from packagealert.parsers.lockfiles import scan_project

        lock = tmp_path / "package-lock.json"
        lock.write_text(json.dumps({
            "lockfileVersion": 2,
            "packages": {
                "node_modules/express": {"version": "4.18.0"},
                "node_modules/jest": {"version": "29.0.0", "dev": True},
            },
        }))

        result = scan_project(tmp_path, prod_only=True)
        assert result.dev_undetectable == []

    def test_prod_only_all_dev_lockfile_does_not_fall_through_to_lower_priority_pattern(self, tmp_path):
        """When the highest-priority lockfile pattern for a language parses successfully
        but all packages are dev-only, scan_project must treat it as the winning match
        and not fall through to a lower-priority pattern for the same language."""
        self._setup_registry()
        from unittest.mock import patch

        # Patch node language to have two patterns: high-priority returns all dev,
        # low-priority returns a prod package. The low-priority must never be reached.
        from packagealert.languages.base import PackageSpec
        from packagealert.parsers.lockfiles import scan_project

        all_dev = [PackageSpec(name="jest", version="29.0.0", ecosystem="npm", is_dev=True)]
        prod_pkg = [PackageSpec(name="express", version="4.18.0", ecosystem="npm", is_dev=False)]

        from packagealert.languages import registry as reg
        reg.load()
        node_lang = next(ln for ln in reg.all_languages() if ln.name == "node")

        call_count = {"n": 0}

        def patched_patterns():
            return ["package-lock.json", "yarn.lock"]

        def patched_parse(path):
            call_count["n"] += 1
            if path.name == "package-lock.json":
                return all_dev
            return prod_pkg  # should never be reached

        # Create both lockfiles so both patterns would match
        (tmp_path / "package-lock.json").write_text("{}")
        (tmp_path / "yarn.lock").write_text("# yarn lockfile v1\n")

        with patch.object(node_lang, "lockfile_patterns", patched_patterns), \
             patch.object(node_lang, "parse_lockfile", patched_parse):
            result = scan_project(tmp_path, prod_only=True)

        # package-lock.json was the winning match — source recorded even with empty output
        assert any("package-lock.json" in s for s in result.sources)
        # yarn.lock must never have been parsed
        assert call_count["n"] == 1, "lower-priority pattern was reached when it should not have been"
        # express (from yarn.lock) must not appear
        assert not any(p.name == "express" for p in result.pinned)


class TestScanLockfilesAllDev:
    """scan_lockfiles() all-dev filtering must still record source and dev_undetectable."""

    def test_scan_lockfiles_all_dev_records_source(self, tmp_path):
        """When prod_only=True and all packages are dev-only, the source must still
        appear in ProjectScan.sources — consistent with scan_project behaviour."""
        from packagealert.parsers.lockfiles import scan_lockfiles

        lock = tmp_path / "package-lock.json"
        lock.write_text(json.dumps({
            "lockfileVersion": 2,
            "packages": {
                "node_modules/jest": {"version": "29.0.0", "dev": True},
            },
        }))

        from packagealert.languages import registry as reg
        reg.load()

        result = scan_lockfiles([lock], prod_only=True)
        assert any("package-lock.json" in s for s in result.sources)
        assert result.pinned == []

    def test_scan_lockfiles_dev_undetectable_only_for_present_sources(self, tmp_path):
        """dev_undetectable entries must correspond to sources that appear in
        ProjectScan.sources (no orphan warnings for all-dev-filtered files).
        Use yarn.lock without a package.json — all packages get is_dev=None."""
        from packagealert.parsers.lockfiles import scan_lockfiles

        lock = tmp_path / "yarn.lock"
        lock.write_text(
            "# yarn lockfile v1\n\n"
            "jest@^29.0.0:\n"
            "  version \"29.0.0\"\n"
        )
        # No package.json — yarn parser returns is_dev=None for all entries

        from packagealert.languages import registry as reg
        reg.load()

        result = scan_lockfiles([lock], prod_only=True)
        # dev_undetectable fires because jest has is_dev=None
        assert "yarn.lock" in result.dev_undetectable
        # source must also be present — no orphan warning
        assert any("yarn.lock" in s for s in result.sources)


# Value-taking flags added by the uv 0.12.19 flag audit. A value flag missing
# from its set makes the parser read the flag's VALUE as a package or source
# file — a spurious entry (e.g. a bogus OSV query for "foo=allow").
def test_uv_add_prerelease_package_value_is_not_a_package():
    result = parse_uv_args(["uv", "add", "--prerelease-package", "foo=allow", "requests"])
    assert result is not None
    assert result.packages == ["requests"]


def test_uv_tool_install_prerelease_package_value_is_not_a_package():
    result = parse_uv_args(
        ["uv", "tool", "install", "--prerelease-package", "foo=allow", "ruff"]
    )
    assert result is not None
    assert result.packages == ["ruff"]


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--exclude-newer-package", "foo=2026-01-01"),
        ("--config-settings-package", "foo:k=v"),
        ("--no-sources-package", "foo"),
        ("--no-binary", ":all:"),
        ("--only-binary", ":all:"),
        ("--reinstall-package", "foo"),
        ("--refresh-package", "foo"),
        ("--torch-backend", "cpu"),
        ("--output-format", "json"),
        ("--allow-insecure-host", "example.com"),
        ("--directory", "/tmp/elsewhere"),
        ("--project", "/tmp/elsewhere"),
        ("--config-file", "uv.toml"),
        ("--color", "never"),
    ],
)
def test_uv_pip_sync_flag_value_is_not_a_src_file(flag, value):
    result = parse_uv_args(["uv", "pip", "sync", flag, value, "requirements.txt"])
    assert result is not None
    assert result.req_files == ["requirements.txt"]


@pytest.mark.parametrize(
    "argv",
    [
        ["pipx", "install", "--backend", "uv", "ruff"],
        ["pipx", "install", "--fetch-python", "missing", "ruff"],
    ],
)
def test_pipx_value_flag_value_is_not_a_package(argv):
    """Value-taking flags added by the pipx 1.14.1 flag audit."""
    from packagealert.parsers.process_args import parse_pipx_args

    result = parse_pipx_args(argv)
    assert result is not None
    assert result.packages == ["ruff"]


def test_pipx_inject_backend_value_is_not_a_dependency():
    from packagealert.parsers.process_args import parse_pipx_args

    # Without --backend in the set, "pip" became the TARGET app and the real
    # target, black, was reported as an injected dependency.
    result = parse_pipx_args(["pipx", "inject", "--backend", "pip", "black", "rich"])
    assert result is not None
    assert result.packages == ["rich"]


@pytest.mark.parametrize(
    ("argv", "manager", "packages", "req_files", "working_dir", "project_dir"),
    [
        (["uv", "-q", "add", "requests"], "uv-project", ["requests"], [], None, None),
        (["uv", "-v", "-v", "--offline", "add", "requests"], "uv-project", ["requests"], [], None, None),
        (["uv", "--color", "never", "tool", "install", "ruff"], "uv", ["ruff"], [], None, None),
        (["uv", "--directory", "b", "sync"], "uv-project", [], [], "b", None),
        (["uv", "--directory=b", "--project=p", "sync"], "uv-project", [], [], "b", "p"),
        (["uv", "sync", "--project", "p"], "uv-project", [], [], None, "p"),
        # last occurrence wins, as in uv
        (["uv", "--directory", "a", "sync", "--directory", "b"], "uv-project", [], [], "b", None),
        # --project has no effect under `uv pip`
        (["uv", "--project", "p", "pip", "sync", "r.txt"], "uv", [], ["r.txt"], None, None),
        (["uv", "--directory", "d", "pip", "sync", "r.txt"], "uv", [], ["r.txt"], "d", None),
    ],
)
def test_uv_global_options(argv, manager, packages, req_files, working_dir, project_dir):
    result = parse_uv_args(argv)
    assert result is not None
    assert (result.manager, result.packages, result.req_files) == (manager, packages, req_files)
    assert (result.working_dir, result.project_dir) == (working_dir, project_dir)


@pytest.mark.parametrize("argv", [["uv", "-q"], ["uv", "--directory"], ["uv", "--color", "never"]])
def test_uv_global_options_without_a_subcommand(argv):
    assert parse_uv_args(argv) is None


def test_resolve_invocation_dirs():
    from pathlib import Path

    from packagealert.parsers.process_args import resolve_invocation_dirs

    cwd = Path("/w")
    assert resolve_invocation_dirs(cwd, None, None) == (cwd, cwd)
    assert resolve_invocation_dirs(cwd, "b", None) == (Path("/w/b"), Path("/w/b"))
    assert resolve_invocation_dirs(cwd, "b", "p") == (Path("/w/b"), Path("/w/b/p"))
    assert resolve_invocation_dirs(cwd, None, "/abs") == (cwd, Path("/abs"))
    assert resolve_invocation_dirs(cwd, "/x", "p") == (Path("/x"), Path("/x/p"))


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        # Unrecognised subcommands must stay unrecognised: neither a leading
        # option nor the unknown-value-option fallback may turn a script run
        # into an install.
        (["npm", "run", "install"], None),
        (["yarn", "myscript"], None),
        (["pnpm", "run", "install"], None),
        # yarn's optional-value `--prod` consumes a following non-option, as
        # the real CLI does, leaving a bare (lock-file) `yarn`.
        (["yarn", "--prod", "install"], ([], True)),
        (["yarn", "--silent"], ([], True)),
        # ...and inside `add` too: real yarn reads "lodash" as --prod's value
        # and then fails with no packages, so nothing is installed.
        (["yarn", "add", "--prod", "lodash"], ([], False)),
        # npm's value rules
        (["npm", "--color", "always", "i", "x"], (["x"], False)),
        (["npm", "--color", "i", "x"], (["x"], False)),
        (["npm", "install", "-w", "pkg", "lodash"], (["lodash"], False)),
        (["npm", "install", "--save-dev", "true", "lodash"], (["lodash"], False)),
        (["npm", "--prefix", "sub", "install"], ([], True)),
        # option values are not packages
        (["pnpm", "add", "--filter", "web", "x"], (["x"], False)),
        (["composer", "require", "--prefer-install", "dist", "vendor/x"], (["vendor/x"], False)),
        (["pipenv", "install", "--python", "3.12"], ([], True)),
        (["pipenv", "install", "-e", "./pkg"], (["./pkg"], False)),
    ],
)
def test_option_handling_across_managers(argv, expected):
    from packagealert.parsers.process_args import (
        parse_composer_args,
        parse_npm_args,
        parse_pipenv_args,
        parse_pnpm_args,
        parse_yarn_args,
    )

    parser = {
        "npm": parse_npm_args, "yarn": parse_yarn_args, "pnpm": parse_pnpm_args,
        "composer": parse_composer_args, "pipenv": parse_pipenv_args,
    }[argv[0]]
    result = parser(argv)
    if expected is None:
        assert result is None
    else:
        assert result is not None
        assert (result.packages, result.is_lockfile_install) == expected


@pytest.mark.parametrize(
    ("argv", "working_dir"),
    [
        (["npm", "--prefix", "a", "install", "--prefix", "b"], "b"),
        (["npm", "-C", "a", "ci"], "a"),
        (["yarn", "--cwd", "a"], "a"),
        (["pnpm", "--dir=a", "install"], "a"),
        (["composer", "-da", "install"], "a"),
        (["composer", "install", "--working-dir", "a"], "a"),
        (["npm", "install", "x"], None),
    ],
)
def test_directory_options_across_managers(argv, working_dir):
    from packagealert.parsers.process_args import (
        parse_composer_args,
        parse_npm_args,
        parse_pnpm_args,
        parse_yarn_args,
    )

    parser = {
        "npm": parse_npm_args, "yarn": parse_yarn_args,
        "pnpm": parse_pnpm_args, "composer": parse_composer_args,
    }[argv[0]]
    result = parser(argv)
    assert result is not None
    assert result.working_dir == working_dir


@pytest.mark.parametrize(
    ("argv", "packages", "is_lockfile_install", "working_dir"),
    [
        # unambiguous abbreviations resolve, as in npm
        (["npm", "install", "--prefi", "sub"], [], True, "sub"),
        (["npm", "--prefi=sub", "ci"], [], True, "sub"),
        (["npm", "install", "--loglev", "warn"], [], True, None),
        (["npm", "install", "--regis", "https://r.example", "lodash"], ["lodash"], False, None),
        # ambiguous ones do not: npm treats them as unknown Booleans, so
        # `npm install --pref sub` really does install a package named "sub"
        (["npm", "install", "--pref", "sub"], ["sub"], False, None),
        # nothing after `--` is an option
        (["npm", "install", "--", "--prefi"], ["--prefi"], False, None),
    ],
)
def test_npm_option_abbreviations(argv, packages, is_lockfile_install, working_dir):
    """npm expands an option prefix that matches exactly one config key."""
    from packagealert.parsers.process_args import parse_npm_args

    result = parse_npm_args(argv)
    assert result is not None
    assert result.packages == packages
    assert result.is_lockfile_install is is_lockfile_install
    assert result.working_dir == working_dir


def test_npm_option_parsing_follows_nopt():
    """Spot checks of the nopt port; the exhaustive check is the npm oracle in
    test_argv_oracles.py."""
    from packagealert.parsers.npm_argv import parse

    assert parse(["--save-d", "install", "x"]) == ({"save-dev": True}, ["install", "x"])
    assert parse(["--no-save-d", "install", "x"]) == ({"save-dev": False}, ["install", "x"])
    # --local is a SHORTHAND for --no-global, not an abbreviation of local-address
    assert parse(["--local", "install", "x"]) == ({"global": False}, ["install", "x"])
    # an ambiguous prefix is not a key: nopt treats it as an unknown Boolean
    assert parse(["--pref", "sub", "install"])[1] == ["sub", "install"]
    # runs of single-letter shorthands expand (--als = -a -l -s)
    assert parse(["--als", "install"])[0] == {"all": True, "long": True, "loglevel": "silent"}


@pytest.mark.parametrize(
    ("argv", "packages", "req_files", "working_dir"),
    [
        (["uv", "pip", "--color", "never", "sync", "r.txt"], [], ["r.txt"], None),
        (["uv", "pip", "-q", "install", "evilpkg"], ["evilpkg"], [], None),
        (["uv", "tool", "--color", "never", "install", "ruff"], ["ruff"], [], None),
        (["uv", "tool", "-q", "install", "evilpkg"], ["evilpkg"], [], None),
        (["uv", "-q", "pip", "-v", "install", "x"], ["x"], [], None),
        (["uv", "pip", "--directory", "d", "sync", "r.txt"], [], ["r.txt"], "d"),
    ],
)
def test_uv_global_options_between_command_levels(argv, packages, req_files, working_dir):
    """uv accepts its global options between `pip`/`tool` and the nested
    command; without skipping them `uv tool -q install x` parsed to None (and
    ran unsandboxed) and `uv pip -q install x` resolved to no packages."""
    result = parse_uv_args(argv)
    assert result is not None
    assert (result.packages, result.req_files, result.working_dir) == (
        packages, req_files, working_dir,
    )


@pytest.mark.parametrize(
    ("argv", "working_dir", "lockfile_dir"),
    [
        (["pnpm", "--lockfile-dir", "locks", "install"], None, "locks"),
        (["pnpm", "-C", "sub", "install", "--lockfile-dir=/abs/l"], "sub", "/abs/l"),
        (["pnpm", "install"], None, None),
    ],
)
def test_pnpm_lockfile_dir_is_recorded(argv, working_dir, lockfile_dir):
    from packagealert.parsers.process_args import parse_pnpm_args

    result = parse_pnpm_args(argv)
    assert result is not None
    assert (result.working_dir, result.lockfile_dir) == (working_dir, lockfile_dir)
    assert not result.ambiguous_dirs


def test_pnpm_lockfile_dir_under_dir_depends_on_the_version():
    # pnpm 8-11 resolve a relative --lockfile-dir against the cwd (measured against
    # pnpm 7); pnpm 12 against --dir (LockfileDirArg::apply_to: dir.join(lockfile_dir)).
    from packagealert.parsers.process_args import parse_pnpm_args

    result = parse_pnpm_args(["pnpm", "-C", "sub", "install", "--lockfile-dir", "locks"])
    assert result is not None and result.ambiguous_dirs
    # Only pnpm 12 accepts --auto-dedupe, so its reading alone decides: sub/locks.
    result = parse_pnpm_args(["pnpm", "-C", "sub", "install", "--auto-dedupe", "--lockfile-dir", "locks"])
    assert result is not None and not result.ambiguous_dirs
    assert (result.working_dir, result.lockfile_dir) == ("sub", "sub/locks")


@pytest.mark.parametrize(
    ("argv", "packages", "req_files"),
    [
        # uv's own and global value flags: their values are not packages
        (["uv", "pip", "install", "--directory", "d", "evilpkg"], ["evilpkg"], []),
        (["uv", "pip", "install", "--color", "never", "evilpkg"], ["evilpkg"], []),
        (["uv", "pip", "install", "--resolution", "lowest", "evilpkg"], ["evilpkg"], []),
        (["uv", "pip", "install", "--torch-backend", "cpu", "evilpkg"], ["evilpkg"], []),
        (["uv", "pip", "install", "-p", "3.12", "evilpkg"], ["evilpkg"], []),
        # uv spells it --requirements; pip's --requirement still works
        (["uv", "pip", "install", "--requirements", "reqs.txt"], [], ["reqs.txt"]),
        (["uv", "pip", "install", "--requirements=reqs.txt"], [], ["reqs.txt"]),
        (["uv", "pip", "install", "--requirement", "r.txt"], [], ["r.txt"]),
        (["uv", "pip", "install", "-r", "r.txt", "x"], ["x"], ["r.txt"]),
    ],
)
def test_uv_pip_install_value_flags(argv, packages, req_files):
    result = parse_uv_args(argv)
    assert result is not None
    assert (result.packages, result.req_files) == (packages, req_files)


@pytest.mark.parametrize(
    ("argv", "packages", "req_files"),
    [
        # hidden aliases / hidden options: absent from --help, accepted by uv
        (["uv", "pip", "install", "--constraint", "c.txt", "evilpkg"], ["evilpkg"], []),
        (["uv", "pip", "install", "--override", "o.txt", "evilpkg"], ["evilpkg"], []),
        (["uv", "pip", "install", "--requirement", "r.txt"], [], ["r.txt"]),
        (["uv", "pip", "sync", "--build-constraint", "b.txt", "r.txt"], [], ["r.txt"]),
        (["uv", "--python-preference", "only-system", "add", "evilpkg"], ["evilpkg"], []),
        (["uv", "add", "--trusted-host", "h", "evilpkg"], ["evilpkg"], []),
        (["uv", "tool", "install", "--constraint", "c.txt", "evilpkg"], ["evilpkg"], []),
    ],
)
def test_uv_hidden_value_options(argv, packages, req_files):
    """clap hides some aliases and options from --help, so a set built only
    from help output misses them and reads their value as a package."""
    result = parse_uv_args(argv)
    assert result is not None
    assert (result.packages, result.req_files) == (packages, req_files)


@pytest.mark.parametrize(
    "argv",
    [
        ["uv", "tool", "install", "ruff", "--from", "ruff==0.1.0"],
        ["uv", "tool", "install", "--from", "ruff==0.1.0", "ruff"],
    ],
)
def test_uv_tool_from_is_the_installed_requirement(argv):
    """uv's hidden `--from <REQ>` is what is actually installed."""
    result = parse_uv_args(argv)
    assert result is not None
    assert result.packages == ["ruff==0.1.0"]


@pytest.mark.parametrize(
    ("argv", "packages", "req_files", "is_lockfile_install"),
    [
        # uv add's hidden --requirement alias names a file to scan
        (["uv", "add", "--requirement", "deps.txt"], [], ["deps.txt"], False),
        (["uv", "add", "--requirement=deps.txt"], [], ["deps.txt"], False),
        # pip/pipenv/pipx expand unique long-option prefixes, as argparse and
        # optparse do (measured against the real tools)
        (["pip", "install", "--constr", "c.txt", "evilpkg"], ["evilpkg"], [], False),
        (["pip", "--cache-d", "/c", "install", "x"], ["x"], [], False),
        (["pipenv", "install", "--pyth", "3.12"], [], [], True),
        (["pipenv", "--pyth", "3.12", "install", "evilpkg"], ["evilpkg"], [], False),
        (["pipenv", "install", "--requirem", "deps.in"], [], ["deps.in"], False),
        (["pipx", "install", "--suff", "_x", "black"], ["black"], [], False),
        # pipx inject -r names packages to inject: scan the file
        (["pipx", "inject", "black", "-r", "reqs.txt", "rich"], ["rich"], ["reqs.txt"], False),
        (["pipx", "inject", "black", "--requirem", "reqs.txt"], [], ["reqs.txt"], False),
    ],
)
def test_requirement_aliases_and_long_option_abbreviations(argv, packages, req_files, is_lockfile_install):
    from packagealert.parsers.process_args import (
        parse_pip_args,
        parse_pipenv_args,
        parse_pipx_args,
    )

    parser = {"uv": parse_uv_args, "pip": parse_pip_args, "pipenv": parse_pipenv_args,
              "pipx": parse_pipx_args}[argv[0]]
    result = parser(argv)
    assert result is not None
    assert (result.packages, result.req_files, result.is_lockfile_install) == (
        packages, req_files, is_lockfile_install,
    )


def test_pip_long_option_prefix_expansion_across_versions():
    """Uniqueness depends on the pip version, which is not known at parse
    time; see _expand_long_prefix_across()."""
    from packagealert.parsers.process_args import _pip_expand_install

    # ambiguous in pip 26.1 (--requirements-from-script) but unique in 25.3:
    # every version that resolves it agrees, so it expands
    assert _pip_expand_install("--requirem") == "--requirement"
    assert _pip_expand_install("--constr=c") == "--constraint=c"
    # `--g` is --global-option in 24.0 and --group from 25: both just take a
    # value, so either parse is the same for gating
    assert _pip_expand_install("--g") in ("--global-option", "--group")


@pytest.mark.parametrize("argv", [["pnpm", "-g", "install"], ["pnpm", "--global", "add", "x"]])
def test_pnpm_leading_global_flag_is_not_a_project_lockfile_install(argv):
    from packagealert.parsers.process_args import parse_pnpm_args

    result = parse_pnpm_args(argv)
    assert result is not None
    assert result.global_install is True
    assert result.is_lockfile_install is False


@pytest.mark.parametrize(
    "argv",
    [["yarn", "--version"], ["yarn", "-v"], ["yarn", "--help"], ["yarn", "-h"],
     ["yarn", "--silent", "--version"]],
)
def test_yarn_help_and_version_are_not_installs(argv):
    """A bare `yarn` installs, but these only print."""
    from packagealert.parsers.process_args import parse_yarn_args

    assert parse_yarn_args(argv) is None


def test_yarn_help_consumed_as_a_value_does_not_ungate_the_install():
    """yarn reads `--cwd --help` as a directory named "--help" (measured), so
    the install that follows must still be gated."""
    from packagealert.parsers.process_args import parse_yarn_args

    result = parse_yarn_args(["yarn", "--cwd", "--help", "add", "evilpkg"])
    assert result is not None
    assert result.packages == ["evilpkg"]


def test_bare_yarn_is_still_a_lockfile_install():
    from packagealert.parsers.process_args import parse_yarn_args

    for argv in (["yarn"], ["yarn", "--silent"]):
        result = parse_yarn_args(argv)
        assert result is not None and result.is_lockfile_install


@pytest.mark.parametrize(
    ("argv", "is_global"),
    [
        # measured against npm 11.8.0 with `npm <opts> prefix`
        (["npm", "install", "--location=global", "x"], True),
        (["npm", "--location", "global", "install", "x"], True),
        (["npm", "install", "-L", "global", "x"], True),
        (["npm", "install", "--locatio=global", "x"], True),  # unique abbreviation
        (["npm", "install", "--location=global", "--no-global", "x"], True),
        (["npm", "install", "--location=user", "x"], False),
        (["npm", "install", "-g", "--location=project", "x"], True),
        # the LAST boolean spelling wins
        (["npm", "install", "x", "--global", "--local"], False),
        (["npm", "install", "x", "--local", "--global"], True),
        (["npm", "install", "x", "--global=false"], False),
    ],
)
def test_npm_global_mode_follows_npm(argv, is_global):
    """Wrongly global runs a LOCAL install unsandboxed; wrongly local
    sandboxes a global one against the wrong targets."""
    from packagealert.parsers.process_args import parse_npm_args

    result = parse_npm_args(argv)
    assert result is not None
    assert result.global_install is is_global


@pytest.mark.parametrize("argv", [["npm", "--local", "install", "evilpkg"], ["npm", "--silent", "install", "evilpkg"]])
def test_npm_word_shorthand_is_not_expanded_as_an_abbreviation(argv):
    """`--local` is npm's shorthand for --no-global. Expanded as an
    abbreviation it became the value-taking --local-address, which swallowed
    "install" and left the command unrecognised — i.e. ungated."""
    from packagealert.parsers.process_args import parse_npm_args

    result = parse_npm_args(argv)
    assert result is not None
    assert result.packages == ["evilpkg"]


def test_npm_ambiguous_prefix_before_the_command_matches_npm():
    """`--pref` is ambiguous, so npm reads it as an unknown Boolean and "sub"
    as the COMMAND — "Unknown command", nothing installed. Matching npm here
    is correct; it is not an install to gate."""
    from packagealert.parsers.process_args import parse_npm_args

    assert parse_npm_args(["npm", "--pref", "sub", "install", "evilpkg"]) is None


@pytest.mark.parametrize(
    ("argv", "packages", "lockfile"),
    [
        # verified against each tool's source at the audited version
        (["yarn", "upgrade", "evilpkg"], ["evilpkg"], False),
        (["yarn", "upgrade"], [], True),
        (["yarn", "upgrade-interactive"], [], True),
        (["yarn", "upgradeInteractive"], [], True),
        # `yarn workspace <name> <cmd>` re-runs yarn with <cmd> (PROXY_COMMANDS)
        (["yarn", "workspace", "web", "add", "evilpkg"], ["evilpkg"], False),
        # pnpm's own commandNames for update
        (["pnpm", "update", "evilpkg"], ["evilpkg"], False),
        (["pnpm", "up"], [], True),
        (["pnpm", "upgrade", "--latest", "evilpkg"], ["evilpkg"], False),
        # uv's hidden `tool update` alias of `tool upgrade`
        (["uv", "tool", "update", "evilpkg"], ["evilpkg"], False),
    ],
)
def test_install_commands_found_in_tool_sources(argv, packages, lockfile):
    """Each of these used to parse to None — run with no sandbox and no
    pre-flight — although the tool installs packages."""
    from packagealert.parsers.process_args import parse_pnpm_args, parse_yarn_args

    parser = {"yarn": parse_yarn_args, "pnpm": parse_pnpm_args, "uv": parse_uv_args}[argv[0]]
    result = parser(argv)
    assert result is not None
    assert (result.packages, result.is_lockfile_install) == (packages, lockfile)


def test_yarn_workspace_without_a_command_is_not_an_install():
    from packagealert.parsers.process_args import parse_yarn_args

    assert parse_yarn_args(["yarn", "workspace", "web"]) is None
    assert parse_yarn_args(["yarn", "workspace", "web", "run", "build"]) is None


def test_collected_requirements_behind_a_private_index_are_not_public(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("--extra-index-url https://corp.example/simple\nrequests==2.31.0\nloose\n")
    pinned, unpinned = collect_requirements_packages(req)
    assert [p.from_public_registry for p in pinned + unpinned] == [False, False]


def test_collected_requirements_on_pypi_are_public(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.31.0\n")
    pinned, _ = collect_requirements_packages(req)
    assert [p.from_public_registry for p in pinned] == [True]


def test_pylock_records_which_packages_come_from_the_public_registry(tmp_path):
    lock = tmp_path / "pylock.toml"
    lock.write_text(
        'lock-version = "1.0"\ncreated-by = "t"\n'
        '[[packages]]\nname = "requests"\nversion = "2.31.0"\nindex = "https://pypi.org/simple"\n'
        '[[packages]]\nname = "corp-utils"\nversion = "1.2.0"\nindex = "https://corp.example/simple"\n'
        '[[packages]]\nname = "noindex"\nversion = "1.0"\n'
        '[[packages]]\nname = "vcsdep"\nversion = "1.0"\nvcs = { type = "git", url = "https://e/g.git", commit-id = "abc" }\n'
        '[[packages]]\nname = "dirdep"\nversion = "1.0"\ndirectory = { path = "./d" }\n'
        '[[packages]]\nname = "archdep"\nversion = "1.0"\narchive = { url = "https://e/a.tar.gz" }\n'
    )
    pinned, _ = collect_requirements_packages(lock)
    assert {p.name: p.from_public_registry for p in pinned} == {
        "requests": True, "corp-utils": False, "noindex": True, "vcsdep": False, "dirdep": False, "archdep": False}


@pytest.mark.parametrize(("argv", "registries"), [
    (["npm", "install", "x", "--registry", "https://npm.corp.example/"], {"registry": "https://npm.corp.example/"}),
    (["npm", "install", "@corp/x", "--@corp:registry=https://npm.corp.example/"],
     {"@corp:registry": "https://npm.corp.example/"}),
    (["npm", "install", "x"], {}),
])
def test_npm_registry_options_are_recorded(argv, registries):
    from packagealert.parsers.process_args import parse_npm_args

    parsed = parse_npm_args(argv)
    assert parsed is not None and parsed.registries == registries


class TestPnpmAudit:
    """pnpm 8-12 (#87): options, commands and executable names, from pnpm's own parsers."""

    @pytest.mark.parametrize("opt", ["--color", "--link-workspace-packages", "--repo", "--save-dev", "-r", "-g"])
    def test_boolean_option_does_not_swallow_the_next_argument(self, opt):
        result = parse_pnpm_args(["pnpm", "add", opt, "lodash"])
        assert result is not None and result.packages == ["lodash"]

    def test_update_value_option_keeps_the_lockfile_scan(self):
        result = parse_pnpm_args(["pnpm", "update", "--loglevel", "warn"])
        assert result is not None and result.packages == [] and result.is_lockfile_install

    @pytest.mark.parametrize("argv", [
        ["pnpm", "ci"], ["pnpm", "clean-install"], ["pnpm", "ic"], ["pnpm", "install-clean"],
        ["pnpm", "install-test"], ["pnpm", "it"],
        ["pnpm", "deploy", "out"], ["pnpm", "pipeline", "build"],
        ["pnpm", "unlink"], ["pnpm", "dislink"],
        ["pnpm", "recursive", "install"], ["pnpm", "m", "install"], ["pnpm", "multi", "--filter", "web", "install"],
        ["pnpm", "with", "current", "install"], ["pnpm", "with", "10", "install"],
    ])
    def test_lockfile_install_commands_are_gated(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.should_gate and result.is_lockfile_install and result.packages == []

    @pytest.mark.parametrize("argv", [
        ["pnpm", "recursive", "add", "lodash"], ["pnpm", "m", "add", "lodash"],
        ["pnpm", "with", "10", "add", "lodash"], ["pnpm", "with", "current", "--filter", "web", "add", "lodash"],
        ["pn", "add", "lodash"], ["/opt/pnpm/pn", "add", "lodash"],
        ["node", "/p/node_modules/.bin/pnpm", "add", "lodash"],
        ["node", "/p/node_modules/.bin/pn", "add", "lodash"],
        ["node", "/usr/lib/node_modules/pnpm/bin/pnpm.cjs", "add", "lodash"],
        ["node", "/usr/lib/node_modules/pnpm/bin/pnpm.mjs", "add", "lodash"],
    ])
    def test_proxies_and_executable_names_reach_the_inner_install(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.manager == "pnpm" and result.packages == ["lodash"]

    def test_uni_is_a_removal(self):
        result = parse_pnpm_args(["pnpm", "uni", "lodash"])
        assert result is not None and result.packages == [] and not result.is_lockfile_install

    @pytest.mark.parametrize(("argv", "packages"), [
        (["pnpm", "self-update"], ["pnpm"]), (["pnpm", "self-update", "10"], ["pnpm@10"]),
    ])
    def test_self_update_is_a_global_install_of_pnpm(self, argv, packages):
        result = parse_pnpm_args(argv)
        assert result is not None and result.global_install and result.packages == packages

    def test_a_node_led_pnpm_is_not_read_as_npm(self):
        from packagealert.parsers.process_args import parse_npm_args

        for script in ("/p/node_modules/.bin/pnpm", "/usr/lib/node_modules/pnpm/bin/pnpm.cjs", "/p/node_modules/.bin/pnpx"):
            assert parse_npm_args(["node", script, "install"]) is None
        assert parse_npm_args(["node", "/usr/lib/node_modules/npm/bin/npm-cli.js", "install"]) is not None

    def test_node_plugin_monitors_and_shims_pn(self):
        from packagealert.languages.node import NodeLanguage

        assert "pn" in NodeLanguage.process_names
        assert "pn" in NodeLanguage().package_manager_names()
        parsed = NodeLanguage().parse_process_install(["node", "/p/node_modules/.bin/pnpm", "install"])
        assert parsed is not None and parsed.manager == "pnpm" and parsed.lockfile_hint == "pnpm-lock.yaml"

    @pytest.mark.parametrize("argv", [
        ["pnpm", "install", "lodash"], ["pnpm", "i", "lodash"],
        ["node", "/p/node_modules/.bin/pnpm", "install", "lodash"], ["pn", "i", "lodash"],
    ])
    def test_install_with_packages_installs_those_packages(self, argv):
        # pnpm parses `install <pkg>` as `add <pkg>`, so the named package is what to check.
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == ["lodash"] and not result.is_lockfile_install

    @pytest.mark.parametrize(("argv", "packages", "lockfile"), [
        (["pnpm", "pm", "add", "lodash"], ["lodash"], False),
        (["pnpm", "pm", "install"], [], True),
        (["pnpm", "--filter", "web", "pm", "add", "lodash"], ["lodash"], False),
    ])
    def test_a_leading_pm_is_the_built_in_command(self, argv, packages, lockfile):
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == packages and result.is_lockfile_install == lockfile

    def test_versioned_with_runs_only_its_own_arguments(self):
        # The spawned pnpm gets only the arguments after the version and the original cwd.
        outer = parse_pnpm_args(["pnpm", "-C", "other", "with", "10", "install"])
        assert outer is not None and outer.working_dir is None and outer.is_lockfile_install
        inner = parse_pnpm_args(["pnpm", "with", "10", "-C", "x", "install"])
        assert inner is not None and inner.working_dir == "x"

    @pytest.mark.parametrize(("argv", "packages", "working_dir"), [
        (["pnpm", "pm", "with", "current", "add", "lodash"], ["lodash"], None),
        (["pnpm", "-C", "other", "pm", "with", "current", "add", "lodash"], ["lodash"], "other"),
        (["pnpm", "pm", "with", "10", "add", "lodash"], ["lodash"], None),
        (["pnpm", "-C", "other", "pm", "with", "10", "install"], [], None),
    ])
    def test_pm_before_with(self, argv, packages, working_dir):
        # pnpm strips the leading pm, then handles `with` as usual.
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == packages and result.working_dir == working_dir

    @pytest.mark.parametrize(("argv", "packages", "lockfile"), [
        (["pnpm", "recursive", "with", "current", "add", "lodash"], ["lodash"], False),
        (["pnpm", "m", "with", "10", "install"], [], True),
        (["pnpm", "multi", "pm", "add", "lodash"], ["lodash"], False),
        (["pnpm", "with", "current", "recursive", "add", "lodash"], ["lodash"], False),
        (["pnpm", "pm", "recursive", "with", "10", "add", "lodash"], ["lodash"], False),
    ])
    def test_combined_proxies(self, argv, packages, lockfile):
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == packages and result.is_lockfile_install == lockfile

    @pytest.mark.parametrize(("argv", "packages", "lockfile"), [
        # pnpm 8-11 read `false` as --prod's value; pnpm 12 installs a package named false.
        (["pnpm", "install", "--prod", "false"], ["false"], True),
        (["pnpm", "update", "--latest", "true"], ["true"], True),
        (["pnpm", "add", "--save-dev", "false", "lodash"], ["false", "lodash"], False),
        (["pnpm", "install", "true"], ["true"], False),
        (["pnpm", "install", "--prod=false", "lodash"], ["lodash"], False),
    ])
    def test_explicit_boolean_values(self, argv, packages, lockfile):
        result = parse_pnpm_args(argv)
        assert result is not None and sorted(result.packages) == sorted(packages)
        assert result.is_lockfile_install == lockfile

    @pytest.mark.parametrize(("argv", "registries"), [
        (["pnpm", "add", "@corp/pkg", "--registry", "https://npm.corp.example/"],
         {"registry": "https://npm.corp.example/"}),
        (["node", "/p/pnpm.cjs", "add", "@corp/pkg", "--@corp:registry=https://npm.corp.example/"],
         {"@corp:registry": "https://npm.corp.example/"}),
        (["pnpm", "--@corp:registry=https://npm.corp.example/", "add", "@corp/pkg"],
         {"@corp:registry": "https://npm.corp.example/"}),
        (["pnpm", "with", "10", "add", "x", "--registry=https://r.example/"], {"registry": "https://r.example/"}),
    ])
    def test_registry_options_are_recorded(self, argv, registries):
        result = parse_pnpm_args(argv)
        assert result is not None and result.registries == registries
        assert "https://npm.corp.example/" not in result.packages and "https://r.example/" not in result.packages

    @pytest.mark.parametrize(("argv", "working_dir"), [
        (["pnpm", "install", "--prefix", "sub"], "sub"),
        (["pnpm", "--prefix=sub", "install"], "sub"),
        (["pnpm", "-C", "a", "--prefix", "b", "install"], "a"),  # pnpm 11/12: the canonical spelling wins
        (["pnpm", "--prefix", "b", "--dir=a", "install"], "a"),
    ])
    def test_prefix_is_an_alias_of_dir(self, argv, working_dir):
        result = parse_pnpm_args(argv)
        assert result is not None and result.working_dir == working_dir and result.is_lockfile_install

    @pytest.mark.parametrize("argv", [
        ["pnpm", "--prod", "false", "with", "current", "install"],
        ["pnpm", "--frozen-lockfile", "true", "recursive", "install"],
    ])
    def test_boolean_value_before_a_proxy(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.is_lockfile_install

    @pytest.mark.parametrize(("argv", "dirs"), [
        (["pnpm", "deploy", "--prod", "false", "out"], ["false", "out"]),  # pnpm 8-11 deploy to out
        (["pnpm", "deploy", "out", "--prod", "false"], ["out"]),
    ])
    def test_deploy_destination_after_a_boolean_value(self, argv, dirs):
        result = parse_pnpm_args(argv)
        assert result is not None and sorted(result.install_dirs) == sorted(dirs)

    @pytest.mark.parametrize(("argv", "registry"), [
        (["pnpm", "add", "@corp/pkg", "--registry=https://private.example/", "--hoist-pattern",
          "--registry=https://registry.npmjs.org/"], "https://private.example/"),
        (["pnpm", "add", "@corp/pkg", "--registry=https://registry.npmjs.org/", "--hoist-pattern",
          "--registry=https://private.example/"], "https://registry.npmjs.org/"),
    ])
    def test_an_option_value_is_not_read_as_a_registry(self, argv, registry):
        # pnpm reads the last token as --hoist-pattern's value, not as a registry.
        result = parse_pnpm_args(argv)
        assert result is not None and result.registries == {"registry": registry}

    def test_equals_form_scoped_registry_does_not_consume_the_next_package(self):
        result = parse_pnpm_args(["pnpm", "add", "--@corp:registry=https://npm.corp.example/:registry", "lodash"])
        assert result is not None and result.packages == ["lodash"]

    @pytest.mark.parametrize("argv", [
        ["pnpm", "install", "--proxy", "http://proxy.example:8080"],
        ["pnpm", "--store", "s", "install"],
        ["pnpm", "install", "--lockfile-directory", "l"],
    ])
    def test_renamed_and_url_options_keep_the_lockfile_scan(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == [] and result.is_lockfile_install

    def test_lockfile_directory_is_the_alias_of_lockfile_dir(self):
        assert parse_pnpm_args(["pnpm", "install", "--lockfile-directory", "l"]).lockfile_dir == "l"  # type: ignore[union-attr]
        both = parse_pnpm_args(["pnpm", "install", "--lockfile-dir", "a", "--lockfile-directory", "b"])
        assert both is not None and both.lockfile_dir == "a"

    @pytest.mark.parametrize(("argv", "is_global"), [
        (["pnpm", "add", "--global", "--no-global", "lodash"], False),
        (["node", "/p/pnpm.cjs", "install", "--global", "--no-global", "lodash"], False),
        (["node", "/p/pnpm.cjs", "install", "--global", "false", "lodash"], False),
        (["pnpm", "add", "-g", "false", "lodash"], False),
        (["pnpm", "add", "--global=false", "lodash"], False),
        (["pnpm", "add", "--no-global", "-g", "lodash"], True),
        (["pnpm", "add", "--global", "true", "lodash"], True),
        (["pnpm", "add", "--global=true", "lodash"], True),
        (["pnpm", "update", "-g", "--no-global"], False),
    ])
    def test_global_mode_follows_its_overrides(self, argv, is_global):
        # The last of -g/--global and --no-global/--global=false wins (nopt). For `--global
        # false`, pnpm 8-11 install locally and pnpm 12 globally, so it stays local: sandboxed.
        result = parse_pnpm_args(argv)
        assert result is not None and result.global_install is is_global
        if not is_global and argv[-1] == "lodash":
            assert "lodash" in result.packages

    @pytest.mark.parametrize(("argv", "is_global"), [
        (["pnpm", "install", "--global", "--no-global=true", "lodash"], False),
        (["node", "/p/pnpm.cjs", "install", "--global", "--no-global=true", "lodash"], False),
        (["pnpm", "add", "-g=false", "lodash"], False),
        (["pnpm", "add", "--no-global=false", "lodash"], True),
        (["pnpm", "add", "-g=true", "lodash"], True),
    ])
    def test_equals_form_global_overrides(self, argv, is_global):
        result = parse_pnpm_args(argv)
        assert result is not None and result.global_install is is_global

    @pytest.mark.parametrize(("argv", "working_dir", "lockfile_dir"), [
        # pnpm 8-11 read the second token as --hoist-pattern's value.
        (["pnpm", "install", "--hoist-pattern", "--prefix=sub"], None, None),
        (["pnpm", "install", "--hoist-pattern", "--lockfile-directory=l"], None, None),
        (["pnpm", "install", "--hoist-pattern", "-C", "x"], None, None),
        (["pnpm", "install", "--prefix=sub", "--hoist-pattern", "p"], "sub", None),
    ])
    def test_directory_options_skip_other_options_values(self, argv, working_dir, lockfile_dir):
        result = parse_pnpm_args(argv)
        assert result is not None and result.working_dir == working_dir and result.lockfile_dir == lockfile_dir

    @pytest.mark.parametrize(("argv", "is_global", "packages"), [
        # nopt leaves an option-like token for a plain String option (--save-prefix gets "").
        (["node", "/p/pnpm.cjs", "add", "--global", "--save-prefix", "--no-global", "lodash"], False, ["lodash"]),
        (["pnpm", "add", "-C", "--no-global", "lodash"], False, ["lodash"]),
        # An array option takes it: --hoist-pattern's value here is "--global".
        (["pnpm", "add", "--hoist-pattern", "--global", "lodash"], False, ["lodash"]),
    ])
    def test_string_option_leaves_an_option_like_token(self, argv, is_global, packages):
        result = parse_pnpm_args(argv)
        assert result is not None and result.global_install is is_global and result.packages == packages

    @pytest.mark.parametrize("argv", [
        ["pnpm", "install", "--global=evilpkg"], ["node", "/p/pnpm.cjs", "install", "--global=evilpkg"],
        ["pnpm", "add", "-g=evilpkg"],
    ])
    def test_global_equals_a_package_installs_it_globally(self, argv):
        # nopt splits the non-Boolean value off as a positional.
        result = parse_pnpm_args(argv)
        assert result is not None and result.global_install and result.packages == ["evilpkg"]

    @pytest.mark.parametrize("argv", [
        ["pnpm", "install", "--hoist-pattern", "--global=evilpkg"],
        ["node", "/p/pnpm.cjs", "install", "--hoist-pattern", "--global=evilpkg"],
    ])
    def test_a_consumed_global_equals_is_not_a_package(self, argv):
        # pnpm 8-11 take `--global=evilpkg` as --hoist-pattern's value and install the lock file.
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == [] and result.is_lockfile_install

    @pytest.mark.parametrize("argv", [
        ["node", "/p/pnpm.cjs", "--", "install", "lodash"], ["pnpm", "--", "add", "lodash"],
        ["pnpm", "--filter", "web", "--", "add", "lodash"],
    ])
    def test_end_of_options_before_the_command(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == ["lodash"]

    @pytest.mark.parametrize("argv", [
        # A value option given an option-like value: refused by every version, even read leniently.
        ["pnpm", "update", "--hoist-pattern", "--global=evilpkg"],
    ])
    def test_commands_pnpm_refuses_are_not_installs(self, argv):
        assert parse_pnpm_args(argv) is None

    @pytest.mark.parametrize(("argv", "packages"), [
        # Every version refuses these (an option the command does not declare; a
        # scoped-registry value read as the command by 8-11 and refused by 12), but
        # the lenient pnpm 12 reading still gates them: over-gating is the safe side
        # of a rewrite the tables might miss.
        (["pnpm", "add", "--depth", "VAL", "lodash"], ["VAL", "lodash"]),
        (["pnpm", "--@corp:registry", "https://npm.corp.example/", "add", "@corp/pkg"], ["@corp/pkg"]),
        # pnpm 11 rejects --production for `with` and 8-10 run a script named with;
        # the lenient reading's `with` child is still checked.
        (["pnpm", "--prod", "false", "with", "10", "add", "evilpkg"], ["evilpkg"]),
    ])
    def test_commands_no_version_accepts_are_still_gated(self, argv, packages):
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == packages

    def test_with_current_keeps_the_outer_options(self):
        # `with current` is reparsed in the same process, so outer options still apply.
        result = parse_pnpm_args(["pnpm", "-C", "other", "with", "current", "install"])
        assert result is not None and result.working_dir == "other" and result.is_lockfile_install

    @pytest.mark.parametrize(("argv", "dirs"), [
        (["pnpm", "--filter", "web", "deploy", "out"], ["out"]),
        (["pnpm", "deploy", "--prod", "/abs/out"], ["/abs/out"]),
        (["pnpm", "deploy"], []),
    ])
    def test_deploy_records_its_destination(self, argv, dirs):
        result = parse_pnpm_args(argv)
        assert result is not None and result.install_dirs == dirs and result.is_lockfile_install

    def test_unrecognised_commands_stay_unrecognised(self):
        for argv in (["pnpm", "run", "build"], ["pnpm", "dlx", "cowsay"], ["pnpm", "with", "10"], ["pn", "audit"]):
            assert parse_pnpm_args(argv) is None

    @pytest.mark.parametrize(("argv", "options"), [
        # Measured against pnpm 12.14.0: clap expands a cluster of shorts, and the
        # first value-taking one takes the rest of the cluster or the next argument.
        (["install", "-rC", "sub"], {"recursive": True, "dir": "sub"}),
        (["install", "-rCsub"], {"recursive": True, "dir": "sub"}),
        (["install", "-C=sub"], {"dir": "sub"}),
        (["-rF", "web", "install", "--auto-dedupe"], {"recursive": True, "filter": "web", "auto-dedupe": True}),
    ])
    def test_native_expands_short_option_clusters(self, argv, options):
        from packagealert.parsers.pnpm_argv import parse_native

        result = parse_native(argv)
        assert result is not None and result.cmd == "install" and result.options == options

    @pytest.mark.parametrize("argv", [
        ["install", "-rC="], ["install", "--auto-dedupe=maybe"], ["bogus"], ["install", "-rq"],
        ["--lockfile-directory", "l", "install"], ["add", "--depth", "VAL", "lodash"],
        ["--package-import-method", "zz", "install"], ["--hoist=maybe", "install"],
    ])
    def test_native_rejects_what_clap_rejects(self, argv):
        # Each measured against pnpm 12.14.0: a value required or refused, an
        # unrecognised subcommand or option, a setting value it does not take.
        from packagealert.parsers.pnpm_argv import parse_native

        assert parse_native(argv) is None

    @pytest.mark.parametrize(("argv", "options"), [
        # Measured against pnpm 12.14.0, each valid: pnpm takes these out or rewrites
        # them before clap (pnpm/crates/cli/src/lib.rs).
        (["install", "--auto-dedupe", "--config.ignore-scripts=true"], {"auto-dedupe": True}),
        (["--config.registry=https://private.example/", "install"], {"registry": "https://private.example/"}),
        (["install", "--frozen-lockfile=false"], {"frozen-lockfile": False}),
        # Settings install does not declare, taken out with the value each claims.
        (["--no-hoist", "install"], {}),
        (["--hoist", "false", "install"], {}),
        (["--global-dir", "/x", "install"], {}),
        (["--child-concurrency", "-1", "install"], {}),
        (["--package-import-method", "copy", "install"], {}),
        # A hidden alias, and a renamed option dropped beside its canonical one.
        (["--prefix", "sub", "install"], {"dir": "sub"}),
        (["--prefix", "sub", "-C", "other", "install"], {"dir": "other"}),
        (["--dir", "other", "--prefix", "sub", "install"], {"dir": "other"}),
        # An option before the command, moved after it.
        (["-r", "--frozen-lockfile", "install"], {"recursive": True, "frozen-lockfile": True}),
    ])
    def test_native_follows_pnpm_rewrites_before_clap(self, argv, options):
        from packagealert.parsers.pnpm_argv import parse_native

        result = parse_native(argv)
        assert result is not None and result.cmd == "install" and result.params == [] and result.options == options

    @pytest.mark.parametrize(("argv", "expected"), [
        # Each accepted by pnpm 12.14.0 (and --auto-dedupe/--save-types by no older
        # version, so pnpm 12's reading alone decides whether these are gated).
        (["-rF", "web", "--auto-dedupe", "install"],
         ("install", [], {"recursive": True, "filter": "web", "auto-dedupe": True})),
        # The C is part of the filter, so --prefix is not shadowed.
        (["-FwebC", "--prefix", "sub", "install", "--auto-dedupe"],
         ("install", [], {"filter": "webC", "dir": "sub", "auto-dedupe": True})),
        (["install", "lodash", "--save-types"], ("add", ["lodash"], {"save-types": True})),
        (["i", "lodash", "--save-types"], ("add", ["lodash"], {"save-types": True})),
        (["--dir", "--config.ignore-scripts=true", "sub", "install", "--auto-dedupe"],
         ("install", [], {"dir": "sub", "auto-dedupe": True})),
        (["install", "--auto-dedupe", "--silent"], ("install", [], {"auto-dedupe": True, "reporter": "silent"})),
        (["install", "--auto-dedupe", "-s"], ("install", [], {"auto-dedupe": True, "reporter": "silent"})),
        (["add", "--auto-dedupe", "--no-lockfile-only", "lodash"],
         ("add", ["lodash"], {"auto-dedupe": True, "lockfile-only": False})),
        (["add", "--no-global", "lodash"], ("add", ["lodash"], {"global": False})),
        (["install", "--auto-dedupe", "--store", "cache"], ("install", [], {"auto-dedupe": True, "store-dir": "cache"})),
        # --cpu is moved after install before it takes its values.
        (["--cpu", "x64", "install", "--auto-dedupe"], ("install", [], {"cpu": ["x64"], "auto-dedupe": True})),
        # An optional value is taken only when attached.
        (["install", "--auto-dedupe", "--color=auto"], ("install", [], {"auto-dedupe": True, "color": "auto"})),
        (["install", "--auto-dedupe", "--color", "auto"], ("add", ["auto"], {"auto-dedupe": True, "color": True})),
        # clap's error lists auto/always/never, but pnpm 12 also takes true/false.
        (["install", "--auto-dedupe", "--color=true"], ("install", [], {"auto-dedupe": True, "color": "true"})),
        (["install", "--auto-dedupe", "--color=false"], ("install", [], {"auto-dedupe": True, "color": "false"})),
        # `with current`'s settings are taken out before the wrapper is removed, checked
        # against `with`'s options, so pnpm 12.15's --auto-dedupe setting goes too.
        (["with", "current", "install", "--auto-dedupe", "--ignore-scripts", "false"],
         ("install", [], {})),
        (["add", "--auto-dedupe", "--no-global=false", "lodash"],
         ("add", ["lodash"], {"auto-dedupe": True, "global": True})),
    ])
    def test_native_follows_pnpm_12_argv_passes(self, argv, expected):
        from packagealert.parsers.pnpm_argv import parse_native

        result = parse_native(argv)
        assert result is not None and (result.cmd, result.params, result.options) == expected
        merged = parse_pnpm_args(["pnpm", *argv])
        assert merged is not None and merged.packages == [p for p in expected[1]]

    @pytest.mark.parametrize("argv", [
        ["install", "--save-types"], ["--no-help", "install"],
        ["install", "--color=bogus"], ["add", "--no-global=maybe", "x"],
    ])
    def test_native_refuses_what_pnpm_12_refuses_after_its_passes(self, argv):
        # add's options apply only when install names a package; help has no negation.
        from packagealert.parsers.pnpm_argv import parse_native

        assert parse_native(argv) is None

    def test_pnpm_12_only_readings_keep_registry_provenance(self, tmp_path, monkeypatch):
        # Only pnpm 12 accepts these (--auto-dedupe, --save-types), so its reading alone
        # decides whether the package is looked up.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig", "npm_config_@corp:registry"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("registry=https://private.example/\n@corp:registry=https://private.example/\n")
        lang = NodeLanguage()
        # A registry override taken out before `with current` is removed still applies.
        public = parse_pnpm_args(["pnpm", "--config.registry=https://registry.npmjs.org/",
                                  "with", "current", "add", "lodash", "--save-types"])
        assert public is not None and lang.explicit_package_public("lodash", public, tmp_path)
        # `--no-global=false` is a global install, which ignores the project's .npmrc.
        glob = parse_pnpm_args(["pnpm", "add", "--auto-dedupe", "--no-global=false", "@corp/pkg"])
        assert glob is not None and glob.global_install
        assert lang.explicit_package_public("@corp/pkg", glob, tmp_path)
        # A nested versioned child keeps its own override, and it is that child's command.
        nested = parse_pnpm_args(["pnpm", "--no-progress", "with", "current", "with", "12.14.0", "add", "lodash",
                                  "--save-types", "--config.registry=https://registry.npmjs.org/"])
        assert nested is not None and lang.explicit_package_public("lodash", nested, tmp_path)
        # A Boolean setting before `with <version>` takes its true/false, so the
        # command found is `with` and the child's override stays with the child.
        # Before extraction, --dir takes the --config token as its value, so `sub` is a
        # script name and everything after it is forwarded untouched (parse_boundary.rs).
        # The same for run/exec/dlx (after their next positional) and the test/start/stop shortcuts.
        for wrapper in ([], ["with", "current"]):
            for forwarder in ("sub", "exec", "test"):
                forwarded = parse_pnpm_args(["pnpm", *wrapper, "--dir", "--config.ignore-scripts=true", forwarder,
                                             "with", "12.14.0", "add", "lodash", "--save-types",
                                             "--config.registry=https://registry.npmjs.org/"])
                assert forwarded is not None, (wrapper, forwarder)
                assert forwarded.registries == {"registry": "https://registry.npmjs.org/"}, (wrapper, forwarder)
        for wrapper in ([], ["with", "current"]):
            forwarded = parse_pnpm_args(["pnpm", *wrapper, "--dir", "--config.ignore-scripts=true", "sub",
                                         "with", "12.14.0", "add", "lodash", "--save-types",
                                         "--config.registry=https://registry.npmjs.org/"])
            assert forwarded is not None and forwarded.registries == {"registry": "https://registry.npmjs.org/"}
            assert lang.explicit_package_public("lodash", forwarded, tmp_path)
        for prefix in (["--ignore-scripts", "false"], ["--lockfile", "true"]):
            child = parse_pnpm_args(["pnpm", *prefix, "with", "12.14.0", "add", "lodash", "--save-types",
                                     "--config.registry=https://registry.npmjs.org/"])
            assert child is not None and child.registries == {"registry": "https://registry.npmjs.org/"}
            assert lang.explicit_package_public("lodash", child, tmp_path)

    def test_dotted_global_override_is_global(self, tmp_path, monkeypatch):
        # A dotted override reaches `global` (nopt's clean() makes "true" a Boolean, and
        # pnpm's config reader tests truthiness); pnpm 12 refuses --stor, so 8-11 decide.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig", "npm_config_@corp:registry"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("@corp:registry=https://private.example/\n")
        result = parse_pnpm_args(["pnpm", "add", "-g", "@corp/pkg", "--stor", "cache", "--config.global=true"])
        assert result is not None and result.global_install
        assert NodeLanguage().explicit_package_public("@corp/pkg", result, tmp_path)

    @pytest.mark.parametrize("argv", [
        # nopt's clean() trims the value.
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry= https://registry.npmjs.org/ "],
        # pnpm's config reader camel-cases `Registry`; the later entry wins (pnpm 11
        # merges dotted args after its parse, so there the dotted one is later).
        ["pnpm", "add", "lodash", "--stor", "cache", "--config.Registry=https://registry.npmjs.org/"],
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry=https://private.example/",
         "--config.Registry=https://registry.npmjs.org/"],
        ["pnpm", "add", "lodash", "--stor", "cache", "--config.Registry=https://registry.npmjs.org/",
         "--registry=https://private.example/"],
        # A URL nopt's validator drops here but pnpm's URL parser may canonicalise
        # (pnpm 11: https://registry.npmjs.org/), so it counts as public.
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry=https:registry.npmjs.org"],
        # camelcase() keeps the `!`, so this is not pnpm's registry; another spelling
        # of the name never counts as private.
        ["pnpm", "add", "lodash", "--stor", "cache", "--config.registry!=https://private.example/"],
        # A host pnpm's URL parser canonicalises is not taken as written.
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry=https://%72egistry.npmjs.org/"],
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry=https:\\\\registry.npmjs.org\\"],
        # nopt's clean() makes a nullable key null for `false`, `null` and --no-<key>;
        # which registry pnpm then uses is not certain, so it counts as public.
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry", "false"],
        ["pnpm", "add", "lodash", "--stor", "cache", "--registry=null"],
        ["pnpm", "add", "lodash", "--stor", "cache", "--no-registry"],
    ])
    def test_pnpm_8_to_11_registry_spellings_count(self, argv, tmp_path, monkeypatch):
        # pnpm 12 refuses --stor, so only pnpm 8-11 read these.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("registry=https://private.example/\n")
        result = parse_pnpm_args(argv)
        assert result is not None and result.registries == {"registry": "https://registry.npmjs.org/"}
        assert NodeLanguage().explicit_package_public("lodash", result, tmp_path)

    @pytest.mark.parametrize(("argv", "expected"), [
        # drop_shadowed_aliases() removes a trailing --prefix beside -C before clap
        # validates it, so its missing value is no error (measured: pnpm 12 installs in sub).
        (["install", "--auto-dedupe", "-C", "sub", "--prefix"], ("install", [], {"auto-dedupe": True, "dir": "sub"})),
        # A cluster moves after the command as a whole, so -g follows --no-global.
        (["--no-global", "-yg", "add", "@corp/pkg", "--save-types"],
         ("add", ["@corp/pkg"], {"global": True, "yes": True, "save-types": True})),
    ])
    def test_native_drops_shadowed_aliases_and_moves_whole_clusters(self, argv, expected):
        from packagealert.parsers.pnpm_argv import parse_native

        result = parse_native(argv)
        assert result is not None and (result.cmd, result.params, result.options) == expected

    def test_uncertain_global_or_check_spelling_grants_no_exemption(self, tmp_path, monkeypatch):
        # pnpm's config reader camel-cases `Global`/`Check`, the later entry winning, so
        # these may override the canonical options; pnpm 12 refuses --stor.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig", "npm_config_@corp:registry"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("@corp:registry=https://private.example/\n")
        result = parse_pnpm_args(["pnpm", "add", "-g", "@corp/pkg", "--stor", "cache", "--config.Global=false"])
        assert result is not None and not result.global_install  # sandboxed, not exec'd unsandboxed
        assert NodeLanguage().explicit_package_public("@corp/pkg", result, tmp_path)
        result = parse_pnpm_args(["pnpm", "dedupe", "--check", "--stor", "cache", "--config.Check=false"])
        assert result is not None and result.should_gate and result.is_lockfile_install

    def test_lone_dash_is_a_multi_value(self):
        # Measured against pnpm 12.14.0: clap takes `-` as a value of --cpu.
        from packagealert.parsers.pnpm_argv import parse_native

        result = parse_native(["install", "--auto-dedupe", "--cpu", "-"])
        assert result is not None and result.options == {"auto-dedupe": True, "cpu": ["-"]}
        merged = parse_pnpm_args(["pnpm", "install", "--auto-dedupe", "--cpu", "-"])
        assert merged is not None and merged.is_lockfile_install

    @pytest.mark.parametrize("argv", [
        # pnpm 12 hands a dotted override to its config loader (ConfigOverrides.unported),
        # with a precedence not modelled: the lock-file directory is not known.
        ["pnpm", "install", "--auto-dedupe", "--config.lockfile-dir=locks"],
        ["pnpm", "install", "--auto-dedupe", "--config.lockfileDir=locks"],
        ["pnpm", "install", "--auto-dedupe", "--lockfile-dir", "a", "--config.lockfile-dir=b"],
    ])
    def test_pnpm_12_dotted_directory_override_is_refused(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.ambiguous_dirs

    @pytest.mark.parametrize("argv", [
        # fetch declares neither, so pnpm 12.15 takes both out as settings (and pnpm
        # 8-11 refuse --auto-dedupe): its config loader places the lock file.
        ["pnpm", "fetch", "--auto-dedupe", "--lockfile-dir", "locks"],
        ["pnpm", "fetch", "--auto-dedupe", "--lockfile-dir=locks"],
    ])
    def test_pnpm_12_bare_directory_setting_is_refused(self, argv):
        from packagealert.parsers.pnpm_argv import parse_native

        native = parse_native(argv[1:])
        assert native is not None and "lockfile-dir" in native.overrides
        result = parse_pnpm_args(argv)
        assert result is not None and result.is_lockfile_install and result.ambiguous_dirs

    def test_pnpm_11_types_config_dot_values(self):
        # pnpm 11.28.7+ (configDotTypes): `--config.<key>` takes <key>'s type, so a key
        # abbreviates and an invalid URL is dropped, and `--con` no longer abbreviates
        # `--config`.
        from packagealert.parsers import pnpm_argv

        t = next(t for t in map(pnpm_argv._tables, pnpm_argv.versions()) if t.typed_config_dot)
        abbreviated = pnpm_argv._parse(t, ["add", "x", "--config.reg=http://corp.example/"])
        assert abbreviated is not None and abbreviated.options.get("registry") == "http://corp.example/"
        invalid = pnpm_argv._parse(t, ["add", "x", "--config.registry=notaurl"])
        assert invalid is not None and "registry" not in invalid.options and invalid.dropped == ["registry"]
        refused = pnpm_argv._parse(t, ["--con", "add", "x"])
        assert refused is None or refused.rejected

    def test_pnpm_11_untyped_and_typed_config_dot_are_both_read(self):
        # pnpm 11.28.6 reads `--config.global=` as '' (local), 11.28.7+ as true; `pm`
        # rules out pnpm 8-10 and `--stor` pnpm 12, so only the pnpm 11 readings install.
        from packagealert.parsers import pnpm_argv

        typed = {t.typed_config_dot for t in map(pnpm_argv._tables, pnpm_argv.versions()) if t.major == 11}
        assert typed == {False, True}
        result = parse_pnpm_args(["pnpm", "pm", "add", "lodash", "--stor", "cache", "--config.global="])
        assert result is not None and result.packages == ["lodash"] and not result.global_install

    def test_pnpm_12_readings_before_and_after_new_settings_are_merged(self):
        # pnpm 12.15 takes --auto-dedupe out as a setting, claiming `false`; 12.14 reads
        # it as add's flag, so `false` is a package. Both pnpm 12 tables are read.
        from packagealert.parsers import pnpm_argv

        argv = ["with", "current", "add", "--auto-dedupe", "false", "lodash"]
        params = {v: (r.params if (r := pnpm_argv.parse_native(argv, pnpm_version=v)) else None)
                  for v in pnpm_argv.native_versions()}
        assert ["false", "lodash"] in params.values() and ["lodash"] in params.values()
        result = parse_pnpm_args(["pnpm", *argv])
        assert result is not None and sorted(result.packages) == ["false", "lodash"]

    def test_dropped_registry_override_counts_as_public(self):
        # pnpm 11.28.7+ canonicalises `https:registry.npmjs.org` to the public registry,
        # overriding --registry; our validator drops it, which must not leave the private one.
        from packagealert.parsers import pnpm_argv
        from packagealert.parsers.process_args import _pnpm_registries

        args = ["pm", "add", "lodash", "--stor", "cache", "--registry=https://private.example/",
                "--config.registry=https:registry.npmjs.org"]
        typed = next(v for v in pnpm_argv.versions() if pnpm_argv._tables(v).typed_config_dot)
        reading = pnpm_argv.parse_cli_args(typed, args)
        assert reading is not None and reading.dropped == ["registry"]
        assert _pnpm_registries(reading.options, reading.dropped) == {"registry": "https://registry.npmjs.org/"}
        result = parse_pnpm_args(["pnpm", *args])
        assert result is not None and result.registries == {"registry": "https://registry.npmjs.org/"}

    def test_pnpm_12_dotted_global_override_grants_no_exemption(self):
        result = parse_pnpm_args(["pnpm", "add", "-g", "x", "--auto-dedupe", "--config.global=false"])
        assert result is not None and not result.global_install
        assert result.registries == {"registry": "https://registry.npmjs.org/"}

    def test_no_prefix_is_the_directory_false(self):
        # nopt's validatePath stringifies false (recorded by pnpm 8-11 in pnpm.json).
        result = parse_pnpm_args(["pnpm", "--no-prefix", "install", "--stor", "cache"])
        assert result is not None and result.working_dir == "false"

    @pytest.mark.parametrize("argv", [
        # nopt expands `~/` against $HOME; pnpm 12 keeps it literal, under the cwd.
        ["pnpm", "--prefix=~/project", "install"],
        # pnpm's config reader camel-cases names, so this is lockfile-dir to it; any
        # spelling of a directory setting but its own key leaves the directory unknown.
        ["pnpm", "install", "--stor", "cache", "--config.lockfileDir=locks"],
    ])
    def test_uncertain_directories_are_refused(self, argv):
        result = parse_pnpm_args(argv)
        assert result is not None and result.ambiguous_dirs

    def test_kebab_case_registry_override_counts(self, tmp_path, monkeypatch):
        # pnpm 12's ConfigOverrides::set() matches settings in kebab case, so
        # `--config.Registry=` is the registry; only pnpm 12 accepts --save-types.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("registry=https://private.example/\n")
        result = parse_pnpm_args(["pnpm", "add", "lodash", "--save-types", "--config.Registry=https://registry.npmjs.org/"])
        assert result is not None and result.registries == {"registry": "https://registry.npmjs.org/"}
        assert NodeLanguage().explicit_package_public("lodash", result, tmp_path)

    @pytest.mark.parametrize(("argv", "packages", "lockfile"), [
        # with's version is its next positional, past options and setting values.
        (["pnpm", "--no-progress", "with", "--ignore-scripts", "false", "12.14.0", "install"], [], True),
        # --no-color is a separate hidden option, beside the optional-valued --color.
        (["pnpm", "--no-progress", "--no-color", "with", "12.14.0", "add", "lodash"], ["lodash"], False),
    ])
    def test_with_wrappers_pnpm_12_alone_accepts_are_gated(self, argv, packages, lockfile):
        result = parse_pnpm_args(argv)
        assert result is not None and result.packages == packages and result.is_lockfile_install is lockfile

    @pytest.mark.parametrize(("argv", "expected"), [
        (["--no-progress", "with", "--ignore-scripts", "false", "12.14.0", "install"],
         ("with", ["12.14.0", "install"], {"no-progress": True})),
        (["--no-progress", "--no-color", "with", "12.14.0", "add", "lodash"],
         ("with", ["12.14.0", "add", "lodash"], {"no-progress": True, "no-color": True})),
    ])
    def test_native_reads_with_wrappers_strictly(self, argv, expected):
        # The strict reading, not just the lenient fallback, accepts these.
        from packagealert.parsers.pnpm_argv import parse_native

        result = parse_native(argv)
        assert result is not None and (result.cmd, result.params, result.options) == expected

    def test_dotted_setting_takes_a_value_its_bare_spelling_does_not(self):
        # pnpm 12 takes `--config.save-workspace-protocol=rolling` but not the bare
        # `--save-workspace-protocol=rolling` (classify_dotted vs classify_valued_flag).
        from packagealert.parsers.pnpm_argv import parse_native

        assert parse_native(["--save-workspace-protocol=rolling", "install"]) is None
        result = parse_pnpm_args(["pnpm", "--no-progress", "--config.save-workspace-protocol=rolling",
                                  "with", "12.14.0", "add", "lodash"])
        assert result is not None and result.packages == ["lodash"]

    def test_config_registry_override_counts_in_pnpm_8_to_11(self, tmp_path, monkeypatch):
        # pnpm 12 refuses the abbreviated --stor, so only pnpm 8-11 read this; each keeps
        # `--config.registry` (pnpm 11 merges it back after its parse; normalizeOptions()
        # strips the prefix), so lodash comes from the public registry.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("registry=https://private.example/\n")
        result = parse_pnpm_args(["pnpm", "add", "lodash", "--stor", "cache",
                                  "--config.registry=https://registry.npmjs.org/"])
        assert result is not None and result.registries == {"registry": "https://registry.npmjs.org/"}
        assert NodeLanguage().explicit_package_public("lodash", result, tmp_path)

    def test_config_override_beside_a_native_only_option_is_gated(self):
        # pnpm 8-11 refuse --auto-dedupe, so only pnpm 12's reading installs.
        result = parse_pnpm_args(["pnpm", "install", "--auto-dedupe", "--config.ignore-scripts=true"])
        assert result is not None and result.is_lockfile_install

    def test_short_option_cluster_is_gated_with_its_directory(self):
        # pnpm 8-11 refuse --auto-dedupe, so only pnpm 12's reading installs here.
        result = parse_pnpm_args(["pnpm", "-rF", "web", "install", "--auto-dedupe"])
        assert result is not None and result.is_lockfile_install
        result = parse_pnpm_args(["pnpm", "install", "-rC", "sub"])
        assert result is not None and result.working_dir == "sub"

    def test_nested_with_wrappers_parse_each_child_once(self, monkeypatch):
        from packagealert.parsers import pnpm_argv

        calls = 0
        real = pnpm_argv.parse_native

        def counting(argv, **kwargs):
            nonlocal calls
            calls += 1
            return real(argv, **kwargs)

        monkeypatch.setattr(pnpm_argv, "parse_native", counting)
        result = parse_pnpm_args(["pnpm", *["with", "11"] * 12, "add", "x"])
        assert result is not None and result.packages == ["x"]
        assert calls == 13 * len(pnpm_argv.native_versions())  # once per table per level

    def test_registry_only_some_versions_apply_is_treated_as_public(self):
        # pnpm 8-10 escape everything after `exec` and use the configured registry;
        # pnpm 11 applies the abbreviated --registry. The package must still be looked up.
        result = parse_pnpm_args(["pnpm", "add", "lodash", "exec", "--registr=https://private.example/"])
        assert result is not None and result.registries == {"registry": "https://registry.npmjs.org/"}
        result = parse_pnpm_args(["pnpm", "add", "lodash", "--registry=https://private.example/"])
        assert result is not None and result.registries == {"registry": "https://private.example/"}

    def test_version_dependent_directories_are_ambiguous(self):
        # pnpm 8-9 install into b (the renamed --prefix wins); 10+ into a.
        result = parse_pnpm_args(["pnpm", "-C", "a", "--prefix", "b", "install"])
        assert result is not None and result.ambiguous_dirs
        result = parse_pnpm_args(["pnpm", "-C", "a", "install"])
        assert result is not None and not result.ambiguous_dirs and result.working_dir == "a"

    @pytest.mark.parametrize(("argv", "ambiguous"), [
        (["-C", "./sub", "--prefix", "sub", "install"], False),  # one directory, two spellings
        (["-C", "sub/", "--prefix", "sub", "install"], False),
        (["-C", "../x", "--prefix", "x", "install"], True),     # `..` is not collapsed
    ])
    def test_equivalent_directory_spellings_are_not_ambiguous(self, argv, ambiguous):
        result = parse_pnpm_args(["pnpm", *argv])
        assert result is not None and result.ambiguous_dirs is ambiguous

    def test_global_disagreement_still_looks_up_a_project_private_scope(self, tmp_path, monkeypatch):
        # pnpm 8-11 read `--global false` as a local install, pnpm 12 as a global one
        # ("false" becomes a package). A global install ignores the project's .npmrc,
        # so the private @corp registry there cannot excuse the lookup.
        from packagealert.languages.node import NodeLanguage

        for var in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "npm_config_userconfig", "npm_config_@corp:registry"):
            monkeypatch.delenv(var, raising=False)
        (tmp_path / ".npmrc").write_text("@corp:registry=https://private.example/\n")
        lang = NodeLanguage()
        local = parse_pnpm_args(["pnpm", "add", "@corp/pkg"])
        assert local is not None and not lang.explicit_package_public("@corp/pkg", local, tmp_path)
        mixed = parse_pnpm_args(["pnpm", "add", "--global", "false", "@corp/pkg"])
        assert mixed is not None and not mixed.global_install  # sandboxed as the local readings say
        assert lang.explicit_package_public("@corp/pkg", mixed, tmp_path)
        # An alias names two scopes; the target's is the one fetched.
        alias = parse_pnpm_args(["pnpm", "add", "--global", "false", "@alias/x@npm:@corp/pkg@1"])
        assert alias is not None and lang.explicit_package_public("@alias/x@npm:@corp/pkg@1", alias, tmp_path)


# --- pipx runpip ---

_RUNPIP_TRIAL = [
    "pipx", "runpip", "httpie", "install", "--dry-run", "--no-input",
    "--report", "-", "urllib3==2.2.2",
]


@pytest.mark.parametrize(
    "argv",
    [_RUNPIP_TRIAL, ["pipx", "runpip", "app", "install", "--dry-run", "sdist-pkg"]],
    ids=["trial-shape", "dry-run-sdist"],
)
def test_pipx_runpip_dry_run_is_still_sandboxed(argv):
    # A dry run resolves, and resolving can build an sdist and run its code.
    from packagealert.parsers.process_args import parse_pipx_args

    result = parse_pipx_args(argv)
    assert result is not None
    assert result.manager == "pipx"
    assert result.target_env_name == argv[2]


def test_pipx_runpip_install_is_gated(monkeypatch, tmp_path):
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(
        ["pipx", "runpip", "httpie", "install", "--index-url", "X", "urllib3==2.2.2", "-r", "r.txt"]
    )
    assert result is not None
    assert result.packages == ["urllib3==2.2.2"]
    assert result.req_files == [str(tmp_path / "pipx" / "venvs" / "httpie" / "r.txt"), "r.txt"]
    assert result.target_env_name == "httpie"
    assert result.ecosystem == "pypi"
    assert result.extra_write_home_dirs == [tmp_path / "pipx" / "venvs"]


def test_pipx_runpip_requirement_files_are_the_venvs_and_the_callers(monkeypatch, tmp_path):
    """pipx up to 1.18.4 runs pip with the app's venv as its working directory, and pipx 1.18.16
    in the caller's, so a relative -r names a file in either: pre-flight must read the file pip
    installs from, whichever pipx runs (a missing one is skipped)."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "runpip", "My_App", "install", "-r", "reqs.txt",
                              "--requirement=sub/more.txt", "-r", "/abs/reqs.txt"])
    assert result is not None
    venv = tmp_path / "pipx" / "venvs" / "my-app"
    assert result.req_files == [str(venv / "reqs.txt"), "reqs.txt", str(venv / "sub" / "more.txt"),
                                "sub/more.txt", "/abs/reqs.txt"]
    # Each pipx version's reading, pre-flighted on its own.
    assert result.req_file_readings == [
        [str(venv / "reqs.txt"), str(venv / "sub" / "more.txt"), "/abs/reqs.txt"],
        ["reqs.txt", "sub/more.txt", "/abs/reqs.txt"],
    ]
    absolute = parse_pipx_args(["pipx", "runpip", "app", "install", "-r", "/abs/reqs.txt"])
    assert absolute is not None and absolute.req_file_readings == []


@pytest.mark.parametrize("spec", ["foo.tgz", "foo.tar.xz", "Foo.WHL", "foo.whl", "foo.tar.gz"])
def test_pipx_install_lock_still_checks_a_spec_any_pipx_takes_for_an_archive(monkeypatch, tmp_path, spec):
    """pipx installs a spec its valid_pypi_name() rejects separately from `--lock`: pipx 1.18.4
    rejects .whl/.tar.gz/.zip names, pipx 1.18.16 every pip archive suffix in any case. A spec
    either rejects stays a package to check, and its venv name is not taken as known."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", spec, "--lock", "pylock.toml"])
    assert result is not None
    assert result.packages == [spec]
    assert result.req_files == ["pylock.toml"]
    assert result.pipx_venvs is None or result.pipx_venvs == []


def test_pipx_install_lock_takes_a_plain_name_from_the_lock(monkeypatch, tmp_path):
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", "black", "--lock", "pylock.toml"])
    assert result is not None
    assert result.packages == []



@pytest.mark.parametrize(("argv", "packages", "req_files"), [
    (["pipx", "install", "black", "--pip-args", "evilpkg==1.0"], ["black", "evilpkg==1.0"], []),
    (["pipx", "install", "black", "--pip-args=-r reqs.txt evilpkg"], ["black", "evilpkg"], ["reqs.txt"]),
    (["pipx", "inject", "app", "dep", "--pip-ar", "evilpkg"], ["dep", "evilpkg"], []),
    (["pipx", "upgrade", "black", "--pip-args", "evilpkg"], ["black", "evilpkg"], []),
    (["pipx", "upgrade-all", "--pip-args", "evilpkg"], ["evilpkg"], []),
    (["pipx", "install-all", "spec.json", "--pip-args", "evilpkg"], ["evilpkg"], []),
    (["pipx", "upgrade-shared", "--pip-args", "-r /abs/reqs.txt"], ["pip"], ["/abs/reqs.txt"]),
    # pipx drops single quotes wrapping the whole value; argparse keeps the last --pip-args.
    (["pipx", "install", "black", "--pip-args", "'evilpkg other'"], ["black", "evilpkg", "other"], []),
    (["pipx", "install", "black", "--pip-args", "first", "--pip-args", "second"], ["black", "second"], []),
    # uv takes -p's value (a Python); pip has no -p, so it reads it as a package.
    (["pipx", "install", "black", "--pip-args", "-p 3.12 evilpkg"], ["black", "3.12", "evilpkg"], []),
    # `#` starts no comment for pipx: what follows it is still passed to pip.
    (["pipx", "install", "black", "--pip-args", "#c evilpkg"], ["black", "#c", "evilpkg"], []),
    # uv's --requirements (pip reads the word as its --requirements-from-script).
    (["pipx", "install", "black", "--pip-args", "--requirements reqs.txt"], ["black"], ["reqs.txt"]),
    # An option left without its value takes the spec, as pip reads `pip install -r black`.
    (["pipx", "install", "black", "--pip-args=-r"], ["black"], ["black"]),
    # A value pipx cannot split: pipx refuses the command.
    (["pipx", "install", "black", "--pip-args", '"evilpkg'], ["black"], []),
    # Index options name no package.
    (["pipx", "install", "black", "--pip-args", "--index-url https://example.com/simple"], ["black"], []),
    # The shared libraries' pip drops only the `--editable` token, so its value is a package there.
    (["pipx", "upgrade-shared", "--pip-args", "--editable evilpkg==1.0"], ["pip", "evilpkg==1.0"], []),
    (["pipx", "install", "black", "--pip-args", "--editable evilpkg==1.0"], ["black", "evilpkg==1.0"], []),
    # Grouped short options, as pip and uv read them.
    (["pipx", "install", "black", "--pip-args", "-qr reqs.txt"], ["black"], ["reqs.txt"]),
    (["pipx", "install", "black", "--pip-args", "-qrreqs.txt evilpkg"], ["black", "evilpkg"], ["reqs.txt"]),
])
def test_pipx_pip_args_are_installed_too(monkeypatch, tmp_path, argv, packages, req_files):
    """pipx runs `pip install <pip args> <spec>` (`uv pip install` under the uv backend), so what
    --pip-args names is installed alongside the command's own packages (#151)."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(argv)
    assert result is not None
    # The files read in the working directory; pipx 1.18.4 also reads a relative one in the venv.
    in_cwd = [rf for rf in result.req_files if not rf.startswith(str(tmp_path / "pipx"))]
    assert (result.packages, in_cwd) == (packages, req_files)
    # The venvs the command names are still pipx's own.
    without = parse_pipx_args(argv, with_pip_args=False)
    assert without is not None
    assert result.pipx_venvs == without.pipx_venvs
    assert "evilpkg" not in " ".join(without.packages)


@pytest.mark.parametrize(("argv", "package"), [
    # pipx 1.19.3 drops an --editable whose value is option-like together with that value, so
    # the next argument, an option's value up to 1.19.2, is a package pip installs.
    (["pipx", "install", "black", "--pip-args", "--editable --index-url evilpkg"], "evilpkg"),
    (["pipx", "install", "black", "--pip-args", "--editable --extra-index-url evilpkg"], "evilpkg"),
    (["pipx", "upgrade", "black", "--pip-args", "--edit --trusted-host evilpkg"], "evilpkg"),
    (["pipx", "inject", "app", "dep", "--pip-args", "--editable --editable --index-url evilpkg"], "evilpkg"),
    (["pipx", "upgrade-all", "--pip-args", "--editable --index-url evilpkg"], "evilpkg"),
    # Its shared libraries' pip drops each editable option with its value too, under
    # upgrade-shared without dropping requirement options first.
    (["pipx", "upgrade-shared", "--pip-args", "--editable --index-url evilpkg"], "evilpkg"),
    (["pipx", "upgrade-shared", "--pip-args", "--editable -r evilpkg"], "evilpkg"),
])
def test_pipx_1193_dropped_editable_frees_the_next_argument(monkeypatch, tmp_path, argv, package):
    """What pipx 1.19.3 installs once it drops an implicit editable is pre-flighted."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(argv)
    assert result is not None
    assert result.refusal is None
    assert package in result.packages


def test_pipx_1193_reads_a_relative_leftover_file_in_pipx_home(monkeypatch, tmp_path):
    """pipx 1.19.3 runs an app's pip in pipx's home, so a requirement file it leaves relative
    (the value of a prefix its table finds ambiguous) is read there."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", "--requirem reqs.txt"])
    assert result is not None
    assert [str(tmp_path / "pipx" / "reqs.txt")] in result.req_file_readings
    assert str(tmp_path / "pipx" / "reqs.txt") in result.pip_req_files


def test_pipx_1193_keeps_operands_after_a_separator_as_written(monkeypatch, tmp_path):
    """pipx 1.19.3 passes the operands from a `--` on untouched, where 1.19.2 made a path
    option's value absolute past it; both are read."""
    from packagealert.parsers.process_args import _PIPX_CWD, _pipx_normalised_pip_args

    monkeypatch.setenv("HOME", str(tmp_path))
    assert _pipx_normalised_pip_args(["--", "-r", "x"]) == ["--", "-r", "x"]
    assert _pipx_normalised_pip_args(["--", "-r", "x"], legacy=True) == ["--", "-r", f"{_PIPX_CWD}/x"]
    assert _pipx_normalised_pip_args(["--editable", "--", "x"]) == ["--editable", "--", "x"]


@pytest.mark.parametrize("pip_args", ["-r ''", "--requirement=", "-e '' -r ''", "--index-url '' -r ''"])
def test_pipx_empty_path_value_is_the_working_directory(monkeypatch, tmp_path, pip_args):
    """pipx 1.18.16 and later make an empty path the working directory itself, which is read as
    `.`: the stand-in for it never reaches the parsed install."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", pip_args])
    assert result is not None
    assert ["."] in result.req_file_readings
    assert "\\x00" not in repr(dataclasses.asdict(result))


@pytest.mark.parametrize(("pip_args", "package"), [
    ("--default-index ./idx#one", "file:idx%23one"),
    ("--default-index 'my idx'", "file:my%20idx"),
    ("--default-index ..", "file:.."),
    ("--default-index .", "file:."),
])
def test_pipx_local_index_url_stays_relative_and_encoded(monkeypatch, tmp_path, pip_args, package):
    """pipx 1.19.3 makes a local index location a percent-encoded file: URL; where pip reads
    `--default-index`'s value as a package, that URL is relative to the working directory, never
    the stand-in for it, and `..` does not climb out of it."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", pip_args])
    assert result is not None
    assert package in result.packages
    assert "\\x00" not in repr(dataclasses.asdict(result))


@pytest.mark.parametrize("pip_args", ["-r ~/reqs.txt", "--requirement=~/reqs.txt", "-qr ~/reqs.txt"])
def test_pipx_pip_args_requirement_file_under_home(monkeypatch, tmp_path, pip_args):
    """pipx 1.18.16 and later expand a leading ~ in a requirement path before pip sees it."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", pip_args])
    assert result is not None
    assert [str(tmp_path / "reqs.txt")] in result.req_file_readings



def test_pipx_pip_args_requirement_readings_per_version_and_backend(monkeypatch, tmp_path):
    """Each pipx version and backend reads requirement files on its own: pipx 1.18.16 and later
    drop the `=` of `-r=FILE` (uv does too, pip keeps it), and pipx 1.18.4 runs pip in the app's
    venv, so a relative path is read there. Each is a separate reading, so one's include chain
    cannot hide a file another installs from."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    venv = tmp_path / "pipx" / "venvs" / "black"
    result = parse_pipx_args(["pipx", "upgrade", "black", "--pip-args", "-r=reqs.txt"])
    assert result is not None
    assert result.req_file_readings == [
        ["=reqs.txt"], ["reqs.txt"], [str(venv / "=reqs.txt")], [str(venv / "reqs.txt")]]
    # pipx 1.18.16 and later leave a value with a URL scheme relative, and pip opens it in the
    # app's venv: -Ir=x:reqs.txt, normalised to -I -r x:reqs.txt, reads <venv>/x:reqs.txt.
    result = parse_pipx_args(["pipx", "upgrade", "black", "--pip-args", "-Ir=x:reqs.txt"])
    assert result is not None
    assert [str(venv / "x:reqs.txt")] in result.req_file_readings
    # The uv backend drops a -q token even as -r's value, so -r then takes the next argument.
    result = parse_pipx_args(["pipx", "upgrade", "black", "--pip-args", "-r -q reqs.txt"])
    assert result is not None
    assert ["reqs.txt"] in result.req_file_readings and ["-q"] in result.req_file_readings
    # pipx expands `~` only in a value it makes absolute: in `--edit -r ~/reqs.txt` the file is the
    # editable's positional there, so the shared libraries' pip reads `~/reqs.txt` literally.
    shared = tmp_path / "pipx" / "shared"
    result = parse_pipx_args(["pipx", "upgrade-shared", "--pip-args", "--edit -r ~/reqs.txt"])
    assert result is not None
    assert [str(shared / "~" / "reqs.txt")] in result.req_file_readings
    assert not any(str(tmp_path / "reqs.txt") in r for r in result.req_file_readings)
    # Each file is placed where pip opens it: primary.txt, made absolute, in the working
    # directory; secondary.txt, left relative, in the shared directory, in the same reading.
    result = parse_pipx_args(["pipx", "upgrade-shared", "--pip-args", "-r primary.txt --editable -r secondary.txt"])
    assert result is not None
    assert ["primary.txt", str(shared / "secondary.txt")] in result.req_file_readings
    assert not any(str(shared / "primary.txt") in r for r in result.req_file_readings)
    # `--requirem` names two options in pipx's table, so pipx leaves it and its value as typed,
    # and the shared libraries' pip (24.0 and 25.3 expand it) reads reqs.txt in its directory.
    result = parse_pipx_args(["pipx", "upgrade-shared", "--pip-args", "--requirem reqs.txt"])
    assert result is not None
    assert [str(shared / "reqs.txt")] in result.req_file_readings
    # `install --lock` drops every --editable from the normalised arguments, so -r=reqs.txt is
    # pip's own option there and reads `=reqs.txt` in the app's venv; without --lock it is not.
    venv = tmp_path / "pipx" / "venvs" / "black"
    argv = ["pipx", "install", "--force", "black", "--lock", "pylock.toml", "--pip-args", "--edit -r=reqs.txt"]
    result = parse_pipx_args(argv)
    assert result is not None
    assert [str(venv / "=reqs.txt")] in result.req_file_readings
    # uv reads `-r=reqs.txt` as reqs.txt; the command's own lock file never reaches it.
    assert str(venv / "reqs.txt") in result.uv_req_files
    assert str(venv / "=reqs.txt") not in result.uv_req_files and "pylock.toml" not in result.uv_req_files
    result = parse_pipx_args([a for a in argv if a not in ("--lock", "pylock.toml")])
    assert result is not None
    assert [str(venv / "=reqs.txt")] not in result.req_file_readings
    # Only uv's readings are ones uv reads: pip as written reads `-r=reqs.txt` as `=reqs.txt`, uv
    # and every normalised form as reqs.txt.
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", "-r=reqs.txt"])
    assert result is not None
    assert "reqs.txt" in result.uv_req_files
    assert not any(rf.endswith("=reqs.txt") for rf in result.uv_req_files)
    assert any(rf.endswith("=reqs.txt") for rf in result.req_files)
    # A path that happens to begin like the working directory's stand-in is still the absolute
    # path it names.
    named = "/package-alert-pipx-cwd/../srv/reqs.txt"
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", f"-Ir={named}"])
    assert result is not None
    assert [named] in result.req_file_readings
    assert not any(rf.startswith("../srv") for rf in result.req_files)
    # pip has -I, uv does not: only pipx's own normalisation finds the file.
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", "-Ir=reqs.txt"])
    assert result is not None
    assert ["reqs.txt"] in result.req_file_readings
    # uv cannot read the group as written either, so only its normalised reading names the file.
    assert result.uv_req_files == ["reqs.txt"]
    # A command naming no venv reads a relative path in every venv.
    for app in ("a", "b"):
        (tmp_path / "pipx" / "venvs" / app).mkdir(parents=True)
    result = parse_pipx_args(["pipx", "upgrade-all", "--pip-args", "-qr reqs.txt"])
    assert result is not None
    assert result.req_file_readings == [
        ["reqs.txt"], *([str(tmp_path / "pipx" / "venvs" / app / "reqs.txt")] for app in ("a", "b"))]
    # pipx runs one install per spec, so each spec's files are a reading of their own.
    result = parse_pipx_args(["pipx", "upgrade", "a", "b", "--pip-args=-r"])
    assert result is not None
    assert ["a"] in result.req_file_readings and ["b"] in result.req_file_readings

@pytest.mark.parametrize(("argv", "refused"), [
    (["pipx", "upgrade-all", "--pip-args=-r"], True),
    (["pipx", "install", "black", "--pip-args", "-r"], True),
    (["pipx", "install", "black", "--pip-args", "-qr"], True),
    # inject's requirement file is expanded into specs, each then the option's value.
    (["pipx", "inject", "app", "-r", "deps.txt", "--pip-args=-r"], True),
    # The shared libraries' pip drops --editable, leaving -r to take its appended arguments.
    (["pipx", "upgrade-shared", "--pip-args", "-r --editable"], True),
    # uv takes -p's value; an index option takes the spec too.
    (["pipx", "install", "black", "--pip-args", "-p"], True),
    (["pipx", "install", "black", "--pip-args", "--index-url"], True),
    # pipx's own editable install: -e/--editable take the spec as pipx means them to.
    (["pipx", "install", "black", "--pip-args", "--editable"], False),
    (["pipx", "install", "black", "--pip-args", "-e"], False),
    (["pipx", "install", "black", "--pip-args", "-r reqs.txt evilpkg"], False),
    (["pipx", "install", "black"], False),
    # The uv backend drops -q/-qq/--quiet tokens, an option's value included.
    (["pipx", "upgrade", "black", "--pip-args", "-r -q"], True),
    (["pipx", "upgrade", "black", "--pip-args", "-r -qq"], True),
    (["pipx", "upgrade", "black", "--pip-args", "-r --quiet"], True),
    # pipx 1.18.16 and later keep an attached value attached, and make a path option's value
    # absolute, so neither is a quiet token the uv backend drops.
    (["pipx", "install", "black", "--pip-args=-r-q"], False),
    (["pipx", "install", "black", "--pip-args=-r-qq"], False),
    (["pipx", "install", "black", "--pip-args=-r--quiet"], False),
    (["pipx", "install", "black", "--pip-args=-r=-q"], False),
    (["pipx", "install", "black", "--pip-args=-i-q"], False),
])
def test_pipx_dangling_pip_args_option_is_refused(monkeypatch, tmp_path, argv, refused):
    """An option left without its value takes whatever pipx appends, which differs by command
    and version, so what the command installs cannot be told from its arguments."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(argv)
    assert result is not None
    assert (result.refusal is not None) is refused

@pytest.mark.parametrize(("pip_args", "refused"), [
    ("-r file:///srv/reqs.txt", True),
    ("--requirement=FILE://localhost/srv/reqs.txt", True),
    ("-r https://user:hunter2@example.com/reqs.txt", True),
    ("-rhttp://example.com/reqs.txt", True),
    # uv's --directory does not hide a URL's scheme.
    ("--directory /tmp/nested --requirements https://example.com/reqs.txt", True),
    ("--directory ~/nested -r https://example.com/reqs.txt", True),
    # urlsplit() rejects the authority: refused, not raised out of the parser.
    ("-r https://user:hunter2@[invalid/reqs.txt", True),
    # A value with another scheme is a bare path to pip.
    ("-r x:reqs.txt", False),
    # Only a requirements file: an index URL or a URL package is not one.
    ("--index-url https://example.com/simple -r reqs.txt", False),
    ("https://example.com/evilpkg-1.0.tar.gz", False),
])
def test_pipx_pip_args_requirement_file_url_is_refused(monkeypatch, tmp_path, pip_args, refused):
    """pip fetches a requirements file named by a file:, http: or https: URL itself, which
    pre-flight does not read, so the command is refused rather than run unchecked."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "upgrade-shared", "--pip-args", pip_args])
    assert result is not None
    assert (result.refusal is not None) is refused
    assert "hunter2" not in (result.refusal or "")


@pytest.mark.parametrize(("pip_args", "refused"), [
    # pip installs a dependency group's or a script's declared dependencies.
    ("--group dev", True),
    ("--group=sub/pyproject.toml:dev", True),
    ("--gr dev", True),
    # pip 24.0 reads --g as --global-option, pip 25 and later as --group.
    ("--g /abs/pyproject.toml:dev", True),
    ("-r reqs.txt --g=dev", True),
    ("--requirements-from-script deps.py", True),
    ("--requirements-from-script=/abs/deps.py", True),
    # uv reads these files as something other than requirements, and `-` as stdin.
    ("-r pyproject.toml", True),
    ("-r sub/setup.py", True),
    ("-r setup.cfg", True),
    ("-r environment.yml", True),
    ("-r deps.py", True),
    ("-r DEPS.PYW", True),
    ("-r sub/pyproject.toml", True),
    ("-r -", True),
    # pip reads uv's --requirements as an abbreviation of --requirements-from-script.
    ("--requirements reqs.txt", True),
    # An option's value spelled like one is still the value.
    ("-f --group evilpkg", False),
    ("--index-url https://example.com/--group evilpkg", False),
    # A requirements file by any other name is read as one.
    ("-r pyproject.toml.txt", False),
    ("-r reqs.txt", False),
])
def test_pipx_pip_args_unread_sources_are_refused(monkeypatch, tmp_path, pip_args, refused):
    """A dependency group, a script, a project file uv reads as such, or stdin: pre-flight
    cannot read what they install, so the command is refused rather than run unchecked."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "upgrade", "black", "--pip-args", pip_args])
    assert result is not None
    assert (result.refusal is not None) is refused


@pytest.mark.parametrize(("pip_args", "refused"), [
    # Only the shared libraries' pip runs, so what uv alone would read is not installed.
    ("-r pyproject.toml", False),
    ("-r deps.py", False),
    ("-r -", False),
    ("--requirements reqs.txt", True),
    ("--group dev", True),
    ("-r pylock.toml", True),
])
def test_pipx_upgrade_shared_pip_args_are_read_only_by_the_shared_pip(monkeypatch, tmp_path, pip_args, refused):
    """upgrade-shared runs `pip install --upgrade <pip args> pip` in the shared libraries and
    nothing else (pipx's commands/upgrade_shared.py): no app's install and no uv."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "upgrade-shared", "--pip-args", pip_args])
    assert result is not None
    assert (result.refusal is not None) is refused
    assert result.uv_req_files == []


@pytest.mark.parametrize("pip_args", [
    "-r pylock.toml", "-r sub/pylock.dev.toml", "-r pylock.toml[dev]", "-r=pylock.toml",
    "-rpylock.toml",
])
@pytest.mark.parametrize("command", [["upgrade-shared"], ["upgrade", "black"], ["install", "black"]])
def test_pipx_pip_args_lock_named_requirements_file_is_refused(monkeypatch, tmp_path, pip_args, command):
    """pip reads `-r pylock.toml` as requirements before 26.3 and as a PEP 751 lock file (with
    any `[extras]` stripped) from 26.3, so which packages it installs depends on the version."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", *command, "--pip-args", pip_args])
    assert result is not None
    assert result.refusal is not None
    assert "lock file" in result.refusal


@pytest.mark.parametrize("pip_args", ["-r pylock.toml.txt", "-r pylock.dev.extra.toml", "-r mypylock.toml"])
def test_pipx_pip_args_file_merely_resembling_a_lock_is_not_refused(monkeypatch, tmp_path, pip_args):
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "upgrade-shared", "--pip-args", pip_args])
    assert result is not None
    assert result.refusal is None


@pytest.mark.parametrize(("argv", "unread"), [
    (["pip", "install", "--group", "dev"], ["--group"]),
    (["pip", "install", "--requirements-from-script=deps.py"], ["--requirements-from-script"]),
    (["pip", "install", "-f", "--group", "evilpkg"], []),
    (["pip", "install", "--g", "dev"], ["--group"]),
    (["pip", "install", "--g=dev"], ["--group"]),
    (["pip", "install", "-f", "--g", "evilpkg"], []),
    (["pip", "install", "--", "--group"], []),
    (["uv", "pip", "install", "--group", "dev"], ["--group"]),
    (["uv", "pip", "install", "--group=dev"], ["--group"]),
    (["uv", "pip", "install", "-f", "--group", "evilpkg"], []),
])
def test_unread_sources_are_only_the_options(argv, unread):
    from packagealert.parsers.process_args import parse_pip_args, parse_uv_args

    result = (parse_pip_args if argv[0] == "pip" else parse_uv_args)(argv)
    assert result is not None
    assert result.unread_sources == unread


def test_pipx_refusal_leaves_out_the_pip_args_value(monkeypatch, tmp_path):
    """The refusal is printed and raised, so it must not repeat an index's credentials."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(
        ["pipx", "install", "black", "--pip-args", "--index-url https://user:hunter2@example.com/simple -r"])
    assert result is not None and result.refusal is not None
    assert "hunter2" not in result.refusal


@pytest.mark.parametrize(("pip_args", "refused"), [
    # pipx 1.18.4 rewrites any -fX/-cX token, -r's value included, to -f<cwd>/X.
    ("-r -freqs.txt", True),
    ("-r -creqs.txt", True),
    ("-r -f=reqs.txt", True),
    ("--requirement --constraint=reqs.txt", True),
    # The token after a bare -c is rewritten even when that -c is -r's value.
    ("-r -c -r reqs.txt", True),
    # ... which can leave the next one a package rather than an option's value.
    ("-r -c -e evilpkg", True),
    # Rewriting -c/-f values themselves changes no requirement file.
    ("-c cons.txt -r reqs.txt", False),
    ("-r reqs.txt -f wheels --constraint=cons.txt", False),
    ("-r -fhttps://example.com/reqs.txt", False),
])
def test_pipx_legacy_path_rewriting_of_a_requirement_file_is_refused(monkeypatch, tmp_path, pip_args, refused):
    """pipx 1.18.4 makes -c/-f values absolute token by token before an app's install, so a
    requirement file spelled like one is opened under a name built from the working directory."""
    from packagealert.parsers.process_args import parse_pipx_args

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    result = parse_pipx_args(["pipx", "install", "black", "--pip-args", pip_args])
    assert result is not None
    assert (result.refusal is not None) is refused


@pytest.mark.parametrize(("args", "packages", "req_files"), [
    (["-qr", "reqs.txt", "x"], ["x"], ["reqs.txt"]),
    (["-qrreqs.txt"], [], ["reqs.txt"]),
    (["-Uqegit+https://h/r#egg=a"], ["git+https://h/r#egg=a"], []),
    # A value-taking option ends the group: -r takes "q".
    (["-rq", "x"], ["x"], ["q"]),
    # An option's value is never expanded as an abbreviation: a file named `--requirem`.
    (["-qr", "--requirem", "black"], ["black"], ["--requirem"]),
    (["-r", "--requirem"], [], ["--requirem"]),
    # The value of an option is not split, nor a group holding an option the installer lacks.
    (["-i", "-qr", "x"], ["x"], []),
    (["--index-url", "-qr", "x"], ["x"], []),
    (["-xr", "f"], ["f"], []),
])
@pytest.mark.parametrize("installer", ["pip", "uv"])
def test_grouped_short_options(installer, args, packages, req_files):
    """pip (optparse) and uv (clap) read `-qr reqs.txt` as `-q -r reqs.txt`."""
    from packagealert.parsers.process_args import parse_pip_args, parse_uv_args

    result = (parse_pip_args(["pip", "install", *args]) if installer == "pip"
              else parse_uv_args(["uv", "pip", "install", *args]))
    assert result is not None
    assert (result.packages, result.req_files) == (packages, req_files)


@pytest.mark.parametrize(("args", "gated"), [
    (["--dry-run", "x"], False),
    # An option's value, attached, grouped or separate, and a positional after `--`, are not
    # the --dry-run option: these really install.
    (["-f--dry-run", "x"], True),
    (["-qr--dry-run"], True),
    (["-f", "--dry-run", "x"], True),
    (["x", "--", "--dry-run"], True),
])
@pytest.mark.parametrize("installer", ["pip", "uv"])
def test_dry_run_is_only_the_option(installer, args, gated):
    from packagealert.parsers.process_args import parse_pip_args, parse_uv_args

    result = (parse_pip_args(["pip", "install", *args]) if installer == "pip"
              else parse_uv_args(["uv", "pip", "install", *args]))
    assert result is not None
    assert result.should_gate is gated

@pytest.mark.parametrize(("args", "system"), [
    (["--system", "x"], True),
    # A find-links value, attached, grouped or separate, is not the --system option.
    (["-f--system", "-r", "pylock.toml"], False),
    (["-qf--system", "x"], False),
    (["-f", "--system", "x"], False),
])
def test_uv_system_target_is_only_the_option(monkeypatch, args, system):
    from packagealert.parsers.process_args import parse_uv_args

    monkeypatch.delenv("UV_SYSTEM_PYTHON", raising=False)
    result = parse_uv_args(["uv", "pip", "install", *args])
    assert result is not None
    assert result.is_system_python_target is system

def test_uv_drops_the_equals_before_an_attached_short_value():
    from packagealert.parsers.process_args import parse_pip_args, parse_uv_args

    uv = parse_uv_args(["uv", "pip", "install", "-qr=reqs.txt"])
    pip = parse_pip_args(["pip", "install", "-qr=reqs.txt"])
    assert uv is not None and pip is not None
    assert (uv.req_files, pip.req_files) == (["reqs.txt"], ["=reqs.txt"])

def test_pipx_upgrade_names_the_venv_each_pipx_would():
    """`pipx upgrade foo.tgz==1`: pipx 1.18.4 takes the name (venv foo-tgz), pipx 1.18.16 takes
    the whole argument for an archive's (venv foo-tgz==1: canonicalize_name collapses only
    -_. runs); both are named."""
    from packagealert.parsers.process_args import _pipx_venv_names

    assert _pipx_venv_names("foo.tgz==1") == ["foo-tgz", "foo-tgz==1"]
    assert _pipx_venv_names("Black") == ["black"]


@pytest.mark.parametrize(
    "argv",
    [
        ["pipx", "runpip", "--verbose", "app", "install", "evil"],
        ["pipx", "runpip", "--verb", "-q", "app", "install", "evil"],
        ["pipx", "runpip", "-vv", "app", "install", "evil"],
        ["pipx", "runpip", "app", "install", "evil"],
        ["pipx", "runpip", "app", "install evil"],
        ["pipx", "runpip", "app", "--quiet", "install", "evil"],
    ],
)
def test_pipx_runpip_own_options_and_quoted_args(argv):
    from packagealert.parsers.process_args import parse_pipx_args

    result = parse_pipx_args(argv)
    assert result is not None
    assert result.packages == ["evil"]
    assert result.target_env_name == "app"


def test_pipx_runpip_pip_options_are_not_abbreviated_against_pipx():
    # After APP everything is pip's: `--glo` is not pipx's `--global`.
    from packagealert.parsers.process_args import parse_pipx_args

    result = parse_pipx_args(["pipx", "runpip", "app", "install", "--glo", "x", "evil"])
    assert result is not None
    assert result.target_env_name == "app"
    assert "evil" in result.packages


@pytest.mark.parametrize(
    "argv",
    [
        ["pipx", "runpip", "httpie", "list"],
        ["pipx", "runpip", "httpie", "show", "x"],
        ["pipx", "runpip", "httpie", "freeze"],
        ["pipx", "runpip", "httpie", "uninstall", "-y", "x"],
        ["pipx", "runpip", "httpie"],
        ["pipx", "runpip"],
    ],
)
def test_pipx_runpip_non_install_is_not_gated(argv):
    from packagealert.parsers.process_args import parse_pipx_args

    assert parse_pipx_args(argv) is None


def test_pipx_runpip_targets_the_apps_venv(monkeypatch, tmp_path):
    """The venvs directory is the first write dir and the app names the venv inside it, so
    scan, snapshot and post-run discovery find venvs/httpie, never venvs/httpie/httpie."""
    from packagealert.languages.python import PythonLanguage
    from packagealert.parsers.process_args import _pipx_bin_dir, parse_pipx_args

    home = tmp_path / "pipx"
    bin_dir = tmp_path / "bin"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(home))
    monkeypatch.setenv("PIPX_BIN_DIR", str(bin_dir))
    venv = home / "venvs" / "httpie"
    site = venv / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    (venv / "bin").mkdir()
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.0\n")
    (home / "shared").mkdir()

    parsed = parse_pipx_args(["pipx", "runpip", "httpie", "install", "urllib3==2.2.2"])
    assert parsed is not None
    lang = PythonLanguage()
    cwd = tmp_path / "work"
    cwd.mkdir()

    targets = lang.resolve_sandbox_targets(parsed, cwd)
    assert targets.scan_targets == [site]
    assert not any(p == venv / "httpie" or "httpie/httpie" in str(p) for p in targets.write_dirs)
    # Only the app's own venv and its lock, never the venvs directory (another app's venv), which
    # is writable only for pipx's record of the app (transient_dirs); and the shared libraries' lock.
    assert home / "venvs" not in targets.write_dirs and venv in targets.write_dirs
    assert targets.write_files == [home / "venvs" / ".httpie.lock", home / ".shared.lock"]
    assert targets.transient_dirs == [home / "venvs"]
    assert targets.transient_keep == [home / "venvs" / ".httpie.txn"]
    assert venv / "bin" in targets.snapshot_only_dirs
    assert home / "shared" not in targets.write_dirs
    assert _pipx_bin_dir() not in targets.write_dirs
    assert bin_dir not in targets.write_dirs

    post = lang.post_run_scan_targets(parsed, cwd)
    assert post == [venv, site]
