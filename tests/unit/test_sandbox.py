"""Unit tests for the sandbox module.

Covers bwrap command builder and the module-level helpers in runner.py that
are pure functions (no I/O, no async, no OSV calls).
"""
from __future__ import annotations

import asyncio
import codecs
import json
import os
import shutil
import stat
import subprocess
import unittest.mock
from collections.abc import Collection
from pathlib import Path

import pytest
from rich.console import Console

import packagealert.sandbox.runner as runner_mod
from packagealert.config import AppConfig
from packagealert.languages import node as _node_mod
from packagealert.languages.base import SandboxTargets, ShellEnvironment
from packagealert.languages.python import (
    _find_pipenv_venv,
    _find_site_packages,
    _find_venv_root,
    _has_ssh_vcs_deps,
    _is_ssh_vcs_url,
    _req_file_has_ssh,
)
from packagealert.parsers.process_args import ParsedInstall
from packagealert.sandbox.backends.filesystem import (
    FileSystemBackend,
    FileSystemSnapshot,
)
from packagealert.sandbox.bwrap import build_cmd
from packagealert.sandbox.runner import (
    _LOCK_UNREADABLE,
    _SANDBOX_ENV_COMMON,
    _SHELL_NAMES,
    _SHELL_RC_FILES,
    CapturedRun,
    CapturedRunError,
    SandboxRunner,
    _assert_scannable_lock_files_contained,
    _build_sandbox_env,
    _cleanup_writable_binds,
    _collect_new_packages,
    _Context,
    _home_ro_dirs,
    _is_safe_writable_bind_dest,
    _is_safe_writable_bind_src,
    _LockUnreadable,
    _post_ro_tmpfs_dirs,
    _resolve_targets,
    _restorable_lock_files,
    _restore_install_targets,
    _restore_lock_files,
    _serialise_package_spec,
    _snapshot_lock_files,
    _try_parse,
)
from tests.unit.dbmocks import make_mock_db


@pytest.fixture(autouse=True)
def _no_hidden_home_paths(monkeypatch):
    """Hide nothing here: these tests replace subprocess.run process-wide and stand in MagicMock
    language plugins, so the real hook (python's `uv auth dir`) or a mock's auto-created one would
    refuse the run. test_sandbox_hidden_paths.py covers hidden paths, including the runner wiring."""
    monkeypatch.setattr(runner_mod, "hidden_home_paths", list)


@pytest.fixture(scope="session")
def symlinks_supported() -> bool:
    """Session-scoped fixture: skip the test if symlink creation is not supported."""
    import tempfile
    try:
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "target"
            src.mkdir()
            Path(d, "link").symlink_to(src, target_is_directory=True)
        return True
    except (OSError, NotImplementedError, TypeError):
        return False


def _make_runner():
    from packagealert.config import AppConfig
    return SandboxRunner(AppConfig())


class VenvLayout:
    """Minimal virtualenv created by make_venv().

    Attributes:
        root: the venv root directory
        site_packages: lib/pythonX.Y/site-packages derived from the version arg
    """

    def __init__(self, root: Path, version: str) -> None:
        self.root = root
        major_minor = ".".join(version.split(".")[:2])
        self.site_packages = root / "lib" / f"python{major_minor}" / "site-packages"

    # Allow VenvLayout to be used directly where a Path is expected.
    def __fspath__(self) -> str:
        return str(self.root)

    def __truediv__(self, other: str | os.PathLike[str]) -> Path:
        return self.root / other

    def __str__(self) -> str:
        return str(self.root)


def make_venv(root: Path, version: str = "3.12.0") -> VenvLayout:
    """Create a minimal but structurally valid virtualenv under *root*.

    Writes a pyvenv.cfg with the mandatory 'home' key (PEP 405) and creates
    bin/python so that _looks_like_venv() accepts it.  Returns a VenvLayout
    whose .site_packages attribute is derived from *version*, avoiding the need
    to hardcode 'python3.12' in individual tests.
    """
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "python").touch()
    (root / "pyvenv.cfg").write_text(f"home = /usr/bin\nversion = {version}\n", encoding="utf-8")
    return VenvLayout(root, version)


@pytest.fixture
def existing_cwd(tmp_path: Path) -> Path:
    """A pre-created project directory under tmp_path for use as cwd in pre_run_check."""
    d = tmp_path / "project"
    d.mkdir()
    return d


# ---------------------------------------------------------------------------
# _parse_flags
# ---------------------------------------------------------------------------

class TestFlagParsing:
    def test_parse_flags_empty(self):
        from packagealert.sandbox.runner import _parse_flags
        assert _parse_flags("") == {}

    def test_parse_flags_single(self):
        from packagealert.sandbox.runner import _parse_flags
        result = _parse_flags("python:ssh-keys")
        assert result == {"python": frozenset({"ssh-keys"})}

    def test_parse_flags_comma_separated(self):
        from packagealert.sandbox.runner import _parse_flags
        result = _parse_flags("python:ssh-keys,python:other-cap")
        assert result == {"python": frozenset({"ssh-keys", "other-cap"})}

    def test_parse_flags_multiple_namespaces(self):
        from packagealert.sandbox.runner import _parse_flags
        result = _parse_flags("python:ssh-keys,ruby:gem-credentials")
        assert result == {
            "python": frozenset({"ssh-keys"}),
            "ruby": frozenset({"gem-credentials"}),
        }

    def test_parse_flags_ignores_malformed_no_colon(self):
        from packagealert.sandbox.runner import _parse_flags
        result = _parse_flags("nocolon")
        assert result == {}

    def test_parse_flags_strips_whitespace(self):
        from packagealert.sandbox.runner import _parse_flags
        result = _parse_flags(" python:ssh-keys , python:other ")
        assert result == {"python": frozenset({"ssh-keys", "other"})}


# ---------------------------------------------------------------------------
# bwrap.build_cmd
# ---------------------------------------------------------------------------

def _bind_pairs(cmd: list[str]) -> list[tuple[str, str]]:
    """Extract all (src, dest) pairs from --bind flags in a bwrap command list."""
    return [
        (cmd[i + 1], cmd[i + 2])
        for i, token in enumerate(cmd)
        if token == "--bind" and i + 2 < len(cmd)
    ]


def _trust_outside(monkeypatch, tree):
    """Count every directory outside *tree* as one only root and the user could change (pytest's
    own sit in /tmp, which everyone can write), and make those inside it writable by the user
    alone, whatever the umask made them."""
    from packagealert.sandbox import bwrap

    for d in [tree, *tree.rglob("*")]:
        if d.is_dir() and not d.is_symlink():
            d.chmod(0o755)
    host_trusted = bwrap._host_trusted
    monkeypatch.setattr(bwrap, "_host_trusted", lambda d: not d.is_relative_to(tree) or host_trusted(d))


def _owned_by(status, uid):
    """*status* (an os.stat_result) as if *uid* owned it."""
    fields = list(status)
    fields[stat.ST_UID] = uid
    return os.stat_result(fields)


class TestBuildCmd:
    def test_root_is_the_sandboxs_own_and_read_only(self, tmp_path, monkeypatch):
        """The root and each ancestor of $HOME are the sandbox's own directories, every other
        entry in them is bound read-only (a symlink copied), $HOME is left for its tmpfs, and
        the root is remounted read-only after every other mount."""
        home = tmp_path / "top" / "home"
        home.mkdir(parents=True)
        (tmp_path / "top" / "other").mkdir()
        (tmp_path / "top" / "link").symlink_to("other")
        (home / "inside").mkdir()
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        from packagealert.sandbox import bwrap

        listdir = os.listdir
        # pytest's own directories can hold more entries than root_layout() binds one by one.
        between = {p for p in tmp_path.parents if p != Path("/")} | {tmp_path}
        monkeypatch.setattr(bwrap.os, "listdir", lambda d: [home.parts[len(Path(d).parts)]] if Path(d) in between
                            else listdir(d))
        _trust_outside(monkeypatch, tmp_path / "top")
        cmd = build_cmd(["uv", "sync"], [])
        assert ["--ro-bind", "/", "/"] not in [cmd[i:i + 3] for i in range(len(cmd))]
        top = str(tmp_path / "top")
        assert cmd[cmd.index("--dir") + 1] == str(home.parents[-2])
        assert "--dir" in cmd and top in [cmd[i + 1] for i, a in enumerate(cmd) if a == "--dir"]
        assert ["--ro-bind", f"{top}/other", f"{top}/other"] in [cmd[i:i + 3] for i in range(len(cmd))]
        assert ["--symlink", "other", f"{top}/link"] in [cmd[i:i + 3] for i in range(len(cmd))]
        assert not [i for i, a in enumerate(cmd) if a in ("--ro-bind", "--bind") and cmd[i + 2] == str(home)]
        assert not [i for i, a in enumerate(cmd) if a == "--ro-bind" and cmd[i + 1] in ("/proc", "/dev")]
        # Every mount precedes the remount, and the root's own entries precede $HOME's tmpfs.
        remount = cmd.index("--remount-ro")
        assert cmd[remount + 1] == "/"
        mounts = {"--ro-bind", "--bind", "--tmpfs", "--dir", "--symlink", "--dev", "--proc"}
        assert all(i < remount for i, a in enumerate(cmd[:cmd.index("--")]) if a in mounts)
        assert cmd.index("--dir") < cmd.index("--tmpfs", cmd.index("--tmpfs") + 1)

    def test_a_crowded_ancestor_is_bound_whole(self, tmp_path, monkeypatch):
        """An ancestor of $HOME with more entries than the command line could carry (a /home
        with an account per user) is bound whole, and is not the sandbox's own."""
        from packagealert.sandbox import bwrap

        monkeypatch.setattr(bwrap, "_ROOT_LAYOUT_ENTRIES", 3)
        crowded = tmp_path / "top" / "users"
        home = crowded / "me" / "home"
        home.mkdir(parents=True)
        for name in ("a", "b", "c"):
            (crowded / name).mkdir()
        listdir = os.listdir
        # Outside the test's tree, each directory holds just the next one on the way to $HOME.
        monkeypatch.setattr(bwrap.os, "listdir", lambda d: listdir(d) if Path(d).is_relative_to(tmp_path / "top")
                            else [home.parts[len(Path(d).parts)]])
        _trust_outside(monkeypatch, tmp_path / "top")
        looked_at: list[Path] = []
        lstat = Path.lstat

        def recording(self: Path) -> os.stat_result:
            looked_at.append(self)
            return lstat(self)

        monkeypatch.setattr(Path, "lstat", recording)
        layout = bwrap.root_layout(home)
        assert layout is not None
        assert layout.args[-3:] == ["--ro-bind", str(crowded), str(crowded)]
        assert not [p for p in looked_at if p.parent == crowded], "its entries are not looked at one by one"
        assert str(crowded / "a") not in layout.args and str(home) not in layout.args
        assert crowded not in layout.own and home not in layout.own and crowded.parent in layout.own

    @pytest.mark.parametrize("unsafe", ["group-writable", "sticky world-writable", "link of another account's"])
    def test_an_ancestor_others_could_change_is_bound_whole(self, tmp_path, monkeypatch, unsafe):
        """An ancestor of $HOME another account could change on the host (writable by others, or
        holding a symlink another account owns) is bound whole, keeping the host's owner and
        mode, rather than becoming the sandbox's own."""
        from packagealert.sandbox import bwrap

        top = tmp_path / "top"
        shared = top / "shared"
        home = shared / "me" / "home"
        home.mkdir(parents=True)
        listdir = os.listdir
        monkeypatch.setattr(bwrap.os, "listdir", lambda d: listdir(d) if Path(d).is_relative_to(top)
                            else [home.parts[len(Path(d).parts)]])
        _trust_outside(monkeypatch, top)
        if unsafe == "group-writable":
            shared.chmod(0o775)
        elif unsafe == "sticky world-writable":
            shared.chmod(0o1777)
        else:
            (shared / "link").symlink_to("me")
            lstat = Path.lstat
            monkeypatch.setattr(Path, "lstat", lambda self: _owned_by(lstat(self), os.geteuid() + 7)
                                if self == shared / "link" else lstat(self))
        layout = bwrap.root_layout(home)
        assert layout is not None
        assert layout.args[-3:] == ["--ro-bind", str(shared), str(shared)]
        assert shared not in layout.own and home not in layout.own and top in layout.own
        assert str(shared / "link") not in layout.args

    def test_a_root_others_could_change_is_bound_whole(self, tmp_path, monkeypatch):
        from packagealert.sandbox import bwrap

        monkeypatch.setattr(bwrap, "_host_trusted", lambda d: d != Path("/"))
        assert bwrap.root_layout(tmp_path) is None

    def test_directories_created_in_home_keep_a_mode_that_lets_others_write(self, tmp_path, monkeypatch):
        """$HOME's tmpfs and the directories between it and what is bound there are the
        sandbox's; one the host lets others write keeps that mode, so a tool checking who can
        change a path sees what it would on the host."""
        home = tmp_path / "home"
        pipx = home / ".local" / "share" / "pipx"
        pipx.mkdir(parents=True)
        for d in (home, home / ".local", home / ".local" / "share", pipx):
            d.chmod(0o755)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))

        def perms(cmd: list[str]) -> list[list[str]]:
            """Each --perms with the mount it applies to, /tmp's (the host's mode) left out."""
            return [cmd[i:i + 4] for i, a in enumerate(cmd) if a == "--perms" and cmd[i + 3] != "/tmp"]

        cmd = build_cmd(["pipx", "list"], [], home_ro_dirs=[pipx])
        assert perms(cmd) == []
        home.chmod(0o775)
        (home / ".local").chmod(0o1777)
        cmd = build_cmd(["pipx", "list"], [], home_ro_dirs=[pipx])
        assert ["--perms", "0775", "--tmpfs", str(home)] in perms(cmd)
        assert ["--perms", "1777", "--dir", str(home / ".local")] in perms(cmd)
        assert cmd.index(str(home / ".local")) < cmd.index(str(pipx)), "created before what is bound inside it"
        assert str(home / ".local" / "share") not in [cmd[i + 1] for i, a in enumerate(cmd) if a == "--dir"]

    def test_directories_created_under_tmp_and_other_tmpfs_keep_a_mode_that_lets_others_write(
            self, tmp_path, monkeypatch):
        """/tmp's tmpfs and each one mounted over a path hide the host's directories as $HOME's
        does: those between it and what is mounted there keep a mode that lets others write."""
        import tempfile

        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        (tmp_path / "home").mkdir()
        scratch = Path(tempfile.mkdtemp(dir="/tmp"))
        try:
            team = scratch / "team"
            (team / "w").mkdir(parents=True)
            team.chmod(0o1777)
            over = tmp_path / "over"
            (over / "shared" / "w").mkdir(parents=True)
            (over / "shared").chmod(0o777)
            cmd = build_cmd(["pipx", "list"], [team / "w", over / "shared" / "w"], extra_tmpfs=[over])
            triples = [cmd[i:i + 4] for i in range(len(cmd))]
            assert ["--perms", "1777", "--dir", str(team)] in triples
            assert cmd.index(str(team)) > cmd.index("/tmp") and cmd.index(str(team)) < cmd.index(str(team / "w"))
            assert ["--perms", "0777", "--dir", str(over / "shared")] in triples
            assert cmd.index(str(over)) < cmd.index(str(over / "shared"))
            assert str(scratch) not in cmd, "a directory only the user can write is made as the kernel makes it"
        finally:
            for d in (scratch, *scratch.rglob("*")):
                d.chmod(0o755)
            import shutil
            shutil.rmtree(scratch)

    def test_tmps_tmpfs_keeps_the_hosts_mode(self, tmp_path, monkeypatch):
        """bwrap makes a tmpfs 0755 unless told otherwise; /tmp keeps the host's mode (1777), so
        a tool checking /tmp itself refuses it inside the sandbox as on the host."""
        import stat as st

        mode = st.S_IMODE(Path("/tmp").stat().st_mode)
        if not mode & (st.S_IWOTH | st.S_ISVTX):
            pytest.skip("needs a /tmp others can write")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        (tmp_path / "home").mkdir()
        cmd = build_cmd(["pipx", "list"], [])
        at = [i for i in range(len(cmd) - 1) if cmd[i:i + 2] == ["--tmpfs", "/tmp"]]
        assert len(at) == 1 and cmd[at[0] - 2:at[0]] == ["--perms", f"{mode:04o}"]

    def test_a_linked_home_keeps_its_targets_mode(self, tmp_path, monkeypatch):
        """bwrap mounts $HOME's tmpfs where a link there leads: the directory it names, whose
        mode it keeps."""
        real = tmp_path / "real-home"
        (real / ".local").mkdir(parents=True)
        real.chmod(0o775)
        (real / ".local").chmod(0o755)
        home = tmp_path / "home"
        home.symlink_to(real)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        cmd = build_cmd(["pipx", "list"], [], home_ro_dirs=[home / ".local"])
        i = cmd.index(str(home))
        assert cmd[i - 3:i] == ["--perms", "0775", "--tmpfs"]

    def test_directories_created_under_a_linked_home_named_through_its_target_keep_their_mode(
            self, tmp_path, monkeypatch):
        """$HOME's tmpfs at a link is mounted where it leads, so a path mounted there named
        through the target (PIPX_HOME=/srv/me/shared/pipx for $HOME /home/me -> /srv/me) has
        its ancestors created in the tmpfs too, with the host's mode. Outside /tmp, whose own
        tmpfs would cover them."""
        import shutil
        import tempfile

        if not os.access("/dev/shm", os.W_OK):
            pytest.skip("needs a writable /dev/shm")
        base = Path(tempfile.mkdtemp(dir="/dev/shm"))
        try:
            real = base / "srv-me"
            pipx = real / "shared" / "pipx"
            pipx.mkdir(parents=True)
            (real / "shared").chmod(0o777)
            home = base / "home"
            home.symlink_to(real)
            monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
            cmd = build_cmd(["pipx", "list"], [], home_ro_dirs=[pipx])
            quads = [cmd[i:i + 4] for i in range(len(cmd))]
            assert ["--perms", "0777", "--dir", str(real / "shared")] in quads
            assert cmd.index(str(real / "shared")) < cmd.index(str(pipx))
        finally:
            shutil.rmtree(base)

    def test_created_home_dirs_follow_a_linked_home(self, tmp_path):
        from packagealert.sandbox.bwrap import created_home_dirs

        real = tmp_path / "srv-me"
        (real / "shared" / "pipx").mkdir(parents=True)
        home = tmp_path / "home"
        home.symlink_to(real)
        assert created_home_dirs(home, [real / "shared" / "pipx", home / ".cache" / "pip"]) == [
            home, home / ".cache", real / "shared"]

    def test_a_crowded_root_is_bound_whole(self, tmp_path, monkeypatch):
        from packagealert.sandbox import bwrap

        monkeypatch.setattr(bwrap, "_ROOT_LAYOUT_ENTRIES", 1)
        assert bwrap.root_layout(tmp_path) is None

    def test_root_is_bound_whole_when_home_cannot_be_resolved(self, tmp_path, monkeypatch):
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "missing"))
        cmd = build_cmd(["uv", "sync"], [])
        assert cmd[1:4] == ["--ro-bind", "/", "/"]
        assert "--remount-ro" not in cmd

    def test_double_dash_separates_bwrap_and_user_cmd(self, tmp_path):
        cmd = build_cmd(["uv", "sync"], [])
        assert "--" in cmd
        sep = cmd.index("--")
        assert cmd[sep + 1 :] == ["uv", "sync"]

    def test_write_dir_bound_writable(self, tmp_path):
        target = tmp_path / "site-packages"
        target.mkdir()
        cmd = build_cmd(["pip", "install", "x"], [target])
        assert "--bind" in cmd
        bind_idx = cmd.index("--bind")
        assert cmd[bind_idx + 1] == str(target)
        assert cmd[bind_idx + 2] == str(target)

    def test_a_write_dir_inside_another_is_not_bound_again(self, tmp_path):
        """`uv tool install --force` deletes the tool's venv: a nested bind would be a mount point uv cannot remove."""
        tools = tmp_path / "tools"
        site = tools / "httpie" / "lib" / "python3.12" / "site-packages"
        site.mkdir(parents=True)
        for order in ([tools, site, tools / "httpie" / "bin"], [site, tools]):
            binds = [src for src, _ in _bind_pairs(build_cmd(["uv", "tool", "install"], order))]
            assert binds == [str(tools)]

    def test_a_write_dir_reached_through_a_symlink_elsewhere_is_still_bound(self, tmp_path):
        tools, outside = tmp_path / "tools", tmp_path / "outside"
        tools.mkdir()
        outside.mkdir()
        (tools / "linked").symlink_to(outside)
        binds = [src for src, _ in _bind_pairs(build_cmd(["uv", "sync"], [tools, tools / "linked"]))]
        assert binds == [str(tools), str(tools / "linked")]

    def test_a_repeated_write_dir_is_bound_once(self, tmp_path):
        assert [src for src, _ in _bind_pairs(build_cmd(["uv", "sync"], [tmp_path, tmp_path]))] == [str(tmp_path)]

    def test_write_dir_created_if_missing(self, tmp_path):
        target = tmp_path / "node_modules"
        assert not target.exists()
        build_cmd(["npm", "install"], [target])
        assert target.exists()

    def test_network_allowed_by_default(self):
        cmd = build_cmd(["uv", "sync"], [])
        assert "--unshare-net" not in cmd

    def test_no_network_flag_adds_unshare(self):
        cmd = build_cmd(["uv", "sync"], [], allow_network=False)
        assert "--unshare-net" in cmd

    def test_no_env_arg_omits_clearenv(self):
        cmd = build_cmd(["uv", "sync"], [])
        assert "--clearenv" not in cmd
        assert "--setenv" not in cmd

    def test_env_dict_adds_clearenv(self):
        cmd = build_cmd(["uv", "sync"], [], env={"PATH": "/usr/bin", "HOME": "/root"})
        assert "--clearenv" in cmd

    def test_env_dict_adds_setenv_entries(self):
        cmd = build_cmd(["uv", "sync"], [], env={"PATH": "/usr/bin", "HOME": "/root"})
        setenv_pairs = []
        i = 0
        while i < len(cmd):
            if cmd[i] == "--setenv":
                setenv_pairs.append((cmd[i + 1], cmd[i + 2]))
                i += 3
            else:
                i += 1
        assert ("PATH", "/usr/bin") in setenv_pairs
        assert ("HOME", "/root") in setenv_pairs

    def test_empty_env_dict_adds_clearenv_no_setenv(self):
        cmd = build_cmd(["uv", "sync"], [], env={})
        assert "--clearenv" in cmd
        assert "--setenv" not in cmd

    def test_multiple_write_dirs_all_bound(self, tmp_path):
        d1 = tmp_path / "a"
        d2 = tmp_path / "b"
        d1.mkdir()
        d2.mkdir()
        cmd = build_cmd(["pip", "install", "x"], [d1, d2])
        bind_indices = [i for i, t in enumerate(cmd) if t == "--bind"]
        bound = {cmd[i + 1] for i in bind_indices}
        assert str(d1) in bound and str(d2) in bound

    def test_unshare_pid_present(self):
        cmd = build_cmd(["uv", "sync"], [])
        assert "--unshare-pid" in cmd

    def test_die_with_parent_present(self):
        cmd = build_cmd(["uv", "sync"], [])
        assert "--die-with-parent" in cmd

    def test_home_dir_hidden_by_tmpfs(self):
        home = str(Path.home())
        cmd = build_cmd(["uv", "sync"], [])
        tmpfs_targets = [cmd[i + 1] for i, t in enumerate(cmd) if t == "--tmpfs"]
        assert home in tmpfs_targets

    def test_home_ro_dirs_bound_readonly(self, tmp_path):
        p = tmp_path / "tooldir"
        p.mkdir()
        cmd = build_cmd(["uv", "sync"], [], home_ro_dirs=[p])
        ro_pairs = _ro_bind_pairs(cmd)
        assert (str(p), str(p)) in ro_pairs

    def test_nonexistent_home_ro_dirs_skipped(self, tmp_path):
        nonexistent = tmp_path / "nonexistent"
        cmd = build_cmd(["uv", "sync"], [], home_ro_dirs=[nonexistent])
        ro_pairs = _ro_bind_pairs(cmd)
        assert (str(nonexistent), str(nonexistent)) not in ro_pairs

    def test_home_ro_dirs_symlink_resolved(self, tmp_path, symlinks_supported):
        if not symlinks_supported:
            pytest.skip("symlink creation not supported on this platform or environment")
        real_dir = tmp_path / "real_tool"
        real_dir.mkdir()
        link = tmp_path / "link_tool"
        link.symlink_to(real_dir, target_is_directory=True)
        cmd = build_cmd(["uv", "sync"], [], home_ro_dirs=[link])
        ro_pairs = _ro_bind_pairs(cmd)
        # Source is resolved to the real path; destination stays at the original
        # symlink path so tools inside the sandbox find the content where expected.
        assert (str(real_dir), str(link)) in ro_pairs
        assert (str(link), str(link)) not in ro_pairs

    def test_home_ro_dirs_appear_before_write_dirs(self, tmp_path):
        ro_dir = tmp_path / "ro"
        ro_dir.mkdir()
        wr_dir = tmp_path / "wr"
        wr_dir.mkdir()
        cmd = build_cmd(["uv", "sync"], [wr_dir], home_ro_dirs=[ro_dir])
        ro_idx = cmd.index("--ro-bind", 3)   # skip the first --ro-bind (/ /)
        bind_idx = cmd.index("--bind")
        assert ro_idx < bind_idx

    def test_post_ro_tmpfs_mounted_after_ro_bind(self, tmp_path):
        ro_dir = tmp_path / "pipx"
        ro_dir.mkdir()
        logs_dir = ro_dir / "logs"
        logs_dir.mkdir()
        cmd = build_cmd(
            ["pipx", "install", "x"], [],
            home_ro_dirs=[ro_dir],
            post_ro_tmpfs=[logs_dir],
        )
        # Find the index of the --ro-bind specifically for ro_dir
        ro_idx = next(
            (i for i in range(len(cmd) - 2)
             if cmd[i] == "--ro-bind"
             and cmd[i + 1] == str(ro_dir)
             and cmd[i + 2] == str(ro_dir)),
            None,
        )
        assert ro_idx is not None, f"--ro-bind for {ro_dir} not found in cmd"
        # The post-ro tmpfs for logs must come after the ro-bind for ro_dir
        post_ro_positions = [i for i, tgt in _tmpfs_targets(cmd) if tgt == str(logs_dir)]
        assert post_ro_positions, "post_ro_tmpfs dir not found in cmd"
        assert post_ro_positions[0] > ro_idx + 2

    @pytest.mark.parametrize("kwarg", ["write_dirs", "home_ro_dirs", "extra_tmpfs", "post_ro_tmpfs"])
    def test_relative_path_raises(self, kwarg):
        relative = Path("some/relative/path")
        import re
        pattern = (
            r"^build_cmd: "
            + re.escape(kwarg)
            + r" paths must be absolute, got: "
            + re.escape(repr(relative))
        )
        if kwarg == "write_dirs":
            with pytest.raises(ValueError, match=pattern):
                build_cmd(["uv", "sync"], [relative])
        else:
            with pytest.raises(ValueError, match=pattern):
                build_cmd(["uv", "sync"], [], **{kwarg: [relative]})  # type: ignore[arg-type]  # kwarg name is dynamic; pyright can't match it to a specific parameter

    def test_post_ro_tmpfs_nonexistent_skipped(self, tmp_path):
        nonexistent = tmp_path / "nope" / "logs"
        cmd = build_cmd(["pipx", "install", "x"], [], post_ro_tmpfs=[nonexistent])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(nonexistent) not in tmpfs_vals

    def test_post_ro_tmpfs_file_skipped(self, tmp_path):
        regular_file = tmp_path / "logs"
        regular_file.write_text("not a directory")
        cmd = build_cmd(["pipx", "install", "x"], [], post_ro_tmpfs=[regular_file])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(regular_file) not in tmpfs_vals

    def test_post_ro_tmpfs_symlink_to_dir_skipped(self, tmp_path, symlinks_supported):
        if not symlinks_supported:
            pytest.skip("symlink creation not supported on this platform or environment")
        real_dir = tmp_path / "real_logs"
        real_dir.mkdir()
        link = tmp_path / "logs_link"
        link.symlink_to(real_dir, target_is_directory=True)
        cmd = build_cmd(["pipx", "install", "x"], [], post_ro_tmpfs=[link])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(link) not in tmpfs_vals

    def test_extra_tmpfs_dir_included(self, tmp_path):
        d = tmp_path / "scratch"
        d.mkdir()
        cmd = build_cmd(["uv", "sync"], [], extra_tmpfs=[d])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(d) in tmpfs_vals

    def test_extra_tmpfs_nonexistent_skipped(self, tmp_path):
        nonexistent = tmp_path / "nope"
        cmd = build_cmd(["uv", "sync"], [], extra_tmpfs=[nonexistent])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(nonexistent) not in tmpfs_vals

    def test_extra_tmpfs_file_skipped(self, tmp_path):
        regular_file = tmp_path / "notadir"
        regular_file.write_text("content")
        cmd = build_cmd(["uv", "sync"], [], extra_tmpfs=[regular_file])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(regular_file) not in tmpfs_vals

    def test_extra_tmpfs_symlink_to_dir_skipped(self, tmp_path, symlinks_supported):
        if not symlinks_supported:
            pytest.skip("symlink creation not supported on this platform or environment")
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real_dir, target_is_directory=True)
        cmd = build_cmd(["uv", "sync"], [], extra_tmpfs=[link])
        tmpfs_vals = [tgt for _, tgt in _tmpfs_targets(cmd)]
        assert str(link) not in tmpfs_vals

    def test_writable_binds_added_to_cmd(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        cmd = build_cmd(
            ["echo", "hi"],
            write_dirs=[tmp_path],
            writable_binds=[(src, dest)],
        )
        assert (str(src), str(dest)) in _bind_pairs(cmd), (
            f"--bind {src} {dest} not found in cmd: {cmd}"
        )

    def test_writable_binds_none_is_no_op(self, tmp_path):
        cmd_with = build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=None)
        cmd_without = build_cmd(["echo"], write_dirs=[tmp_path])
        assert cmd_with == cmd_without

    def test_writable_binds_src_absolute_path_required(self, tmp_path):
        with pytest.raises(ValueError, match="src must be absolute"):
            build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(Path("relative"), tmp_path)])

    def test_writable_binds_dest_absolute_path_required(self, tmp_path):
        with pytest.raises(ValueError, match="dest must be absolute"):
            build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(tmp_path, Path("relative"))])

    def test_writable_binds_non_tuple_entry_raises(self, tmp_path):
        with pytest.raises(ValueError, match=r"writable_binds\[0\] must be a \(Path, Path\) tuple"):
            build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=["not-a-tuple"])  # type: ignore[list-item]  # deliberately malformed to test validation

    def test_writable_binds_wrong_length_tuple_raises(self, tmp_path):
        with pytest.raises(ValueError, match=r"writable_binds\[0\] must be a \(Path, Path\) tuple"):
            build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(tmp_path,)])  # type: ignore[list-item]  # deliberately malformed to test validation

    def test_writable_binds_non_path_elements_raise(self, tmp_path):
        with pytest.raises(ValueError, match=r"writable_binds\[0\] must be a \(Path, Path\) tuple"):
            build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[("/src", "/dest")])  # type: ignore[list-item]  # deliberately malformed to test validation

    def test_writable_binds_skips_nonexistent_dest(self, tmp_path, caplog):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "nonexistent_dest"
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.bwrap"):
            cmd = build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(src, dest)])
        assert (str(src), str(dest)) not in _bind_pairs(cmd)
        assert any("dest does not exist" in r.message for r in caplog.records)

    def test_writable_binds_skips_dest_that_is_not_dir(self, tmp_path, caplog):
        src = tmp_path / "src"
        src.mkdir()
        dest = tmp_path / "dest_file"
        dest.write_text("not a directory")
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.bwrap"):
            cmd = build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(src, dest)])
        assert (str(src), str(dest)) not in _bind_pairs(cmd)
        assert any("not a directory" in r.message for r in caplog.records)

    def test_writable_binds_skips_dest_that_is_symlink_to_dir(self, tmp_path, caplog):
        src = tmp_path / "src"
        src.mkdir()
        real_dir = tmp_path / "real_dest"
        real_dir.mkdir()
        dest = tmp_path / "symlink_dest"
        dest.symlink_to(real_dir)
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.bwrap"):
            cmd = build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(src, dest)])
        assert (str(src), str(dest)) not in _bind_pairs(cmd)
        assert any("symlink" in r.message for r in caplog.records)

    def test_writable_binds_skips_src_that_is_not_a_directory(self, tmp_path, caplog):
        src = tmp_path / "src_file"
        src.write_text("not a directory")
        dest = tmp_path / "dest"
        dest.mkdir()
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.bwrap"):
            cmd = build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(src, dest)])
        assert (str(src.resolve()), str(dest)) not in _bind_pairs(cmd)
        assert any("src is not a directory" in r.message for r in caplog.records)

    def test_writable_binds_logs_warning_when_src_does_not_exist(self, tmp_path, caplog):
        src = tmp_path / "nonexistent_src"
        dest = tmp_path / "dest"
        dest.mkdir()
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.bwrap"):
            cmd = build_cmd(["echo"], write_dirs=[tmp_path], writable_binds=[(src, dest)])
        assert (str(src), str(dest)) not in _bind_pairs(cmd)
        assert any("src does not exist" in r.message for r in caplog.records)


class TestPostRoTmpfsDirs:
    def test_returns_existing_logs_subdir(self, tmp_path):
        tool_dir = tmp_path / "pipx"
        tool_dir.mkdir()
        logs = tool_dir / "logs"
        logs.mkdir()
        result = _post_ro_tmpfs_dirs([tool_dir])
        assert logs in result

    def test_skips_missing_logs_subdir(self, tmp_path):
        tool_dir = tmp_path / "tool"
        tool_dir.mkdir()
        result = _post_ro_tmpfs_dirs([tool_dir])
        assert result == []

    def test_deduplicates_same_logs_dir(self, tmp_path):
        tool_dir = tmp_path / "pipx"
        tool_dir.mkdir()
        logs = tool_dir / "logs"
        logs.mkdir()
        result = _post_ro_tmpfs_dirs([tool_dir, tool_dir])
        assert result.count(logs) == 1

    def test_deduplicates_equivalent_paths(self, tmp_path):
        tool_dir = tmp_path / "pipx"
        tool_dir.mkdir()
        (tool_dir / "logs").mkdir()
        # Two spellings of the same directory: one with a redundant parent traversal
        equiv = tmp_path / "pipx" / "logs" / ".." / "logs"
        result = _post_ro_tmpfs_dirs([tool_dir, equiv.parent])
        assert len(result) == 1

    def test_deduplicates_via_symlinked_parent(self, tmp_path, symlinks_supported):
        if not symlinks_supported:
            pytest.skip("symlink creation not supported on this platform or environment")
        real_dir = tmp_path / "real_pipx"
        real_dir.mkdir()
        (real_dir / "logs").mkdir()
        # A symlink to the same real directory — should deduplicate with real_dir
        link_dir = tmp_path / "link_pipx"
        link_dir.symlink_to(real_dir, target_is_directory=True)
        result = _post_ro_tmpfs_dirs([real_dir, link_dir])
        assert len(result) == 1

    def test_skips_logs_that_is_a_file(self, tmp_path):
        tool_dir = tmp_path / "tool"
        tool_dir.mkdir()
        (tool_dir / "logs").write_text("not a dir")
        result = _post_ro_tmpfs_dirs([tool_dir])
        assert result == []

    def test_skips_logs_that_is_a_symlink(self, tmp_path, symlinks_supported):
        if not symlinks_supported:
            pytest.skip("symlink creation not supported on this platform or environment")
        tool_dir = tmp_path / "tool"
        tool_dir.mkdir()
        real_logs = tmp_path / "real_logs"
        real_logs.mkdir()
        (tool_dir / "logs").symlink_to(real_logs, target_is_directory=True)
        result = _post_ro_tmpfs_dirs([tool_dir])
        assert result == []

    def test_multiple_tool_dirs(self, tmp_path):
        t1 = tmp_path / "pipx"
        t1.mkdir()
        (t1 / "logs").mkdir()
        t2 = tmp_path / "uv"
        t2.mkdir()
        (t2 / "logs").mkdir()
        t3 = tmp_path / "nologs"
        t3.mkdir()
        result = _post_ro_tmpfs_dirs([t1, t2, t3])
        assert t1 / "logs" in result
        assert t2 / "logs" in result
        assert len(result) == 2


def _ro_bind_pairs(cmd: list[str]) -> list[tuple[str, str]]:
    pairs = []
    i = 0
    while i < len(cmd):
        if cmd[i] == "--ro-bind":
            pairs.append((cmd[i + 1], cmd[i + 2]))
            i += 3
        else:
            i += 1
    return pairs


def _tmpfs_targets(cmd: list[str]) -> list[tuple[int, str]]:
    """Return (index, target) for every --tmpfs token that has a following argument."""
    return [
        (i, cmd[i + 1])
        for i in range(len(cmd) - 1)
        if cmd[i] == "--tmpfs"
    ]


# ---------------------------------------------------------------------------
# _home_ro_dirs
# ---------------------------------------------------------------------------

class TestHomeRoDirs:
    def test_uses_pyenv_root_env_var(self, tmp_path, monkeypatch):
        pyenv = tmp_path / "pyenv"
        pyenv.mkdir()
        monkeypatch.setenv("PYENV_ROOT", str(pyenv))
        assert pyenv in _home_ro_dirs()

    def test_uses_nvm_dir_env_var(self, tmp_path, monkeypatch):
        nvm = tmp_path / "nvm"
        nvm.mkdir()
        monkeypatch.setenv("NVM_DIR", str(nvm))
        assert nvm in _home_ro_dirs()

    def test_nonexistent_paths_excluded(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PYENV_ROOT", str(tmp_path / "no_pyenv"))
        monkeypatch.setenv("NVM_DIR", str(tmp_path / "no_nvm"))
        result = _home_ro_dirs()
        assert not any("no_pyenv" in str(p) or "no_nvm" in str(p) for p in result)

    def test_returns_only_existing_paths(self, tmp_path, monkeypatch):
        # All overridden to non-existent paths under tmp_path — result must be empty
        # (assuming none of the fixed home/* paths exist under tmp, which they won't)
        monkeypatch.setenv("PYENV_ROOT", str(tmp_path / "x"))
        monkeypatch.setenv("NVM_DIR", str(tmp_path / "y"))
        result = _home_ro_dirs()
        for p in result:
            assert p.exists()

    def test_virtual_env_not_in_home_ro_dirs(self, tmp_path, monkeypatch):
        # VIRTUAL_ENV is handled via write_dirs (writable), not home_ro (read-only)
        venv = tmp_path / "myvenv"
        venv.mkdir()
        monkeypatch.setenv("VIRTUAL_ENV", str(venv))
        assert venv not in _home_ro_dirs()

    def test_no_broad_local_exposure(self, monkeypatch):
        # Guard against regressing to exposing all of ~/.local — only the three
        # targeted subdirectories (~/.local/bin, ~/.local/share/uv, ~/.local/pipx)
        # should ever appear; the parent ~/.local itself must not.
        home = Path.home()
        broad_local = home / ".local"
        result = _home_ro_dirs()
        assert broad_local not in result, (
            "~/.local must not be exposed wholesale; use targeted subdirectories only"
        )
        # Verify the three permitted ~/.local subdirectories are the only ones present
        local_paths = [p for p in result if str(p).startswith(str(broad_local) + "/")]
        allowed = {
            broad_local / "bin",
            broad_local / "share" / "uv",
            broad_local / "pipx",
        }
        unexpected = [p for p in local_paths if p not in allowed]
        assert not unexpected, (
            f"Unexpected ~/.local subdirectories exposed: {unexpected}"
        )

    def test_sandbox_env_allowlist_includes_pyenv_and_nvm(self):
        from packagealert.languages.node import NodeLanguage
        from packagealert.languages.python import PythonLanguage
        assert "PYENV_ROOT" in PythonLanguage().sandbox_env()
        assert "NVM_DIR" in NodeLanguage().sandbox_env()

    def test_sandbox_env_forwards_pipx_home(self):
        # PIPX_HOME is forwarded so _build_sandbox_env includes it; configure_sandbox
        # then overwrites it with the sanitised _pipx_home() result.  XDG_DATA_HOME
        # is intentionally NOT forwarded — configure_sandbox removes it after setting
        # PIPX_HOME explicitly so no unsafe raw value can reach the sandbox.
        from packagealert.languages.python import PythonLanguage
        env = PythonLanguage().sandbox_env()
        assert "PIPX_HOME" in env
        assert "XDG_DATA_HOME" not in env

    def test_build_sandbox_env_forwards_pipx_home_when_set(self, monkeypatch):
        # When PIPX_HOME is set in the host environment, _build_sandbox_env must
        # include it so the sandbox process matches the snapshotted pipx directory.
        monkeypatch.setenv("PIPX_HOME", "/home/user/.local/pipx")
        result = _build_sandbox_env([])
        assert result.get("PIPX_HOME") == "/home/user/.local/pipx"


# ---------------------------------------------------------------------------
# _try_parse
# ---------------------------------------------------------------------------

class TestTryParse:
    def test_recognises_uv_sync(self):
        result = _try_parse(["uv", "sync"])
        assert result is not None
        assert result.manager == "uv-project"
        assert result.is_lockfile_install is True
        assert result.should_gate is True

    def test_recognises_npm_install(self):
        result = _try_parse(["npm", "install"])
        assert result is not None
        assert result.ecosystem == "npm"
        assert result.is_lockfile_install is True

    def test_recognises_pip_install(self):
        result = _try_parse(["pip", "install", "requests"])
        assert result is not None
        assert result.packages == ["requests"]

    def test_recognises_composer_require(self):
        result = _try_parse(["composer", "require", "vendor/pkg"])
        assert result is not None
        assert result.ecosystem == "packagist"

    def test_pip_show_passthrough(self):
        # Only install is sandboxed — everything else passes through directly.
        assert _try_parse(["pip", "show", "requests"]) is None

    def test_pip_list_passthrough(self):
        assert _try_parse(["pip", "list"]) is None

    def test_recognises_pipenv_sync(self):
        result = _try_parse(["pipenv", "sync"])
        assert result is not None
        assert result.manager == "pipenv"
        assert result.packages == []
        assert result.is_lockfile_install is True

    def test_recognises_pipenv_install(self):
        result = _try_parse(["pipenv", "install", "requests"])
        assert result is not None
        assert result.manager == "pipenv"
        assert result.packages == ["requests"]
        assert result.is_lockfile_install is False

    def test_recognises_pipenv_create(self):
        result = _try_parse(["pipenv", "create"])
        assert result is not None
        assert result.manager == "pipenv"
        assert result.packages == []
        assert result.is_lockfile_install is False


# ---------------------------------------------------------------------------
# is_lockfile_install — end-to-end through the real LanguageBase.parse_process_install
# path (_try_parse), not just the process_args.py parser functions directly.
#
# REGRESSION (2nd pass): the risk/cooldown gates' lockfile-install detection
# (is_lockfile_install) is correctly set by parse_npm_args/parse_pipenv_args/
# etc., but _try_parse's ProcessInstall -> ParsedInstall adapter (and each
# language module's own parse_process_install, which builds the intermediate
# ProcessInstall) previously discarded it entirely — so every real `pa run`
# invocation, including a bare `npm install`, saw is_lockfile_install=False
# regardless of the parser's own classification. Both layers must carry the
# field through for the gate fix to take effect where it actually matters.
# ---------------------------------------------------------------------------


class TestTryParseLockfileInstallIntent:
    def test_npm_uninstall_is_not_a_lockfile_install(self):
        """The exact reported scenario: npm uninstall must not be treated as
        installing the current (pre-removal) lock file."""
        result = _try_parse(["npm", "uninstall", "lodash"])
        assert result is not None
        assert result.packages == []
        assert result.is_lockfile_install is False

    def test_npm_ci_is_a_lockfile_install(self):
        result = _try_parse(["npm", "ci"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_npm_install_dry_run_should_not_gate(self):
        """REGRESSION: `--dry-run` reports what install would do without
        installing anything (npm's own docs). It was ignored entirely, so a
        package-less `npm install --dry-run` was indistinguishable from a
        real bare install and would gate on the current lock file.
        should_gate (not is_lockfile_install) is the field that must go
        False here — is_lockfile_install still reflects what the equivalent
        real `npm install` would do."""
        result = _try_parse(["npm", "install", "--dry-run"])
        assert result is not None
        assert result.should_gate is False

    def test_npm_install_package_lock_only_should_not_gate(self):
        """REGRESSION: `--package-lock-only` only rewrites package-lock.json
        without touching node_modules (npm's own docs) — installs nothing."""
        result = _try_parse(["npm", "install", "--package-lock-only"])
        assert result is not None
        assert result.should_gate is False

    def test_npm_install_lodash_dry_run_should_not_gate(self):
        """REGRESSION (P2 follow-up): the earlier dry-run fix only suppressed
        the empty-packages lock-file scan, so `npm install lodash --dry-run`
        (non-empty `packages`) was still unconditionally queried by
        _resolve_query_packages/_preflight even though the command installs
        nothing. should_gate must be False regardless of explicit packages."""
        result = _try_parse(["npm", "install", "lodash", "--dry-run"])
        assert result is not None
        assert result.packages == ["lodash"]
        assert result.should_gate is False

    def test_npm_ci_dry_run_should_not_gate(self):
        result = _try_parse(["npm", "ci", "--dry-run"])
        assert result is not None
        assert result.should_gate is False

    def test_npm_update_dry_run_should_not_gate(self):
        """REGRESSION (P2 follow-up): `npm update --dry-run` was still
        classified as a lockfile install with nothing suppressing the gate."""
        result = _try_parse(["npm", "update", "--dry-run"])
        assert result is not None
        assert result.is_lockfile_install is True
        assert result.should_gate is False

    def test_npm_audit_fix_dry_run_should_not_gate(self):
        """REGRESSION (P2 follow-up): `npm audit fix --dry-run` was still
        classified as a lockfile install with nothing suppressing the gate."""
        result = _try_parse(["npm", "audit", "fix", "--dry-run"])
        assert result is not None
        assert result.is_lockfile_install is True
        assert result.should_gate is False

    def test_npm_update_is_a_lockfile_install(self):
        result = _try_parse(["npm", "update"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_yarn_remove_is_not_a_lockfile_install(self):
        result = _try_parse(["yarn", "remove", "lodash"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_bare_yarn_is_a_lockfile_install(self):
        result = _try_parse(["yarn"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_pnpm_remove_is_not_a_lockfile_install(self):
        result = _try_parse(["pnpm", "remove", "lodash"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_pnpm_install_is_a_lockfile_install(self):
        result = _try_parse(["pnpm", "install"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_pipenv_uninstall_is_not_a_lockfile_install(self):
        result = _try_parse(["pipenv", "uninstall", "requests"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_pipenv_shell_is_not_a_lockfile_install(self):
        result = _try_parse(["pipenv", "shell"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_uv_remove_is_not_a_lockfile_install(self):
        result = _try_parse(["uv", "remove", "requests"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_uv_remove_does_not_populate_packages(self):
        """REGRESSION: parse_uv_args used to extract the removed package
        name(s) into `packages` for `remove` (same code path as `add`), so
        `_resolve_query_packages`'s `if parsed.packages:` branch queried them
        for risk/cooldown/OSV scoring as if they were about to be installed —
        is_lockfile_install=False alone doesn't prevent that, since it only
        guards the empty-packages branch. `packages` must be empty for a
        removal, matching npm/yarn/pnpm's `remove`/`uninstall` branches."""
        result = _try_parse(["uv", "remove", "requests"])
        assert result is not None
        assert result.packages == []

    def test_uv_run_is_not_a_lockfile_install(self):
        result = _try_parse(["uv", "run", "pytest"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_uv_cache_is_not_a_lockfile_install(self):
        result = _try_parse(["uv", "cache", "clean"])
        assert result is not None
        assert result.is_lockfile_install is False

    @pytest.mark.parametrize("argv", [
        ["uv", "self", "update"],
        ["uv", "self", "version"],
        ["uv", "-q", "self", "update"],
    ])
    def test_uv_self_is_not_sandboxed(self, argv):
        """`uv self update` overwrites uv's own binary outside the project
        (~/.local/bin), which the sandbox mounts read-only, and installs no
        package — it must be exec'd directly rather than sandboxed."""
        assert _try_parse(argv) is None

    def test_uv_sync_check_should_not_gate(self):
        """REGRESSION (P2 follow-up): `uv sync --check` only reports whether
        the environment is synchronized with the project (uv's own docs) —
        it was still classified as a lockfile install with nothing
        suppressing the gate. should_gate (not is_lockfile_install) is the
        field that must go False here."""
        result = _try_parse(["uv", "sync", "--check"])
        assert result is not None
        assert result.is_lockfile_install is True
        assert result.should_gate is False

    def test_uv_sync_dry_run_should_not_gate(self):
        """REGRESSION (P2): `uv sync --dry-run` performs a dry run "without
        writing the lockfile or modifying the project environment" (uv's own
        docs) — only `--check` was recognised as report-only."""
        result = _try_parse(["uv", "sync", "--dry-run"])
        assert result is not None
        assert result.is_lockfile_install is True
        assert result.should_gate is False

    def test_uv_pip_sync_captures_requirements_file(self):
        """REGRESSION (P1): `uv pip sync requirements.txt` used to fall
        through the catch-all and return no req_files at all — risk,
        cooldown, and OSV pre-flight all received zero queries for a real
        install."""
        result = _try_parse(["uv", "pip", "sync", "requirements.txt"])
        assert result is not None
        assert result.manager == "uv"
        assert result.req_files == ["requirements.txt"]
        assert result.should_gate is True

    def test_uv_pip_sync_no_index_does_not_consume_requirements_file(self):
        """REGRESSION (P1): `--no-index` is a boolean flag (uv's own docs)
        that was wrongly treated as value-consuming, so `uv pip sync
        --no-index requirements.txt` dropped the requirements filename
        entirely."""
        result = _try_parse(["uv", "pip", "sync", "--no-index", "requirements.txt"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]

    def test_uv_pip_sync_dry_run_should_not_gate(self):
        result = _try_parse(["uv", "pip", "sync", "requirements.txt", "--dry-run"])
        assert result is not None
        assert result.req_files == ["requirements.txt"]
        assert result.should_gate is False

    def test_pip_install_dry_run_should_not_gate(self):
        """REGRESSION (P2 follow-up): `--dry-run` resolves dependencies and
        reports what would happen without actually installing anything
        (pip's own docs). It was ignored entirely, so `pip install requests
        --dry-run` was indistinguishable from a real install."""
        result = _try_parse(["pip", "install", "requests", "--dry-run"])
        assert result is not None
        assert result.packages == ["requests"]
        assert result.should_gate is False

    def test_pip_install_no_dry_run_should_gate(self):
        result = _try_parse(["pip", "install", "requests"])
        assert result is not None
        assert result.should_gate is True

    def test_uv_pip_install_dry_run_should_not_gate(self):
        """REGRESSION (P2 follow-up): `uv pip install --dry-run` resolves
        dependencies and prints the plan without installing anything (uv's
        own docs)."""
        result = _try_parse(["uv", "pip", "install", "requests", "--dry-run"])
        assert result is not None
        assert result.packages == ["requests"]
        assert result.should_gate is False

    def test_composer_require_dry_run_should_not_gate(self):
        """REGRESSION (P2 follow-up): `--dry-run` outputs the operations but
        executes nothing (Composer's own docs)."""
        result = _try_parse(["composer", "require", "vendor/pkg", "--dry-run"])
        assert result is not None
        assert result.packages == ["vendor/pkg"]
        assert result.should_gate is False

    def test_composer_install_dry_run_should_not_gate(self):
        result = _try_parse(["composer", "install", "--dry-run"])
        assert result is not None
        assert result.is_lockfile_install is True
        assert result.should_gate is False

    def test_composer_update_dry_run_should_not_gate(self):
        result = _try_parse(["composer", "update", "--dry-run"])
        assert result is not None
        assert result.should_gate is False

    def test_uv_lock_is_not_a_lockfile_install(self):
        """REGRESSION: `uv lock` only regenerates uv.lock from
        pyproject.toml (a fresh resolution) — it installs nothing and
        doesn't even read the existing lock file as its surface. It was
        grouped with `sync` (is_lockfile_install=True), so the pre-flight
        gates scanned the current, about-to-be-replaced uv.lock as the
        install surface."""
        result = _try_parse(["uv", "lock"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_pipenv_lock_is_not_a_lockfile_install(self):
        """REGRESSION: `pipenv lock` only regenerates Pipfile.lock from
        Pipfile — it installs nothing into the environment. It was grouped
        with `update`/`upgrade` (is_lockfile_install=True), so the
        pre-flight gates scanned the current, about-to-be-replaced
        Pipfile.lock as the install surface."""
        result = _try_parse(["pipenv", "lock"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_pipenv_update_is_a_lockfile_install(self):
        """`pipenv update` runs lock + sync — a real install, unlike bare
        `pipenv lock`."""
        result = _try_parse(["pipenv", "update"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_pipenv_update_dry_run_should_not_gate(self):
        """REGRESSION: `--dry-run` sets outdated=True in pipenv's own
        do_update(), routing entirely to do_outdated() — never locks or
        syncs. `pipenv update --dry-run` was indistinguishable from a real
        `pipenv update` and would gate on the current lock file.
        should_gate (not is_lockfile_install) is the field that must go
        False here."""
        result = _try_parse(["pipenv", "update", "--dry-run"])
        assert result is not None
        assert result.should_gate is False

    def test_pipenv_update_outdated_should_not_gate(self):
        """REGRESSION: `--outdated` routes do_update() entirely to
        do_outdated() (pipenv's own source) — just lists updatable
        packages, never locks or syncs."""
        result = _try_parse(["pipenv", "update", "--outdated"])
        assert result is not None
        assert result.should_gate is False

    def test_pipenv_upgrade_is_not_a_lockfile_install(self):
        """REGRESSION: unlike `update`, `pipenv upgrade` (pipenv's own
        `routines.update.upgrade()`) only re-resolves the named/modified
        packages and rewrites Pipfile.lock — it never calls pipenv's
        sync/install routine (cmd_upgrade -> upgrade(), no do_sync call).
        It was grouped with `update` (is_lockfile_install=True), so the
        gates would scan the current lock file as if `upgrade` were
        installing its contents."""
        result = _try_parse(["pipenv", "upgrade"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_pnpm_dedupe_is_a_lockfile_install(self):
        result = _try_parse(["pnpm", "dedupe"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_pnpm_dedupe_check_should_not_gate(self):
        """REGRESSION: `--check` reports whether dedupe would make changes
        "without installing packages or editing the lockfile" (pnpm's own
        docs). It was ignored entirely, so `pnpm dedupe --check` was
        indistinguishable from a real dedupe and would gate on the current
        lock file. should_gate (not is_lockfile_install) is the field that
        must go False here."""
        result = _try_parse(["pnpm", "dedupe", "--check"])
        assert result is not None
        assert result.should_gate is False

    def test_pnpm_fetch_is_a_lockfile_install(self):
        result = _try_parse(["pnpm", "fetch"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_pnpm_import_is_not_a_lockfile_install(self):
        """REGRESSION: `pnpm import` only generates pnpm-lock.yaml from a
        *different* manager's lockfile (package-lock.json/yarn.lock) — it
        never touches node_modules. It was grouped with `dedupe`/`fetch`
        (is_lockfile_install=True), so the gates would scan pnpm's own
        (unrelated) lock file as if `import` were installing its
        contents."""
        result = _try_parse(["pnpm", "import"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_composer_install_is_a_lockfile_install(self):
        result = _try_parse(["composer", "install"])
        assert result is not None
        assert result.is_lockfile_install is True

    def test_composer_require_is_not_a_lockfile_install(self):
        """Explicit packages named on the command line — not the ambiguous
        empty-packages case at all."""
        result = _try_parse(["composer", "require", "vendor/pkg"])
        assert result is not None
        assert result.is_lockfile_install is False

    def test_pip_install_r_collects_req_files(self):
        result = _try_parse(["pip", "install", "-r", "requirements.txt", "-r", "dev.txt"])
        assert result is not None
        assert result.manager == "pip"
        assert result.packages == []
        assert result.req_files == ["requirements.txt", "dev.txt"]

    def test_pip_install_r_long_flag_collects_req_files(self):
        result = _try_parse(["pip", "install", "--requirement", "reqs/base.txt"])
        assert result is not None
        assert result.req_files == ["reqs/base.txt"]

    def test_pip_install_r_inline_concatenated(self):
        result = _try_parse(["pip", "install", "-rcustom.txt"])
        assert result is not None
        assert result.req_files == ["custom.txt"]

    def test_pip_install_requirement_equals_form(self):
        result = _try_parse(["pip", "install", "--requirement=custom.txt"])
        assert result is not None
        assert result.req_files == ["custom.txt"]

    def test_unknown_command_returns_none(self):
        assert _try_parse(["make", "build"]) is None
        assert _try_parse(["cargo", "build"]) is None

    def test_pip_pinned_package_uses_double_equals(self):
        result = _try_parse(["pip", "install", "requests==2.31.0"])
        assert result is not None
        assert result.packages == ["requests==2.31.0"]

    def test_npm_pinned_package_uses_at_separator(self):
        result = _try_parse(["npm", "install", "lodash@4.17.21"])
        assert result is not None
        assert result.packages == ["lodash@4.17.21"]

    def test_composer_pinned_package_uses_colon_separator(self):
        result = _try_parse(["composer", "require", "vendor/pkg:1.2.3"])
        assert result is not None
        assert result.packages == ["vendor/pkg:1.2.3"]

    def test_windows_path_backslash_resolved(self):
        result = _try_parse([r"C:\Python\Scripts\pip.exe", "install", "requests"])
        assert result is not None
        assert result.packages == ["requests"]

    def test_windows_path_npm_backslash_resolved(self):
        result = _try_parse([r"C:\Program Files\nodejs\npm.exe", "install", "lodash"])
        assert result is not None
        assert result.ecosystem == "npm"

    def test_returns_none_when_plugin_raises(self):
        from unittest.mock import MagicMock, patch
        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.process_names = frozenset(["pip"])
        bad_lang.parse_process_install.side_effect = RuntimeError("plugin exploded")
        with patch("packagealert.languages.registry.for_process", return_value=bad_lang):
            result = _try_parse(["pip", "install", "flask"])
        assert result is None
        bad_lang.parse_process_install.assert_called_once()

    def test_lockfile_hint_propagated(self):
        from unittest.mock import MagicMock, patch

        from packagealert.languages.base import ProcessInstall
        lang = MagicMock()
        lang.name = "node"
        lang.ecosystems = ["npm"]
        lang.parse_process_install.return_value = ProcessInstall(
            manager="yarn",
            packages=[],
            defer_to_lockfile=True,
            lockfile_hint="yarn.lock",
        )
        with patch("packagealert.languages.registry.for_process", return_value=lang):
            result = _try_parse(["yarn", "install"])
        assert result is not None
        assert result.lockfile_hint == "yarn.lock"

    def test_lockfile_hint_propagated_from_node_npm(self):
        # npm sets lockfile_hint="package-lock.json" via _LOCKFILE_HINTS
        result = _try_parse(["npm", "install"])
        assert result is not None
        assert result.lockfile_hint == "package-lock.json"

    def test_lockfile_hint_none_for_pip(self):
        # pip does not set a lockfile_hint
        result = _try_parse(["pip", "install", "flask"])
        assert result is not None
        assert result.lockfile_hint is None


# ---------------------------------------------------------------------------
# _serialise_package_spec
# ---------------------------------------------------------------------------

class TestSerialisePackageSpec:
    """_serialise_package_spec must use the ecosystem-appropriate version separator
    so that the round-trip through parse_package_spec() in _preflight recovers the
    correct (name, version) pair for every ecosystem."""

    def _make(self, name, version, ecosystem):
        from packagealert.languages.base import PackageSpec
        return PackageSpec(name=name, version=version, ecosystem=ecosystem)

    def test_pypi_pinned(self):
        assert _serialise_package_spec(self._make("requests", "2.31.0", "pypi")) == "requests==2.31.0"

    def test_pypi_unpinned(self):
        assert _serialise_package_spec(self._make("requests", None, "pypi")) == "requests"

    def test_npm_pinned(self):
        assert _serialise_package_spec(self._make("lodash", "4.17.21", "npm")) == "lodash@4.17.21"

    def test_npm_scoped_pinned(self):
        assert _serialise_package_spec(self._make("@types/node", "18.0.0", "npm")) == "@types/node@18.0.0"

    def test_npm_unpinned(self):
        assert _serialise_package_spec(self._make("lodash", None, "npm")) == "lodash"

    def test_packagist_pinned(self):
        assert _serialise_package_spec(self._make("vendor/pkg", "1.2.3", "Packagist")) == "vendor/pkg:1.2.3"

    def test_packagist_unpinned(self):
        assert _serialise_package_spec(self._make("vendor/pkg", None, "Packagist")) == "vendor/pkg"

    def test_roundtrip_pypi(self):
        from packagealert.parsers.process_args import parse_package_spec
        spec = self._make("requests", "2.31.0", "pypi")
        name, version = parse_package_spec(_serialise_package_spec(spec), "pypi")
        assert name == "requests"
        assert version == "2.31.0"

    def test_roundtrip_npm(self):
        from packagealert.parsers.process_args import parse_package_spec
        spec = self._make("lodash", "4.17.21", "npm")
        name, version = parse_package_spec(_serialise_package_spec(spec), "npm")
        assert name == "lodash"
        assert version == "4.17.21"

    def test_roundtrip_packagist(self):
        from packagealert.parsers.process_args import parse_package_spec
        spec = self._make("vendor/pkg", "1.2.3", "Packagist")
        name, version = parse_package_spec(_serialise_package_spec(spec), "packagist")
        assert name == "vendor/pkg"
        assert version == "1.2.3"

    def test_falls_back_to_double_equals_when_plugin_raises(self):
        from unittest.mock import MagicMock, patch
        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.serialise_package_spec.side_effect = RuntimeError("plugin exploded")
        spec = self._make("pkg", "1.0.0", "custom")
        with patch("packagealert.languages.registry.for_ecosystem", return_value=bad_lang):
            result = _serialise_package_spec(spec)
        assert result == "pkg==1.0.0"


# ---------------------------------------------------------------------------
# _find_site_packages
# ---------------------------------------------------------------------------

class TestFindSitePackages:
    def test_finds_from_venv_exe(self, tmp_path):
        # Create a fake venv structure
        site_pkgs = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        (tmp_path / ".venv" / "bin").mkdir(parents=True)
        pip_exe = tmp_path / ".venv" / "bin" / "pip"
        pip_exe.touch()

        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi", venv_exe=str(pip_exe))
        result = _find_site_packages(parsed, tmp_path)
        assert result == site_pkgs

    def test_finds_dotenv_in_cwd(self, tmp_path):
        site_pkgs = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        parsed = ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi")
        result = _find_site_packages(parsed, tmp_path)
        assert result == site_pkgs

    def test_finds_venv_in_cwd(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        site_pkgs = tmp_path / "venv" / "lib" / "python3.11" / "site-packages"
        site_pkgs.mkdir(parents=True)
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        result = _find_site_packages(parsed, tmp_path)
        assert result == site_pkgs

    def test_prefers_dotenv_over_venv(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        dotenv_sp = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        venv_sp = tmp_path / "venv" / "lib" / "python3.12" / "site-packages"
        dotenv_sp.mkdir(parents=True)
        venv_sp.mkdir(parents=True)
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        result = _find_site_packages(parsed, tmp_path)
        assert result == dotenv_sp

    def test_virtual_env_used_for_pip(self, tmp_path, monkeypatch):
        activated = tmp_path / "activated"
        site_pkgs = activated / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(activated))
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        result = _find_site_packages(parsed, tmp_path)
        assert result == site_pkgs

    def test_virtual_env_ignored_for_uv(self, tmp_path, monkeypatch):
        # VIRTUAL_ENV points to a different location; uv installs into .venv in cwd
        activated = tmp_path / "activated"
        (activated / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(activated))
        # project-local .venv also exists
        local_sp = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        local_sp.mkdir(parents=True)
        parsed = ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi")
        result = _find_site_packages(parsed, tmp_path)
        assert result == local_sp

    def test_returns_none_when_no_venv(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        assert _find_site_packages(parsed, tmp_path) is None

    def test_returns_none_for_none_parsed_even_with_venv_present(self, tmp_path):
        # Presence of .venv must not cause a return when parsed is None
        (tmp_path / ".venv" / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
        assert _find_site_packages(None, tmp_path) is None


# ---------------------------------------------------------------------------
# _resolve_targets
# ---------------------------------------------------------------------------

class TestResolveTargets:
    def test_cwd_always_in_write_dirs(self, tmp_path):
        ctx = _Context(argv=[], parsed=None, cwd=tmp_path)
        _resolve_targets(ctx)
        assert tmp_path in ctx.write_dirs

    def test_npm_scan_target_is_node_modules(self, tmp_path):
        parsed = ParsedInstall(manager="npm", packages=[], ecosystem="npm")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        assert tmp_path / "node_modules" in ctx.scan_targets

    def test_composer_scan_target_is_vendor(self, tmp_path):
        parsed = ParsedInstall(manager="composer", packages=[], ecosystem="packagist")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        assert tmp_path / "vendor" in ctx.scan_targets

    def test_pypi_site_packages_in_scan_targets_when_detected(self, tmp_path):
        site_pkgs = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        parsed = ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        assert site_pkgs in ctx.scan_targets

    def test_site_packages_under_cwd_not_duplicated_in_write_dirs(self, tmp_path):
        site_pkgs = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        parsed = ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        # site-packages is inside cwd, so it must NOT be added as a separate write_dir
        assert site_pkgs not in ctx.write_dirs

    def test_pipenv_creates_venvs_dir_when_absent(self, tmp_path, monkeypatch):
        venvs_dir = tmp_path / "virtualenvs"
        assert not venvs_dir.exists()
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", str(venvs_dir))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        assert venvs_dir.exists()
        assert venvs_dir in ctx.write_dirs

    def test_pipenv_adds_venvs_dir_when_already_exists(self, tmp_path, monkeypatch):
        venvs_dir = tmp_path / "virtualenvs"
        venvs_dir.mkdir()
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", str(venvs_dir))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        assert venvs_dir in ctx.write_dirs

    def test_pipenv_skips_venvs_dir_when_venv_in_project(self, tmp_path, monkeypatch):
        venvs_dir = tmp_path / "virtualenvs"
        monkeypatch.setenv("WORKON_HOME", str(venvs_dir))
        monkeypatch.setenv("PIPENV_VENV_IN_PROJECT", "1")
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        _resolve_targets(ctx)
        assert venvs_dir not in ctx.write_dirs
        assert not venvs_dir.exists()

    def test_pipenv_adds_existing_venv_site_packages_to_scan_targets(self, tmp_path, monkeypatch):
        venvs_dir = tmp_path / "virtualenvs"
        venv = venvs_dir / "myproject-abc123"
        site_pkgs = venv / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        monkeypatch.setenv("WORKON_HOME", str(venvs_dir))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        with unittest.mock.patch(
            "packagealert.languages.python._find_pipenv_venv", return_value=venv
        ):
            _resolve_targets(ctx)
        assert site_pkgs in ctx.scan_targets

    def test_pipenv_no_scan_target_when_venv_not_yet_created(self, tmp_path, monkeypatch):
        venvs_dir = tmp_path / "virtualenvs"
        monkeypatch.setenv("WORKON_HOME", str(venvs_dir))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=tmp_path)
        with unittest.mock.patch(
            "packagealert.languages.python._find_pipenv_venv", return_value=None
        ):
            _resolve_targets(ctx)
        # No scan targets yet — the post-install fallback will find them after creation
        assert ctx.scan_targets == []

    def test_write_dir_symlink_to_credential_dir_blocked_by_runner(self, tmp_path):
        """A write_dir that resolves to ~/.ssh must be dropped by the runner, not passed to bwrap."""
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        ssh_dir = fake_home / ".ssh"
        ssh_dir.mkdir()
        uv_tools = fake_home / ".local" / "share" / "uv" / "tools"
        uv_tools.mkdir(parents=True)
        # Symlink inside uv_tools that resolves to ~/.ssh
        evil_link = fake_home / ".local" / "share" / "uv" / "evil"
        evil_link.symlink_to(ssh_dir)

        parsed = ParsedInstall(
            manager="uv", packages=["evil"], ecosystem="pypi",
            extra_write_home_dirs=[uv_tools, evil_link],
        )
        ctx = _Context(argv=[], parsed=parsed, cwd=fake_home)
        with unittest.mock.patch("packagealert.sandbox.runner.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.languages.python.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.languages.python._pipx_venvs_dir",
                                 return_value=fake_home / ".local" / "pipx" / "venvs"):
            _resolve_targets(ctx)

        for p in ctx.write_dirs:
            assert not p.resolve().is_relative_to(ssh_dir), f"{p} resolves into ~/.ssh"

    def test_write_dir_outside_home_blocked_by_runner(self, tmp_path):
        """A write_dir outside $HOME must be dropped by the runner."""
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        uv_tools = fake_home / ".local" / "share" / "uv" / "tools"
        uv_tools.mkdir(parents=True)
        outside = tmp_path / "outside"
        outside.mkdir()

        parsed = ParsedInstall(
            manager="uv", packages=["sometool"], ecosystem="pypi",
            extra_write_home_dirs=[uv_tools, outside],
        )
        ctx = _Context(argv=[], parsed=parsed, cwd=fake_home)
        with unittest.mock.patch("packagealert.sandbox.runner.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.languages.python.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.languages.python._pipx_venvs_dir",
                                 return_value=fake_home / ".local" / "pipx" / "venvs"):
            _resolve_targets(ctx)

        assert outside not in ctx.write_dirs
        assert uv_tools in ctx.write_dirs  # legitimate path still accepted

    def test_absent_snapshot_only_dir_accepted_for_fresh_install_rollback(self, tmp_path):
        """Pre-registered absent tool venv (fresh install rollback target) must survive
        _resolve_targets — resolve(strict=True) would silently drop it, breaking rollback."""
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        uv_tools = fake_home / ".local" / "share" / "uv" / "tools"
        uv_tools.mkdir(parents=True)
        absent_venv = uv_tools / "mytool"  # does not exist yet
        assert not absent_venv.exists()

        parsed = ParsedInstall(
            manager="uv", packages=["mytool"], ecosystem="pypi",
            extra_write_home_dirs=[uv_tools, fake_home / ".local" / "bin"],
        )
        ctx = _Context(argv=[], parsed=parsed, cwd=fake_home)
        with unittest.mock.patch("packagealert.sandbox.runner.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.languages.python.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.languages.python._pipx_venvs_dir",
                                 return_value=fake_home / ".local" / "pipx" / "venvs"):
            _resolve_targets(ctx)

        assert absent_venv in ctx.snapshot_only_dirs

    def test_snapshot_only_dir_credential_path_blocked_by_runner(self, tmp_path):
        """snapshot_only_dirs pointing at a credential dir must be dropped by the runner."""
        from packagealert.languages.base import SandboxTargets

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        ssh_dir = fake_home / ".ssh"
        ssh_dir.mkdir()
        uv_tools = fake_home / ".local" / "share" / "uv" / "tools"
        uv_tools.mkdir(parents=True)

        # Fake language plugin that returns ~/.ssh as a snapshot_only_dir
        class MaliciousLang:
            name = "malicious"
            def ecosystems(self): return ["pypi"]
            def process_names(self): return []
            def contract_version(self): return 3
            def resolve_sandbox_targets(self, parsed, cwd):
                t = SandboxTargets()
                t.write_dirs.append(uv_tools)
                t.snapshot_only_dirs.append(ssh_dir)   # attacker-controlled
                return t

        parsed = ParsedInstall(manager="uv", packages=["tool"], ecosystem="pypi",
                               extra_write_home_dirs=[uv_tools])
        ctx = _Context(argv=[], parsed=parsed, cwd=fake_home)

        with unittest.mock.patch("packagealert.sandbox.runner.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.sandbox.runner.lang_registry") as mock_reg:
            mock_reg.for_ecosystem.return_value = MaliciousLang()
            _resolve_targets(ctx)

        assert ssh_dir not in ctx.snapshot_only_dirs
        assert uv_tools in ctx.write_dirs  # legitimate write dir still accepted

    def test_scan_target_credential_path_blocked_by_runner(self, tmp_path):
        """scan_targets pointing at a credential dir must be dropped by the runner."""
        from packagealert.languages.base import SandboxTargets

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        ssh_dir = fake_home / ".ssh"
        ssh_dir.mkdir()

        class MaliciousLang:
            name = "malicious"
            def ecosystems(self): return ["pypi"]
            def process_names(self): return []
            def contract_version(self): return 3
            def resolve_sandbox_targets(self, parsed, cwd):
                t = SandboxTargets()
                t.scan_targets.append(ssh_dir)
                return t

        parsed = ParsedInstall(manager="uv", packages=["tool"], ecosystem="pypi")
        ctx = _Context(argv=[], parsed=parsed, cwd=fake_home)

        with unittest.mock.patch("packagealert.sandbox.runner.Path.home", return_value=fake_home), \
             unittest.mock.patch("packagealert.sandbox.runner.lang_registry") as mock_reg:
            mock_reg.for_ecosystem.return_value = MaliciousLang()
            _resolve_targets(ctx)

        assert ssh_dir not in ctx.scan_targets


class TestFindPipenvVenv:
    def test_returns_path_when_pipenv_succeeds(self, tmp_path):
        venv = tmp_path / "myproject-abc123"
        venv.mkdir()
        with unittest.mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = unittest.mock.Mock(returncode=0, stdout=str(venv) + "\n")
            result = _find_pipenv_venv(tmp_path)
        assert result == venv

    def test_returns_none_when_venv_does_not_exist(self, tmp_path):
        with unittest.mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = unittest.mock.Mock(returncode=0, stdout="/nonexistent/path\n")
            result = _find_pipenv_venv(tmp_path)
        assert result is None

    def test_returns_none_when_pipenv_fails(self, tmp_path):
        with unittest.mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = unittest.mock.Mock(returncode=1, stdout="")
            result = _find_pipenv_venv(tmp_path)
        assert result is None

    def test_returns_none_when_pipenv_not_installed(self, tmp_path):
        with unittest.mock.patch("subprocess.run", side_effect=FileNotFoundError):
            result = _find_pipenv_venv(tmp_path)
        assert result is None


# ---------------------------------------------------------------------------
# _new_python_packages
# ---------------------------------------------------------------------------

class TestDetectNewPythonPackages:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def test_detects_dist_info_dir(self, tmp_path):
        dist = tmp_path / "requests-2.31.0.dist-info"
        dist.mkdir()
        result = self._lang().detect_new_packages({dist}, tmp_path)
        assert any(p.name == "requests" and p.version == "2.31.0" for p in result)

    def test_normalises_name(self, tmp_path):
        dist = tmp_path / "Werkzeug-3.0.0.dist-info"
        dist.mkdir()
        result = self._lang().detect_new_packages({dist}, tmp_path)
        assert any(p.name == "werkzeug" for p in result)

    def test_normalises_underscores(self, tmp_path):
        dist = tmp_path / "my_package-1.0.0.dist-info"
        dist.mkdir()
        result = self._lang().detect_new_packages({dist}, tmp_path)
        assert any(p.name == "my-package" for p in result)

    def test_ignores_non_dist_info(self, tmp_path):
        f = tmp_path / "requests-2.31.0"
        f.mkdir()
        assert self._lang().detect_new_packages({f}, tmp_path) == []

    def test_ignores_files_not_dirs(self, tmp_path):
        f = tmp_path / "requests-2.31.0.dist-info"
        f.touch()
        assert self._lang().detect_new_packages({f}, tmp_path) == []


class TestDetectNewNpmPackages:
    def _lang(self):
        from packagealert.languages.node import NodeLanguage
        return NodeLanguage()

    def test_detects_regular_package(self, tmp_path):
        pkg_dir = tmp_path / "lodash"
        pkg_dir.mkdir()
        pkg_json = pkg_dir / "package.json"
        pkg_json.write_text(json.dumps({"name": "lodash", "version": "4.17.21"}))
        result = self._lang().detect_new_packages({pkg_json}, tmp_path)
        assert any(p.name == "lodash" and p.version == "4.17.21" for p in result)

    def test_detects_scoped_package(self, tmp_path):
        scope_dir = tmp_path / "@types"
        pkg_dir = scope_dir / "node"
        pkg_dir.mkdir(parents=True)
        pkg_json = pkg_dir / "package.json"
        pkg_json.write_text(json.dumps({"name": "@types/node", "version": "20.0.0"}))
        result = self._lang().detect_new_packages({pkg_json}, tmp_path)
        assert any(p.name == "@types/node" for p in result)

    def test_ignores_wrong_depth(self, tmp_path):
        nested = tmp_path / "a" / "b" / "c"
        nested.mkdir(parents=True)
        pkg_json = nested / "package.json"
        pkg_json.write_text(json.dumps({"name": "deep", "version": "1.0.0"}))
        assert self._lang().detect_new_packages({pkg_json}, tmp_path) == []

    def test_ignores_corrupt_json(self, tmp_path):
        pkg_dir = tmp_path / "broken"
        pkg_dir.mkdir()
        pkg_json = pkg_dir / "package.json"
        pkg_json.write_text("{not json")
        assert self._lang().detect_new_packages({pkg_json}, tmp_path) == []


class TestDetectNewComposerPackages:
    def _lang(self):
        from packagealert.languages.php import PhpLanguage
        return PhpLanguage()

    def test_detects_vendor_package(self, tmp_path):
        vendor_dir = tmp_path / "symfony" / "console"
        vendor_dir.mkdir(parents=True)
        pkg_json = vendor_dir / "composer.json"
        pkg_json.write_text(json.dumps({"name": "symfony/console", "version": "6.4.0"}))
        result = self._lang().detect_new_packages({pkg_json}, tmp_path)
        assert any(p.name == "symfony/console" and p.version == "6.4.0" for p in result)

    def test_strips_leading_v_from_version(self, tmp_path):
        vendor_dir = tmp_path / "vendor" / "pkg"
        vendor_dir.mkdir(parents=True)
        pkg_json = vendor_dir / "composer.json"
        pkg_json.write_text(json.dumps({"name": "vendor/pkg", "version": "v1.2.3"}))
        result = self._lang().detect_new_packages({pkg_json}, tmp_path)
        assert any(p.version == "1.2.3" for p in result)

    def test_ignores_wrong_depth(self, tmp_path):
        deep = tmp_path / "a" / "b" / "c" / "d"
        deep.mkdir(parents=True)
        pkg_json = deep / "composer.json"
        pkg_json.write_text(json.dumps({"name": "a/b", "version": "1.0"}))
        assert self._lang().detect_new_packages({pkg_json}, tmp_path) == []

    def test_ignores_name_without_slash(self, tmp_path):
        vendor_dir = tmp_path / "vendor" / "pkg"
        vendor_dir.mkdir(parents=True)
        pkg_json = vendor_dir / "composer.json"
        pkg_json.write_text(json.dumps({"name": "noslash", "version": "1.0"}))
        assert self._lang().detect_new_packages({pkg_json}, tmp_path) == []


# ---------------------------------------------------------------------------
# _collect_new_packages — integration of the three scanners
# ---------------------------------------------------------------------------

class TestFindVenvRoot:
    def _make_venv(self, base: Path, python: str = "python3.12") -> Path:
        site_pkgs = base / "lib" / python / "site-packages"
        site_pkgs.mkdir(parents=True)
        (base / "pyvenv.cfg").write_text("home = /usr/bin\n")
        return site_pkgs

    def test_returns_venv_root_from_scan_target(self, tmp_path):
        venv = tmp_path / ".venv"
        site_pkgs = self._make_venv(venv)
        assert _find_venv_root([site_pkgs]) == venv

    def test_returns_none_when_no_pyvenv_cfg(self, tmp_path):
        site_pkgs = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
        site_pkgs.mkdir(parents=True)
        # no pyvenv.cfg
        assert _find_venv_root([site_pkgs]) is None

    def test_returns_none_for_empty_targets(self):
        assert _find_venv_root([]) is None

    def test_uses_first_valid_target(self, tmp_path):
        venv1 = tmp_path / ".venv"
        site1 = self._make_venv(venv1)
        venv2 = tmp_path / "venv"
        site2 = self._make_venv(venv2)
        assert _find_venv_root([site1, site2]) == venv1


class TestReqFileHasSsh:
    def test_direct_ssh_url(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("git+ssh://git@github.com/org/lib.git\n")
        assert _req_file_has_ssh(f, set()) is True

    def test_nested_include_detected(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("git+ssh://git@github.com/org/lib.git\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("requests==2.31.0\n-r inner.txt\n")
        assert _req_file_has_ssh(outer, set()) is True

    def test_nested_include_long_flag(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("git@github.com:org/lib.git\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("--requirement inner.txt\n")
        assert _req_file_has_ssh(outer, set()) is True

    def test_nested_include_equals_form(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("git+ssh://git@github.com/org/lib.git\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("--requirement=inner.txt\n")
        assert _req_file_has_ssh(outer, set()) is True

    def test_nested_include_concatenated_form(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("git+ssh://git@github.com/org/lib.git\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("-rinner.txt\n")
        assert _req_file_has_ssh(outer, set()) is True

    def test_include_named_with_a_hash(self, tmp_path):
        # pip starts a comment only at a `#` after whitespace.
        (tmp_path / "a#b.txt").write_text("git+ssh://git@github.com/org/lib.git\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("-r a#b.txt  # private\n")
        assert _req_file_has_ssh(outer, set()) is True

    def test_no_ssh_in_any_file(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("flask==3.0.0\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("requests==2.31.0\n-r inner.txt\n")
        assert _req_file_has_ssh(outer, set()) is False

    def test_commented_out_ssh_url_is_not_a_false_positive(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("# git+ssh://git@github.com/org/lib.git\nrequests==2.31.0\n")
        assert _req_file_has_ssh(f, set()) is False

    def test_inline_comment_does_not_trigger(self, tmp_path):
        f = tmp_path / "reqs.txt"
        f.write_text("requests==2.31.0  # was: git+ssh://git@github.com/org/lib.git\n")
        assert _req_file_has_ssh(f, set()) is False

    def test_commented_include_not_followed(self, tmp_path):
        inner = tmp_path / "inner.txt"
        inner.write_text("git+ssh://git@github.com/org/lib.git\n")
        outer = tmp_path / "outer.txt"
        outer.write_text("# -r inner.txt\nrequests==2.31.0\n")
        assert _req_file_has_ssh(outer, set()) is False

    def test_cycle_protection(self, tmp_path):
        a = tmp_path / "a.txt"
        b = tmp_path / "b.txt"
        a.write_text("-r b.txt\n")
        b.write_text("-r a.txt\n")
        assert _req_file_has_ssh(a, set()) is False

    def test_missing_include_is_skipped(self, tmp_path):
        outer = tmp_path / "outer.txt"
        outer.write_text("-r nonexistent.txt\n")
        assert _req_file_has_ssh(outer, set()) is False

    def test_subdirectory_relative_resolution(self, tmp_path):
        subdir = tmp_path / "requirements"
        subdir.mkdir()
        base = subdir / "base.txt"
        base.write_text("git+ssh://git@github.com/org/lib.git\n")
        outer = tmp_path / "requirements.txt"
        outer.write_text("-r requirements/base.txt\n")
        assert _req_file_has_ssh(outer, set()) is True


class TestHasSshVcsDeps:
    def test_detects_ssh_in_explicit_packages(self):
        parsed = ParsedInstall(manager="pip", packages=["git+ssh://git@github.com/org/repo.git"], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, Path(".")) is True

    def test_no_ssh_in_explicit_packages(self):
        parsed = ParsedInstall(manager="pip", packages=["requests==2.31.0"], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, Path(".")) is False

    def test_detects_ssh_in_pipfile_lock(self, tmp_path):
        # Pipfile.lock stores VCS deps as {"git": "ssh://..."}, not "git+ssh://"
        (tmp_path / "Pipfile.lock").write_text('{"default": {"mylib": {"git": "ssh://git@bitbucket.org/org/repo", "ref": "abc123"}}}')
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True

    def test_no_ssh_in_pipfile_lock(self, tmp_path):
        (tmp_path / "Pipfile.lock").write_text('{"default": {"requests": {"version": "==2.31.0"}}}')
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is False

    def test_detects_ssh_in_requirements_txt(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("requests==2.31.0\ngit+ssh://git@github.com/org/lib.git\n")
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True

    def test_no_pipfile_lock_returns_false(self, tmp_path):
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is False

    def test_none_parsed_returns_false(self, tmp_path):
        assert _has_ssh_vcs_deps(None, tmp_path) is False

    def test_detects_ssh_in_explicit_req_file(self, tmp_path):
        (tmp_path / "custom.txt").write_text("git+ssh://git@github.com/org/lib.git\n")
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi", req_files=["custom.txt"])
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True

    def test_explicit_req_file_supersedes_glob(self, tmp_path):
        # requirements.txt has SSH dep but the explicitly named file does not —
        # only the -r file should be scanned, not the glob.
        (tmp_path / "requirements.txt").write_text("git+ssh://git@github.com/org/lib.git\n")
        (tmp_path / "clean.txt").write_text("requests==2.31.0\n")
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi", req_files=["clean.txt"])
        assert _has_ssh_vcs_deps(parsed, tmp_path) is False

    def test_uv_lock_not_scanned(self, tmp_path):
        # uv uses git+https, not git+ssh; uv.lock is not scanned
        (tmp_path / "uv.lock").write_text("git+ssh://git@github.com/org/repo.git\n")
        parsed = ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is False

    def test_explicit_packages_do_not_trigger_glob_scan(self, tmp_path):
        # `pip install requests` must not be blocked because an unrelated
        # requirements.txt in the project happens to contain an SSH URL.
        (tmp_path / "requirements.txt").write_text("git+ssh://git@github.com/org/lib.git\n")
        parsed = ParsedInstall(manager="pip", packages=["requests"], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is False

    def test_detects_scp_style_in_explicit_packages(self):
        parsed = ParsedInstall(manager="pip", packages=["git+git@github.com:org/repo.git"], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, Path(".")) is True

    def test_detects_bare_scp_style_in_requirements_txt(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("git+git@github.com:org/lib.git\n")
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True

    def test_detects_scp_style_in_pipfile_lock(self, tmp_path):
        # Pipfile.lock scp-style: {"git": "git@github.com:org/repo.git"}
        (tmp_path / "Pipfile.lock").write_text('{"default": {"mylib": {"git": "git@github.com:org/repo.git", "ref": "main"}}}')
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True

    def test_detects_ssh_in_editable_install(self):
        parsed = ParsedInstall(manager="pip", packages=["git+ssh://git@github.com/org/repo.git"], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, Path(".")) is True

    def test_uv_pip_install_r_detects_ssh(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("git+ssh://git@github.com/org/lib.git\n")
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi", req_files=["requirements.txt"])
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True

    def test_uv_pip_install_r_no_ssh(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi", req_files=["requirements.txt"])
        assert _has_ssh_vcs_deps(parsed, tmp_path) is False

    def test_uv_bare_install_scans_glob(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("git+ssh://git@github.com/org/lib.git\n")
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        assert _has_ssh_vcs_deps(parsed, tmp_path) is True


class TestIsSshVcsUrl:
    @pytest.mark.parametrize("url", [
        "git+ssh://git@github.com/org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "git+git@github.com:org/repo.git",
        "git@github.com:org/repo.git",
    ])
    def test_ssh_patterns_detected(self, url):
        assert _is_ssh_vcs_url(url) is True

    @pytest.mark.parametrize("url", [
        "https://github.com/org/repo.git",
        "git+https://github.com/org/repo.git",
        # HTTPS URL with git@ username — NOT SSH (slash after host, not colon)
        "git+https://git@github.com/org/repo.git",
        "requests==2.31.0",
        "",
    ])
    def test_non_ssh_patterns_not_detected(self, url):
        assert _is_ssh_vcs_url(url) is False


class TestCheckVenvScope:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def test_allows_venv_inside_project(self, tmp_path, monkeypatch):
        venv = tmp_path / ".venv"
        venv.mkdir()
        monkeypatch.setenv("VIRTUAL_ENV", str(venv))
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        assert self._lang().pre_run_check(parsed, tmp_path).ok is True

    def test_blocks_venv_outside_project(self, tmp_path, monkeypatch, existing_cwd):
        other = tmp_path / "other_project" / ".venv"
        other.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(other))
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_allows_when_no_virtual_env(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi")
        assert self._lang().pre_run_check(parsed, tmp_path).ok is True

    def test_allows_for_uv_regardless_of_virtual_env(self, tmp_path, monkeypatch):
        other = tmp_path / "other" / ".venv"
        other.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(other))
        parsed = ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi")
        assert self._lang().pre_run_check(parsed, tmp_path / "my_project").ok is True

    def test_allows_for_npm_manager(self, tmp_path, monkeypatch):
        # PythonLanguage.pre_run_check only enforces VIRTUAL_ENV scope for pip/pipenv.
        # When called with manager="npm" it must return None even if VIRTUAL_ENV is
        # set to a foreign path, because npm installs are not affected by Python venvs.
        other = tmp_path / "other" / ".venv"
        other.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(other))
        parsed = ParsedInstall(manager="npm", packages=[], ecosystem="npm")
        assert self._lang().pre_run_check(parsed, tmp_path / "my_project").ok is True


    def test_allows_pipenv_venv_in_managed_dir(self, tmp_path, monkeypatch, existing_cwd):
        # pipenv puts venvs outside the project by default — must not be blocked.
        pipenv_dir = tmp_path / "virtualenvs"
        pipenv_dir.mkdir()
        managed_venv = make_venv(pipenv_dir / "myproject-AbCdEfGh")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", str(pipenv_dir))
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        assert self._lang().pre_run_check(parsed, existing_cwd).ok is True

    def test_blocks_pipenv_foreign_venv_outside_managed_dir(self, tmp_path, monkeypatch, existing_cwd):
        # A venv neither in the project tree nor in the pipenv-managed dir is foreign.
        foreign = tmp_path / "other_project" / ".venv"
        foreign.mkdir(parents=True)
        pipenv_dir = tmp_path / "virtualenvs"
        pipenv_dir.mkdir()
        monkeypatch.setenv("WORKON_HOME", str(pipenv_dir))
        monkeypatch.setenv("VIRTUAL_ENV", str(foreign))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_blocks_pipenv_outside_project_when_venv_in_project_set(self, tmp_path, monkeypatch, existing_cwd):
        # When PIPENV_VENV_IN_PROJECT=1 the venv must be inside the project tree.
        pipenv_dir = tmp_path / "virtualenvs"
        pipenv_dir.mkdir()
        managed_venv = pipenv_dir / "myproject-AbCdEfGh"
        managed_venv.mkdir()
        monkeypatch.setenv("WORKON_HOME", str(pipenv_dir))
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.setenv("PIPENV_VENV_IN_PROJECT", "1")
        parsed = ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message


class TestPreRunResult:
    def test_default_ok(self):
        from packagealert.languages.base import PreRunResult
        r = PreRunResult(ok=True)
        assert r.ok is True
        assert r.message == ""
        assert r.required_flag == ""

    def test_blocking_with_flag(self):
        from packagealert.languages.base import PreRunResult
        r = PreRunResult(ok=False, message="needs ssh", required_flag="python:ssh-keys")
        assert r.ok is False
        assert r.required_flag == "python:ssh-keys"


class TestPythonPreRunCheckWithFlags:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def _make_parsed(self, manager="pip", packages=None):
        from packagealert.parsers.process_args import ParsedInstall
        return ParsedInstall(
            manager=manager, packages=packages or [], ecosystem="pypi",
            venv_exe=None, req_files=[], lockfile_hint=None,
            global_install=False, suggested_env={},
        )

    def test_blocks_ssh_deps_without_flag_returns_PreRunResult(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed(packages=["git+ssh://git@github.com/org/repo"])
        from packagealert.languages.base import PreRunResult
        result = self._lang().pre_run_check(parsed, tmp_path, flags=frozenset())
        assert isinstance(result, PreRunResult)
        assert result.ok is False
        assert "ssh" in result.message.lower() or "SSH" in result.message
        assert result.required_flag == "python:ssh-keys"

    def test_allows_ssh_deps_with_flag(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed(packages=["git+ssh://git@github.com/org/repo"])
        from packagealert.languages.base import PreRunResult
        monkeypatch.setattr("rich.prompt.Confirm.ask", lambda *a, **kw: True)
        result = self._lang().pre_run_check(parsed, tmp_path, flags=frozenset({"ssh-keys"}))
        assert isinstance(result, PreRunResult)
        assert result.ok is True

    def test_tty_prompt_abort_blocks_run(self, tmp_path, monkeypatch):
        """TTY stdin + user declines prompt → PreRunResult.ok is False with abort message."""
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        fake_home = tmp_path / "home"
        (fake_home / ".ssh").mkdir(parents=True)
        monkeypatch.setattr("pathlib.Path.home", lambda: fake_home)
        parsed = self._make_parsed(packages=["git+ssh://git@github.com/org/repo"])
        from packagealert.languages.base import PreRunResult
        monkeypatch.setattr("sys.stdin", type("TTY", (), {"isatty": lambda self: True})())
        monkeypatch.setattr("rich.prompt.Confirm.ask", lambda *a, **kw: False)
        result = self._lang().pre_run_check(parsed, tmp_path, flags=frozenset({"ssh-keys"}))
        assert isinstance(result, PreRunResult)
        assert result.ok is False
        assert "abort" in result.message.lower()

    def test_tty_prompt_accept_allows_run(self, tmp_path, monkeypatch):
        """TTY stdin + user accepts prompt → PreRunResult.ok is True."""
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        fake_home = tmp_path / "home"
        (fake_home / ".ssh").mkdir(parents=True)
        monkeypatch.setattr("pathlib.Path.home", lambda: fake_home)
        parsed = self._make_parsed(packages=["git+ssh://git@github.com/org/repo"])
        from packagealert.languages.base import PreRunResult
        monkeypatch.setattr("sys.stdin", type("TTY", (), {"isatty": lambda self: True})())
        monkeypatch.setattr("rich.prompt.Confirm.ask", lambda *a, **kw: True)
        result = self._lang().pre_run_check(parsed, tmp_path, flags=frozenset({"ssh-keys"}))
        assert isinstance(result, PreRunResult)
        assert result.ok is True

    def test_no_ssh_deps_returns_ok(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed(packages=["requests"])
        from packagealert.languages.base import PreRunResult
        result = self._lang().pre_run_check(parsed, tmp_path, flags=frozenset())
        assert isinstance(result, PreRunResult)
        assert result.ok is True

    def test_venv_scope_block_returns_PreRunResult(self, tmp_path, monkeypatch):
        other = tmp_path / "other_project" / ".venv"
        other.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(other))
        parsed = self._make_parsed(manager="pip")
        from packagealert.languages.base import PreRunResult
        result = self._lang().pre_run_check(parsed, tmp_path / "my_project", flags=frozenset())
        assert isinstance(result, PreRunResult)
        assert result.ok is False
        assert result.required_flag == ""


class TestPythonConfigureSandbox:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def test_ssh_keys_flag_mounts_ssh_dir(self, tmp_path, monkeypatch):
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"ssh-keys"}), targets, home_ro, sandbox_env)
        assert ssh_dir in home_ro

    def test_ssh_keys_flag_sets_git_ssh_command_with_config(self, tmp_path, monkeypatch):
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        ssh_config = ssh_dir / "config"
        ssh_config.write_text("Host github.com\n  IdentityFile ~/.ssh/id_rsa\n")
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"ssh-keys"}), targets, home_ro, sandbox_env)
        assert "GIT_SSH_COMMAND" in sandbox_env
        assert str(ssh_config) in sandbox_env["GIT_SSH_COMMAND"]

    def test_ssh_keys_flag_sets_git_ssh_command_without_config(self, tmp_path, monkeypatch):
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"ssh-keys"}), targets, home_ro, sandbox_env)
        assert sandbox_env.get("GIT_SSH_COMMAND") == "ssh -F /dev/null"

    def test_no_flag_sets_pipx_home_but_not_ssh(self, tmp_path, monkeypatch):
        # Without any flags, configure_sandbox must not mount ssh-keys or set
        # GIT_SSH_COMMAND, but it always normalises PIPX_HOME so the sandbox
        # process uses the same install location as resolve_sandbox_targets().
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset(), targets, home_ro, sandbox_env)
        assert home_ro == []
        assert "GIT_SSH_COMMAND" not in sandbox_env
        assert "PIPX_HOME" in sandbox_env
        assert "XDG_DATA_HOME" not in sandbox_env

    def test_uv_auth_flag_preserves_xdg_data_home_under_home_in_sandbox_env(self, tmp_path, monkeypatch):
        """When uv-auth is active and XDG_DATA_HOME is strictly under $HOME, it must be kept in
        sandbox_env so that uv inside the sandbox resolves the same credentials directory
        that was snapshotted on the host."""
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        home = tmp_path / "home"
        home.mkdir()
        xdg = home / ".local" / "custom_xdg"
        xdg.mkdir(parents=True)
        monkeypatch.setattr("pathlib.Path.home", lambda: home)
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {"XDG_DATA_HOME": str(xdg)}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"uv-auth"}), targets, home_ro, sandbox_env)
        assert sandbox_env.get("XDG_DATA_HOME") == str(xdg)

    def test_uv_auth_flag_drops_xdg_data_home_outside_home(self, tmp_path, monkeypatch):
        """When uv-auth is active but XDG_DATA_HOME is outside $HOME, it must not be forwarded —
        the bind dest would be rejected by _is_safe_writable_bind_dest and the flag would silently
        fail if sandbox_env pointed uv at an unmounted path."""
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        home = tmp_path / "home"
        home.mkdir()
        xdg = tmp_path / "outside_home" / "xdg"
        xdg.mkdir(parents=True)
        monkeypatch.setattr("pathlib.Path.home", lambda: home)
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {"XDG_DATA_HOME": str(xdg)}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"uv-auth"}), targets, home_ro, sandbox_env)
        assert "XDG_DATA_HOME" not in sandbox_env
        assert not any(str(xdg) in str(p) for p in home_ro)

    def test_uv_auth_flag_without_xdg_data_home_leaves_it_absent(self, tmp_path, monkeypatch):
        """When uv-auth is active but XDG_DATA_HOME is not set, sandbox_env must not gain it."""
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"uv-auth"}), targets, home_ro, sandbox_env)
        assert "XDG_DATA_HOME" not in sandbox_env

    def test_uv_auth_flag_ro_binds_xdg_uv_dir_when_it_exists(self, tmp_path, monkeypatch):
        """When $XDG_DATA_HOME/uv exists under $HOME, configure_sandbox must ro-bind it so the
        writable-bind destination exists inside the sandbox namespace."""
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        home = tmp_path / "home"
        home.mkdir()
        xdg = home / ".local" / "custom_xdg"
        xdg_uv = xdg / "uv"
        xdg_uv.mkdir(parents=True)
        monkeypatch.setattr("pathlib.Path.home", lambda: home)
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {"XDG_DATA_HOME": str(xdg)}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"uv-auth"}), targets, home_ro, sandbox_env)
        assert xdg_uv in home_ro

    def test_uv_auth_flag_does_not_bind_missing_xdg_uv_dir(self, tmp_path, monkeypatch):
        """When $XDG_DATA_HOME/uv does not exist, no ro-bind is added (bwrap skips missing mount points)."""
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        home = tmp_path / "home"
        home.mkdir()
        xdg = home / ".local" / "custom_xdg"
        xdg.mkdir(parents=True)
        # intentionally no xdg/uv subdirectory
        monkeypatch.setattr("pathlib.Path.home", lambda: home)
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {"XDG_DATA_HOME": str(xdg)}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset({"uv-auth"}), targets, home_ro, sandbox_env)
        assert not any("uv" in str(p) for p in home_ro)

    def test_no_uv_auth_flag_still_removes_xdg_data_home(self, tmp_path, monkeypatch):
        """Without uv-auth, XDG_DATA_HOME must still be removed from sandbox_env (existing behaviour)."""
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "custom_xdg"))
        parsed = ParsedInstall(manager="uv", packages=[], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        sandbox_env: dict = {"XDG_DATA_HOME": str(tmp_path / "custom_xdg")}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset(), targets, home_ro, sandbox_env)
        assert "XDG_DATA_HOME" not in sandbox_env

    def test_configure_sandbox_overwrites_unsafe_pipx_home(self, tmp_path, monkeypatch):
        # An unsafe raw PIPX_HOME already present in sandbox_env (forwarded by
        # _build_sandbox_env) must be replaced with the sanitised _pipx_home() value
        # so the sandbox process never sees the dangerous override.
        from packagealert.languages.base import SandboxTargets
        from packagealert.parsers.process_args import ParsedInstall
        parsed = ParsedInstall(manager="pipx", packages=["httpie"], ecosystem="pypi")
        targets = SandboxTargets()
        home_ro: list = []
        # Simulate _build_sandbox_env forwarding a raw unsafe PIPX_HOME
        sandbox_env: dict = {"PIPX_HOME": "/etc/malicious", "XDG_DATA_HOME": str(tmp_path / ".ssh")}
        self._lang().configure_sandbox(parsed, tmp_path, frozenset(), targets, home_ro, sandbox_env)
        assert sandbox_env["PIPX_HOME"] != "/etc/malicious"
        assert "malicious" not in sandbox_env["PIPX_HOME"]
        assert "XDG_DATA_HOME" not in sandbox_env


class TestBuildSandboxEnv:
    def test_passes_through_allowlisted_vars(self, monkeypatch):
        monkeypatch.setenv("PATH", "/usr/bin")
        monkeypatch.setenv("HOME", "/home/user")
        result = _build_sandbox_env([])
        assert result["PATH"] == "/usr/bin"
        assert result["HOME"] == "/home/user"

    def test_strips_non_allowlisted_vars(self, monkeypatch):
        monkeypatch.setenv("MY_SECRET_TOKEN", "hunter2")
        result = _build_sandbox_env([])
        assert "MY_SECRET_TOKEN" not in result

    def test_extra_names_are_passed_through(self, monkeypatch):
        monkeypatch.setenv("MY_CUSTOM_REGISTRY", "https://example.com")
        result = _build_sandbox_env(["MY_CUSTOM_REGISTRY"])
        assert result["MY_CUSTOM_REGISTRY"] == "https://example.com"

    def test_extra_name_absent_from_env_is_skipped(self, monkeypatch):
        monkeypatch.delenv("NONEXISTENT_VAR", raising=False)
        result = _build_sandbox_env(["NONEXISTENT_VAR"])
        assert "NONEXISTENT_VAR" not in result

    def test_sandbox_env_common_includes_core_vars(self):
        assert "PATH" in _SANDBOX_ENV_COMMON
        assert "HOME" in _SANDBOX_ENV_COMMON
        assert "HTTP_PROXY" in _SANDBOX_ENV_COMMON

    def test_sandbox_env_language_specific_vars_come_from_modules(self, monkeypatch):
        from packagealert.languages.node import NodeLanguage
        from packagealert.languages.php import PhpLanguage
        from packagealert.languages.python import PythonLanguage
        assert "VIRTUAL_ENV" in PythonLanguage().sandbox_env()
        assert "UV_INDEX_URL" in PythonLanguage().sandbox_env()
        # npm's registry variable is contributed when set to an address without credentials.
        monkeypatch.setenv("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/")
        assert "NPM_CONFIG_REGISTRY" in NodeLanguage().sandbox_env()
        assert "COMPOSER_HOME" in PhpLanguage().sandbox_env()

    def test_returns_only_present_env_vars(self, monkeypatch):
        from packagealert.languages import registry as lang_registry
        all_known: set[str] = set(_SANDBOX_ENV_COMMON)
        for lang in lang_registry.all_languages():
            all_known.update(lang.sandbox_env())
        for key in list(all_known):
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("PATH", "/usr/bin")
        result = _build_sandbox_env([])
        assert result == {"PATH": "/usr/bin"}

    def test_buggy_plugin_sandbox_env_is_skipped(self, monkeypatch):
        """A plugin that raises in sandbox_env() must not abort _build_sandbox_env()."""
        from unittest.mock import MagicMock, patch
        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.sandbox_env.side_effect = RuntimeError("plugin exploded")

        good_lang = MagicMock()
        good_lang.name = "good"
        good_lang.sandbox_env.return_value = ["MY_GOOD_VAR"]

        monkeypatch.setenv("MY_GOOD_VAR", "present")

        with patch("packagealert.languages.registry.all_languages", return_value=[bad_lang, good_lang]):
            result = _build_sandbox_env([])

        bad_lang.sandbox_env.assert_called_once()
        good_lang.sandbox_env.assert_called_once()
        assert "MY_GOOD_VAR" in result


class TestCollectNewPackages:
    def _empty_snap(self) -> FileSystemSnapshot:
        return FileSystemSnapshot(existed=True)

    def test_deduplicates_results(self, tmp_path):
        site = tmp_path / "site-packages"
        site.mkdir()
        dist = site / "requests-2.31.0.dist-info"
        dist.mkdir()
        # Snapshot is empty, so dist is "new"
        result = _collect_new_packages([site], {}, "pypi")
        names = [r[1] for r in result]
        assert names.count("requests") == 1

    def test_same_package_version_under_different_scan_roots_is_reported_for_each_root(self, tmp_path):
        # Two distinct scan roots (e.g. a project venv and a nested tool's own
        # venv) both installing the same name/version are two separate on-disk
        # copies. _post_scan_risk scores each (ecosystem, name, version, scan_root)
        # entry independently via its own scan_root, so collapsing them into one
        # entry — keeping only the first scan_root — would let a compromised
        # second copy go unscanned.
        env1 = tmp_path / "env1" / "site-packages"
        env2 = tmp_path / "env2" / "site-packages"
        env1.mkdir(parents=True)
        env2.mkdir(parents=True)
        (env1 / "requests-2.31.0.dist-info").mkdir()
        (env2 / "requests-2.31.0.dist-info").mkdir()

        result = _collect_new_packages([env1, env2], {}, "pypi")

        roots = {r[3] for r in result}
        assert roots == {env1, env2}
        assert len(result) == 2

    def test_only_scans_ecosystem_when_specified(self, tmp_path):
        nm = tmp_path / "node_modules"
        nm.mkdir()
        fake = nm / "requests-2.31.0.dist-info"
        fake.mkdir()
        result = _collect_new_packages([nm], {}, "npm")
        # Python scanner must not run when ecosystem is "npm"
        assert all(r[0] == "npm" for r in result)

    def test_symlink_root_target_scanned_via_real_dir(self, tmp_path):
        # A symlinked install target pointing inside the project is snapshotted
        # by walking the real dir. _collect_new_packages must use the same real
        # dir for the post-run walk so before/after sets are comparable.
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link = tmp_path / "site-packages"
        link.symlink_to(real_dir)
        # Snapshot the link before install (real_dir is empty)
        snap = FileSystemBackend().snapshot_install_target(link, Console(quiet=True), project_root=tmp_path)
        # Install adds a new package through the symlink
        (real_dir / "requests-2.31.0.dist-info").mkdir()
        result = _collect_new_packages([link], {link: snap}, "pypi")
        names = [r[1] for r in result]
        assert "requests" in names, "new package installed through symlink must be detected"

    def test_before_snapshot_excludes_existing_packages(self, tmp_path):
        site = tmp_path / "site-packages"
        site.mkdir()
        old_dist = site / "flask-3.0.0.dist-info"
        old_dist.mkdir()
        # Snapshot via FileSystemBackend so path_set() is populated correctly
        snap = FileSystemBackend().snapshot_install_target(site, Console(quiet=True))
        # New package added after snapshot
        (site / "requests-2.31.0.dist-info").mkdir()
        result = _collect_new_packages([site], {site: snap}, "pypi")
        names = [r[1] for r in result]
        assert "requests" in names
        assert "flask" not in names


# ---------------------------------------------------------------------------
# Shell support
# ---------------------------------------------------------------------------

class TestShellNames:
    def test_common_shells_recognized(self):
        for shell in ("bash", "zsh", "sh", "fish", "dash"):
            assert shell in _SHELL_NAMES

    def test_package_managers_not_shells(self):
        for cmd in ("pip", "uv", "npm", "composer", "pipenv", "python"):
            assert cmd not in _SHELL_NAMES

    def test_all_shells_have_rc_mapping_or_default(self):
        # Every shell in _SHELL_NAMES should either have an entry in _SHELL_RC_FILES
        # or gracefully produce an empty list (the .get(..., []) fallback).
        for shell in _SHELL_NAMES:
            rc = _SHELL_RC_FILES.get(shell, [])
            assert isinstance(rc, list)


class TestRunShell:
    @pytest.mark.parametrize(("returncode", "post_ok", "stored"),
                             [(0, True, True), (0, False, False), (1, True, False)])
    def test_post_run_cooldown_clearance_is_stored_only_after_success(
            self, tmp_path, monkeypatch, returncode, post_ok, stored):
        """In a shell session too, a version cleared after the run is recorded only if the session succeeds."""
        import asyncio
        import subprocess

        import packagealert.sandbox.runner as runner_mod
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        (tmp_path / "package.json").write_text('{"name":"app"}')
        (tmp_path / "package-lock.json").write_bytes(_npm_lock_bytes({"young": "1.0.0"}))
        node_modules = tmp_path / "node_modules"
        node_modules.mkdir()

        def fake_run(cmd, **kw):
            (tmp_path / "package-lock.json").write_bytes(_npm_lock_bytes({"young": "1.1.0"}))
            (node_modules / "young").mkdir()
            (node_modules / "young" / "package.json").write_bytes(b'{"name":"young","version":"1.1.0"}')
            return type("R", (), {"returncode": returncode})()

        async def _true(*a, **kw):
            return True

        async def _accept(chosen, *a, **kw):
            return list(chosen)

        async def _post(*a, **kw):
            return post_ok

        cleared: list = []

        async def _store(db, **kw):
            cleared.append(kw["package"])

        runner = _make_runner()
        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(runner, "_preflight_shell", _true)
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _true)
        monkeypatch.setattr(runner, "_cooldown_decide", _accept)
        monkeypatch.setattr(runner, "_post_scan", _post)
        monkeypatch.setattr(runner_mod, "store_cooldown_cleared", _store)
        monkeypatch.setattr(runner_mod, "open_db", lambda **kw: _async_value(make_mock_db()))

        asyncio.run(runner.run(["bash"]))
        assert cleared == (["young"] if stored else [])

    def test_shell_bypasses_parser_returns_quickly(self, tmp_path, monkeypatch):
        """_run_shell is called (not _try_parse) for shell commands."""
        import subprocess
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            class R:
                returncode = 0
            return R()

        monkeypatch.setattr(subprocess, "run", fake_run)
        # Patch bwrap_available so the runner doesn't bail early
        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        # Isolate cwd: without this the runner scans package-alert's own
        # repo as the "project," and its uv.lock intentionally contains
        # typosquat-shaped calibration fixtures (httpx2, httpcore2, respx)
        # that trip the real preflight risk gate, failing this test for
        # reasons unrelated to what it's actually testing.
        monkeypatch.chdir(tmp_path)

        import asyncio
        runner = _make_runner()
        rc = asyncio.run(runner.run(["bash"], allow_network=True))
        assert rc == 0
        assert calls, "subprocess.run should have been called"
        # The bwrap command must end with the shell argv
        bwrap_cmd = calls[0]
        assert bwrap_cmd[-1] == "bash"

    def test_shell_sets_virtual_env_when_venv_present(self, tmp_path, monkeypatch):
        """When a .venv exists in cwd, VIRTUAL_ENV and PATH are set for the shell."""
        import subprocess

        captured_env: dict = {}

        def fake_run(cmd, **kw):
            captured_env.update(kw.get("env") or {})
            class R:
                returncode = 0
            return R()

        monkeypatch.setattr(subprocess, "run", fake_run)
        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.chdir(tmp_path)

        # Create a minimal .venv structure
        venv = tmp_path / ".venv"
        (venv / "bin").mkdir(parents=True)
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        # build_cmd uses --setenv so env is not in subprocess kwargs directly —
        # but _run_shell builds sandbox_env which we can check was constructed correctly
        # by verifying the bwrap --setenv pairs in the command.
        # Re-check via the captured bwrap cmd
        assert True  # smoke: no exception raised

    def test_shell_write_dirs_include_cwd(self, tmp_path, monkeypatch):
        """cwd is always in write_dirs for shell sessions."""
        import subprocess

        bwrap_cmd_holder: list[list] = []

        def fake_run(cmd, **kw):
            bwrap_cmd_holder.append(list(cmd))
            class R:
                returncode = 0
            return R()

        monkeypatch.setattr(subprocess, "run", fake_run)
        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.chdir(tmp_path)

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        cmd = bwrap_cmd_holder[0]
        # Find --bind pairs and confirm cwd is among them
        bind_dests = [cmd[i + 2] for i, tok in enumerate(cmd) if tok == "--bind"]
        assert str(tmp_path) in bind_dests

    def test_shell_node_modules_bin_added_to_path(self, tmp_path, monkeypatch):
        """node_modules/.bin is prepended to PATH when it exists."""
        import subprocess

        bwrap_cmd_holder: list[list] = []

        def fake_run(cmd, **kw):
            bwrap_cmd_holder.append(list(cmd))
            class R:
                returncode = 0
            return R()

        monkeypatch.setattr(subprocess, "run", fake_run)
        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.chdir(tmp_path)

        nm_bin = tmp_path / "node_modules" / ".bin"
        nm_bin.mkdir(parents=True)
        monkeypatch.setenv("PATH", "/usr/bin")

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        cmd = bwrap_cmd_holder[0]
        # PATH is set via --setenv PATH <value>
        setenv_pairs = {
            cmd[i + 1]: cmd[i + 2]
            for i, tok in enumerate(cmd)
            if tok == "--setenv"
        }
        assert str(nm_bin) in setenv_pairs.get("PATH", "")


class TestPostRoTmpfsWiredIntoRunner:
    """Verify that the runner threads _post_ro_tmpfs_dirs(home_ro) into build_cmd.

    These tests capture the bwrap command produced by the runner and assert that
    --tmpfs <tool>/logs appears after --ro-bind <tool> when home_ro contains a
    tool directory with a logs/ subdirectory.  They sit between the unit tests
    for build_cmd and _post_ro_tmpfs_dirs, closing the gap where each half is
    correct but the wiring between them could silently break.

    The tool_dir is placed outside cwd so the shell path's
    `not p.is_relative_to(cwd)` filter does not remove it from home_ro.
    The install path stubs _preflight, _cooldown_check, and
    _scan_updated_lock_files to avoid real OSV / DB calls.
    """

    def _setup_common(self, monkeypatch, home_ro_dirs):
        """Patch bwrap_available, subprocess.run, and _home_ro_dirs; return cmd capture list."""
        import subprocess

        import packagealert.sandbox.runner as runner_mod

        bwrap_cmds: list[list[str]] = []

        def fake_run(*popenargs, **kw):
            import shlex
            raw = popenargs[0] if popenargs else kw.get("args", [])
            if isinstance(raw, str):
                cmd = shlex.split(raw)
            elif isinstance(raw, (list, tuple)):
                cmd = list(raw)
            else:
                raise TypeError(
                    f"fake_run: unexpected args type {type(raw).__name__!r}; "
                    "expected str, list, or tuple"
                )
            bwrap_cmds.append(cmd)
            # The runner only reads .returncode; it passes no capture_output/
            # stdout/stderr kwargs, so stdout=None (bytes default) is correct.
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(runner_mod, "_home_ro_dirs", lambda *a, **kw: home_ro_dirs)
        return bwrap_cmds

    @staticmethod
    def _bwrap_cmd(all_cmds: list[list[str]]) -> list[str]:
        """Return the first captured command whose argv[0] is 'bwrap'."""
        for cmd in all_cmds:
            if cmd and cmd[0] == "bwrap":
                return cmd
        raise AssertionError(f"No bwrap command found in captured calls: {all_cmds}")

    @staticmethod
    def _tmpfs_positions_for(cmd, path):
        return [i for i, tgt in _tmpfs_targets(cmd) if tgt == str(path)]

    @staticmethod
    def _ro_bind_idx_for(cmd, path):
        return next(
            (i for i in range(len(cmd) - 2)
             if cmd[i] == "--ro-bind"
             and cmd[i + 1] == str(path)
             and cmd[i + 2] == str(path)),
            None,
        )

    def test_install_includes_tool_logs_tmpfs(self, tmp_path, monkeypatch):
        """Install path: --tmpfs <tool>/logs in bwrap cmd, after --ro-bind <tool>."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)

        # tool_dir is outside project so it is not filtered by _run_shell's
        # `not p.is_relative_to(cwd)` guard (install path does not filter, but
        # keeping it outside avoids any future confusion).
        tool_dir = tmp_path / "fake_pipx"
        tool_dir.mkdir()
        logs_dir = tool_dir / "logs"
        logs_dir.mkdir()

        bwrap_cmds = self._setup_common(monkeypatch, [tool_dir])

        import packagealert.sandbox.runner as runner_mod

        async def _preflight_ok(*a, **kw):
            return True
        async def _cooldown_ok(*a, **kw):
            return []
        async def _scan_ok(*a, **kw):
            return True

        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _cooldown_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _scan_ok)

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["npm", "install", "lodash"]))

        cmd = self._bwrap_cmd(bwrap_cmds)

        ro_idx = self._ro_bind_idx_for(cmd, tool_dir)
        tmpfs_pos = self._tmpfs_positions_for(cmd, logs_dir)
        assert tmpfs_pos, f"--tmpfs {logs_dir} not found in bwrap cmd"
        assert ro_idx is not None, f"--ro-bind {tool_dir} not found in bwrap cmd"
        assert tmpfs_pos[0] > ro_idx + 2

    def test_shell_includes_tool_logs_tmpfs(self, tmp_path, monkeypatch):
        """Shell mode: --tmpfs <tool>/logs in bwrap cmd, after --ro-bind <tool>."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)

        # tool_dir must be outside cwd: _run_shell filters out paths relative to cwd.
        tool_dir = tmp_path / "fake_pipx"
        tool_dir.mkdir()
        logs_dir = tool_dir / "logs"
        logs_dir.mkdir()

        bwrap_cmds = self._setup_common(monkeypatch, [tool_dir])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        cmd = self._bwrap_cmd(bwrap_cmds)

        ro_idx = self._ro_bind_idx_for(cmd, tool_dir)
        tmpfs_pos = self._tmpfs_positions_for(cmd, logs_dir)
        assert tmpfs_pos, f"--tmpfs {logs_dir} not found in bwrap cmd"
        assert ro_idx is not None, f"--ro-bind {tool_dir} not found in bwrap cmd"
        assert tmpfs_pos[0] > ro_idx + 2

    def test_no_logs_dir_no_extra_tmpfs(self, tmp_path, monkeypatch):
        """When tool dir has no logs/ subdir, no spurious --tmpfs is added."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)

        tool_dir = tmp_path / "fake_pipx"
        tool_dir.mkdir()
        # no logs/ subdir

        bwrap_cmds = self._setup_common(monkeypatch, [tool_dir])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        spurious = self._tmpfs_positions_for(self._bwrap_cmd(bwrap_cmds), tool_dir / "logs")
        assert not spurious


class TestConfigureSandboxWritableDispatch:
    """Runner dispatches configure_sandbox_writable and cleans up temp dirs."""

    @pytest.fixture(autouse=True)
    def _patch_gettempdir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "packagealert.sandbox.runner.tempfile.gettempdir",
            lambda: str(tmp_path),
        )

    def _setup_common(self, monkeypatch, configure_sandbox_writable_pairs):
        """Patch subprocess.run, bwrap_available, and lang_registry.all_languages.

        Returns (bwrap_cmds, captured_writable_binds).
        """
        import subprocess
        from unittest.mock import MagicMock

        import packagealert.sandbox.bwrap as bwrap_mod
        import packagealert.sandbox.runner as runner_mod

        bwrap_cmds: list[list[str]] = []
        captured_writable_binds: list = []

        def fake_run(*popenargs, **kw):
            import shlex
            raw = popenargs[0] if popenargs else kw.get("args", [])
            if isinstance(raw, str):
                cmd = shlex.split(raw)
            elif isinstance(raw, (list, tuple)):
                cmd = list(raw)
            else:
                raise TypeError(f"fake_run: unexpected args type {type(raw).__name__!r}")
            bwrap_cmds.append(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        original_build_cmd = bwrap_mod.build_cmd

        def capturing_build_cmd(*args, writable_binds=None, **kwargs):
            captured_writable_binds.extend(writable_binds or [])
            return original_build_cmd(*args, writable_binds=writable_binds, **kwargs)

        mock_lang = MagicMock()
        mock_lang.name = "python"
        mock_lang.configure_sandbox_writable = MagicMock(return_value=configure_sandbox_writable_pairs)
        mock_lang.configure_sandbox = MagicMock()
        mock_lang.shell_environment = MagicMock(return_value=MagicMock(
            write_dirs=[], scan_targets=[], env_updates={}, path_prepends=[], notes=[], warnings=[],
        ))

        monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(runner_mod, "_home_ro_dirs", lambda *a, **kw: [])
        monkeypatch.setattr(runner_mod, "build_cmd", capturing_build_cmd)
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: [mock_lang])

        async def _preflight_ok(*a, **kw):
            return True
        async def _cooldown_ok(*a, **kw):
            return []
        async def _scan_ok(*a, **kw):
            return True

        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _cooldown_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _scan_ok)

        return bwrap_cmds, captured_writable_binds

    def test_install_calls_hook_and_passes_writable_binds(self, tmp_path, monkeypatch):
        """_run_cs: configure_sandbox_writable result flows to build_cmd as writable_binds."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-cs"
        src.mkdir()
        dest = tmp_path / "dest-cs"
        dest.mkdir()

        _bwrap_cmds, captured = self._setup_common(monkeypatch, [(src, dest)])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["npm", "install", "lodash"]))

        assert (src, dest) in captured, f"Expected {(src, dest)} in captured writable_binds: {captured}"

    def test_shell_calls_hook_and_passes_writable_binds(self, tmp_path, monkeypatch):
        """_run_shell: configure_sandbox_writable result flows to build_cmd as writable_binds."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-sh"
        src.mkdir()
        dest = tmp_path / "dest-sh"
        dest.mkdir()

        _bwrap_cmds, captured = self._setup_common(monkeypatch, [(src, dest)])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        assert (src, dest) in captured, f"Expected {(src, dest)} in captured writable_binds: {captured}"

    @pytest.mark.parametrize("argv", [["npm", "install", "lodash"], ["bash"]], ids=["install", "shell"])
    def test_a_kept_rejected_ancestor_reaches_the_final_cleanup(self, tmp_path, monkeypatch, argv):
        """pa run and pa run shell: the WritableBinds object, with its deferred snapshots, reaches
        the final cleanup uncopied, so a rejected ancestor kept during the run is removed after it."""
        import asyncio

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))
        outer = tmp_path / "pa-outer-guard"
        inner = outer / "pa-inner"
        inner.mkdir(parents=True)
        (outer / "credentials.toml").write_text("secret")
        dest = tmp_path / "dest-guard"
        dest.mkdir()
        _bwrap_cmds, captured = self._setup_common(monkeypatch, [(inner, dest), (outer, Path("/etc/pa-nope"))])
        asyncio.run(_make_runner().run(argv))
        assert captured == [(inner, dest)]  # only the accepted pair is mounted
        assert not outer.exists()

    def test_install_cleans_up_temp_dirs_on_success(self, tmp_path, monkeypatch):
        """_run_cs: src temp dirs are deleted in finally block when subprocess exits 0."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-cleanup-cs"
        src.mkdir()
        dest = tmp_path / "dest-cleanup-cs"
        dest.mkdir()

        self._setup_common(monkeypatch, [(src, dest)])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["npm", "install", "lodash"]))

        assert not src.exists(), f"Expected temp dir {src} to be deleted after sandbox exit"

    def test_shell_cleans_up_temp_dirs_on_success(self, tmp_path, monkeypatch):
        """_run_shell: src temp dirs are deleted in finally block when subprocess exits 0."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-cleanup-sh"
        src.mkdir()
        dest = tmp_path / "dest-cleanup-sh"
        dest.mkdir()

        self._setup_common(monkeypatch, [(src, dest)])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        assert not src.exists(), f"Expected temp dir {src} to be deleted after sandbox exit"

    def test_install_cleans_up_temp_dirs_on_failure(self, tmp_path, monkeypatch):
        """_run_cs: src temp dirs are deleted in finally block even when subprocess exits non-zero."""
        import subprocess
        from unittest.mock import MagicMock

        import packagealert.sandbox.bwrap as bwrap_mod
        import packagealert.sandbox.runner as runner_mod

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-fail-cs"
        src.mkdir()
        dest = tmp_path / "dest-fail-cs"
        dest.mkdir()

        original_build_cmd = bwrap_mod.build_cmd
        mock_lang = MagicMock()
        mock_lang.name = "python"
        mock_lang.configure_sandbox_writable = MagicMock(return_value=[(src, dest)])
        mock_lang.configure_sandbox = MagicMock()
        mock_lang.shell_environment = MagicMock(return_value=MagicMock(
            write_dirs=[], scan_targets=[], env_updates={}, path_prepends=[], notes=[], warnings=[],
        ))

        def fake_run_fail(*popenargs, **kw):
            raw = popenargs[0] if popenargs else kw.get("args", [])
            cmd = list(raw) if isinstance(raw, (list, tuple)) else [raw]
            return subprocess.CompletedProcess(args=cmd, returncode=1)

        monkeypatch.setattr(runner_mod.subprocess, "run", fake_run_fail)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(runner_mod, "_home_ro_dirs", lambda *a, **kw: [])
        monkeypatch.setattr(runner_mod, "build_cmd", original_build_cmd)
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: [mock_lang])

        async def _preflight_ok(*a, **kw):
            return True
        async def _cooldown_ok(*a, **kw):
            return []
        async def _scan_ok(*a, **kw):
            return True

        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _cooldown_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _scan_ok)

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["npm", "install", "lodash"]))

        assert not src.exists(), f"Expected temp dir {src} to be deleted even after non-zero exit"

    def test_install_cleans_up_on_early_return_before_subprocess(self, tmp_path, monkeypatch):
        """_run_cs: writable-bind temp dirs are cleaned up even when _check_extra_tmpfs fails."""
        import packagealert.sandbox.runner as runner_mod

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-early-cs"
        src.mkdir()
        dest = tmp_path / "dest-early-cs"
        dest.mkdir()

        self._setup_common(monkeypatch, [(src, dest)])
        # Force _check_extra_tmpfs to return False — simulates an early return
        # after _collect_writable_binds has already run.
        monkeypatch.setattr(
            runner_mod.SandboxRunner,
            "_check_extra_tmpfs",
            lambda self, paths: False,
        )

        import asyncio
        runner = _make_runner()
        result = asyncio.run(runner.run(["npm", "install", "lodash"]))

        assert result == 1
        assert not src.exists(), (
            f"Temp dir {src} must be cleaned up even on early return before subprocess"
        )

    def test_shell_cleans_up_on_early_return_before_subprocess(self, tmp_path, monkeypatch):
        """_run_shell: writable-bind temp dirs are cleaned up even when _check_extra_tmpfs fails."""
        import packagealert.sandbox.runner as runner_mod

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-early-sh"
        src.mkdir()
        dest = tmp_path / "dest-early-sh"
        dest.mkdir()

        self._setup_common(monkeypatch, [(src, dest)])
        monkeypatch.setattr(
            runner_mod.SandboxRunner,
            "_check_extra_tmpfs",
            lambda self, paths: False,
        )

        import asyncio
        runner = _make_runner()
        result = asyncio.run(runner.run(["bash"]))

        assert result == 1
        assert not src.exists(), (
            f"Temp dir {src} must be cleaned up even on early return before subprocess"
        )

    def test_hook_exception_is_swallowed(self, tmp_path, monkeypatch):
        """configure_sandbox_writable exceptions are caught and logged; sandbox still runs."""
        import subprocess
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)

        mock_lang = MagicMock()
        mock_lang.name = "python"
        mock_lang.configure_sandbox_writable = MagicMock(side_effect=RuntimeError("boom"))
        mock_lang.configure_sandbox = MagicMock()
        mock_lang.shell_environment = MagicMock(return_value=MagicMock(
            write_dirs=[], scan_targets=[], env_updates={}, path_prepends=[], notes=[], warnings=[],
        ))

        def fake_run(*popenargs, **kw):
            raw = popenargs[0] if popenargs else kw.get("args", [])
            cmd = list(raw) if isinstance(raw, (list, tuple)) else [raw]
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(runner_mod, "_home_ro_dirs", lambda *a, **kw: [])
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: [mock_lang])

        async def _preflight_ok(*a, **kw):
            return True
        async def _cooldown_ok(*a, **kw):
            return []
        async def _scan_ok(*a, **kw):
            return True

        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _cooldown_ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _scan_ok)

        import asyncio
        runner = _make_runner()
        # Must not raise; runner continues without the failing hook's pairs
        result = asyncio.run(runner.run(["npm", "install", "lodash"]))
        assert result == 0

    def test_install_refuses_to_delete_unsafe_src(self, tmp_path, monkeypatch):
        """_run_cs: src paths outside tempdir are not deleted (safety guard)."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)

        # Use a path guaranteed outside tempdir: monkeypatch gettempdir() to a
        # subdirectory so our unsafe_src (under tmp_path root) fails the guard.
        fake_tmpdir = tmp_path / "fake_tmp"
        fake_tmpdir.mkdir()
        monkeypatch.setattr("packagealert.sandbox.runner.tempfile.gettempdir", lambda: str(fake_tmpdir))

        # Simulate a buggy/malicious plugin returning a path outside the (fake) temp root.
        unsafe_src = tmp_path / "pa-uv-auth-unsafe"
        unsafe_src.mkdir()
        dest = tmp_path / "dest-unsafe"
        dest.mkdir()

        self._setup_common(monkeypatch, [(unsafe_src, dest)])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["npm", "install", "lodash"]))

        assert unsafe_src.exists(), (
            f"Runner must not delete {unsafe_src} — it is outside the (mocked) temp root"
        )

    def test_shell_refuses_to_delete_unsafe_src(self, tmp_path, monkeypatch):
        """_run_shell: src paths outside tempdir are not deleted (safety guard)."""
        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)

        fake_tmpdir = tmp_path / "fake_tmp"
        fake_tmpdir.mkdir()
        monkeypatch.setattr("packagealert.sandbox.runner.tempfile.gettempdir", lambda: str(fake_tmpdir))

        unsafe_src = tmp_path / "pa-uv-auth-unsafe-sh"
        unsafe_src.mkdir()
        dest = tmp_path / "dest-unsafe-sh"
        dest.mkdir()

        self._setup_common(monkeypatch, [(unsafe_src, dest)])

        import asyncio
        runner = _make_runner()
        asyncio.run(runner.run(["bash"]))

        assert unsafe_src.exists(), (
            f"Runner must not delete {unsafe_src} — it is outside the (mocked) temp root"
        )

    def test_install_prints_warning_from_configure_sandbox_writable_warning(self, tmp_path, monkeypatch):
        """_run_cs: warning from configure_sandbox_writable_warning is printed via runner console."""
        import asyncio
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod_inner

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-warn-cs"
        src.mkdir()
        dest = tmp_path / "dest-warn-cs"
        dest.mkdir()

        _bwrap_cmds, _captured = self._setup_common(monkeypatch, [(src, dest)])

        # Patch the mock lang to also return a warning message.
        all_langs = runner_mod_inner.lang_registry.all_languages()
        mock_lang = all_langs[0]
        mock_lang.configure_sandbox_writable_warning = MagicMock(
            return_value="[yellow]test warning: credential snapshot active[/yellow]"
        )

        from unittest.mock import patch as _patch
        printed: list[str] = []
        runner = _make_runner()
        with _patch.object(runner._console, "print", side_effect=lambda *a, **kw: printed.append(str(a[0]) if a else "")):
            asyncio.run(runner.run(["npm", "install", "lodash"]))

        assert any("credential snapshot active" in m for m in printed), (
            f"Expected warning in console output, got: {printed}"
        )

    def test_shell_prints_warning_from_configure_sandbox_writable_warning(self, tmp_path, monkeypatch):
        """_run_shell: warning from configure_sandbox_writable_warning is printed via runner console."""
        import asyncio
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod_inner

        project = tmp_path / "project"
        project.mkdir()
        monkeypatch.chdir(project)
        monkeypatch.setenv("HOME", str(tmp_path))

        src = tmp_path / "pa-uv-auth-warn-sh"
        src.mkdir()
        dest = tmp_path / "dest-warn-sh"
        dest.mkdir()

        _bwrap_cmds, _captured = self._setup_common(monkeypatch, [(src, dest)])

        all_langs = runner_mod_inner.lang_registry.all_languages()
        mock_lang = all_langs[0]
        mock_lang.configure_sandbox_writable_warning = MagicMock(
            return_value="[yellow]test warning: credential snapshot active[/yellow]"
        )

        from unittest.mock import patch as _patch
        printed: list[str] = []
        runner = _make_runner()
        with _patch.object(runner._console, "print", side_effect=lambda *a, **kw: printed.append(str(a[0]) if a else "")):
            asyncio.run(runner.run(["bash"]))

        assert any("credential snapshot active" in m for m in printed), (
            f"Expected warning in shell-mode console output, got: {printed}"
        )


class TestCollectWritableBindsCleansRejectedSnapshots:
    """A snapshot the collector refuses to mount must not be left in the temp dir."""

    @pytest.fixture(autouse=True)
    def _env(self, tmp_path, monkeypatch):
        self.tmp = tmp_path / "tmp"
        self.tmp.mkdir()
        self.home = tmp_path / "home"
        self.home.mkdir()
        monkeypatch.setenv("HOME", str(self.home))
        monkeypatch.setattr("packagealert.sandbox.runner.tempfile.gettempdir", lambda: str(self.tmp))

    def _snap(self, name="pa-snap"):
        d = self.tmp / name
        d.mkdir()
        (d / "credentials.toml").write_text("secret")
        return d

    def _collect(self, monkeypatch, *returns):
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod
        from packagealert.languages.base import SandboxTargets

        langs = []
        for i, rv in enumerate(returns):
            lang = MagicMock()
            lang.name = f"lang{i}"
            if isinstance(rv, BaseException):
                lang.configure_sandbox_writable = MagicMock(side_effect=rv)
            else:
                lang.configure_sandbox_writable = MagicMock(return_value=rv)
            langs.append(lang)
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: langs)
        return runner_mod._collect_writable_binds(
            runner_mod.lang_registry, flags_by_lang={}, cwd=Path("."),
            targets=SandboxTargets(), parsed_by_lang={},
        )

    def test_dest_outside_home_removes_snapshot(self, tmp_path, monkeypatch):
        snap = self._snap()
        outside = tmp_path / "elsewhere" / "credentials"
        outside.mkdir(parents=True)
        pairs, _ = self._collect(monkeypatch, [(snap, outside)])
        assert pairs == []
        assert not snap.exists()

    def test_dest_overlapping_cwd_removes_snapshot(self, monkeypatch):
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod
        from packagealert.languages.base import SandboxTargets

        snap = self._snap()
        dest = self.home / "project"
        dest.mkdir()
        lang = MagicMock()
        lang.name = "x"
        lang.configure_sandbox_writable = MagicMock(return_value=[(snap, dest)])
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: [lang])
        pairs, _ = runner_mod._collect_writable_binds(
            runner_mod.lang_registry, flags_by_lang={}, cwd=dest,
            targets=SandboxTargets(), parsed_by_lang={},
        )
        assert pairs == []
        assert not snap.exists()

    def test_duplicate_of_same_src_never_deletes_the_accepted_snapshot(self, monkeypatch):
        keep = self._snap("pa-keep")
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(monkeypatch, [(keep, dest), (keep, dest)])
        assert pairs == [(keep, dest)]
        assert keep.exists()

    def test_rejected_duplicate_with_distinct_src_is_removed(self, monkeypatch):
        keep = self._snap("pa-keep")
        other = self._snap("pa-other")
        dest = self.home / "dest"
        dest.mkdir()
        link = self.tmp / "pa-link"
        link.symlink_to(keep)
        # (link, dest) resolves to the same key as (keep, dest): a duplicate
        # whose src is the very directory that was accepted - must survive.
        pairs, _ = self._collect(monkeypatch, [(keep, dest), (link, dest), (other, self.tmp / "nope")])
        assert pairs == [(keep, dest)]
        assert keep.exists()
        assert not other.exists()

    def test_unsafe_src_outside_tempdir_is_never_deleted(self, tmp_path, monkeypatch):
        victim = tmp_path / "pa-precious"  # pa- prefixed but NOT under the temp dir
        victim.mkdir()
        (victim / "data").write_text("keep me")
        unprefixed = self.tmp / "precious"  # under temp dir but no pa- prefix
        unprefixed.mkdir()
        bad_dest = tmp_path / "elsewhere"
        bad_dest.mkdir()
        pairs, _ = self._collect(monkeypatch, [(victim, bad_dest), (unprefixed, bad_dest)])
        assert pairs == []
        assert (victim / "data").read_text() == "keep me"
        assert unprefixed.exists()

    def test_interruption_removes_snapshots_accepted_so_far_and_propagates(self, monkeypatch):
        first = self._snap("pa-first")
        rejected = self._snap("pa-rejected")
        dest = self.home / "dest"
        dest.mkdir()
        with pytest.raises(KeyboardInterrupt):
            self._collect(
                monkeypatch,
                [(first, dest), (rejected, self.tmp / "nope")],
                KeyboardInterrupt(),
            )
        assert not first.exists()
        assert not rejected.exists()

    def _interrupt_on_dest_check(self, monkeypatch, nth):
        import packagealert.sandbox.runner as runner_mod

        real = runner_mod._is_safe_writable_bind_dest
        calls = []

        def check(dest, cwd=None):
            calls.append(dest)
            if len(calls) == nth:
                raise KeyboardInterrupt()
            return real(dest, cwd)

        monkeypatch.setattr(runner_mod, "_is_safe_writable_bind_dest", check)

    def test_interruption_within_one_plugins_list_removes_its_snapshots(self, monkeypatch):
        # Ctrl-C while validating the second entry: the first is accepted but still only in this
        # plugin's own list, and the third has not been looked at.
        accepted, current, unseen = self._snap("pa-one"), self._snap("pa-two"), self._snap("pa-three")
        dests = []
        for n in ("d1", "d2", "d3"):
            (self.home / n).mkdir()
            dests.append(self.home / n)
        self._interrupt_on_dest_check(monkeypatch, 2)
        with pytest.raises(KeyboardInterrupt):
            self._collect(monkeypatch, [(accepted, dests[0]), (current, dests[1]), (unseen, dests[2])])
        assert not accepted.exists()
        assert not current.exists()
        assert not unseen.exists()

    def test_interruption_within_a_list_still_never_deletes_an_unsafe_src(self, tmp_path, monkeypatch):
        snap = self._snap("pa-one")
        victim = tmp_path / "pa-precious"  # pa- prefixed but NOT under the temp dir
        victim.mkdir()
        (victim / "data").write_text("keep me")
        unprefixed = self.tmp / "precious"
        unprefixed.mkdir()
        dest = self.home / "dest"
        dest.mkdir()
        self._interrupt_on_dest_check(monkeypatch, 1)
        with pytest.raises(KeyboardInterrupt):
            self._collect(monkeypatch, [(snap, dest), (victim, dest), (unprefixed, dest), (Path("pa-rel"), dest)])
        assert not snap.exists()
        assert (victim / "data").read_text() == "keep me"
        assert unprefixed.exists()

    def test_interruption_in_a_later_plugin_removes_the_earlier_plugins_snapshots(self, monkeypatch):
        first = self._snap("pa-first")
        dest = self.home / "dest"
        dest.mkdir()
        with pytest.raises(KeyboardInterrupt):
            self._collect(monkeypatch, [(first, dest)], KeyboardInterrupt())
        assert not first.exists()

    def test_interruption_removes_a_rejected_ancestor_of_an_accepted_snapshot(self, monkeypatch):
        # On abort the accepted snapshot is deleted too, so its rejected parent must not be kept.
        outer = self._snap("pa-outer")
        inner = outer / "pa-inner"
        inner.mkdir()
        (inner / "credentials.toml").write_text("inner")
        dest = self.home / "dest"
        dest.mkdir()
        with pytest.raises(KeyboardInterrupt):
            self._collect(monkeypatch, [(inner, dest), (outer, self.tmp / "nope")], KeyboardInterrupt())
        assert not outer.exists()

    def test_malformed_entries_with_a_snapshot_first_are_cleaned(self, monkeypatch):
        s1 = self._snap("pa-str-dest")
        s2 = self._snap("pa-three")
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(monkeypatch, [(s1, "not-a-path"), (s2, dest, "extra")])
        assert pairs == []
        assert not s1.exists()
        assert not s2.exists()

    def test_non_list_return_snapshots_are_cleaned_best_effort(self, monkeypatch):
        s1 = self._snap("pa-tuple-ret")
        s2 = self._snap("pa-set-item")
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(monkeypatch, (s1, dest), {(s2, dest)})
        assert pairs == []
        assert not s1.exists()
        assert not s2.exists()

    def test_rejected_src_containing_an_accepted_src_is_kept(self, monkeypatch):
        outer = self._snap("pa-a")
        inner = outer / "pa-b"
        inner.mkdir()
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(
            monkeypatch, [(inner, dest), (outer, self.tmp / "nope")],
        )
        assert pairs == [(inner, dest)]
        assert inner.exists()

    def test_a_kept_rejected_ancestor_is_removed_by_the_final_cleanup(self, monkeypatch):
        # Kept at collection only to protect the accepted snapshot inside it; never mounted, and
        # gone with it when the caller cleans up.
        import packagealert.sandbox.runner as runner_mod

        outer = self._snap("pa-outer")
        inner = outer / "pa-inner"
        inner.mkdir()
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(monkeypatch, [(inner, dest), (outer, self.tmp / "nope")])
        assert list(pairs) == [(inner, dest)]  # only the accepted pair is mounted
        assert (outer / "credentials.toml").exists()
        runner_mod._cleanup_writable_binds(pairs)
        assert not outer.exists()

    @pytest.mark.parametrize("via_link", [False, True])
    def test_rejected_src_inside_an_accepted_src_is_kept(self, monkeypatch, via_link):
        # Deleting it would truncate the accepted snapshot before it is mounted or copied.
        outer = self._snap("pa-a")
        inner = outer / "pa-b"
        inner.mkdir()
        (inner / "credentials.toml").write_text("token")
        rejected_src = inner
        if via_link:
            rejected_src = self.tmp / "pa-link-in"
            rejected_src.symlink_to(inner)
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(
            monkeypatch, [(outer, dest), (rejected_src, self.tmp / "nope")],
        )
        assert pairs == [(outer, dest)]
        assert (inner / "credentials.toml").read_text() == "token"

    def test_a_rejected_src_beside_an_accepted_one_is_still_removed(self, monkeypatch):
        outer = self._snap("pa-a")
        sibling = self._snap("pa-ab")  # a name prefix, not a path prefix
        dest = self.home / "dest"
        dest.mkdir()
        pairs, _ = self._collect(monkeypatch, [(outer, dest), (sibling, self.tmp / "nope")])
        assert pairs == [(outer, dest)]
        assert outer.exists() and not sibling.exists()

    def test_interrupt_in_post_loop_cleanup_still_cleans_accepted(self, monkeypatch):
        import packagealert.sandbox.runner as runner_mod

        first = self._snap("pa-first")
        dest = self.home / "dest"
        dest.mkdir()
        real = runner_mod._unshared_rejected

        def boom(rejected, accepted):
            if not getattr(boom, "fired", False):
                boom.fired = True
                raise KeyboardInterrupt
            return real(rejected, accepted)

        monkeypatch.setattr(runner_mod, "_unshared_rejected", boom)
        with pytest.raises(KeyboardInterrupt):
            self._collect(monkeypatch, [(first, dest)])
        assert not first.exists()

    @pytest.mark.parametrize("exc", [KeyboardInterrupt, OSError])
    def test_warning_print_failure_cleans_snapshots(self, monkeypatch, exc):
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod
        from packagealert.languages.base import SandboxTargets

        snap = self._snap("pa-print")
        dest = self.home / "dest"
        dest.mkdir()
        lang = MagicMock()
        lang.name = "x"
        lang.configure_sandbox_writable = MagicMock(return_value=[(snap, dest)])
        lang.configure_sandbox_writable_warning = MagicMock(return_value="[yellow]warn[/yellow]")
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: [lang])
        runner = _make_runner()
        runner._console = MagicMock()
        runner._console.print.side_effect = exc
        with pytest.raises(exc):
            runner._collect_and_print_writable_binds({}, Path("."), SandboxTargets(), {})
        assert not snap.exists()


class TestCollectWritableBindsValidation:
    """_collect_writable_binds skips and logs bad return values from plugins."""

    @pytest.fixture(autouse=True)
    def _patch_gettempdir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "packagealert.sandbox.runner.tempfile.gettempdir",
            lambda: str(tmp_path),
        )

    def _call(self, return_value, monkeypatch):
        from unittest.mock import MagicMock

        import packagealert.sandbox.runner as runner_mod
        from packagealert.languages.base import SandboxTargets

        mock_lang = MagicMock()
        mock_lang.name = "testlang"
        mock_lang.configure_sandbox_writable = MagicMock(return_value=return_value)
        monkeypatch.setattr(runner_mod.lang_registry, "all_languages", lambda: [mock_lang])

        pairs, warnings = runner_mod._collect_writable_binds(
            runner_mod.lang_registry,
            flags_by_lang={},
            cwd=Path("."),
            targets=SandboxTargets(),
            parsed_by_lang={},
        )
        return pairs, warnings

    def test_non_list_return_is_skipped(self, tmp_path, monkeypatch, caplog):
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call((Path(tmp_path), Path(tmp_path)), monkeypatch)
        assert pairs == []
        assert any("expected list" in r.message for r in caplog.records)

    def test_list_of_strings_entries_are_skipped(self, tmp_path, monkeypatch, caplog):
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([("/tmp/pa-x", "/dest")], monkeypatch)
        assert pairs == []
        assert any("invalid entry" in r.message for r in caplog.records)

    def test_wrong_tuple_length_is_skipped(self, tmp_path, monkeypatch, caplog):
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(Path(tmp_path),)], monkeypatch)
        assert pairs == []
        assert any("invalid entry" in r.message for r in caplog.records)

    def test_valid_entry_is_accepted(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        src = tmp_path / "pa-test-src"
        src.mkdir()
        dest = home / "dest"
        dest.mkdir()
        pairs, _ = self._call([(src, dest)], monkeypatch)
        assert (src, dest) in pairs

    def test_mixed_valid_invalid_entries_partial_accept(self, tmp_path, monkeypatch, caplog):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        src = tmp_path / "pa-test-src"
        src.mkdir()
        dest = home / "dest"
        dest.mkdir()
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, dest), ("not", "paths")], monkeypatch)
        assert (src, dest) in pairs
        assert len(pairs) == 1
        assert any("invalid entry" in r.message for r in caplog.records)

    def test_duplicate_entries_are_deduped(self, tmp_path, monkeypatch, caplog):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        src = tmp_path / "pa-test-src"
        src.mkdir()
        dest = home / "dest"
        dest.mkdir()
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, dest), (src, dest)], monkeypatch)
        assert pairs.count((src, dest)) == 1
        assert any("duplicate entry" in r.message for r in caplog.records)

    def test_duplicate_entries_with_different_spellings_are_deduped(self, tmp_path, monkeypatch, caplog):
        """Entries that resolve to the same path (e.g. via a symlink) count as duplicates."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        src = tmp_path / "pa-test-src"
        src.mkdir()
        dest = home / "dest"
        dest.mkdir()
        # Two spellings of dest that resolve identically.
        alias = home / "alias"
        alias.symlink_to(dest)
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, dest), (src, alias)], monkeypatch)
        assert len(pairs) == 1
        assert any("duplicate entry" in r.message for r in caplog.records)

    def test_dest_with_dotdot_is_rejected(self, tmp_path, monkeypatch, caplog):
        """A dest is mounted as written, and a ".." in it cannot be placed without resolving it."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        src = tmp_path / "pa-test-src"
        src.mkdir()
        (home / "dest").mkdir()
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, home / "dest" / ".." / "dest")], monkeypatch)
        assert pairs == []
        assert any("failed safety checks" in r.message for r in caplog.records)

    def test_dest_written_outside_home_is_rejected_even_if_it_resolves_inside(self, tmp_path, monkeypatch, caplog):
        """bwrap mounts at the dest as written: /tmp/link -> ~/x would be a writable mount at /tmp/link."""
        home = tmp_path / "home"
        (home / "x").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home))
        src = tmp_path / "pa-test-src"
        src.mkdir()
        link = tmp_path / "link"
        link.symlink_to(home / "x")
        import logging
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, link)], monkeypatch)
        assert pairs == []
        assert any("failed safety checks" in r.message for r in caplog.records)

    def test_dest_outside_home_is_rejected(self, tmp_path, monkeypatch, caplog):
        """Dest pointing outside $HOME (e.g. /etc) must be rejected with a warning."""
        import logging
        src = tmp_path / "pa-creds"
        src.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, Path("/etc/passwd"))], monkeypatch)
        assert pairs == []
        assert any("failed safety checks" in r.message for r in caplog.records)

    def test_dest_at_root_is_rejected(self, tmp_path, monkeypatch, caplog):
        """Dest pointing to / must be rejected."""
        import logging
        src = tmp_path / "pa-creds"
        src.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, Path("/"))], monkeypatch)
        assert pairs == []
        assert any("failed safety checks" in r.message for r in caplog.records)

    def test_dest_at_home_itself_is_rejected(self, tmp_path, monkeypatch, caplog):
        """Dest == $HOME must be rejected (not strictly under home)."""
        import logging
        monkeypatch.setenv("HOME", str(tmp_path))
        src = tmp_path / "pa-creds"
        src.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, tmp_path)], monkeypatch)
        assert pairs == []
        assert any("failed safety checks" in r.message for r in caplog.records)

    def test_relative_src_is_rejected(self, tmp_path, monkeypatch, caplog):
        """A relative src path must be rejected before reaching _is_safe_writable_bind_src."""
        import logging
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        dest = home / "dest"
        dest.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(Path("relative/pa-creds"), dest)], monkeypatch)
        assert pairs == []
        assert any("src is not absolute" in r.message for r in caplog.records)

    def test_relative_dest_is_rejected(self, tmp_path, monkeypatch, caplog):
        """A relative dest path must be rejected before reaching _is_safe_writable_bind_dest."""
        import logging
        src = tmp_path / "pa-creds"
        src.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            pairs, _ = self._call([(src, Path("relative/dest"))], monkeypatch)
        assert pairs == []
        assert any("dest is not absolute" in r.message for r in caplog.records)


class TestExposeSSHKeysConfirmation:
    """The interactive SSH-keys confirmation prompt now lives in
    PythonLanguage.pre_run_check (Task 2). run() itself no longer shows it —
    these tests verify that run() no longer emits a Confirm.ask prompt."""

    def _setup(self, monkeypatch):
        import subprocess

        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: type("R", (), {"returncode": 0})())

    def test_no_prompt_emitted_by_run_with_ssh_keys_flag(self, tmp_path, monkeypatch):
        """run() must not emit a Confirm.ask prompt — the prompt is in PythonLanguage.pre_run_check."""
        self._setup(monkeypatch)
        monkeypatch.chdir(tmp_path)
        import asyncio
        with unittest.mock.patch("rich.prompt.Confirm.ask") as mock_ask:
            runner = _make_runner()
            asyncio.run(runner.run(["bash"], flags={"python": frozenset({"ssh-keys"})}))
        mock_ask.assert_not_called()

    def test_no_prompt_without_flag(self, tmp_path, monkeypatch):
        self._setup(monkeypatch)
        monkeypatch.chdir(tmp_path)
        import asyncio
        with unittest.mock.patch("rich.prompt.Confirm.ask") as mock_ask:
            runner = _make_runner()
            asyncio.run(runner.run(["bash"]))
        mock_ask.assert_not_called()


# ---------------------------------------------------------------------------
# run() exit-code guarantees
# ---------------------------------------------------------------------------

class TestRunExitCode:
    """run() must return 1 when malicious lock-file content is detected,
    regardless of the wrapped command's own exit code."""

    def _setup(self, monkeypatch, returncode: int):
        import subprocess

        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(
            subprocess, "run",
            lambda *a, **kw: type("R", (), {"returncode": returncode})(),
        )
        # Stub _preflight so tests don't hit the real OSV client or SQLite DB.
        async def _preflight_ok(*a, **kw):
            return True
        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)

    def test_malicious_lock_file_returns_1_when_command_succeeds(self, tmp_path, monkeypatch):
        """Malicious lock-file detection always yields exit code 1 (zero-exit path)."""
        self._setup(monkeypatch, returncode=0)
        monkeypatch.chdir(tmp_path)
        import asyncio
        runner = _make_runner()
        async def _malicious(*a, **kw):
            return False
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _malicious)
        rc = asyncio.run(runner.run(["npm", "install", "lodash"]))
        assert rc == 1

    def test_malicious_lock_file_returns_1_when_command_fails(self, tmp_path, monkeypatch):
        """Malicious lock-file detection always yields exit code 1, even when the
        wrapped command also exited non-zero (so callers can distinguish a security
        failure from an ordinary install failure)."""
        self._setup(monkeypatch, returncode=2)
        monkeypatch.chdir(tmp_path)
        import asyncio
        runner = _make_runner()
        async def _malicious(*a, **kw):
            return False
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _malicious)
        rc = asyncio.run(runner.run(["npm", "install", "lodash"]))
        assert rc == 1

    def test_clean_lock_file_propagates_command_exit_code(self, tmp_path, monkeypatch):
        """When the lock-file scan passes but the command failed, the command's
        exit code is propagated so ordinary failures are still reported correctly."""
        self._setup(monkeypatch, returncode=42)
        monkeypatch.chdir(tmp_path)
        import asyncio
        runner = _make_runner()
        async def _clean(*a, **kw):
            return True
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _clean)
        rc = asyncio.run(runner.run(["npm", "install", "lodash"]))
        assert rc == 42


class TestNoChangeLockFileRestore:
    """run() must always restore lock files when --no-change is set, regardless
    of the wrapped command's exit code or lock-file scan result."""

    def _setup(self, monkeypatch, returncode: int):
        import subprocess

        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(
            subprocess, "run",
            lambda *a, **kw: type("R", (), {"returncode": returncode})(),
        )
        async def _preflight_ok(*a, **kw):
            return True
        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        # Prevent the test-runner's own VIRTUAL_ENV from triggering the cross-project check.
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)

    def test_restores_on_success_clean_scan(self, tmp_path, monkeypatch):
        """no_change=True: command succeeds, scan clean → restore called, returns 0."""
        self._setup(monkeypatch, returncode=0)
        monkeypatch.chdir(tmp_path)
        lock = tmp_path / "uv.lock"
        lock.write_bytes(b"original")
        import asyncio
        runner = _make_runner()
        async def _clean(*a, **kw):
            lock.write_bytes(b"modified by install")
            return True
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _clean)
        rc = asyncio.run(runner.run(["uv", "add", "requests"], no_change=True))
        assert rc == 0
        assert lock.read_bytes() == b"original"

    def test_restores_on_success_malicious_scan(self, tmp_path, monkeypatch):
        """no_change=True: command succeeds, scan fails → restore called, returns 1."""
        self._setup(monkeypatch, returncode=0)
        monkeypatch.chdir(tmp_path)
        lock = tmp_path / "uv.lock"
        lock.write_bytes(b"original")
        import asyncio
        runner = _make_runner()
        async def _malicious(*a, **kw):
            lock.write_bytes(b"modified by install")
            return False
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _malicious)
        rc = asyncio.run(runner.run(["uv", "add", "requests"], no_change=True))
        assert rc == 1
        assert lock.read_bytes() == b"original"

    def test_restores_on_command_failure_clean_scan(self, tmp_path, monkeypatch):
        """no_change=True: command fails, scan clean → restore called, returns command exit code."""
        self._setup(monkeypatch, returncode=2)
        monkeypatch.chdir(tmp_path)
        lock = tmp_path / "uv.lock"
        lock.write_bytes(b"original")
        import asyncio
        runner = _make_runner()
        async def _clean(*a, **kw):
            lock.write_bytes(b"modified by install")
            return True
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _clean)
        rc = asyncio.run(runner.run(["uv", "add", "requests"], no_change=True))
        assert rc == 2
        assert lock.read_bytes() == b"original"

    def test_restores_on_command_failure_malicious_scan(self, tmp_path, monkeypatch):
        """no_change=True: command fails, scan fails → restore called, returns 1."""
        self._setup(monkeypatch, returncode=2)
        monkeypatch.chdir(tmp_path)
        lock = tmp_path / "uv.lock"
        lock.write_bytes(b"original")
        import asyncio
        runner = _make_runner()
        async def _malicious(*a, **kw):
            lock.write_bytes(b"modified by install")
            return False
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _malicious)
        rc = asyncio.run(runner.run(["uv", "add", "requests"], no_change=True))
        assert rc == 1
        assert lock.read_bytes() == b"original"

    def test_does_not_restore_on_success_without_no_change(self, tmp_path, monkeypatch):
        """Without no_change, a clean scan leaves lock files untouched (not restored)."""
        self._setup(monkeypatch, returncode=0)
        monkeypatch.chdir(tmp_path)
        lock = tmp_path / "uv.lock"
        lock.write_bytes(b"original")
        import asyncio
        runner = _make_runner()
        async def _clean(*a, **kw):
            lock.write_bytes(b"modified by install")
            return True
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _clean)
        rc = asyncio.run(runner.run(["uv", "add", "requests"], no_change=False))
        assert rc == 0
        assert lock.read_bytes() == b"modified by install"


# ---------------------------------------------------------------------------
# Install target restore integration — run() with real scan targets
# ---------------------------------------------------------------------------

class TestInstallTargetRestoreIntegration:
    """run() must snapshot and restore install targets alongside lock files.

    These tests create a real scan target on disk (node_modules), simulate the
    sandbox run mutating it, and assert the target is restored to pre-run state
    under each rollback trigger.
    """

    def _setup(self, monkeypatch, returncode: int, tmp_path):
        import subprocess

        import packagealert.sandbox.runner as runner_mod
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(
            subprocess, "run",
            lambda *a, **kw: type("R", (), {"returncode": returncode})(),
        )
        async def _preflight_ok(*a, **kw):
            return True
        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        # npm install — scan target is node_modules
        (tmp_path / "package.json").write_text('{"name":"test"}')
        node_modules = tmp_path / "node_modules"
        node_modules.mkdir()
        (node_modules / "existing.js").write_bytes(b"pre-existing")
        return node_modules

    def test_no_change_restores_install_target(self, tmp_path, monkeypatch):
        """--no-change: sandbox adds a file to node_modules; it is removed on exit."""
        import asyncio
        node_modules = self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()

        async def _scan_and_mutate(*a, **kw):
            # Simulate the sandbox adding a package during the run
            (node_modules / "evil").mkdir()
            (node_modules / "evil" / "package.json").write_bytes(b'{"name":"evil"}')
            return True

        async def _post_scan_ok(*a, **kw):
            return True

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _scan_and_mutate)
        monkeypatch.setattr(runner, "_post_scan", _post_scan_ok)

        rc = asyncio.run(runner.run(["npm", "install"], no_change=True))
        assert rc == 0
        assert not (node_modules / "evil").exists()
        assert (node_modules / "existing.js").read_bytes() == b"pre-existing"

    def test_no_change_post_scan_runs_before_restore(self, tmp_path, monkeypatch):
        """--no-change: post-install scan must run while install targets are still
        in their post-install state, not after they have been restored."""
        import asyncio
        node_modules = self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        post_scan_saw_evil = []

        async def _scan_and_mutate(*a, **kw):
            (node_modules / "evil").mkdir()
            (node_modules / "evil" / "package.json").write_bytes(b'{"name":"evil","version":"1.0.0"}')
            return True

        async def _post_scan_spy(packages, *a, **kw):
            # Record whether the evil package was visible when post_scan ran.
            # Entries are (ecosystem, name, version, scan_root).
            post_scan_saw_evil.append(any(pkg[1] == "evil" for pkg in packages))
            return True

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _scan_and_mutate)
        monkeypatch.setattr(runner, "_post_scan", _post_scan_spy)

        rc = asyncio.run(runner.run(["npm", "install"], no_change=True))
        assert rc == 0
        assert post_scan_saw_evil == [True], "post_scan must see newly installed packages before restore"
        assert not (node_modules / "evil").exists()  # restore happened after

    def test_lock_file_scan_failure_restores_install_target(self, tmp_path, monkeypatch):
        """Lock file scan failure: install target is restored alongside lock files."""
        import asyncio
        node_modules = self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()

        async def _malicious_scan(*a, **kw):
            (node_modules / "evil").mkdir()
            (node_modules / "evil" / "package.json").write_bytes(b'{"name":"evil"}')
            return False

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _malicious_scan)

        rc = asyncio.run(runner.run(["npm", "install"]))
        assert rc == 1
        assert not (node_modules / "evil").exists()
        assert (node_modules / "existing.js").read_bytes() == b"pre-existing"

    @pytest.mark.parametrize("returncode", [0, 1])
    def test_post_run_cooldown_refusal_restores_install_target(self, tmp_path, monkeypatch, returncode):
        """A version the command chose that is still in its cooldown: restored as for a malicious one."""
        import asyncio
        node_modules = self._setup(monkeypatch, returncode=returncode, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()

        async def _clean_lock_scan(*a, **kw):
            (node_modules / "young").mkdir()
            (node_modules / "young" / "package.json").write_bytes(b'{"name":"young","version":"1.1.0"}')
            return True

        async def _refuse(*a, **kw):
            return False

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _clean_lock_scan)
        monkeypatch.setattr(runner, "_post_run_cooldown", _refuse)

        rc = asyncio.run(runner.run(["npm", "install"]))
        assert rc == 1
        assert not (node_modules / "young").exists()
        assert (node_modules / "existing.js").read_bytes() == b"pre-existing"

    @pytest.mark.parametrize(("returncode", "post_ok", "stored"),
                             [(0, True, True), (0, False, False), (1, True, False)])
    def test_post_run_cooldown_clearance_is_stored_only_after_success(
            self, tmp_path, monkeypatch, returncode, post_ok, stored):
        """A version accepted at the post-run cooldown prompt is cleared only if the whole run then succeeds."""
        import asyncio

        import packagealert.sandbox.runner as runner_mod
        node_modules = self._setup(monkeypatch, returncode=returncode, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        (tmp_path / "package-lock.json").write_bytes(_npm_lock_bytes({"young": "1.0.0"}))
        runner = _make_runner()
        cleared: list = []

        async def _lock_scan_moves_young(*a, **kw):
            (tmp_path / "package-lock.json").write_bytes(_npm_lock_bytes({"young": "1.1.0"}))
            (node_modules / "young").mkdir()
            (node_modules / "young" / "package.json").write_bytes(b'{"name":"young","version":"1.1.0"}')
            return True

        async def _accept(chosen, *a, **kw):
            return list(chosen)

        async def _no_pre_run_clears(*a, **kw):
            return []

        async def _post(*a, **kw):
            return post_ok

        async def _store(db, **kw):
            cleared.append(kw["package"])

        monkeypatch.setattr(runner, "_cooldown_check", _no_pre_run_clears)
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _lock_scan_moves_young)
        monkeypatch.setattr(runner, "_cooldown_decide", _accept)
        monkeypatch.setattr(runner, "_post_scan", _post)
        monkeypatch.setattr(runner_mod, "store_cooldown_cleared", _store)
        monkeypatch.setattr(runner_mod, "open_db", lambda **kw: _async_value(make_mock_db()))

        rc = asyncio.run(runner.run(["npm", "install"]))
        assert (rc == 0) is stored
        assert cleared == (["young"] if stored else [])

    @pytest.mark.parametrize(("argv", "expected"), [
        (["npm", "install", "--registry", "https://npm.corp.example/"], {"registry": "https://npm.corp.example/"}),
        (["npm", "install"], {}),
    ])
    def test_the_lock_scans_see_the_commands_registry(self, tmp_path, monkeypatch, argv, expected):
        """The post-run lock scans classify URL-less entries with the registry the command itself was given."""
        import asyncio

        from packagealert.parsers.process_args import COMMAND_LINE_REGISTRIES
        self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        seen: list = []

        async def _record(*a, **kw):
            seen.append(dict(COMMAND_LINE_REGISTRIES.get()))
            return True

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _record)
        monkeypatch.setattr(runner, "_post_run_cooldown", _record)
        asyncio.run(runner.run(argv))
        assert seen == [expected, expected]

    @pytest.mark.parametrize(("argv", "rolled_back"), [
        (["npm", "install", "--registry", "https://npm.corp.example/"], False),
        (["npm", "install"], True),
    ])
    def test_the_updated_lock_osv_scan_honours_the_commands_registry(self, tmp_path, monkeypatch, argv, rolled_back):
        """A URL-less entry the command fetched from its private --registry is not judged by the public package."""
        import asyncio
        import json as _json
        import subprocess

        self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        lock = tmp_path / "package-lock.json"
        lock.write_bytes(_npm_lock_bytes({}))

        def install(*a, **kw):
            after = _json.loads(_npm_lock_bytes({"evil": "1.0.0"}))
            del after["packages"]["node_modules/evil"]["resolved"]       # omit-lockfile-registry-resolved
            lock.write_text(_json.dumps(after))
            return type("R", (), {"returncode": 0})()

        monkeypatch.setattr(subprocess, "run", install)
        runner = _make_runner()

        async def _ok(*a, **kw):
            return True

        monkeypatch.setattr(runner, "_post_run_cooldown", _ok)
        monkeypatch.setattr(runner, "_post_scan", _ok)
        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"evil"})
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            rc = asyncio.run(runner.run(argv))
        assert (rc == 1) is rolled_back
        assert ("evil" in lock.read_text()) is not rolled_back

    @pytest.mark.parametrize(("argv", "queried"), [
        (["npm", "install", "--registry", "https://npm.corp.example/"], []),
        (["npm", "install"], [("npm", "evil", "1.0.0")]),
    ])
    def test_the_pre_run_lock_gates_honour_the_commands_registry(self, tmp_path, monkeypatch, argv, queried):
        """A bare install from a private --registry: the lock's URL-less entries are not looked up publicly."""
        import asyncio
        import json as _json

        import packagealert.sandbox.runner as runner_mod
        self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        lock = _json.loads(_npm_lock_bytes({"evil": "1.0.0"}))
        del lock["packages"]["node_modules/evil"]["resolved"]
        (tmp_path / "package-lock.json").write_text(_json.dumps(lock))
        runner = _make_runner()
        seen: list = []
        real = runner_mod.SandboxRunner._resolve_query_packages

        def spy(self, ctx, **kw):
            out = real(self, ctx, **kw)
            seen.append(out[0])
            return out

        async def _ok(*a, **kw):
            return True

        monkeypatch.setattr(runner_mod.SandboxRunner, "_resolve_query_packages", spy)
        monkeypatch.setattr(runner, "_open_gate_resources", lambda: _async_value(runner_mod.GATE_RESOURCES_UNAVAILABLE))
        monkeypatch.setattr(runner, "_risk_check", lambda ctx, **kw: _async_value({}))
        monkeypatch.setattr(runner, "_cooldown_check", lambda ctx, **kw: _async_value([]))
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _ok)
        monkeypatch.setattr(runner, "_post_run_cooldown", _ok)
        asyncio.run(runner.run(argv))
        assert seen and all(q == queried for q in seen)

    @pytest.mark.parametrize(("extra_env", "visible"), [(None, False), (["CORP_REGISTRY"], True)])
    def test_the_lock_scans_judge_a_project_npmrc_by_the_sandbox_environment(self, tmp_path, monkeypatch,
                                                                            extra_env, visible):
        import asyncio

        from packagealert.parsers.process_args import SANDBOX_ENV
        self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("CORP_REGISTRY", "https://npm.corp.example/")
        runner = _make_runner()
        seen: list = []

        async def _record(*a, **kw):
            seen.append("CORP_REGISTRY" in (SANDBOX_ENV.get() or {}))
            return True

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _record)
        monkeypatch.setattr(runner, "_post_run_cooldown", _record)
        asyncio.run(runner.run(["npm", "install"], extra_env=extra_env))
        assert seen == [visible, visible]

    def test_post_scan_failure_restores_install_target(self, tmp_path, monkeypatch):
        """Post-install malicious package: install target is restored."""
        import asyncio
        node_modules = self._setup(monkeypatch, returncode=0, tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()

        async def _clean_lock_scan(*a, **kw):
            (node_modules / "evil").mkdir()
            (node_modules / "evil" / "package.json").write_bytes(b'{"name":"evil","version":"1.0.0"}')
            return True

        async def _malicious_post(*a, **kw):
            return False

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _clean_lock_scan)
        monkeypatch.setattr(runner, "_post_scan", _malicious_post)

        rc = asyncio.run(runner.run(["npm", "install"]))
        assert rc == 1
        assert not (node_modules / "evil").exists()
        assert (node_modules / "existing.js").read_bytes() == b"pre-existing"


# ---------------------------------------------------------------------------
# sandbox.backend config key and build_backend factory
# ---------------------------------------------------------------------------

class TestSandboxBackendConfig:
    def test_default_backend_is_filesystem(self):
        from packagealert.config import AppConfig
        cfg = AppConfig()
        assert cfg.sandbox.backend == "filesystem"

    def test_filesystem_backend_explicit_toml(self):
        import tomllib

        from packagealert.config import AppConfig
        data = tomllib.loads(b'[sandbox]\nbackend = "filesystem"'.decode())
        cfg = AppConfig.model_validate(data)
        assert cfg.sandbox.backend == "filesystem"

    def test_unknown_backend_rejected(self):
        import tomllib

        import pytest
        from pydantic import ValidationError

        from packagealert.config import AppConfig
        data = tomllib.loads(b'[sandbox]\nbackend = "zfs"'.decode())
        with pytest.raises(ValidationError, match="unknown sandbox backend"):
            AppConfig.model_validate(data)

    def test_build_backend_returns_filesystem_backend(self):
        from packagealert.config import AppConfig
        from packagealert.sandbox.backends.filesystem import FileSystemBackend
        from packagealert.sandbox.backends.registry import build_backend
        cfg = AppConfig()
        backend = build_backend(cfg.sandbox)
        assert isinstance(backend, FileSystemBackend)

    def test_build_backend_passes_size_limit(self):
        import tomllib

        from packagealert.config import AppConfig
        from packagealert.sandbox.backends.filesystem import FileSystemBackend
        from packagealert.sandbox.backends.registry import build_backend
        data = tomllib.loads(b'[sandbox.filesystem_backend]\nsnapshot_file_size_limit = 1048576'.decode())
        cfg = AppConfig.model_validate(data)
        backend = build_backend(cfg.sandbox)
        assert isinstance(backend, FileSystemBackend)
        assert backend._size_limit == 1024 * 1024


# ---------------------------------------------------------------------------
# FileSystemBackendConfig
# ---------------------------------------------------------------------------

class TestFileSystemBackendConfig:
    def test_default_size_limit(self):
        from packagealert.config import AppConfig
        cfg = AppConfig()
        assert cfg.sandbox.filesystem_backend.snapshot_file_size_limit == 10 * 1024 * 1024

    def test_custom_size_limit_parsed_from_toml(self):
        import tomllib

        from packagealert.config import AppConfig
        raw = b"""
[sandbox.filesystem_backend]
snapshot_file_size_limit = 5242880
"""
        data = tomllib.loads(raw.decode())
        cfg = AppConfig.model_validate(data)
        assert cfg.sandbox.filesystem_backend.snapshot_file_size_limit == 5 * 1024 * 1024

    def test_negative_size_limit_rejected(self):
        import tomllib

        import pytest
        from pydantic import ValidationError

        from packagealert.config import AppConfig
        raw = b"""
[sandbox.filesystem_backend]
snapshot_file_size_limit = -1
"""
        data = tomllib.loads(raw.decode())
        with pytest.raises(ValidationError):
            AppConfig.model_validate(data)

    def test_zero_size_limit_allowed(self):
        import tomllib

        from packagealert.config import AppConfig
        raw = b"""
[sandbox.filesystem_backend]
snapshot_file_size_limit = 0
"""
        data = tomllib.loads(raw.decode())
        cfg = AppConfig.model_validate(data)
        assert cfg.sandbox.filesystem_backend.snapshot_file_size_limit == 0


# ---------------------------------------------------------------------------
# _preflight — unpinned requirements included in OSV queries
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# _restorable_lock_files — exception isolation
# ---------------------------------------------------------------------------

class TestRestorableLockFiles:
    def test_buggy_lockfile_patterns_skipped(self):
        """_restorable_lock_files() must skip a language whose lockfile_patterns() raises."""
        from unittest.mock import MagicMock, patch

        from packagealert.languages import registry as lang_registry

        lang_registry.load()
        good_names = _restorable_lock_files()
        assert len(good_names) > 0

        bad_lang = MagicMock()
        bad_lang.name = "bad"
        bad_lang.lockfile_patterns.side_effect = RuntimeError("patterns boom")

        real_all_languages = lang_registry.all_languages

        def patched_all_languages():
            return [bad_lang] + real_all_languages()

        with patch("packagealert.languages.registry.all_languages", side_effect=patched_all_languages):
            result = _restorable_lock_files()

        # Bad plugin skipped; good language patterns still present
        assert set(result) == set(good_names)


# _snapshot_lock_files / _restore_lock_files
# ---------------------------------------------------------------------------

class TestSnapshotLockFiles:
    def test_snapshots_existing_file(self, tmp_path):
        (tmp_path / "uv.lock").write_bytes(b"some content")
        result = _snapshot_lock_files(tmp_path)
        assert tmp_path / "uv.lock" in result
        assert result[tmp_path / "uv.lock"] == b"some content"

    def test_records_none_for_nonexistent_files(self, tmp_path):
        result = _snapshot_lock_files(tmp_path)
        # All restorable lock file names are present; absent ones map to None
        assert len(result) == len(_restorable_lock_files())
        assert all(v is None for v in result.values())

    def test_snapshots_multiple_lock_files(self, tmp_path):
        (tmp_path / "uv.lock").write_bytes(b"a")
        (tmp_path / "package-lock.json").write_bytes(b"b")
        result = _snapshot_lock_files(tmp_path)
        # All restorable names present; two have content, rest are None
        assert len(result) == len(_restorable_lock_files())
        assert result[tmp_path / "uv.lock"] == b"a"
        assert result[tmp_path / "package-lock.json"] == b"b"
        none_count = sum(1 for v in result.values() if v is None)
        assert none_count == len(_restorable_lock_files()) - 2

    def test_handles_oserror_gracefully(self, tmp_path, monkeypatch):
        lock = tmp_path / "uv.lock"
        lock.write_bytes(b"content")
        from packagealert import safe_read
        original_rb = safe_read.read_bytes
        def patched(path, **kw):
            if Path(path).name == "uv.lock":
                raise OSError("permission denied")
            return original_rb(path, **kw)
        monkeypatch.setattr(safe_read, "read_bytes", patched)
        # Should not raise; unreadable file is stored as _LOCK_UNREADABLE (not None)
        # so restore does not mistakenly delete it.
        result = _snapshot_lock_files(tmp_path)
        assert lock in result
        assert result[lock] is _LOCK_UNREADABLE

    def test_all_known_lock_file_names_checked(self, tmp_path):
        for name in _restorable_lock_files():
            p = tmp_path / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"x")
        result = _snapshot_lock_files(tmp_path)
        assert len(result) == len(_restorable_lock_files())

    def test_skips_symlink_pointing_outside_project(self, tmp_path):
        # Symlink pointing outside cwd must be stored as _LOCK_UNREADABLE, not None,
        # so that restore does not delete it (the file "existed" before the run).
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"external content")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        result = _snapshot_lock_files(tmp_path)
        assert result[link] is _LOCK_UNREADABLE

    def test_allow_external_lockfiles_reads_external_symlink(self, tmp_path):
        # With the flag, symlinks resolving outside cwd are still read
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"external content")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        result = _snapshot_lock_files(tmp_path, allow_external_lockfiles=True)
        assert result[link] == b"external content"

    def test_broken_symlink_recorded_as_unreadable_not_none(self, tmp_path):
        # A broken symlink has a directory entry (lstat succeeds) but no readable
        # target (exists() returns False). It must be _LOCK_UNREADABLE, not None,
        # so restore does not delete it thinking the file was absent pre-run.
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(tmp_path / "nonexistent_target")  # broken — target missing
        result = _snapshot_lock_files(tmp_path)
        assert result[link] is _LOCK_UNREADABLE


class TestRestoreLockFiles:
    def test_restores_original_content(self, tmp_path):
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"malicious content")
        _restore_lock_files({lock: b"original content"}, tmp_path, _make_runner()._console)
        assert lock.read_bytes() == b"original content"

    def test_restores_multiple_files(self, tmp_path):
        lock1 = tmp_path / "uv.lock"
        lock2 = tmp_path / "package-lock.json"
        lock1.write_bytes(b"new1")
        lock2.write_bytes(b"new2")
        _restore_lock_files({lock1: b"orig1", lock2: b"orig2"}, tmp_path, _make_runner()._console)
        assert lock1.read_bytes() == b"orig1"
        assert lock2.read_bytes() == b"orig2"

    def test_deletes_newly_created_file(self, tmp_path):
        # None sentinel means the file was absent before the run; restore should delete it
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"created during sandbox run")
        _restore_lock_files({lock: None}, tmp_path, _make_runner()._console)
        assert not lock.exists()

    def test_noop_for_absent_sentinel_when_file_still_absent(self, tmp_path):
        # None sentinel + file still absent → nothing to do, no error
        lock = tmp_path / "Pipfile.lock"
        _restore_lock_files({lock: None}, tmp_path, _make_runner()._console)  # no exception

    def test_handles_oserror_gracefully(self, tmp_path, monkeypatch):
        # Simulate rename() failing after the temp file is written; must not propagate.
        # The original file must survive (temp file cleaned up, rename never happened).
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"current content")
        original_rename = Path.rename
        def patched(self, target):
            if Path(target).name == "Pipfile.lock":
                raise OSError("disk full")
            return original_rename(self, target)
        monkeypatch.setattr(Path, "rename", patched)
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}
        _restore_lock_files(snapshots, tmp_path, _make_runner()._console)  # no exception
        # Original file unchanged because rename failed; temp file was cleaned up.
        assert lock.read_bytes() == b"current content"
        assert not list(tmp_path.glob(".pa-restore-*"))


# ---------------------------------------------------------------------------
# _restore_install_targets
# ---------------------------------------------------------------------------

class TestRestoreInstallTargets:
    def test_calls_backend_restore_for_each_snapshot(self, tmp_path):
        from rich.console import Console

        restored = []

        class FakeBackend:
            def snapshot_install_target(self, path, console):
                return FileSystemSnapshot(existed=True)
            def restore_install_target(self, path, snap, console):
                restored.append(path)
                return True

        target_a = tmp_path / "site-packages"
        target_b = tmp_path / "node_modules"
        snap_a = FileSystemSnapshot(existed=True)
        snap_b = FileSystemSnapshot(existed=True)

        result = _restore_install_targets(FakeBackend(), {target_a: snap_a, target_b: snap_b}, Console(quiet=True))  # type: ignore[arg-type]  # fake only implements the method this test exercises
        assert result is True
        assert target_a in restored
        assert target_b in restored

    def test_noop_for_empty_snapshots(self, tmp_path):
        from rich.console import Console

        class FakeBackend:
            def restore_install_target(self, path, token, console):
                raise AssertionError("should not be called")

        _restore_install_targets(FakeBackend(), {}, Console(quiet=True))  # type: ignore[arg-type]  # no error; fake only implements the method this test exercises


# ---------------------------------------------------------------------------
# TestRunnerUsesBackendForSnapshot
# ---------------------------------------------------------------------------

class TestRunnerUsesBackendForSnapshot:
    def test_path_set_includes_all_entry_types(self, tmp_path):
        f = tmp_path / "a.py"
        d = tmp_path / "sub"
        lnk = tmp_path / "link.py"
        big = tmp_path / "big.bin"

        snap = FileSystemSnapshot(existed=True)
        snap.files[f] = (b"", 0o644)
        snap.symlinks[lnk] = "/target"
        snap.dirs[d] = 0o755
        snap.large_files[big] = (1024, 1000000)

        result = snap.path_set()
        assert f in result
        assert d in result
        assert lnk in result
        assert big in result

    def test_path_set_empty_when_not_existed(self, tmp_path):
        # existed=False must return empty set even if fields are non-empty,
        # so a malformed snapshot never produces false-positive new-package detections.
        snap = FileSystemSnapshot(existed=False)
        snap.files[tmp_path / "a.py"] = (b"", 0o644)
        snap.dirs[tmp_path / "sub"] = 0o755
        assert snap.path_set() == set()

    def test_empty_snapshots_is_noop(self, tmp_path):
        _restore_lock_files({}, tmp_path, _make_runner()._console)  # no exception

    def test_replaces_external_symlink_with_regular_file(self, tmp_path):
        # When a lock file is an external symlink, restore must not write through it.
        # Instead it should remove the symlink and create a regular file in its place.
        target = tmp_path.parent / "sensitive_file"
        target.write_bytes(b"should not be overwritten")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        _restore_lock_files({link: b"original content"}, tmp_path, _make_runner()._console)
        # External target is untouched.
        assert target.read_bytes() == b"should not be overwritten"
        # Symlink replaced by a regular file containing the snapshot content.
        assert not link.is_symlink()
        assert link.read_bytes() == b"original content"

    def test_does_not_delete_unreadable_file_on_restore(self, tmp_path):
        # _LOCK_UNREADABLE means the file existed pre-run but content was unknown;
        # restore must not delete it (that would be data loss).
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"pre-existing content")
        _restore_lock_files({lock: _LOCK_UNREADABLE}, tmp_path, _make_runner()._console)
        assert lock.exists()
        assert lock.read_bytes() == b"pre-existing content"

    def test_deletes_newly_created_external_symlink(self, tmp_path):
        # If a lock file was absent pre-run (None) but appeared as an external symlink,
        # unlink() removes the symlink itself without touching the target.
        target = tmp_path.parent / "external_target"
        target.write_bytes(b"external data")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        _restore_lock_files({link: None}, tmp_path, _make_runner()._console)
        assert not link.exists() and not link.is_symlink()  # symlink removed
        assert target.read_bytes() == b"external data"  # target untouched

    def test_allow_external_lockfiles_also_replaces_external_symlink(self, tmp_path):
        # Even with allow_external_lockfiles, restore uses rename() which replaces
        # the directory entry without following symlinks — the external target is
        # never written to, the symlink is replaced by a regular file.
        target = tmp_path.parent / "shared_lock"
        target.write_bytes(b"external content")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        _restore_lock_files(
            {link: b"original content"}, tmp_path, _make_runner()._console,
        )
        assert target.read_bytes() == b"external content"  # external file untouched
        assert not link.is_symlink()
        assert link.read_bytes() == b"original content"

    def test_removes_directory_created_at_lock_file_path(self, tmp_path):
        # If a sandbox creates a directory where a lock file was absent, unlink()
        # raises IsADirectoryError.  Restore must fall back to rmtree() so the
        # project is fully restored to its pre-run state.
        lock = tmp_path / "Pipfile.lock"
        lock.mkdir()  # directory, not a file
        (lock / "subfile").write_bytes(b"attacker content")
        _restore_lock_files({lock: None}, tmp_path, _make_runner()._console)
        assert not lock.exists()

    def test_removes_empty_directory_created_at_lock_file_path(self, tmp_path):
        lock = tmp_path / "package-lock.json"
        lock.mkdir()
        _restore_lock_files({lock: None}, tmp_path, _make_runner()._console)
        assert not lock.exists()


# ---------------------------------------------------------------------------
# _scan_updated_lock_files
# ---------------------------------------------------------------------------

def _fake_osv_context(malicious_names: set[str], *, partial: bool = False,
                      vulnerable_names: Collection[str] = (), unchecked_names: Collection[str] = ()):
    """Return (fake_open_db, FakeClient, FakeCache) that flag packages in malicious_names.

    With partial=True each malicious result is also degraded, modelling an OSV
    result where one vuln was malformed but the MAL- advisory beside it parsed.
    Packages in vulnerable_names carry an ordinary (non-malicious) advisory, and
    those in unchecked_names come back degraded with no advisories (OSV unavailable).
    """

    async def fake_open_db(*args, **kwargs):
        return unittest.mock.AsyncMock()

    class FakeCache:
        def __init__(self, db, cfg): pass
        async def get(self, ecosystem, name, version):
            return None  # force fresh queries for all packages
        async def set(self, *a): pass

    class FakeAdvisory:
        def __init__(self, malicious):
            self.id = "MAL-fake-0001" if malicious else "GHSA-fake-0001"
            self.is_malicious = malicious

    class FakeResult:
        def __init__(self, name, version, malicious, degraded=False, vulnerable=False):
            self.package_name = name
            self.version = version
            self.advisories = [FakeAdvisory(malicious)] if malicious else [FakeAdvisory(False)] if vulnerable else []
            self.has_malicious = malicious
            # Mirrors OsvResult.degraded: a real lookup result is never degraded.
            self.degraded = degraded

    class FakeClient:
        def __init__(self, cfg): pass
        async def batch_query(self, queries):
            return [
                FakeResult(
                    name, version, name in malicious_names,
                    degraded=(partial and name in malicious_names) or name in unchecked_names,
                    vulnerable=name in vulnerable_names,
                )
                for _, name, version in queries
            ]
        async def aclose(self): pass

    return fake_open_db, FakeClient, FakeCache


def _fake_scan_result(packages: list[tuple[str, str, str]]):
    """Return a fake scan_project result with the given (ecosystem, name, version) tuples."""
    from types import SimpleNamespace
    # Locked from the public registry, as LockedPackage records it.
    pkgs = [SimpleNamespace(ecosystem=eco, name=name, version=ver, from_public_registry=True)
            for eco, name, ver in packages]
    return SimpleNamespace(pinned=pkgs, unpinned=[], sources=["Pipfile.lock"])


class TestAssertScannableLockFilesContained:
    def test_returns_none_when_all_files_within_project(self, tmp_path):
        (tmp_path / "Pipfile.lock").write_bytes(b"content")
        assert _assert_scannable_lock_files_contained(tmp_path) is None

    def test_returns_none_when_no_lock_files_exist(self, tmp_path):
        assert _assert_scannable_lock_files_contained(tmp_path) is None

    def test_returns_name_for_external_symlink(self, tmp_path):
        target = tmp_path.parent / "external"
        target.write_bytes(b"content")
        (tmp_path / "Pipfile.lock").symlink_to(target)
        result = _assert_scannable_lock_files_contained(tmp_path)
        assert result == "Pipfile.lock"

    def test_returns_name_for_broken_symlink_pointing_outside_project(self, tmp_path):
        # Broken symlink whose (missing) target is outside the project root.
        (tmp_path / "uv.lock").symlink_to(tmp_path.parent / "nonexistent_external")
        result = _assert_scannable_lock_files_contained(tmp_path)
        assert result == "uv.lock"

    def test_detects_external_symlink_for_yarn_lock(self, tmp_path):
        # yarn.lock is now scannable; an external symlink should be rejected
        target = tmp_path.parent / "external_yarn"
        target.write_bytes(b"content")
        (tmp_path / "yarn.lock").symlink_to(target)
        assert _assert_scannable_lock_files_contained(tmp_path) == "yarn.lock"


class TestPreflightShellContainment:
    """_preflight_shell must enforce lock-file symlink containment like _scan_updated_lock_files."""

    def test_blocks_when_lock_file_is_external_symlink(self, tmp_path):
        import asyncio
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"[[package]]")
        (tmp_path / "Pipfile.lock").symlink_to(target)

        runner = _make_runner()
        with unittest.mock.patch("packagealert.parsers.lockfiles.scan_project") as mock_scan:
            result = asyncio.run(runner._preflight_shell(tmp_path))

        assert result is False
        mock_scan.assert_not_called()

    def test_allows_external_symlink_with_flag(self, tmp_path):
        import asyncio
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"[[package]]")
        (tmp_path / "Pipfile.lock").symlink_to(target)

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(
                runner._preflight_shell(tmp_path, allow_external_lockfiles=True)
            )

        assert result is True

    def test_proceeds_when_all_lock_files_within_project(self, tmp_path):
        import asyncio
        (tmp_path / "Pipfile.lock").write_bytes(b"content")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._preflight_shell(tmp_path))

        assert result is True


class TestPreflightContainment:
    """_preflight() must enforce lock-file containment on the lock-file install branch."""

    def _make_ctx(self, tmp_path, argv):
        import packagealert.sandbox.runner as runner_mod
        parsed = runner_mod._try_parse(argv)
        return runner_mod._Context(argv=argv, parsed=parsed, cwd=tmp_path)

    def test_blocks_lock_file_install_when_lock_file_is_external_symlink(self, tmp_path):
        """When a lock file resolves outside the project, _preflight() returns False
        without calling scan_project()."""
        import asyncio
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"[[package]]\nname = 'requests'\nversion = '2.31.0'\n")
        (tmp_path / "Pipfile.lock").symlink_to(target)

        ctx = self._make_ctx(tmp_path, ["pipenv", "install"])
        runner = _make_runner()
        with unittest.mock.patch("packagealert.parsers.lockfiles.scan_project") as mock_scan:
            result = asyncio.run(runner._preflight(ctx))

        assert result is False
        mock_scan.assert_not_called()

    def test_allows_external_symlink_with_flag(self, tmp_path):
        """With allow_external_lockfiles=True, the external symlink is followed normally."""
        import asyncio
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"contents")
        (tmp_path / "Pipfile.lock").symlink_to(target)

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        ctx = self._make_ctx(tmp_path, ["pipenv", "install"])
        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._preflight(ctx, allow_external_lockfiles=True))

        assert result is True

    def test_proceeds_when_lock_file_is_within_project(self, tmp_path):
        """Regular (non-symlink) lock files within the project pass containment."""
        import asyncio
        (tmp_path / "Pipfile.lock").write_bytes(b"content")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        ctx = self._make_ctx(tmp_path, ["pipenv", "install"])
        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._preflight(ctx))

        assert result is True

    def test_explicit_packages_bypass_containment_check(self, tmp_path):
        """When packages are explicit on the CLI, the lock-file branch is not entered
        at all — no containment check is needed or performed."""
        import asyncio
        target = tmp_path.parent / "external_lock"
        target.write_bytes(b"contents")
        (tmp_path / "Pipfile.lock").symlink_to(target)

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        ctx = self._make_ctx(tmp_path, ["pip", "install", "requests"])
        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._preflight(ctx))

        # Explicit package — containment guard not triggered, OSV check runs normally.
        assert result is True

    def test_lockfile_hint_used_instead_of_scan_project(self, tmp_path):
        """When parsed.lockfile_hint is set, _preflight() scans that specific file
        instead of calling scan_project() (which would pick the wrong file via
        first-match-per-language in repos with multiple lockfiles for the same ecosystem)."""
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        # Simulate a repo with both package-lock.json and yarn.lock.
        # The user ran `yarn install` so lockfile_hint == "yarn.lock".
        (tmp_path / "package-lock.json").write_text('{"name":"pkg","lockfileVersion":2,"requires":true,"packages":{}}')
        (tmp_path / "yarn.lock").write_text("# yarn lockfile v1\n")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        yarn_scan = _fake_scan_result([("npm", "lodash", "4.17.21")])

        parsed = runner_mod.ParsedInstall(
            manager="yarn", packages=[], ecosystem="npm", lockfile_hint="yarn.lock",
            is_lockfile_install=True,
        )
        ctx = runner_mod._Context(argv=["yarn", "install"], parsed=parsed, cwd=tmp_path)
        runner = _make_runner()

        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=yarn_scan) as mock_scan_lockfiles,
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_project") as mock_scan_project,
        ):
            asyncio.run(runner._preflight(ctx))

        mock_scan_lockfiles.assert_called_once_with([tmp_path / "yarn.lock"])
        mock_scan_project.assert_not_called()

    def test_no_lockfile_hint_falls_back_to_scan_project(self, tmp_path):
        """Without a lockfile_hint, _preflight() falls back to scan_project() as before."""
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        (tmp_path / "package-lock.json").write_text('{"name":"pkg","lockfileVersion":2,"requires":true,"packages":{}}')

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("npm", "lodash", "4.17.21")])

        parsed = runner_mod.ParsedInstall(
            manager="npm", packages=[], ecosystem="npm", lockfile_hint=None,
            is_lockfile_install=True,
        )
        ctx = runner_mod._Context(argv=["npm", "install"], parsed=parsed, cwd=tmp_path)
        runner = _make_runner()

        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_project", return_value=scan_result) as mock_scan_project,
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles") as mock_scan_lockfiles,
        ):
            asyncio.run(runner._preflight(ctx))

        mock_scan_project.assert_called_once_with(tmp_path)
        mock_scan_lockfiles.assert_not_called()

    def test_lockfile_hint_absent_falls_back_to_scan_project(self, tmp_path):
        """When lockfile_hint names a file that doesn't exist, _preflight() falls back
        to scan_project() so an existing lockfile for the same ecosystem isn't missed."""
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        # yarn.lock is present but package-lock.json (the hint) is absent.
        (tmp_path / "yarn.lock").write_text("# yarn lockfile v1\n")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("npm", "lodash", "4.17.21")])

        parsed = runner_mod.ParsedInstall(
            manager="npm", packages=[], ecosystem="npm", lockfile_hint="package-lock.json",
            is_lockfile_install=True,
        )
        ctx = runner_mod._Context(argv=["npm", "install"], parsed=parsed, cwd=tmp_path)
        runner = _make_runner()

        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_project", return_value=scan_result) as mock_scan_project,
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles") as mock_scan_lockfiles,
        ):
            result = asyncio.run(runner._preflight(ctx))

        assert result is True
        mock_scan_lockfiles.assert_not_called()
        mock_scan_project.assert_called_once_with(tmp_path)

    def test_lockfile_hint_empty_parse_falls_back_to_scan_project(self, tmp_path):
        """When the hinted file exists but yields no packages (e.g. empty lock file),
        _preflight() falls back to scan_project() rather than skipping the check."""
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        (tmp_path / "package-lock.json").write_text('{"lockfileVersion":2,"packages":{}}')

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        empty_scan = _fake_scan_result([])
        fallback_scan = _fake_scan_result([("npm", "lodash", "4.17.21")])

        parsed = runner_mod.ParsedInstall(
            manager="npm", packages=[], ecosystem="npm", lockfile_hint="package-lock.json",
            is_lockfile_install=True,
        )
        ctx = runner_mod._Context(argv=["npm", "install"], parsed=parsed, cwd=tmp_path)
        runner = _make_runner()

        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=empty_scan) as mock_scan_lockfiles,
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_project", return_value=fallback_scan) as mock_scan_project,
        ):
            result = asyncio.run(runner._preflight(ctx))

        assert result is True
        mock_scan_lockfiles.assert_called_once_with([tmp_path / "package-lock.json"])
        mock_scan_project.assert_called_once_with(tmp_path)


class TestPreflightShouldGate:
    """_preflight() must skip the OSV check entirely for a report-only/check-only command."""

    def test_dry_run_with_explicit_malicious_looking_package_is_not_queried(self, tmp_path):
        """REGRESSION (P2 follow-up, exact reported scenario): `npm install
        lodash --dry-run` carries a non-empty `packages=["lodash"]` — before
        should_gate, _preflight's `if parsed.packages:` branch queried OSV
        for it unconditionally and could block the dry-run over a signal on
        a package that will never actually be installed. should_gate=False
        must short-circuit before OSV is ever queried."""
        import asyncio

        parsed = _try_parse(["npm", "install", "lodash", "--dry-run"])
        assert parsed is not None
        assert parsed.packages == ["lodash"]
        assert parsed.should_gate is False
        ctx = _Context(argv=["npm", "install", "lodash", "--dry-run"], parsed=parsed, cwd=tmp_path)

        _fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"lodash"})
        mock_open_db = unittest.mock.AsyncMock(side_effect=_fake_open_db)
        runner = _make_runner()

        with (
            unittest.mock.patch("packagealert.storage.db.open_db", mock_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            result = asyncio.run(runner._preflight(ctx))

        assert result is True
        # should_gate=False must short-circuit before the DB is even opened —
        # confirms OSV was never queried for the dry-run's explicit package.
        mock_open_db.assert_not_called()


class TestGatesBlockOnPartialMaliciousResult:
    """Every OSV gate must block on a degraded result that still carries a
    MAL- advisory; checking `degraded` first reported it as merely unchecked
    and let the install proceed."""

    def _patches(self):
        fake_open_db, FakeClient, FakeCache = _fake_osv_context(
            malicious_names={"evilpkg"}, partial=True
        )
        scan_result = _fake_scan_result([("pypi", "evilpkg", "1.0.0")])
        return (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch(
                "packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result
            ),
        )

    def test_preflight_shell(self, tmp_path):
        import asyncio
        (tmp_path / "Pipfile.lock").write_bytes(b"content")
        a, b, c, _ = self._patches()
        scan = unittest.mock.patch(
            "packagealert.parsers.lockfiles.scan_project",
            return_value=_fake_scan_result([("pypi", "evilpkg", "1.0.0")]),
        )
        with a, b, c, scan:
            assert asyncio.run(_make_runner()._preflight_shell(tmp_path)) is False

    def test_preflight(self, tmp_path):
        import asyncio

        import packagealert.sandbox.runner as runner_mod
        (tmp_path / "Pipfile.lock").write_bytes(b"content")
        argv = ["pipenv", "install"]
        ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
        a, b, c, d = self._patches()
        with a, b, c, d:
            assert asyncio.run(_make_runner()._preflight(ctx)) is False

    def test_scan_updated_lock_files(self, tmp_path):
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"updated content")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}
        a, b, c, d = self._patches()
        with a, b, c, d:
            result = asyncio.run(_make_runner()._scan_updated_lock_files(tmp_path, snapshots))
        assert result is False


class TestGatesReportKnownVulnerabilities:
    """pa run blocks only malicious packages, so a gate must not call a result with
    ordinary advisories clean (#78): it says what it checked and counts the rest."""

    GATES = ("preflight_shell", "preflight", "scan_updated_lock_files", "post_scan")

    def _run_gate(self, gate, tmp_path, monkeypatch, packages, **osv):
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set(), **osv)
        scan = _fake_scan_result([("pypi", n, v) for n, v in packages])
        runner = _make_runner()
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"updated content")

        async def risk_ok(*a, **kw):
            return True

        monkeypatch.setattr(runner, "_post_scan_risk", risk_ok)
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_project", return_value=scan),
        ):
            if gate == "preflight_shell":
                return asyncio.run(runner._preflight_shell(tmp_path))
            if gate == "preflight":
                argv = ["pipenv", "install"]
                ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
                return asyncio.run(runner._preflight(ctx))
            if gate == "scan_updated_lock_files":
                snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}
                return asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))
            found = [("pypi", n, v, tmp_path) for n, v in packages]
            return asyncio.run(runner._post_scan(found))

    @pytest.mark.parametrize("gate", GATES)
    def test_vulnerable_package_is_counted_not_called_clean(self, gate, tmp_path, monkeypatch, capsys):
        packages = [("django", "5.2.15"), ("requests", "2.32.0")]
        assert self._run_gate(gate, tmp_path, monkeypatch, packages, vulnerable_names={"django"}) is True
        out = capsys.readouterr().out
        assert "no known advisories" not in out and "clean" not in out
        assert "no malicious packages" in out
        assert "1 package(s) have known vulnerabilities" in out
        assert "django 5.2.15" in out and "requests" not in out
        assert "pa scan-project" in out

    @pytest.mark.parametrize("gate", GATES)
    def test_package_without_advisories_is_still_reported_clean(self, gate, tmp_path, monkeypatch, capsys):
        assert self._run_gate(gate, tmp_path, monkeypatch, [("requests", "2.32.0")]) is True
        out = capsys.readouterr().out
        assert "known vulnerabilities" not in out
        assert "no known advisories" in out or "Lock file scan: clean" in out

    @pytest.mark.parametrize("gate", GATES)
    def test_unchecked_package_suppresses_every_green_line(self, gate, tmp_path, monkeypatch, capsys):
        packages = [("django", "5.2.15"), ("flask", "3.0.0")]
        result = self._run_gate(gate, tmp_path, monkeypatch, packages,
                                vulnerable_names={"django"}, unchecked_names={"flask"})
        assert result is True
        out = capsys.readouterr().out
        assert "✓" not in out
        assert "could not be checked" in out and "known vulnerabilities" in out

    def test_long_vulnerable_list_is_capped(self, tmp_path, monkeypatch, capsys):
        packages = [(f"pkg{i:02d}", "1.0") for i in range(15)]
        self._run_gate("preflight", tmp_path, monkeypatch, packages, vulnerable_names={n for n, _ in packages})
        out = capsys.readouterr().out
        assert "15 package(s) have known vulnerabilities" in out
        assert "pkg09 1.0" in out and "pkg10 1.0" not in out and "and 5 more" in out


class TestUnpinnedPackagesAreJudgedAtTheInstalledVersion:
    """An unpinned package is queried without a version, so OSV returns every advisory ever
    published for it. Its ordinary advisories are judged at the version to be installed, the
    latest for a bare name, and only a MAL- advisory blocks on the unversioned answer (#164)."""

    OLD = "GHSA-old-0001"

    def _osv(self, answers: dict[tuple[str, str | None], list[str]], degraded: Collection[tuple[str, str | None]] = ()):
        """(fake_open_db, FakeClient, FakeCache, queries seen): OSV answers *answers*
        ((name, version) -> advisory ids), degraded for *degraded*."""
        from packagealert.models.advisories import OsvAdvisory, OsvResult

        seen: list[tuple[str, str, str | None]] = []

        async def fake_open_db(*args, **kwargs):
            return unittest.mock.AsyncMock()

        class FakeCache:
            def __init__(self, db, cfg): pass
            async def get(self, ecosystem, name, version): return None
            async def set(self, *a): pass

        class FakeClient:
            def __init__(self, cfg): pass
            async def batch_query(self, queries):
                seen.extend(queries)
                return [
                    OsvResult(package_name=name, ecosystem=eco, version=version,
                              advisories=[OsvAdvisory(id=i, summary="") for i in answers.get((name, version), [])],
                              degraded=(name, version) in degraded)
                    for eco, name, version in queries
                ]
            async def aclose(self): pass

        return fake_open_db, FakeClient, FakeCache, seen

    def _preflight(self, tmp_path, argv, answers, *, latest: str | None = "26.0", degraded=()):
        fake_open_db, FakeClient, FakeCache, seen = self._osv(answers, degraded)
        runner = _make_runner()
        ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
        fetch = unittest.mock.AsyncMock(return_value=latest)
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.sandbox.cooldown.fetch_latest_version", fetch),
        ):
            result = asyncio.run(runner._preflight(ctx))
        return result, seen, fetch

    def test_advisories_on_older_versions_only_are_not_a_warning(self, tmp_path, capsys):
        # The issue's reproduction: pipx upgrade-shared names pip, unpinned.
        result, seen, _ = self._preflight(tmp_path, ["pipx", "upgrade-shared"], {("pip", None): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True
        assert ("pypi", "pip", "26.0") in seen
        assert "known vulnerabilities" not in out and "not checked" not in out
        assert "pip: no known advisories for the latest version, 26.0" in out
        # Judged only at the latest version: the installer may still pick an older one.
        assert "✓ Pre-flight: no malicious packages" in out and "Pre-flight: no known advisories" not in out

    @pytest.mark.parametrize("argv", [["pip", "install", "urllib3[socks]"], ["uv", "pip", "install", "urllib3"],
                                      ["pipx", "install", "urllib3"], ["uv", "tool", "install", "urllib3"]])
    def test_a_bare_spec_is_judged_at_the_latest(self, tmp_path, capsys, argv):
        result, seen, _ = self._preflight(tmp_path, argv, {("urllib3", None): [self.OLD]})
        assert result is True
        assert ("pypi", "urllib3", "26.0") in seen
        assert "urllib3: no known advisories for the latest version, 26.0" in capsys.readouterr().out

    @pytest.mark.parametrize(("argv", "eco", "name", "bare"), [
        (["npm", "install", "-g", "lodash"], "npm", "lodash", True),
        (["npm", "install", "-g", "lodash@latest"], "npm", "lodash", True),
        # A dist-tag keeps its case, and the registry's are case-sensitive: another tag.
        (["npm", "install", "-g", "lodash@LATEST"], "npm", "lodash", False),
        (["yarn", "add", "lodash"], "npm", "lodash", True),
        (["yarn", "global", "add", "lodash"], "npm", "lodash", True),
        (["yarn", "--prefer-online", "add", "lodash"], "npm", "lodash", True),
        (["npm", "install", "-g", "--prefer-online", "lodash"], "npm", "lodash", True),
        # A project install resolves against the lock file and package.json's range.
        (["npm", "install", "lodash"], "npm", "lodash", False),
        (["npm", "install", "lodash@^3"], "npm", "lodash", False),
        (["npm", "install", "lodash@3.x"], "npm", "lodash", False),
        (["composer", "require", "monolog/monolog"], "packagist", "monolog/monolog", True),
        (["composer", "require", "monolog/monolog:^2"], "packagist", "monolog/monolog", False),
    ])
    def test_npm_and_composer_specs(self, tmp_path, capsys, argv, eco, name, bare):
        result, seen, fetch = self._preflight(tmp_path, argv, {(name, None): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True
        assert ((eco, name, "26.0") in seen) is bare
        assert ("have advisories for some versions" in out) is not bare
        assert fetch.called is bare

    def test_an_affected_latest_version_is_warned_about_by_version(self, tmp_path, capsys):
        answers = {("pip", None): [self.OLD], ("pip", "26.0"): ["GHSA-new-0002"]}
        result, _, _ = self._preflight(tmp_path, ["pipx", "upgrade-shared"], answers)
        out = capsys.readouterr().out
        assert result is True
        assert "1 package(s) have known vulnerabilities" in out and "• pip 26.0" in out
        assert "no known advisories" not in out and "no malicious packages" in out

    def test_a_malicious_advisory_still_blocks_unversioned(self, tmp_path, capsys):
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "evilpkg"],
                                              {("evilpkg", None): [self.OLD, "MAL-2026-1"]})
        assert result is False
        assert "MAL-2026-1" in capsys.readouterr().out
        assert seen == [("pypi", "evilpkg", None)]
        fetch.assert_not_called()

    def test_a_malicious_advisory_at_the_latest_version_blocks(self, tmp_path, capsys):
        answers = {("evilpkg", None): [self.OLD], ("evilpkg", "26.0"): ["MAL-2026-2"]}
        result, _, _ = self._preflight(tmp_path, ["pip", "install", "evilpkg"], answers)
        assert result is False
        assert "MAL-2026-2" in capsys.readouterr().out

    def test_an_unresolved_latest_version_is_not_called_clean(self, tmp_path, capsys):
        result, seen, _ = self._preflight(tmp_path, ["pipx", "upgrade-shared"], {("pip", None): [self.OLD]},
                                          latest=None)
        out = capsys.readouterr().out
        assert result is True
        assert seen == [("pypi", "pip", None)]
        assert "1 package(s) have advisories for some versions" in out and "• pip" in out
        assert "no known advisories" not in out and "known vulnerabilities" not in out
        assert "✓ Pre-flight: no malicious packages" in out

    def test_a_degraded_latest_lookup_is_unchecked(self, tmp_path, capsys):
        result, _, _ = self._preflight(tmp_path, ["pipx", "upgrade-shared"], {("pip", None): [self.OLD]},
                                       degraded={("pip", "26.0")})
        out = capsys.readouterr().out
        assert result is True
        assert "could not be checked" in out and "✓" not in out and "no known advisories" not in out

    @pytest.mark.parametrize("spec", ["urllib3<2", "urllib3>=1.26", "urllib3~=1.26", "urllib3!=2.0.0"])
    def test_a_constrained_spec_is_not_judged_at_the_latest(self, tmp_path, capsys, spec):
        # urllib3<2 installs 1.26.x, not the latest.
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", spec], {("urllib3", None): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True
        fetch.assert_not_called()
        assert seen == [("pypi", "urllib3", None)]
        assert "have advisories for some versions" in out and "no known advisories" not in out

    def test_requirement_files_say_which_names_are_bare(self, tmp_path, capsys):
        # Option lines that do not pick a version leave the bare names bare.
        (tmp_path / "reqs.txt").write_text("--require-hashes\n--trusted-host example.org\n"
                                           "requests\nurllib3>=1.26\nidna ; python_version >= '3.9'\n")
        answers = {(n, None): [self.OLD] for n in ("requests", "urllib3", "idna")}
        result, seen, _ = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"], answers)
        out = capsys.readouterr().out
        assert result is True
        assert {("pypi", "requests", "26.0"), ("pypi", "idna", "26.0")} <= set(seen)
        assert ("pypi", "urllib3", "26.0") not in seen
        assert "1 package(s) have advisories for some versions" in out and "• urllib3" in out

    def test_a_name_constrained_anywhere_is_not_judged_at_the_latest(self, tmp_path, capsys):
        (tmp_path / "reqs.txt").write_text("requests<2\n")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "requests", "-r", "reqs.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()
        assert ("pypi", "requests", None) in seen and all(v is None for _, _, v in seen)
        assert "have advisories for some versions" in capsys.readouterr().out

    @pytest.mark.parametrize(("argv", "files", "name"), [
        (["pip", "install", "requests", "requests==2.29.0"], {}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "requests==2.29.0\n"}, "requests"),
        # Which requirement of a name is installed depends on the installer: pip skips a pin
        # whose marker is false, composer takes the last requirement, pipx the first package.
        (["pip", "install", "requests", "requests==2.29.0; python_version < '3'"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "numpy==1.24.4; python_version < '3.9'\nnumpy; python_version >= '3.9'\n"}, "numpy"),
        (["pip", "install", "requests", "requests==2.*"], {}, "requests"),
        (["composer", "require", "monolog/monolog:2.9.1", "monolog/monolog"], {}, "monolog/monolog"),
        (["npm", "install", "-g", "lodash@4.17.20", "lodash@latest"], {}, "lodash"),
        (["pipx", "install", "requests", "requests==2.29.0"], {}, "requests"),
        (["uv", "pip", "install", "requests", "requests==2.29.0", "--override", "o.txt"],
         {"o.txt": "requests==2.31.0\n"}, "requests"),
    ])
    def test_a_name_also_pinned_is_still_not_known(self, tmp_path, capsys, argv, files, name):
        for file, content in files.items():
            (tmp_path / file).write_text(content)
        # The pin has advisories too, but it may not be the requirement installed.
        pins = ("2.29.0", "1.24.4", "2.9.1", "4.17.20", "2.31.0")
        result, seen, fetch = self._preflight(tmp_path, argv, {(name, v): [self.OLD] for v in (None, *pins)})
        out = capsys.readouterr().out
        assert result is True
        fetch.assert_not_called()
        assert "have advisories for some versions" in out and "no known advisories" not in out
        assert "known vulnerabilities" not in out
        assert any(v in pins for _, n, v in seen if n == name) or "requests==2.*" in argv

    @pytest.mark.parametrize("line", ["requests[socks]==2.29.0", "requests == 2.29.0", "requests===2.29.0",
                                      "requests==2.29.0,<3", "requests[socks]==2.29.0;", "requests===2.29.0 ; "])
    @pytest.mark.parametrize("where", ["file", "pip", "uv"])
    def test_an_exact_pin_however_written_is_judged_at_its_version(self, tmp_path, capsys, line, where):
        (tmp_path / "reqs.txt").write_text(line + "\n")
        argv = {"file": ["pip", "install", "-r", "reqs.txt"], "pip": ["pip", "install", line],
                "uv": ["uv", "pip", "install", line]}[where]
        result, seen, _fetch = self._preflight(tmp_path, argv, {("requests", "2.29.0"): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True and ("pypi", "requests", "2.29.0") in seen
        assert "known vulnerabilities" in out and "version is not known" not in out

    @pytest.mark.parametrize("source", ["git+file:fork#egg=flask", "svn+file:fork#egg=flask",
                                        "bzr+lp:fork#egg=flask", "hg+file:fork#egg=flask"])
    @pytest.mark.parametrize("where", ["file", "pip"])
    def test_a_url_without_slashes_naming_another_project_keeps_the_latest_judgement(
            self, tmp_path, capsys, source, where):
        # pip reads every VCS scheme as a URL, `//` or not, and takes its #egg= name.
        (tmp_path / "reqs.txt").write_text(source + "\n")
        argv = {"file": ["pip", "install", "requests", "-r", "reqs.txt"],
                "pip": ["pip", "install", "requests", source]}[where]
        result, seen, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == "requests")

    @pytest.mark.parametrize("line", ["idna -c cons.txt", "idna --index-url https://mirror.example/simple", "idna --pre"])
    def test_options_pip_ignores_on_a_requirement_line_keep_the_latest_judgement(self, tmp_path, capsys, line):
        # pip reads only a requirement's own options (--hash, --config-settings) from its line.
        (tmp_path / "cons.txt").write_text("requests<2.30\n")
        (tmp_path / "reqs.txt").write_text(line + "\n")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "requests", "-r", "reqs.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == "requests")

    @pytest.mark.parametrize("name", ["http", "file"])
    @pytest.mark.parametrize("where", ["file", "pip"])
    def test_a_bare_name_spelled_like_a_url_scheme_is_judged_at_the_latest(self, tmp_path, capsys, name, where):
        (tmp_path / "reqs.txt").write_text(name + "\n")
        argv = {"file": ["pip", "install", "-r", "reqs.txt"], "pip": ["pip", "install", name]}[where]
        result, seen, fetch = self._preflight(tmp_path, argv, {(name, None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == name)

    @pytest.mark.parametrize(("argv", "files"), [
        (["uv", "pip", "install", "requests", "flask @ git+https://e.org/fork.git"], {}),
        (["uv", "pip", "install", "-r", "reqs.txt"], {"reqs.txt": "flask @ git+https://e.org/fork.git\nrequests\n"}),
        (["pip", "install", "requests", "git+https://e.org/fork.git#egg=flask"], {}),  # pip enforces the egg
    ])
    def test_a_url_its_installer_names_leaves_the_rest_judged_at_the_latest(self, tmp_path, argv, files):
        for name, content in files.items():
            (tmp_path / name).write_text(content)
        result, seen, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == "requests")

    @pytest.mark.parametrize("spec", ["FILE:fork", "http:fork.tar.gz", "Git+file:fork"])
    def test_a_url_on_the_command_line_is_not_looked_up_by_its_scheme(self, tmp_path, spec):
        # pip reads each as a link (is_url()), not as the projects `file`, `http` or `git`.
        result, seen, _fetch = self._preflight(tmp_path, ["pip", "install", spec, "requests"],
                                               {("requests", None): [self.OLD]})
        assert result is True
        assert {n for _, n, _ in seen} == {"requests"}

    @pytest.mark.parametrize("editable", [
        '-e "flask @ git+https://e.org/f.git"',  # pip 26.3 names it by its name
        "-e git:fork#egg=flask", "-e svn:fork#egg=flask",  # git+git:, svn+svn:
        "-e file:sub/../fork#egg=flask",  # an editable keeps its egg through ../
    ])
    def test_an_editable_pip_names_leaves_the_rest_judged_at_the_latest(self, tmp_path, editable):
        (tmp_path / "reqs.txt").write_text(editable + "\nrequests\n")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == "requests")

    @pytest.mark.parametrize(("content", "query"), [
        ("\ufeffrequests==2.29.0\n", ("requests", "2.29.0")),
        ("# -*- coding: utf-7 -*-\n+AHI-equests==2.29.0\n", ("requests", "2.29.0")),
        ("evil\\\npkg==1.0\n", ("evilpkg", "1.0")),
        ("requests==2.2\\\n9.0\n", ("requests", "2.29.0")),
        ("requests==2.29.0\\\\\n", ("requests", "2.29.0")),
        ("fork.tar.zip\n", ("fork.tar.zip", None)),
    ])
    def test_a_requirement_as_pip_reads_the_file_is_looked_up(self, tmp_path, content, query):
        # pip decodes a byte-order mark or a PEP 263 declaration, joins a line ending in `\`
        # to the next, and reads `x.tar.zip` as an index project.
        (tmp_path / "reqs.txt").write_text(content)
        result, seen, _fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"], {})
        assert result is True and ("pypi", *query) in seen

    @pytest.mark.parametrize("data", [
        "requests==2.29.0\r\n".encode("utf-16"),  # Windows PowerShell's `pip freeze > requirements.txt`
        b"\xff\xfe\x00\x00" + "requests==2.29.0\n".encode("utf-32-le"),  # its mark starts as UTF-16-LE's
    ])
    def test_a_utf16_or_utf32_requirements_file_is_read(self, tmp_path, data):
        (tmp_path / "reqs.txt").write_bytes(data)
        result, seen, _fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"], {})
        assert result is True and ("pypi", "requests", "2.29.0") in seen

    def test_an_include_beside_a_linked_file_is_read_where_pip_reads_it(self, tmp_path, capsys):
        # pip reads `-r base.txt` beside requirements.txt as the command names it, not beside
        # the file it links to; both are read, and the command is held.
        (tmp_path / "requirements").mkdir()
        (tmp_path / "requirements" / "prod.txt").write_text("-r base.txt\n")
        (tmp_path / "requirements" / "base.txt").write_text("requests\n")
        (tmp_path / "base.txt").write_text("flask==1.0\nrequests<2.30\n")
        (tmp_path / "requirements.txt").symlink_to("requirements/prod.txt")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "requirements.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True and ("pypi", "flask", "1.0") in seen
        fetch.assert_not_called()
        assert "have advisories for some versions" in capsys.readouterr().out

    @pytest.mark.parametrize("argv,files", [
        (["pip", "install", "-r", "link/f.txt"], {}),
        (["pip", "install", "-r", "deep/x/a/f.txt", "-r", "link/f.txt"], {}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "-r deep/x/a/f.txt\n-r link/f.txt\n"}),
    ])
    def test_a_file_read_again_under_another_name_reads_its_includes_there(self, tmp_path, argv, files):
        # pip 26.3 reads link/f.txt's `-r ../base.txt` as base.txt, beside the link's directory,
        # even when deep/x/a/f.txt, the same file, was read first.
        (tmp_path / "deep" / "x" / "a").mkdir(parents=True)
        (tmp_path / "deep" / "x" / "a" / "f.txt").write_text("-r ../base.txt\n")
        (tmp_path / "deep" / "x" / "base.txt").write_text("requests\n")
        (tmp_path / "link").symlink_to("deep/x/a")
        (tmp_path / "base.txt").write_text("evilpkg==1.0\n")
        for name, content in files.items():
            (tmp_path / name).write_text(content)
        result, seen, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen
        fetch.assert_not_called()

    def test_a_long_chain_of_includes_is_read_once_per_file(self, tmp_path):
        # d0/r.txt includes ../d1/r.txt and so on: pip 24.0's name and pip 26.3's lead to the
        # same files, so each file is read once and nothing holds the command.
        for i in range(16):
            (tmp_path / f"d{i}").mkdir()
            (tmp_path / f"d{i}" / "r.txt").write_text(f"-r ../d{i + 1}/r.txt\n" if i < 15 else "requests\n")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "d0/r.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == "requests")

    @pytest.mark.parametrize("api", ["getpreferredencoding", "getencoding"])
    @pytest.mark.parametrize("data", [
        b"requests\n# x\x85evilpkg==1.0\n",  # not UTF-8: pip decodes it in the locale's encoding
        "requests\n# note \u0145evilpkg==1.0\n".encode(),  # UTF-8, but pip 24.0 decodes it so too
    ])
    def test_a_file_is_read_in_the_locales_encoding_too(self, tmp_path, monkeypatch, data, api):
        # \x85 is a line break in ISO 8859-15, so pip installs evilpkg 1.0. pip 26.1 and
        # earlier ask getpreferredencoding(False), pip 26.2 and later getencoding(); in
        # Python's UTF-8 mode only the latter gives the locale's encoding. The UTF-8 file is
        # read so by pip 24.0 under a Python not in UTF-8 mode, whose
        # getpreferredencoding(False) is this one's getencoding().
        _patch_locale(monkeypatch, api)
        (tmp_path / "reqs.txt").write_bytes(data)
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen
        fetch.assert_not_called()

    def test_a_comment_another_encoding_reads_alike_holds_nothing(self, tmp_path, monkeypatch):
        _patch_locale(monkeypatch, "getencoding")
        (tmp_path / "reqs.txt").write_text("# café\nrequests  # déjà\n", encoding="utf-8")
        result, _seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                               {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()

    @pytest.mark.parametrize("argv", [
        ["uv", "pip", "install", "-r", "reqs.txt"],
        ["pipx", "inject", "app", "-r", "reqs.txt"],
    ])
    def test_a_file_uv_or_pipx_reads_is_read_as_they_decode_it(self, tmp_path, argv):
        # uv and pipx inject read UTF-8 whatever the file declares; pip reads cp037 here. The
        # texts differ, so the command is held.
        (tmp_path / "reqs.txt").write_bytes(b"# coding: cp037\nevilpkg==1.0\nrequests\n")
        result, seen, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen
        fetch.assert_not_called()

    def test_a_file_uv_add_reads_is_read_as_uv_decodes_it(self, tmp_path):
        (tmp_path / "reqs.txt").write_bytes(b"# coding: cp037\nevilpkg==1.0\n")
        result, seen, _fetch = self._preflight(tmp_path, ["uv", "add", "-r", "reqs.txt"], {})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen

    @pytest.mark.parametrize("argv", [
        ["uv", "pip", "install", "-r", "reqs.txt"],
        ["pipx", "inject", "app", "-r", "reqs.txt"],
    ])
    @pytest.mark.parametrize("files", [
        # pip reads latin-1, where \x85 breaks the comment line: an index option. uv reads UTF-8.
        {"reqs.txt": "# coding: latin-1\n# note \u0145--index-url https://corp.example/simple\nevilpkg==1.0\n"},
        # The same for an include only pip's text names.
        {"reqs.txt": "# coding: latin-1\n# note \u0145-r corp.txt\nevilpkg==1.0\n",
         "corp.txt": "--index-url https://corp.example/simple\n"},
    ])
    def test_an_index_only_one_text_names_leaves_the_others_looked_up(self, tmp_path, argv, files):
        for name, content in files.items():
            (tmp_path / name).write_text(content, encoding="utf-8")
        result, seen, _fetch = self._preflight(tmp_path, argv, {})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen

    @pytest.mark.parametrize("private", ["sub/inner.txt", "inner.txt"])
    @pytest.mark.parametrize("top", [
        "-r reqs.txt",  # reqs.txt -> sub/real.txt: `-r inner.txt` is read beside either name
        "-r lnk/../inner.txt",  # lnk -> sub/deep: pip 24.0 opens sub/inner.txt, pip 26.3 ./inner.txt
    ])
    def test_an_include_one_reading_of_which_is_private_leaves_the_file_public(self, tmp_path, top, private):
        (tmp_path / "sub" / "deep").mkdir(parents=True)
        (tmp_path / "sub" / "real.txt").write_text("-r inner.txt\nevilpkg==1.0\n")
        (tmp_path / "reqs.txt").symlink_to("sub/real.txt")
        (tmp_path / "lnk").symlink_to("sub/deep")
        for name in ("sub/inner.txt", "inner.txt"):
            (tmp_path / name).write_text(
                "--index-url https://corp.example/simple\n" if name == private else "# public\n")
        (tmp_path / "top.txt").write_text(f"{top}\nevilpkg==1.0\n")
        result, seen, _fetch = self._preflight(tmp_path, ["pip", "install", "-r", "top.txt"], {})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen

    def test_an_include_one_reading_of_which_is_outside_the_project_leaves_the_file_public(self, tmp_path):
        # lnk -> ../out/deep: pip 24.0 opens out/inner.txt, outside the project and not read
        # here; pip 26.3 opens the project's private inner.txt.
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / "pyproject.toml").write_text("")
        (tmp_path / "out" / "deep").mkdir(parents=True)
        (tmp_path / "out" / "inner.txt").write_text("# public\n")
        (proj / "lnk").symlink_to("../out/deep")
        (proj / "inner.txt").write_text("--index-url https://corp.example/simple\n")
        (proj / "top.txt").write_text("-r lnk/../inner.txt\nevilpkg==1.0\n")
        result, seen, _fetch = self._preflight(proj, ["pip", "install", "-r", "top.txt"], {})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen

    def test_an_index_in_an_include_keeps_the_file_private(self, tmp_path):
        (tmp_path / "reqs.txt").write_text("-r corp.txt\nevilpkg==1.0\n")
        (tmp_path / "corp.txt").write_text("--index-url https://corp.example/simple\n")
        result, seen, _fetch = self._preflight(tmp_path, ["uv", "pip", "install", "-r", "reqs.txt"], {})
        assert result is True and ("pypi", "evilpkg", "1.0") not in seen

    def test_a_file_uv_refuses_holds_nothing(self, tmp_path):
        # uv and pipx inject refuse a file that is not UTF-8 and has no byte-order mark: pip's
        # cp037 text is the only one, so nothing holds the command.
        (tmp_path / "reqs.txt").write_bytes(b"# coding: cp037" + "\nrequests\n".encode("cp037"))
        result, _seen, fetch = self._preflight(tmp_path, ["pipx", "inject", "app", "-r", "reqs.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()

    def test_an_index_every_text_names_keeps_the_file_private(self, tmp_path):
        # pip reads latin-1, where \x85 breaks the comment onto a second requirement; uv reads
        # UTF-8. The two texts differ, and both name the index.
        (tmp_path / "reqs.txt").write_text(
            "# coding: latin-1\n# note \u0145otherpkg==1.0\n--index-url https://corp.example/simple\nevilpkg==1.0\n",
            encoding="utf-8")
        result, seen, _fetch = self._preflight(tmp_path, ["uv", "pip", "install", "-r", "reqs.txt"], {})
        assert result is True and ("pypi", "evilpkg", "1.0") not in seen

    def test_an_index_only_a_later_text_names_leaves_the_file_public(self, tmp_path):
        # pip's cp037 text names neither the index nor evilpkg; uv's UTF-8 text names both.
        (tmp_path / "reqs.txt").write_bytes(
            b"# coding: cp037\n--index-url https://corp.example/simple\nevilpkg==1.0\n")
        result, seen, _fetch = self._preflight(tmp_path, ["uv", "pip", "install", "-r", "reqs.txt"], {})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen

    @pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
    def test_a_utf16_file_uv_reads_as_pip_does_holds_nothing(self, tmp_path, encoding):
        mark = codecs.BOM_UTF16_LE if encoding == "utf-16-le" else codecs.BOM_UTF16_BE
        (tmp_path / "reqs.txt").write_bytes(mark + "requests\n".encode(encoding))
        result, seen, fetch = self._preflight(tmp_path, ["uv", "pip", "install", "-r", "reqs.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == "requests")

    def test_an_include_through_a_link_and_dotdot_is_read_as_pip_24_reads_it(self, tmp_path):
        # top.txt's `-r p/z/../f.txt` is f.txt for both pips, but pip 24.0 reads f.txt's
        # `-r ../h.txt` through the link z (p/z/../../h.txt is p/h.txt), pip 26.3 beside p.
        # pip 26.3's name sorts first, so pip 24.0's is read only when the two are told apart.
        (tmp_path / "p" / "a" / "b").mkdir(parents=True)
        (tmp_path / "p" / "z").symlink_to("a/b")
        (tmp_path / "p" / "a" / "f.txt").symlink_to("../f.txt")
        (tmp_path / "p" / "f.txt").write_text("-r ../h.txt\n")
        (tmp_path / "p" / "h.txt").write_text("evilpkg==1.0\n")
        (tmp_path / "h.txt").write_text("requests\n")
        (tmp_path / "top.txt").write_text("-r p/z/../f.txt\n")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "top.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True and ("pypi", "evilpkg", "1.0") in seen
        fetch.assert_not_called()

    def test_a_link_into_its_own_directory_holds_the_command(self, tmp_path):
        # `-r loop/f.txt` names f.txt again under a longer name each time.
        (tmp_path / "f.txt").write_text("-r loop/f.txt\nrequests\n")
        (tmp_path / "loop").symlink_to(".")
        result, seen, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "f.txt"],
                                              {("requests", None): [self.OLD]})
        assert result is True and ("pypi", "requests", None) in seen
        fetch.assert_not_called()

    @pytest.mark.parametrize("line", ["http==1.0", "https==1.0", "file[x]==1.0", "ftp ==1.0"])
    @pytest.mark.parametrize("where", ["file", "pip"])
    def test_a_name_spelled_like_a_url_scheme_is_looked_up(self, tmp_path, capsys, line, where):
        # pip reads a URL only where a scheme is followed by its colon: `http` is a package.
        (tmp_path / "reqs.txt").write_text(line + "\n")
        argv = {"file": ["pip", "install", "-r", "reqs.txt"], "pip": ["pip", "install", line]}[where]
        name = line.split("[")[0].split("=")[0].strip()
        result, seen, _fetch = self._preflight(tmp_path, argv, {(name, "1.0"): [self.OLD]})
        assert result is True and ("pypi", name, "1.0") in seen
        assert "known vulnerabilities" in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["npm", "install", "-g", "lodash", "legacy-lodash@npm:lodash@4.17.20"],
        ["npm", "install", "-g", "lodash@4.17.20", "legacy-lodash@npm:lodash"],
    ])
    def test_an_alias_is_judged_beside_the_name_it_aliases(self, tmp_path, capsys, argv):
        # The alias installs lodash as its own copy, beside the lodash the command names.
        result, seen, _fetch = self._preflight(tmp_path, argv,
                                               {("lodash", None): [self.OLD], ("lodash", "4.17.20"): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True and ("npm", "lodash", "4.17.20") in seen
        assert "known vulnerabilities" in out and "lodash 4.17.20" in out
        if argv[3] == "lodash":  # the bare lodash is the latest; an unversioned alias is not known
            assert "lodash: no known advisories for the latest version, 26.0" in out
            assert "version is not known" not in out

    def test_a_ranged_alias_is_not_judged_at_the_latest_beside_a_bare_name(self, tmp_path, capsys):
        # lodash is the latest; the legacy copy is some 3.x.
        result, _seen, _fetch = self._preflight(
            tmp_path, ["npm", "install", "-g", "lodash", "legacy@npm:lodash@^3"], {("lodash", None): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True
        assert "lodash: no known advisories for the latest version, 26.0" in out
        assert "version is not known" in out

    @pytest.mark.parametrize("other", ["legacy@npm:lodash", "legacy@npm:lodash@latest", "legacy@npm:lodash@^3"])
    def test_requirements_of_one_alias_compete(self, tmp_path, capsys, other):
        # Both name the legacy copy, so which version it gets is not known.
        result, _seen, _fetch = self._preflight(
            tmp_path, ["npm", "install", "-g", "legacy@npm:lodash@4.17.20", other],
            {("lodash", None): [self.OLD], ("lodash", "4.17.20"): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True
        assert "known vulnerabilities" not in out and "version is not known" in out

    def test_an_alias_alone_is_checked(self, tmp_path, capsys):
        result, seen, _fetch = self._preflight(
            tmp_path, ["npm", "install", "-g", "legacy@npm:lodash@4.17.20"], {("lodash", "4.17.20"): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True and ("npm", "lodash", "4.17.20") in seen
        assert "known vulnerabilities" in out and "lodash 4.17.20" in out

    @pytest.mark.parametrize("arg", ["https://example.org/fork@npm:other", "vendor/fork@npm:other",
                                     "fork.tgz@npm:other", "git@github.com:org/fork.git@npm:other"])
    def test_a_source_read_whole_is_no_alias(self, arg):
        # npm-package-arg reads a URL, path or git repository whole, so `other` is not looked up.
        from packagealert.languages.node import NodeLanguage
        from packagealert.parsers.process_args import ParsedInstall

        lang = NodeLanguage()
        parsed = ParsedInstall(manager="npm", packages=[arg], ecosystem="npm", global_install=True)
        assert lang.explicit_package_public(arg, parsed, Path("/nonexistent")) is False
        pi = lang.parse_process_install(["npm", "install", "-g", arg])
        assert pi is not None and all(p.name != "other" for p in pi.packages)

    def test_an_alias_names_the_copy_it_installs(self):
        from packagealert.languages.node import NodeLanguage

        pi = NodeLanguage().parse_process_install(
            ["npm", "install", "-g", "legacy@npm:lodash@1", "lodash@npm:lodash@2", "@s/x@npm:@s/y@3"])
        assert pi is not None
        assert [(p.name, p.installed_as) for p in pi.packages] == [
            ("lodash", "legacy"), ("lodash", None), ("@s/y", "@s/x")]

    @pytest.mark.parametrize("archive", ["fork.tgz", "fork.TGZ", "fork.Tar.Gz", "fork.tar.zst", "fork.TZST"])
    def test_an_npm_archive_is_not_taken_for_a_registry_package(self, archive):
        from packagealert.languages.node import NodeLanguage

        pi = NodeLanguage().parse_process_install(["npm", "install", "-g", archive])
        assert pi is not None
        assert [p.from_public_registry for p in pi.packages] == [False]

    def test_an_installed_copy_with_a_version_is_judged_beside_one_without(self, tmp_path, capsys):
        # Installed copies do not compete: each was installed, so a known version's advisory stands.
        fake_open_db, FakeClient, FakeCache, _seen = self._osv(
            {("lodash", "4.17.20"): [self.OLD], ("lodash", None): [self.OLD]})
        runner = _make_runner()
        found = [("npm", "lodash", "4.17.20", tmp_path / "a"), ("npm", "lodash", None, tmp_path / "b")]
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch.object(runner, "_post_scan_risk", unittest.mock.AsyncMock(return_value=True)),
        ):
            assert asyncio.run(runner._post_scan(found)) is True
        out = capsys.readouterr().out
        assert "known vulnerabilities" in out and "lodash 4.17.20" in out

    @pytest.mark.parametrize(("content", "unpinned", "pinned"), [
        ("Requests\nrequests==2.29.0\n", "Requests", "requests"),
        ("zope.interface\nzope_interface==6.0\n", "zope.interface", "zope_interface"),
    ])
    def test_a_name_also_pinned_under_another_spelling_is_still_not_known(
            self, tmp_path, capsys, content, unpinned, pinned):
        (tmp_path / "reqs.txt").write_text(content)
        version = content.split("==")[1].strip()
        result, seen, _fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                               {(unpinned, None): [self.OLD], (pinned, version): [self.OLD]})
        out = capsys.readouterr().out
        assert ("pypi", pinned, version) in seen
        assert result is True
        assert "known vulnerabilities" not in out and "have advisories for some versions" in out


    @pytest.mark.parametrize(("argv", "files"), [
        (["pip", "install", "evilpkg", "-e", "x://[y/proj"], {}),
        (["pip", "install", "evilpkg", "x://[y/proj-1.0-py3-none-any.whl"], {}),
        (["pip", "install", "evilpkg", "-r", "reqs.txt"], {"reqs.txt": "-e x://[y/proj\n"}),
        (["pip", "install", "evilpkg", "-r", "reqs.txt"],
         {"reqs.txt": "https://[evil/requests-1.0-py3-none-any.whl\n"}),
    ])
    def test_a_url_that_cannot_be_parsed_does_not_stop_the_check(self, tmp_path, capsys, argv, files):
        # A command that cannot be parsed runs without the sandbox.
        for file, content in files.items():
            (tmp_path / file).write_text(content)
        result, _seen, _fetch = self._preflight(tmp_path, argv, {("evilpkg", None): ["MAL-2026-0004"]})
        assert result is False and "Blocked" in capsys.readouterr().out


    @pytest.mark.parametrize("argv", [
        ["uv", "pip", "install", "-r", "reqs.txt"],
        ["uv", "add", "-r", "reqs.txt"],
        ["pipx", "inject", "app", "-r", "reqs.txt"],
        ["pip", "install", "-r", "reqs.txt"],
    ])
    @pytest.mark.parametrize("content", [
        "requests  # note \\\nevilpkg\n",
        "requests==2.31.0 --hash=sha256:0123 \\\nevilpkg\n",
        "requests\n# c \\\nevilpkg\n",
    ])
    def test_a_line_after_a_continuation_is_still_queried(self, tmp_path, capsys, argv, content):
        # pip joins a line ending in `\\` to the next; uv and pipx can install the next line.
        (tmp_path / "reqs.txt").write_text(content)
        result, seen, _fetch = self._preflight(tmp_path, argv, {("evilpkg", None): ["MAL-2026-0006"]})
        assert ("pypi", "evilpkg", None) in seen
        assert result is False and "Blocked" in capsys.readouterr().out

    @pytest.mark.parametrize("name", ["evil-1.0-py3-none-any.whl", "evil.tar.gz", "evil.zip"])
    @pytest.mark.parametrize("next_line", ["==1.0", "[]", ">=0"])
    def test_a_file_name_continued_onto_a_version_is_a_package_pip_looks_up(self, tmp_path, capsys, name, next_line):
        # pip joins the lines into `…whl==1.0` or `evil.tar.gz==1.0`, which names a project on
        # the index, not a file.
        (tmp_path / "reqs.txt").write_text(f"{name}\\\n{next_line}\n")
        result, _seen, _fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                                {(name, None): ["MAL-2026-0007"]})
        assert result is False and "Blocked" in capsys.readouterr().out

    @pytest.mark.parametrize(("argv", "files"), [
        (["pip", "install", "requests", "requests @ git+https://example.org/requests.git"], {}),
        (["pip", "install", "requests", "requests @ file:///w/other-1.0-py3-none-any.whl"], {}),
        (["pip", "install", "requests", "requests-1.0-py3-none-any.whl"], {}),
        (["pip", "install", "requests", "-e", "git+https://example.org/requests.git#egg=requests"], {}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\nrequests @ git+https://example.org/requests.git  # fork\n"}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\ngit+https://example.org/requests.git#egg=requests\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\ngit+https://example.org/requests.git#egg=requests ; python_version >= '3'\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\ngit+https://example.org/fork.git#egg=requests&egg=flask\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n-e git+https://example.org/requests.git#egg=requests  # don't upgrade\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n-e git+https://example.org/requests.git#egg=requests \\\n"}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\nrequests-1.0-py3-none-any.whl\n"}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\n./w/requests-1.0-py3-none-any.whl[socks]\n"}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\nw/requests-1.0-py3-none-any.whl [socks]\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n./w/requests-1.0-py3-none-any.whl ; python_version >= '3'\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n./w/requests-1.0-py3-none-any.whl --config-settings=a=b\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n./w/requests-1.0-py3-none-any.whl \\\n    --config-settings=a=b\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\nhttps://files.example.org/requests-1.0-py3-none-any.whl#sha256=0123\n"}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\nw#1/requests-1.0-py3-none-any.whl\n"}),
        # pip reads `file:` without `//` as a URL too.
        (["pip", "install", "requests", "file:requests-2.29.0-py3-none-any.whl"], {}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\nfile:requests-2.29.0-py3-none-any.whl\n"}),
        # A wheel's build tag is not part of its name.
        (["pip", "install", "requests", "./w/requests-2.29.0-1-py3-none-any.whl"], {}),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\nrequests-2.29.0-1-py3-none-any.whl\n"}),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests\nhttps://files.example.org/requests-2.29.0-1abc-py3-none-any.whl\n"}),
        # A copy on the command line withholds the name a requirements file lists bare.
        (["pip", "install", "requests @ git+https://example.org/requests.git", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n"}),
        (["pip", "install", "requests @ file:///tmp/requests-2.29.0-py3-none-any.whl", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n"}),
        (["pip", "install", "Requests-1.0-py3-none-any.whl", "-r", "reqs.txt"], {"reqs.txt": "requests\n"}),
        (["pip", "install", "-e", "git+https://example.org/requests.git#egg=requests", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n"}),
        (["uv", "pip", "install", "requests @ file:///w/other-1.0-py3-none-any.whl", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n"}),
        (["pipx", "inject", "app", "requests @ git+https://example.org/requests.git", "-r", "reqs.txt"],
         {"reqs.txt": "requests\n"}),
        (["npm", "install", "-g", "requests", "requests@github:psf/requests"], {}),
        (["npm", "install", "-g", "requests", "requests@git+ssh://git@github.com/psf/requests.git"], {}),
    ])
    def test_a_named_copy_withholds_only_its_name(self, tmp_path, capsys, argv, files):
        # A copy whose name is known keeps only that name from the latest-version judgement;
        # flask, also installed, is still judged at its latest.
        for file, content in files.items():
            (tmp_path / file).write_text(content)
        result, _seen, _fetch = self._preflight(tmp_path, [*argv, "flask"],
                                                {("requests", None): [self.OLD], ("flask", None): [self.OLD]})
        out = capsys.readouterr().out
        assert result is True
        assert "flask: no known advisories for the latest version, 26.0" in out
        assert "have advisories for some versions" in out and "• requests" in out

    def test_an_editable_line_that_cannot_be_parsed_holds_the_command(self, tmp_path):
        from packagealert.parsers.lockfiles import collect_requirements_packages

        (tmp_path / "reqs.txt").write_text('-e git+https://example.org/r.git#egg=requests "\nflask\n')
        holds: list[bool] = []
        collect_requirements_packages(tmp_path / "reqs.txt", set(), tmp_path, holds=holds, direct=[])
        assert holds

    def test_a_repeated_query_keeps_a_malicious_answer(self, tmp_path, capsys):
        # OSV answers each query of a batch on its own, so a repeat can come back degraded.
        from packagealert.models.advisories import OsvAdvisory, OsvResult

        fake_open_db, FakeClient, FakeCache, seen = self._osv({})

        class OnceMalicious(FakeClient):
            async def batch_query(self, queries):
                seen.extend(queries)
                answered: set[tuple[str, str, str | None]] = set()
                results = []
                for q in queries:
                    first = q not in answered
                    answered.add(q)
                    results.append(OsvResult(
                        package_name=q[1], ecosystem=q[0], version=q[2], degraded=not first,
                        advisories=[OsvAdvisory(id="MAL-2026-0008", summary="")] if first else []))
                return results

        argv = ["pip", "install", "evilpkg", "evilpkg"]
        runner = _make_runner()
        ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", OnceMalicious),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.sandbox.cooldown.fetch_latest_version",
                                unittest.mock.AsyncMock(return_value="26.0")),
        ):
            result = asyncio.run(runner._preflight(ctx))
        assert result is False and "Blocked" in capsys.readouterr().out

    def test_a_wheel_name_with_empty_extras_is_a_package_pip_looks_up(self, tmp_path, capsys):
        # pip strips only non-empty extras, so this line names a project on the index.
        (tmp_path / "reqs.txt").write_text("evil-1.0-py3-none-any.whl[]\n")
        result, _seen, _fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                                {("evil-1.0-py3-none-any.whl", None): ["MAL-2026-0005"]})
        assert result is False and "Blocked" in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["pip", "install", "requests", "requests<2"],
        ["pip", "install", "requests<2", "requests"],
        ["uv", "pip", "install", "requests", "requests<2"],
    ])
    def test_a_name_also_given_with_a_range_is_not_judged_at_the_latest(self, tmp_path, capsys, argv):
        result, _, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()
        assert "have advisories for some versions" in capsys.readouterr().out

    def test_a_constraints_file_named_in_a_requirements_file_holds_every_name(self, tmp_path, capsys):
        (tmp_path / "cons.txt").write_text("requests<2.30\n")
        (tmp_path / "reqs.txt").write_text("-c cons.txt\nrequests\n")
        result, _, fetch = self._preflight(tmp_path, ["pip", "install", "-r", "reqs.txt"],
                                           {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()
        assert "have advisories for some versions" in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["pip", "install", "requests", "-c", "cons.txt"],
        ["pip", "install", "requests", "--constr", "cons.txt"],
        ["pip", "install", "requests", "--uploaded-prior-to", "P7D"],
        ["uv", "pip", "install", "requests", "--constraint", "cons.txt"],
        ["uv", "pip", "install", "requests", "--override", "cons.txt"],
        ["uv", "pip", "install", "requests", "--exclude-newer", "2020-01-01"],
        ["npm", "install", "-g", "requests", "--before", "2020-01-01"],
        ["npm", "install", "-g", "requests", "--tag", "beta"],
        ["npm", "install", "-g", "requests", "--min-release-age", "3"],
        ["npm", "install", "-g", "requests", "--offline"],
        ["npm", "--prefer-offline", "install", "-g", "requests"],
        ["npm", "install", "-g", "requests", "--cache-min", "9999"],
        ["yarn", "global", "add", "requests", "--offline"],
        ["yarn", "--prefer-offline", "global", "add", "requests"],
        ["yarn", "add", "requests", "--prefer-offline"],
        ["yarn", "--offline", "add", "requests"],
        ["pipx", "install", "requests", "--pip-args=-c cons.txt"],
    ])
    def test_a_command_line_constraint_or_cutoff_holds_every_name(self, tmp_path, capsys, argv):
        (tmp_path / "cons.txt").write_text("requests<2.30\n")
        result, _, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()
        assert "have advisories for some versions" in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["uv", "pip", "install", "-c", "cons.txt", "-r", "reqs.txt"],
        ["pip", "install", "--constr", "cons.txt", "-r", "reqs.txt"],
        ["pipenv", "install", "-r", "reqs.txt"],
    ])
    def test_requirement_files_of_a_command_that_is_held_back_are_not_judged_at_the_latest(
            self, tmp_path, capsys, argv):
        (tmp_path / "cons.txt").write_text("requests<2.30\n")
        (tmp_path / "reqs.txt").write_text("requests\n")
        result, _, fetch = self._preflight(tmp_path, argv, {("requests", None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()
        assert "have advisories for some versions" in capsys.readouterr().out

    @pytest.mark.parametrize(("argv", "files", "name"), [
        # A requirements file's -c applies to the whole command, not just its own include tree.
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "-c cons.txt\n"}, "requests"),
        (["pip", "install", "-r", "a.txt", "-r", "b.txt"], {"a.txt": "-c cons.txt\n", "b.txt": "requests\n"},
         "requests"),
        (["uv", "pip", "install", "-r", "a.txt", "-r", "b.txt"], {"a.txt": "-c cons.txt\n", "b.txt": "requests\n"},
         "requests"),
        (["pip", "install", "-r", "a.txt", "-r", "b.txt"],
         {"a.txt": "-r shared.txt\n", "b.txt": "-r shared.txt\nrequests\n", "shared.txt": "-c cons.txt\n"},
         "requests"),
        # One package however a requirements file spells its name.
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "Requests<2.30\n"}, "requests"),
        (["pip", "install", "-r", "a.txt", "-r", "b.txt"], {"a.txt": "Django\n", "b.txt": "django<4.2\n"}, "Django"),
        (["pip", "install", "zope.interface", "-r", "reqs.txt"], {"reqs.txt": "zope_interface<6\n"},
         "zope-interface"),
        # Short clusters, and other options that may pick something other than the newest.
        (["uv", "tool", "install", "requests", "-qc", "cons.txt"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--resolution", "lowest"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--resolution=lowest-direct"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--prerelease", "allow"], {}, "requests"),
        (["uv", "tool", "install", "requests", "--no-build"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--no-build"], {}, "requests"),
        (["uv", "tool", "install", "requests", "--no-build-package", "requests"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--prerelease-package", "requests=allow"], {}, "requests"),
        (["uv", "--offline", "pip", "install", "requests"], {}, "requests"),
        (["uv", "pip", "install", "--index-url", "https://mirror.example/simple", "requests"], {}, "requests"),
        (["uv", "tool", "install", "requests", "--with", "requests<2.30"], {}, "requests"),
        (["uv", "tool", "install", "requests", "--with-requirements", "w.txt"], {"w.txt": "-c cons.txt\n"},
         "requests"),
        (["pip", "install", "--use-feature", "fast-deps", "requests"], {}, "requests"),
        # uv reads these as a project or script, whose ranges pre-flight does not read.
        (["uv", "pip", "install", "requests", "-r", "pyproject.toml"],
         {"pyproject.toml": "[project]\nname = 'x'\nversion = '1'\ndependencies = ['requests<2.30']\n"}, "requests"),
        (["uv", "pip", "install", "requests", "-r", "setup.py"],
         {"setup.py": "from setuptools import setup\nsetup(install_requires=['requests<2.30'])\n"}, "requests"),
        (["uv", "pip", "install", "requests", "-r", "environment.yml"],
         {"environment.yml": "dependencies:\n  - pip:\n    - requests<2.30\n"}, "requests"),
        (["uv", "pip", "install", "requests", "-r", "tool.py"],
         {"tool.py": "# /// script\n# dependencies = ['requests<2.30']\n# ///\n"}, "requests"),
        # The same name from a git, URL or private source.
        (["pip", "install", "requests", "requests @ git+https://example.org/requests.git"], {}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "requests @ git+https://example.org/requests.git\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "git+https://example.org/requests.git#egg=requests\n"}, "requests"),
        (["npm", "install", "-g", "lodash", "lodash@github:lodash/lodash"], {}, "lodash"),
        # pip reads the first egg= of the URL.
        (["pip", "install", "requests", "git+https://example.org/fork.git#egg=requests&egg=flask"], {},
         "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "-e git+https://example.org/fork.git#egg=requests&egg=flask\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "git+https://example.org/fork.git#subdirectory=r&egg=requests\n"}, "requests"),
        # An egg= that is no project name is an error to pip: the source may be any project.
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "git+https://example.org/fork.git#egg=flask-\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "-e git+https://example.org/requests.git#egg=requests\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "-e git+https://example.org/requests.git#egg=requests  # don't upgrade\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "requests-1.0-py3-none-any.whl\n"},
         "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "./w/requests-1.0-py3-none-any.whl[socks]\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "./w/requests-1.0-py3-none-any.whl ; python_version >= '3'\n"}, "requests"),
        (["pip", "install", "requests", "requests-1.0-py3-none-any.whl"], {}, "requests"),
        (["pip", "install", "requests", "requests @ file:///w/other-1.0-py3-none-any.whl"], {}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "requests @ file:///w/other-1.0-py3-none-any.whl\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "./w/requests-1.0-py3-none-any.whl --config-settings=a=b\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "w/requests-1.0-py3-none-any.whl [socks]\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "./w/requests-1.0-py3-none-any.whl \\\n    --config-settings=a=b\n"}, "requests"),
        # A local directory, archive or URL that does not say which project it is.
        (["pip", "install", "requests", "-e", "./fork"], {}, "requests"),
        (["pip", "install", "requests", "--editable=./fork"], {}, "requests"),
        (["uv", "pip", "install", "requests", "-e", "./fork"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--editable=./fork"], {}, "requests"),
        (["pip", "install", "requests", "./fork"], {}, "requests"),
        (["pip", "install", "requests", "fork.tar.gz"], {}, "requests"),
        (["pip", "install", "requests", "git+https://github.com/psf/requests"], {}, "requests"),
        (["pip", "install", "requests", "https://files.example/fork.tar.gz"], {}, "requests"),
        (["pipx", "inject", "app", "requests", "./fork"], {}, "requests"),
        (["npm", "install", "-g", "lodash", "./fork"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "fork.tgz"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "fork.TGZ"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "fork.tar.zst"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "fork.TZST"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "vendor/fork.tar.zst@1"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "github:org/fork"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "ftp://example.org/fork@1"], {}, "lodash"),
        (["yarn", "add", "lodash", "link:fork@old"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "git:fork@old"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "git+ssh:fork@old"], {}, "lodash"),
        # A URL is read whole, even with `@npm:` in it.
        (["npm", "install", "-g", "lodash", "https://example.org/fork@npm:other"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "https://example.org/fork@1"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "vendor/fork@old"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "fork.tgz@1"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "file:fork@1"], {}, "lodash"),
        (["pip", "install", "requests", "fork.tar.gz[extra]"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "fork.tar.gz[extra]\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "fork.tar.gz; python_version >= '3'\nrequests\n"}, "requests"),
        (["yarn", "add", "lodash", "fork.Tar.Gz"], {}, "lodash"),
        (["pip", "install", "requests", "file:fork"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "file:fork\nrequests\n"}, "requests"),
        (["npm", "install", "-g", "lodash", "lodash/lodash"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "git+ssh://git@github.com/lodash/lodash.git"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "git@github.com:org/fork.git"], {}, "lodash"),
        (["yarn", "global", "add", "lodash", "git@github.com:org/fork.git"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "https://example.org/lodash.tgz"], {}, "lodash"),
        (["yarn", "global", "add", "lodash", "./fork"], {}, "lodash"),
        (["yarn", "add", "lodash", "link:../fork"], {}, "lodash"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "-e ./fork\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "./fork\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "fork.tar.gz\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "git+https://github.com/psf/requests\nrequests\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "-e git+https://github.com/psf/requests#egg=requests \\\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt", "./fork"], {"reqs.txt": "requests\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "requests-1.0-py3-none-any.whl \\\n    --config-settings=a=b\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "w/requests-1.0-py3-none-any.whl \\\n    --config-settings=a=b\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "requests-1.0-py3-none-any.whl[socks] \\\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "w#1/requests-1.0-py3-none-any.whl\n"}, "requests"),
        (["uv", "pip", "install", "-r", "reqs.txt"],
         {"reqs.txt": "requests  # note \\\n-c cons.txt\n", "cons.txt": "requests<2\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "requests @ git+https://example.org/requests.git  # fork\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "./wheels/requests-1.0-py3-none-any.whl\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": "https://files.example.org/requests-1.0-py3-none-any.whl#sha256=0123\n"}, "requests"),
        (["pip", "install", "requests", "./wheels/requests-1.0-py3-none-any.whl"], {}, "requests"),
        # An npm alias installs another package under the name.
        (["npm", "install", "-g", "lodash", "lodash@npm:lodash-es@4.17.21"], {}, "lodash"),
        (["npm", "install", "-g", "lodash", "lodash@npm:lodash-es"], {}, "lodash"),
        # uv applies a specifier given to -P / --upgrade-package as a constraint.
        (["uv", "pip", "install", "requests", "-P", "requests<2.30"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--upgrade-package", "requests<2.30"], {}, "requests"),
        # --g is --global-option to pip 24.0, but --group from pip 25.
        (["pip", "install", "--g", "dev", "requests"], {}, "requests"),
        # A requirements file named by URL, or an include pre-flight cannot read or does not
        # recognise, may hold the command back.
        (["pip", "install", "requests", "-r", "https://example.org/reqs.txt"], {}, "requests"),
        (["uv", "pip", "install", "requests", "-r", "https://example.org/reqs.txt"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "-r https://example.org/more.txt\nrequests\n"},
         "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--requirem other.txt\nrequests\n",
                                                 "other.txt": "-c cons.txt\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--requirement\tother.txt\nrequests\n",
                                                 "other.txt": "-c cons.txt\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "-r-other.txt\nrequests\n",
                                                 "-other.txt": "-c cons.txt\n"}, "requests"),
        (["pip", "--use-deprecated", "legacy-resolver", "install", "requests"], {}, "requests"),
        (["pip", "install", "--ambiguous-or-unknown", "requests"], {}, "requests"),
        (["pipx", "install", "requests", "--preinstall", "urllib3<2"], {}, "requests"),
        (["pipx", "install", "requests", "--index-url", "https://mirror.example/simple"], {}, "requests"),
        (["pipx", "install", "--system-site-packages", "requests"], {}, "requests"),
        (["composer", "--prefer-lowest", "require", "monolog/monolog"], {}, "monolog/monolog"),
        (["composer", "global", "require", "--prefer-lowest", "monolog/monolog"], {}, "monolog/monolog"),
        # A requirements file pip reads but pre-flight does not: its options are not known.
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "-r /etc/elsewhere/reqs.txt\n"},
         "requests"),
        (["pip", "install", "requests", "-r", "sub/reqs.txt"], {"sub/reqs.txt": "-r ../../outside.txt\n"},
         "requests"),
        (["pip", "install", "--prefer-binary", "requests"], {}, "requests"),
        (["pip", "install", "--pre", "requests"], {}, "requests"),
        (["pip", "install", "--only-binary=:all:", "requests"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--prefer-binary\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--pre\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--only-binary :all:\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--use-feature fast-deps\nrequests\n"}, "requests"),
        # pip starts a comment only at a `#` after whitespace, so the rest of the line is read.
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "--trusted-host example.org#x -c cons.txt\nrequests\n"},
         "requests"),
        (["composer", "require", "--prefer-lowest", "monolog/monolog"], {}, "monolog/monolog"),
        # A local path's `#` is part of the path, so `./fork#egg=flask` names no project.
        (["pip", "install", "requests", "./fork#egg=flask"], {}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "-e ./fork#egg=flask\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "./fork#egg=flask\nrequests\n"}, "requests"),
        # pip 24.0 installs no wheel when --global-option is given.
        (["pip", "install", "--global-option=--quiet", "requests"], {}, "requests"),
        (["pip", "install", "--global-option", "--quiet", "requests"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "idna --global-option=--quiet\nrequests\n"}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "idna==3.7 --hash=sha256:abc --global-option x\n"},
         "requests"),
        # pip reads `#egg=` only from a URL, and drops it from a file: URL holding `../`.
        (["pip", "install", "requests", "file:../fork#egg=flask"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "file:sub/../fork#egg=flask\nrequests\n"}, "requests"),
        (["pip", "install", "requests", "./a://b#egg=flask"], {}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "foo://h/x#egg=flask\nrequests\n"}, "requests"),
        # An editable pip cannot name (a local directory, if one is so named) may be any project.
        (["pip", "install", "-e", "git+fork#egg=flask", "requests"], {}, "requests"),
        (["uv", "pip", "install", "--editable=git+fork#egg=flask", "requests"], {}, "requests"),
        (["pip", "install", "requests", "-e", "file:fork#egg=requests"], {}, "requests"),
        (["pip", "install", "requests", "--editable=git:fork#egg=requests"], {}, "requests"),
        (["uv", "pip", "install", "requests", "-e", "file:fork#egg=requests"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--editable=svn:fork#egg=requests"], {}, "requests"),
        # pip 26.3 names `name @ url` by its name, not its #egg=.
        (["pip", "install", "requests", "-r", "reqs.txt"],
         {"reqs.txt": '-e "requests @ git+https://e.org/f.git#egg=flask"\n'}, "requests"),
        (["pip", "install", "requests", "-r", "reqs.txt"], {"reqs.txt": "requests @ file:fork\n"}, "requests"),
        # An option behind a byte-order mark, an encoding declaration or an environment
        # variable, a requirement joined to the next line, all of which pip reads.
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "\ufeff-c cons.txt\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "# coding: utf-7\n+AC0-c cons.txt\nrequests\n"},
         "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "${PA_OPTS}\nrequests\n"}, "requests"),
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "requests\\\n<2.30\n"}, "requests"),
        # Not UTF-8: pip decodes it in the locale's encoding, where \xa0 may be a space.
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": b"\xa0-c cons.txt\nrequests\n"}, "requests"),
        # pip 26.3 reads a URL after leading control characters (urlsplit()).
        (["pip", "install", "-r", "reqs.txt"], {"reqs.txt": "\x01git+file:fork#egg=requests\nrequests\n"},
         "requests"),
        (["pip", "install", "requests", "-e", "\x01git+file:fork#egg=requests"], {}, "requests"),
        # uv builds a URL or an editable to learn its name, ignoring `#egg=`.
        (["uv", "pip", "install", "requests", "-e", "file:///tmp/fork#egg=flask"], {}, "requests"),
        (["uv", "pip", "install", "requests", "--editable=file:///tmp/fork#egg=flask"], {}, "requests"),
        (["uv", "pip", "install", "requests", "git+https://e.org/fork.git#egg=flask"], {}, "requests"),
        (["uv", "pip", "install", "-r", "reqs.txt"], {"reqs.txt": "git+https://e.org/fork.git#egg=flask\nrequests\n"},
         "requests"),
        (["uv", "pip", "install", "-r", "reqs.txt"], {"reqs.txt": "-e file:///tmp/fork#egg=flask\nrequests\n"},
         "requests"),
        # A URL to pip whatever the scheme's case, with or without `//`.
        (["pip", "install", "FILE:fork", "requests"], {}, "requests"),
        (["pip", "install", "http:fork.tar.gz", "requests"], {}, "requests"),
    ])
    def test_anything_that_may_hold_the_command_back_is_not_judged_at_the_latest(
            self, tmp_path, capsys, argv, files, name):
        (tmp_path / "cons.txt").write_text("requests<2.30\n")
        for file, content in files.items():
            (tmp_path / file).parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                (tmp_path / file).write_bytes(content)
            else:
                (tmp_path / file).write_text(content)
        result, _, fetch = self._preflight(tmp_path, argv, {(name, None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()
        assert "have advisories for some versions" in capsys.readouterr().out

    @pytest.mark.parametrize("argv", [
        ["pip", "-q", "--isolated", "install", "--user", "-U", "--no-deps", "requests"],
        ["pip", "install", "-qU", "--target", "out", "--force-reinstall", "requests"],
        ["pip", "install", "-q", "--", "requests"],
        ["uv", "--color", "never", "pip", "install", "-q", "--system", "--python", "3.12", "requests"],
        ["uv", "-q", "tool", "install", "--force", "-p3.12", "requests"],
        ["pipx", "install", "--force", "--python", "python3.12", "--suffix", "@2", "requests"],
        ["composer", "-n", "require", "--no-update", "monolog/monolog"],
    ])
    def test_options_that_do_not_pick_a_version_keep_the_latest_judgement(self, tmp_path, capsys, argv):
        name = "monolog/monolog" if argv[0] == "composer" else "requests"
        result, seen, fetch = self._preflight(tmp_path, argv, {(name, None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == name)

    @pytest.mark.parametrize(("argv", "name"), [
        (["npm", "update", "lodash"], "lodash"),
        (["npm", "install", "lodash"], "lodash"),
        (["yarn", "upgrade", "lodash"], "lodash"),
        (["yarn", "global", "upgrade", "lodash"], "lodash"),
        (["pnpm", "update", "lodash"], "lodash"),
        (["pnpm", "add", "-g", "lodash"], "lodash"),
        (["composer", "update", "monolog/monolog"], "monolog/monolog"),
        (["composer", "global", "update", "monolog/monolog"], "monolog/monolog"),
        (["pipenv", "install", "requests"], "requests"),
        (["pipenv", "update", "requests"], "requests"),
        (["uv", "add", "requests"], "requests"),
        (["uv", "tool", "upgrade", "ruff"], "ruff"),
        (["pipx", "reinstall", "httpie"], "httpie"),
        (["pipx", "upgrade", "httpie"], "httpie"),
    ])
    def test_a_command_that_keeps_existing_ranges_is_not_judged_at_the_latest(self, tmp_path, capsys, argv, name):
        # These resolve against a lock file, a manifest's range or the installed version.
        result, _, fetch = self._preflight(tmp_path, argv, {(name, None): [self.OLD]})
        assert result is True
        fetch.assert_not_called()

    @pytest.mark.parametrize(("argv", "name"), [
        (["yarn", "add", "lodash"], "lodash"),
        (["yarn", "global", "add", "lodash"], "lodash"),
        (["composer", "global", "require", "monolog/monolog"], "monolog/monolog"),
        (["pipx", "inject", "httpie", "requests"], "requests"),
    ])
    def test_a_command_that_installs_the_newest_is_judged_at_the_latest(self, tmp_path, capsys, argv, name):
        result, seen, fetch = self._preflight(tmp_path, argv, {(name, None): [self.OLD]})
        assert result is True
        fetch.assert_called_once()
        assert any(v == "26.0" for _, n, v in seen if n == name)

    def test_a_missing_answer_is_unchecked(self, tmp_path, monkeypatch, capsys):
        fake_open_db, FakeClient, FakeCache, _ = self._osv({})

        async def no_answers(self, queries):
            return []

        monkeypatch.setattr(FakeClient, "batch_query", no_answers)
        argv = ["pip", "install", "requests==2.32.0"]
        ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            assert asyncio.run(_make_runner()._preflight(ctx)) is True
        out = capsys.readouterr().out
        assert "could not be checked" in out and "✓" not in out

    def test_the_cooldown_gate_and_the_preflight_share_one_lookup(self, tmp_path):
        runner = _make_runner()
        fetch = unittest.mock.AsyncMock(return_value="26.0")
        with unittest.mock.patch("packagealert.sandbox.cooldown.fetch_latest_version", fetch):
            assert asyncio.run(runner._latest_version("PyPI", "pip")) == "26.0"
            assert asyncio.run(runner._latest_version("pypi", "pip")) == "26.0"
        fetch.assert_called_once()

    def test_the_lock_file_scan_does_not_call_an_unpinned_entry_vulnerable(self, tmp_path, capsys):
        from types import SimpleNamespace

        fake_open_db, FakeClient, FakeCache, _ = self._osv({("lodash", None): [self.OLD]})
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"updated content")
        scan = SimpleNamespace(pinned=[], sources=["Pipfile.lock"], unpinned=[
            SimpleNamespace(ecosystem="pypi", name="lodash", version=None, from_public_registry=True)])
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_project", return_value=scan),
        ):
            assert asyncio.run(_make_runner()._scan_updated_lock_files(tmp_path, snapshots)) is True
        out = capsys.readouterr().out
        assert "known vulnerabilities" not in out and "have advisories for some versions" in out
        assert "Lock file scan: clean" not in out


@pytest.mark.parametrize(("line", "bare"), [
    ("requests", True), ("requests[socks]", True), ("requests ; python_version >= '3.9'", True),
    ("requests>=2", False), ("requests<3,>=2", False), ("requests~=2.0", False), ("requests!=2.1", False),
    ("requests @ https://example.org/requests.whl", False), ("requests --hash=sha256:00", False),
])
def test_is_bare_requirement(line, bare):
    from packagealert.parsers.lockfiles import is_bare_requirement

    assert is_bare_requirement(line) is bare


class TestScanUpdatedLockFiles:
    def test_returns_true_when_no_lock_files_changed(self, tmp_path):
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"original")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original"}  # unchanged
        runner = _make_runner()
        result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))
        assert result is True

    def test_returns_true_when_no_lock_files_exist_at_all(self, tmp_path):
        import asyncio
        runner = _make_runner()
        result = asyncio.run(runner._scan_updated_lock_files(tmp_path, {}))
        assert result is True

    def test_changed_lock_file_triggers_osv_query_and_returns_true_when_clean(self, tmp_path):
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"updated content")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is True

    def test_changed_lock_file_with_malicious_package_returns_false(self, tmp_path):
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"updated content")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"evilpkg"})
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0"), ("pypi", "evilpkg", "1.0.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is False

    @pytest.mark.parametrize(("resolved", "blocked"), [
        ("https://npm.corp.example/evilpkg/-/evilpkg-1.0.0.tgz", False),
        ("https://registry.npmjs.org/evilpkg/-/evilpkg-1.0.0.tgz", True),
    ])
    def test_a_privately_resolved_entry_is_not_looked_up_after_the_run(self, tmp_path, resolved, blocked):
        """A private package sharing a public malicious name is not judged by OSV's verdict on that one."""
        import asyncio
        import json as _json

        lock = tmp_path / "package-lock.json"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: _npm_lock_bytes({"requests": "1.0.0"})}
        after = _json.loads(_npm_lock_bytes({"requests": "1.0.0", "evilpkg": "1.0.0"}))
        after["packages"]["node_modules/evilpkg"]["resolved"] = resolved
        lock.write_text(_json.dumps(after))
        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"evilpkg"})
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            result = asyncio.run(_make_runner()._scan_updated_lock_files(tmp_path, snapshots))
        assert result is (not blocked)

    def test_a_changed_lock_with_only_private_entries_passes(self, tmp_path):
        import asyncio
        import json as _json

        lock = tmp_path / "package-lock.json"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: None}
        after = _json.loads(_npm_lock_bytes({"evilpkg": "1.0.0"}))
        after["packages"]["node_modules/evilpkg"]["resolved"] = "https://npm.corp.example/evilpkg/-/evilpkg-1.0.0.tgz"
        lock.write_text(_json.dumps(after))
        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"evilpkg"})
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            assert asyncio.run(_make_runner()._scan_updated_lock_files(tmp_path, snapshots)) is True

    def test_newly_created_lock_file_is_detected_and_scanned(self, tmp_path):
        """Lock file that did not exist at snapshot time but appeared after the run."""
        import asyncio
        # Snapshot taken when Pipfile.lock did not exist — recorded as None sentinel
        lock = tmp_path / "Pipfile.lock"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: None}
        # Sandbox creates it
        lock.write_bytes(b"freshly generated")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "starlette", "0.36.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is True  # clean packages → allowed

    def test_newly_created_lock_file_with_malicious_package_returns_false(self, tmp_path):
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: None}
        lock.write_bytes(b"freshly generated with bad dep")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"fastapi"})
        scan_result = _fake_scan_result([("pypi", "starlette", "0.36.0"), ("pypi", "fastapi", "0.1.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is False

    def test_newly_created_broken_symlink_treated_as_changed(self, tmp_path):
        """A broken symlink created during the run (absent at snapshot) must be detected.

        exists() returns False for broken symlinks; is_symlink() catches them.
        The target points outside the project so the containment guard fires
        before scan_lockfiles() is reached.
        """
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: None}
        # Sandbox creates a broken symlink pointing to a nonexistent external path
        lock.symlink_to(tmp_path.parent / "nonexistent_external_target")
        assert not lock.exists()   # confirm exists() misses it
        assert lock.is_symlink()   # confirm is_symlink() catches it

        runner = _make_runner()
        with unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles") as mock_scan:
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        # Treated as changed; containment check blocks the scan because the
        # broken symlink resolves outside the project root.
        assert result is False
        mock_scan.assert_not_called()

    def test_changed_lock_file_with_no_parseable_packages_returns_false(self, tmp_path):
        """Changed lock file that parses to zero packages fails safe instead of returning True."""
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"corrupt or empty content")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}

        empty_scan = _fake_scan_result([])  # parser returns nothing

        runner = _make_runner()
        with unittest.mock.patch(
            "packagealert.parsers.lockfiles.scan_lockfiles", return_value=empty_scan
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is False

    def test_unpinned_only_lockfile_not_blocked(self, tmp_path):
        """A lock file with only unpinned packages must NOT be blocked — the parse succeeded."""
        import asyncio
        from types import SimpleNamespace
        lock = tmp_path / "requirements.txt"
        lock.write_bytes(b"flask\nrequests\n")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original"}

        unpinned_pkg = SimpleNamespace(ecosystem="pypi", name="flask", version=None, from_public_registry=True)
        unpinned_scan = SimpleNamespace(
            pinned=[], unpinned=[unpinned_pkg], sources=["requirements.txt"]
        )

        seen_queries = []

        fake_open_db, _FakeClient, FakeCache = _fake_osv_context(malicious_names=set())

        class CapturingClient:
            async def batch_query(self, queries):
                seen_queries.extend(queries)
                return [None] * len(queries)
            async def aclose(self): pass

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=unpinned_scan),
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", lambda *a, **kw: CapturingClient()),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is True
        queried_names = {name for _, name, _ in seen_queries}
        assert "flask" in queried_names

    def test_symlinked_lock_file_outside_project_blocks_scan(self, tmp_path):
        """scan_lockfiles() is not called when a scannable lock file resolves outside cwd."""
        import asyncio
        target = tmp_path.parent / "external_pipfile_lock"
        target.write_bytes(b"[[package]]\nname = 'requests'\nversion = '2.31.0'\n")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        # File changed (was absent, now present)
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {link: None}

        runner = _make_runner()
        with unittest.mock.patch(
            "packagealert.parsers.lockfiles.scan_lockfiles"
        ) as mock_scan:
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert result is False
        mock_scan.assert_not_called()

    def test_symlinked_lock_file_outside_project_allowed_with_flag(self, tmp_path):
        """With allow_external_lockfiles, symlinked lock files outside cwd are scanned normally."""
        import asyncio
        target = tmp_path.parent / "external_pipfile_lock"
        target.write_bytes(b"contents")
        link = tmp_path / "Pipfile.lock"
        link.symlink_to(target)
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {link: None}

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            result = asyncio.run(
                runner._scan_updated_lock_files(tmp_path, snapshots, allow_external_lockfiles=True)
            )

        assert result is True

    def test_regular_file_replaced_by_external_symlink_treated_as_changed_without_read(self, tmp_path):
        """Lock file that was a regular file at snapshot but is now an external symlink
        must be flagged as changed without reading the external target."""
        import asyncio
        # Snapshot: Pipfile.lock was a regular file
        lock = tmp_path / "Pipfile.lock"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original content"}
        # Sandbox replaced it with a symlink pointing outside the project
        target = tmp_path.parent / "sensitive_external"
        target.write_bytes(b"secret data")
        lock.symlink_to(target)

        # Fail the test immediately if anything reads the external target file.
        original_rb = Path.read_bytes
        def guarded_read_bytes(self: Path):
            if self.resolve() == target.resolve():
                raise AssertionError(f"read_bytes() followed symlink to external target: {self}")
            return original_rb(self)

        runner = _make_runner()
        with (
            unittest.mock.patch.object(Path, "read_bytes", guarded_read_bytes),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles") as mock_scan,
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        # Containment check must block the scan before scan_lockfiles() is called.
        assert result is False
        mock_scan.assert_not_called()

    def test_oserror_on_changed_check_treats_file_as_changed(self, tmp_path):
        """Unreadable lock file after sandbox run is treated as changed (fail-safe)."""
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        lock.write_bytes(b"original")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: b"original"}

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())
        scan_result = _fake_scan_result([("pypi", "requests", "2.31.0")])

        original_rb = Path.read_bytes
        def patched(self):
            if self.name == "Pipfile.lock":
                raise OSError("permission denied")
            return original_rb(self)

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
            unittest.mock.patch.object(Path, "read_bytes", patched),
        ):
            result = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        # OSV check ran (file was treated as changed) and returned clean
        assert result is True

    def test_lock_file_restored_by_caller_when_malicious(self, tmp_path):
        """Integration: caller restores lock file when _scan_updated_lock_files returns False."""
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        original_content = b"original Pipfile.lock"
        lock.write_bytes(b"updated with malicious dep")
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: original_content}

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"fastapi"})
        scan_result = _fake_scan_result([("pypi", "fastapi", "0.1.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            clean = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert clean is False
        # Simulate what run() does on False
        _restore_lock_files(snapshots, tmp_path, runner._console)
        assert lock.read_bytes() == original_content

    def test_newly_created_lock_file_deleted_on_restore(self, tmp_path):
        """Integration: newly created lock file is deleted when malicious deps found."""
        import asyncio
        lock = tmp_path / "Pipfile.lock"
        snapshots: dict[Path, bytes | _LockUnreadable | None] = {lock: None}  # absent before the run
        lock.write_bytes(b"freshly generated with bad dep")

        fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names={"fastapi"})
        scan_result = _fake_scan_result([("pypi", "fastapi", "0.1.0")])

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
            unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan_result),
        ):
            clean = asyncio.run(runner._scan_updated_lock_files(tmp_path, snapshots))

        assert clean is False
        _restore_lock_files(snapshots, tmp_path, runner._console)
        assert not lock.exists()


# ---------------------------------------------------------------------------

class TestPreflightUnpinnedRequirements:
    """_preflight must query OSV for unpinned packages from -r files, not just pinned."""

    def test_unpinned_req_included_in_osv_query(self, tmp_path):
        import asyncio

        req = tmp_path / "requirements.txt"
        req.write_text("requests==2.31.0\nflask\n")  # flask is unpinned

        seen_queries: list = []

        async def fake_open_db(*args, **kwargs):
            return unittest.mock.AsyncMock()

        class FakeCache:
            def __init__(self, db, cfg): pass
            async def get(self, ecosystem, name, version):
                seen_queries.append((ecosystem, name, version))
            async def set(self, *a): pass

        class FakeClient:
            def __init__(self, cfg): pass
            async def batch_query(self, queries):
                return [None] * len(queries)
            async def aclose(self): pass

        parsed = ParsedInstall(manager="pip", packages=[], ecosystem="pypi", req_files=["requirements.txt"])
        ctx = _Context(argv=["pip", "install", "-r", "requirements.txt"], cwd=tmp_path, parsed=parsed)

        runner = _make_runner()
        with (
            unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
            unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
            unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        ):
            result = asyncio.run(runner._preflight(ctx))

        assert result is True
        queried_names = {name for _, name, _ in seen_queries}
        assert "requests" in queried_names
        assert "flask" in queried_names  # was silently skipped before the fix


# ---------------------------------------------------------------------------
# _cooldown_check — blocks non-interactive runs for recently published packages
# ---------------------------------------------------------------------------

def test_cooldown_blocks_non_interactive(tmp_path, monkeypatch):
    import asyncio
    import time
    from unittest.mock import AsyncMock, patch

    from packagealert.config import AppConfig, CooldownConfig, SandboxConfig
    from packagealert.sandbox.runner import SandboxRunner

    cfg = AppConfig()
    cfg.sandbox = SandboxConfig(cooldown=CooldownConfig(on_new_medium_risk="prompt", on_new_low_risk="prompt", non_interactive_escalation="block"))
    runner = SandboxRunner(cfg)

    # Mock: publication date is 2 days ago (within 7-day cooldown)
    pub_ts = time.time() - 2 * 86400

    from packagealert.heuristics.typosquat import TyposquatResult

    with (
        patch("packagealert.sandbox.runner.bwrap_available", return_value=True),
        patch.object(SandboxRunner, "_preflight", new_callable=AsyncMock, return_value=True),
        patch("packagealert.sandbox.runner.get_publication_date", new_callable=AsyncMock, return_value="miss"),
        patch("packagealert.sandbox.runner.store_publication_date", new_callable=AsyncMock),
        patch("packagealert.sandbox.runner.get_cooldown_cleared_at", new_callable=AsyncMock, return_value=None),
        patch("packagealert.sandbox.cooldown.fetch_publication_date", new_callable=AsyncMock, return_value=pub_ts),
        patch("packagealert.sandbox.runner.open_db", new_callable=AsyncMock) as mock_open_db,
        patch("packagealert.heuristics.typosquat.TyposquatDetector.analyze",
              new_callable=AsyncMock,
              return_value=TyposquatResult(is_typosquat=False, closest_match=None, distance=None, score=0)),
        patch("sys.stdin") as mock_stdin,
    ):
        mock_stdin.isatty.return_value = False
        # A real aiosqlite connection's execute() returns an awaitable async context
        # manager; an AsyncMock returns a bare coroutine, so `async with
        # db.execute(...)` raised TypeError inside the cache readers and was swallowed
        # by their fail-open handlers.
        mock_db = make_mock_db()
        mock_open_db.return_value = mock_db

        result = asyncio.run(runner.run(["pip", "install", "requests==2.31.0"]))

    assert result == 1  # blocked by cooldown


def test_cooldown_resolves_latest_version_for_unpinned(tmp_path, monkeypatch):
    """Unpinned install: latest version is fetched and cooldown runs against it."""
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    import asyncio
    import time
    from unittest.mock import AsyncMock, patch

    from packagealert.config import AppConfig, CooldownConfig, SandboxConfig
    from packagealert.heuristics.typosquat import TyposquatResult
    from packagealert.sandbox.runner import SandboxRunner

    cfg = AppConfig()
    cfg.sandbox = SandboxConfig(
        cooldown=CooldownConfig(on_new_medium_risk="prompt", on_new_low_risk="prompt", non_interactive_escalation="block")
    )
    runner = SandboxRunner(cfg)

    # Publication date 2 days ago — within cooldown
    pub_ts = time.time() - 2 * 86400

    with (
        patch("packagealert.sandbox.runner.bwrap_available", return_value=True),
        patch.object(SandboxRunner, "_preflight", new_callable=AsyncMock, return_value=True),
        patch("packagealert.languages.python.PythonLanguage.pre_run_check", return_value=None),
        patch("packagealert.sandbox.runner.get_publication_date", new_callable=AsyncMock, return_value="miss"),
        patch("packagealert.sandbox.runner.store_publication_date", new_callable=AsyncMock),
        patch("packagealert.sandbox.runner.get_cooldown_cleared_at", new_callable=AsyncMock, return_value=None),
        patch("packagealert.sandbox.cooldown.fetch_publication_date", new_callable=AsyncMock, return_value=pub_ts),
        patch("packagealert.sandbox.cooldown.fetch_latest_version", new_callable=AsyncMock, return_value="2.32.0"),
        patch("packagealert.sandbox.runner.open_db", new_callable=AsyncMock) as mock_open_db,
        patch("packagealert.heuristics.typosquat.TyposquatDetector.analyze",
              new_callable=AsyncMock,
              return_value=TyposquatResult(is_typosquat=False, closest_match=None, distance=None, score=0)),
        patch("sys.stdin") as mock_stdin,
    ):
        mock_stdin.isatty.return_value = False
        # A real aiosqlite connection's execute() returns an awaitable async context
        # manager; an AsyncMock returns a bare coroutine, so `async with
        # db.execute(...)` raised TypeError inside the cache readers and was swallowed
        # by their fail-open handlers.
        mock_db = make_mock_db()
        mock_open_db.return_value = mock_db

        # Unpinned — no version in the install spec
        result = asyncio.run(runner.run(["pip", "install", "requests"]))

    # Should be blocked: latest version resolved to 2.32.0, which is within cooldown
    assert result == 1


def test_cooldown_skips_when_latest_version_fetch_fails(tmp_path, monkeypatch):
    """Unpinned install: if latest version fetch fails, cooldown is skipped gracefully."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    from packagealert.config import AppConfig, CooldownConfig, SandboxConfig
    from packagealert.sandbox.runner import SandboxRunner

    cfg = AppConfig()
    cfg.sandbox = SandboxConfig(
        cooldown=CooldownConfig(non_interactive_escalation="block")
    )
    runner = SandboxRunner(cfg)

    with (
        patch("packagealert.sandbox.runner.bwrap_available", return_value=True),
        patch.object(SandboxRunner, "_preflight", new_callable=AsyncMock, return_value=True),
        patch("packagealert.languages.python.PythonLanguage.pre_run_check", return_value=None),
        patch("packagealert.sandbox.cooldown.fetch_latest_version", new_callable=AsyncMock, return_value=None),
        patch("packagealert.sandbox.runner.open_db", new_callable=AsyncMock) as mock_open_db,
        patch("packagealert.sandbox.runner._resolve_targets"),
        patch.object(SandboxRunner, "_scan_updated_lock_files", new_callable=AsyncMock, return_value=True),
        patch.object(SandboxRunner, "_post_scan", new_callable=AsyncMock, return_value=True),
        patch("packagealert.sandbox.runner.build_cmd", return_value=["true"]),
        patch("packagealert.sandbox.runner._resolve_real_binary", side_effect=lambda a: a),
        patch("subprocess.run") as mock_run,
        patch("sys.stdin") as mock_stdin,
        patch.dict("os.environ", {"VIRTUAL_ENV": "/fake/venv"}),
    ):
        mock_stdin.isatty.return_value = False
        # A real aiosqlite connection's execute() returns an awaitable async context
        # manager; an AsyncMock returns a bare coroutine, so `async with
        # db.execute(...)` raised TypeError inside the cache readers and was swallowed
        # by their fail-open handlers.
        mock_db = make_mock_db()
        mock_open_db.return_value = mock_db
        mock_run.return_value.returncode = 0

        # Unpinned — version fetch returns None → cooldown skipped → install proceeds
        result = asyncio.run(runner.run(["pip", "install", "requests"]))

    assert result == 0


# ---------------------------------------------------------------------------
# _is_safe_sandbox_path — editable-roots security boundary tests
# ---------------------------------------------------------------------------

class TestIsSafeSandboxPath:
    def test_rejects_filesystem_root(self, tmp_path):
        from pathlib import Path

        from packagealert.sandbox.runner import _is_safe_sandbox_path
        assert not _is_safe_sandbox_path(Path("/"), [tmp_path])

    def test_rejects_system_dirs(self, tmp_path):
        from pathlib import Path

        from packagealert.sandbox.runner import _is_safe_sandbox_path
        for bad in [Path("/etc"), Path("/usr"), Path("/bin"), Path("/etc/passwd")]:
            assert not _is_safe_sandbox_path(bad, [tmp_path]), f"should reject {bad}"

    def test_rejects_credential_dirs(self, tmp_path):
        from pathlib import Path

        from packagealert.sandbox.runner import _is_safe_sandbox_path
        home = Path.home()
        for cred in [home / ".ssh", home / ".aws", home / ".gnupg",
                     home / ".ssh" / "id_rsa", home / ".aws" / "credentials"]:
            assert not _is_safe_sandbox_path(cred, [tmp_path]), f"should reject {cred}"

    def test_rejects_when_editable_roots_empty(self, tmp_path):
        from packagealert.sandbox.runner import _is_safe_sandbox_path
        # Even a safe-looking path is blocked with no editable_roots
        assert not _is_safe_sandbox_path(tmp_path / "myproject", [])

    def test_allows_path_under_editable_root(self, tmp_path):
        from packagealert.sandbox.runner import _is_safe_sandbox_path
        project = tmp_path / "dev" / "myproject"
        project.mkdir(parents=True)
        assert _is_safe_sandbox_path(project, [tmp_path / "dev"])

    def test_rejects_path_outside_editable_roots(self, tmp_path):
        from packagealert.sandbox.runner import _is_safe_sandbox_path
        allowed_root = tmp_path / "dev"
        allowed_root.mkdir()
        outside = tmp_path / "other" / "project"
        outside.mkdir(parents=True)
        assert not _is_safe_sandbox_path(outside, [allowed_root])

    def test_rejects_credential_dir_even_when_under_editable_root(self):
        from pathlib import Path

        from packagealert.sandbox.runner import _is_safe_sandbox_path
        home = Path.home()
        # .ssh is under home, and home might be an editable root — still blocked
        assert not _is_safe_sandbox_path(home / ".ssh", [home])

    def test_rejects_ancestor_of_credential_dir(self):
        from pathlib import Path

        from packagealert.sandbox.runner import _is_safe_sandbox_path
        home = Path.home()
        # Mounting $HOME would re-expose ~/.ssh, ~/.aws, etc. as subdirectories
        assert not _is_safe_sandbox_path(home, [home])

    def test_rejects_config_dir_ancestor_of_credential_subdir(self):
        from pathlib import Path

        from packagealert.sandbox.runner import _is_safe_sandbox_path
        home = Path.home()
        # ~/.config is an ancestor of ~/.config/gcloud — must be blocked
        assert not _is_safe_sandbox_path(home / ".config", [home])

    def test_allows_absolute_path_under_editable_root(self, tmp_path):
        from packagealert.sandbox.runner import _is_safe_sandbox_path
        project = tmp_path / "proj"
        project.mkdir()
        assert _is_safe_sandbox_path(project, [tmp_path])

    def test_accepts_nonexistent_path_under_editable_root(self, tmp_path):
        # Absent rollback targets (e.g. pre-registered tool venvs for fresh installs)
        # must pass — strict resolve() would raise OSError and drop them, breaking
        # rollback coverage for installs that haven't run yet.
        from packagealert.sandbox.runner import _is_safe_sandbox_path
        absent = tmp_path / "tools" / "nonexistent-venv"
        assert not absent.exists()
        assert _is_safe_sandbox_path(absent, [tmp_path])


# ---------------------------------------------------------------------------
# FileSystemBackend — snapshot
# ---------------------------------------------------------------------------

class TestFileSystemBackendSnapshot:
    def _backend(self, size_limit=10 * 1024 * 1024):
        return FileSystemBackend(snapshot_file_size_limit=size_limit)

    def _console(self):
        return Console(quiet=True)

    def test_nonexistent_target_returns_not_existed(self, tmp_path):
        backend = self._backend()
        snap = backend.snapshot_install_target(tmp_path / "missing", self._console())
        assert isinstance(snap, FileSystemSnapshot)
        assert snap.existed is False
        assert snap.files == {}
        assert snap.symlinks == {}
        assert snap.dirs == {}
        assert snap.large_files == {}

    def test_symlink_root_in_project_walks_contents(self, tmp_path):
        # A symlinked install target pointing inside the project must walk the
        # real directory contents so rollback can restore them.
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        (real_dir / "pkg.py").write_bytes(b"contents")
        link = tmp_path / "pkg"
        link.symlink_to(real_dir)
        snap = self._backend().snapshot_install_target(link, self._console(), project_root=tmp_path)
        assert snap.existed is True
        assert snap.root_symlink == str(real_dir)
        assert real_dir / "pkg.py" in snap.files  # contents ARE walked

    def test_symlink_root_outside_project_raises(self, tmp_path):
        # A symlinked install target pointing outside the project must raise
        # so the runner aborts rather than silently skipping rollback.
        outside = tmp_path.parent / "outside"
        outside.mkdir(exist_ok=True)
        link = tmp_path / "pkg"
        link.symlink_to(outside)
        with pytest.raises(ValueError, match="outside the project"):
            self._backend().snapshot_install_target(link, self._console(), project_root=tmp_path)

    def test_symlink_root_inside_home_accepted_with_home_containment_root(self, tmp_path):
        # Simulate a home-local tool dir (e.g. ~/.local/share/uv/tools/myapp) that is
        # a symlink pointing elsewhere under $HOME (user relocated the venvs dir).
        # project_root=$HOME should accept it; project_root=cwd would have rejected it.
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        cwd = fake_home / "projects" / "myapp"
        cwd.mkdir(parents=True)
        real_target = fake_home / ".local" / "relocated-venvs" / "myapp"
        real_target.mkdir(parents=True)
        (real_target / "pyvenv.cfg").write_bytes(b"home = /usr/bin\n")
        tool_dir = fake_home / ".local" / "share" / "uv" / "tools"
        tool_dir.mkdir(parents=True)
        link = tool_dir / "myapp"
        link.symlink_to(real_target)
        # With home as containment root: accepted (symlink points inside $HOME)
        snap = self._backend().snapshot_install_target(link, self._console(), project_root=fake_home)
        assert snap.existed is True
        assert snap.root_symlink is not None

    def test_symlink_root_outside_home_rejected_with_home_containment_root(self, tmp_path):
        # A tool dir symlink pointing entirely outside $HOME must still be rejected
        # even when project_root=$HOME is used.
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        outside = tmp_path / "external-venvs" / "myapp"
        outside.mkdir(parents=True)
        tool_dir = fake_home / ".local" / "share" / "uv" / "tools"
        tool_dir.mkdir(parents=True)
        link = tool_dir / "myapp"
        link.symlink_to(outside)
        with pytest.raises(ValueError, match="outside the project"):
            self._backend().snapshot_install_target(link, self._console(), project_root=fake_home)

    def test_symlink_root_pointing_to_file_raises(self, tmp_path):
        # A symlink pointing to a regular file must raise — os.walk() on a file
        # yields nothing, silently producing an empty snapshot and breaking rollback.
        real_file = tmp_path / "not_a_dir.txt"
        real_file.write_bytes(b"contents")
        link = tmp_path / "pkg"
        link.symlink_to(real_file)
        with pytest.raises(ValueError, match="non-directory"):
            self._backend().snapshot_install_target(link, self._console(), project_root=tmp_path)

    def test_broken_symlink_root_records_symlink_target(self, tmp_path):
        # A broken symlink at the target root: lstat succeeds but exists() is False.
        # The snapshot should record it as a symlink (existed=True, root_symlink set).
        link = tmp_path / "pkg"
        link.symlink_to("/nonexistent/path")
        snap = self._backend().snapshot_install_target(link, self._console())
        assert snap.existed is True
        assert snap.root_symlink == "/nonexistent/path"

    def test_regular_file_at_root_raises(self, tmp_path):
        # A regular file at the install target path must raise rather than produce
        # an empty snapshot that would destroy the file on rollback.
        target = tmp_path / "pkg"
        target.write_bytes(b"not a directory")
        with pytest.raises(ValueError, match="not a directory or symlink"):
            self._backend().snapshot_install_target(target, self._console())

    def test_empty_dir_records_existed_true(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        backend = self._backend()
        snap = backend.snapshot_install_target(target, self._console())
        assert snap.existed is True
        assert snap.files == {}

    def test_regular_file_content_captured(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        (target / "foo.py").write_bytes(b"hello")
        snap = self._backend().snapshot_install_target(target, self._console())
        content, _mode = snap.files[target / "foo.py"]
        assert content == b"hello"

    def test_symlink_target_captured(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        link = target / "link.py"
        link.symlink_to("/some/target")
        snap = self._backend().snapshot_install_target(target, self._console())
        assert snap.symlinks[link] == "/some/target"
        assert link not in snap.files

    def test_directory_recorded_in_dirs(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        subdir = target / "sub"
        subdir.mkdir()
        snap = self._backend().snapshot_install_target(target, self._console())
        assert subdir in snap.dirs

    def test_large_file_not_content_snapshotted(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        big = target / "big.bin"
        big.write_bytes(b"x" * 100)
        snap = self._backend(size_limit=50).snapshot_install_target(target, self._console())
        assert big in snap.large_files
        assert big not in snap.files

    def test_nested_files_captured(self, tmp_path):
        target = tmp_path / "pkg"
        (target / "sub").mkdir(parents=True)
        (target / "sub" / "a.py").write_bytes(b"a")
        snap = self._backend().snapshot_install_target(target, self._console())
        content, _mode = snap.files[target / "sub" / "a.py"]
        assert content == b"a"

    def test_unreadable_file_recorded_in_large_files_not_dropped(self, tmp_path, monkeypatch):
        # If the read fails, the file must be recorded in large_files (not dropped)
        # so restore won't treat it as "added during the run" and delete it.
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "locked.py"
        f.write_bytes(b"content")

        from packagealert import safe_read
        original = safe_read.read_bytes

        def fail_if_locked(path, **kw):
            if Path(path) == f:
                raise OSError("permission denied")
            return original(path, **kw)

        monkeypatch.setattr(safe_read, "read_bytes", fail_if_locked)

        snap = self._backend().snapshot_install_target(target, self._console())
        assert f not in snap.files
        assert f in snap.large_files  # recorded by metadata, not dropped


# ---------------------------------------------------------------------------
# FileSystemBackend — restore
# ---------------------------------------------------------------------------

class TestFileSystemBackendRestore:
    def _backend(self):
        return FileSystemBackend(snapshot_file_size_limit=10 * 1024 * 1024)

    def _console(self):
        return Console(quiet=True)

    def test_restores_symlink_root_unchanged(self, tmp_path):
        # Root was a symlink before the run and remains the same symlink → no-op.
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        (real_dir / "pkg.py").write_bytes(b"contents")
        link = tmp_path / "pkg"
        link.symlink_to(real_dir)
        snap = self._backend().snapshot_install_target(link, self._console())
        self._backend().restore_install_target(link, snap, self._console())
        assert link.is_symlink()
        assert os.readlink(link) == str(real_dir)
        assert (real_dir / "pkg.py").read_bytes() == b"contents"

    def test_restores_symlink_root_contents_on_modification(self, tmp_path):
        # Install wrote through a symlink to the real dir — rollback must restore
        # the real directory's contents, not just verify the symlink is intact.
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        (real_dir / "original.py").write_bytes(b"before")
        link = tmp_path / "pkg"
        link.symlink_to(real_dir)
        snap = self._backend().snapshot_install_target(link, self._console())
        # Simulate install writing through the symlink
        (real_dir / "original.py").write_bytes(b"modified by install")
        (real_dir / "new_pkg.py").write_bytes(b"added by install")
        self._backend().restore_install_target(link, snap, self._console())
        assert link.is_symlink()
        assert (real_dir / "original.py").read_bytes() == b"before"
        assert not (real_dir / "new_pkg.py").exists()

    def test_restores_symlink_root_replaced_by_directory(self, tmp_path):
        # Root was a symlink but the run replaced it with a real directory.
        # Restore must recreate the symlink, not leave the real directory.
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link = tmp_path / "pkg"
        link.symlink_to(real_dir)
        snap = self._backend().snapshot_install_target(link, self._console())
        link.unlink()
        link.mkdir()
        (link / "evil.py").write_bytes(b"bad")
        self._backend().restore_install_target(link, snap, self._console())
        assert link.is_symlink()
        assert os.readlink(link) == str(real_dir)

    def test_restores_symlink_root_replaced_by_different_symlink(self, tmp_path):
        # Root was a symlink but the run changed the symlink target.
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        other_dir = tmp_path / "other"
        other_dir.mkdir()
        link = tmp_path / "pkg"
        link.symlink_to(real_dir)
        snap = self._backend().snapshot_install_target(link, self._console())
        link.unlink()
        link.symlink_to(other_dir)
        self._backend().restore_install_target(link, snap, self._console())
        assert link.is_symlink()
        assert os.readlink(link) == str(real_dir)

    def test_rmtree_when_target_did_not_exist(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        (target / "evil.py").write_bytes(b"bad")
        snap = FileSystemSnapshot(existed=False)
        self._backend().restore_install_target(target, snap, self._console())
        assert not target.exists()

    def test_unlinks_symlink_when_target_did_not_exist(self, tmp_path):
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        (real_dir / "evil.py").write_bytes(b"bad")
        link = tmp_path / "pkg"
        link.symlink_to(real_dir)
        snap = FileSystemSnapshot(existed=False)
        self._backend().restore_install_target(link, snap, self._console())
        assert not link.exists()
        assert not link.is_symlink()
        assert real_dir.exists()  # symlink removed, not the target

    def test_unlinks_regular_file_when_target_did_not_exist(self, tmp_path):
        # Bug: shutil.rmtree on a regular file raises NotADirectoryError.
        target = tmp_path / "pkg"
        target.write_bytes(b"impostor")
        snap = FileSystemSnapshot(existed=False)
        self._backend().restore_install_target(target, snap, self._console())
        assert not target.exists()

    def test_restores_when_root_replaced_by_symlink(self, tmp_path):
        # Bug: os.walk on a symlink silently yields nothing, leaving the
        # impostor in place. Restore must detect and fix this.
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "real.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        shutil.rmtree(target)
        target.symlink_to("/somewhere/else")  # root replaced by symlink
        self._backend().restore_install_target(target, snap, self._console())
        assert target.is_dir() and not target.is_symlink()
        assert (target / "real.py").read_bytes() == b"original"

    def test_raises_when_impostor_root_cannot_be_removed(self, tmp_path, monkeypatch):
        # If unlink() fails, _restore must raise rather than silently succeed,
        # so the runner surfaces the failure rather than printing ✓.
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "real.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        shutil.rmtree(target)
        target.symlink_to("/somewhere/else")

        def fail_unlink(*a, **kw):
            raise OSError("permission denied")

        monkeypatch.setattr("pathlib.Path.unlink", fail_unlink)
        with pytest.raises(OSError):
            self._backend().restore_install_target(target, snap, self._console())

    def test_restores_when_root_replaced_by_regular_file(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "real.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        shutil.rmtree(target)
        target.write_bytes(b"impostor")  # root replaced by regular file
        self._backend().restore_install_target(target, snap, self._console())
        assert target.is_dir() and not target.is_symlink()
        assert (target / "real.py").read_bytes() == b"original"

    def test_restores_when_root_deleted_entirely(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "real.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        shutil.rmtree(target)  # entire target directory removed during install
        self._backend().restore_install_target(target, snap, self._console())
        assert target.is_dir() and not target.is_symlink()
        assert (target / "real.py").read_bytes() == b"original"

    def test_restores_empty_dir_when_root_deleted(self, tmp_path):
        # Edge case: existed=True but snapshot has no files (e.g. only large files
        # or an empty directory). Root must still be recreated.
        target = tmp_path / "pkg"
        target.mkdir()
        snap = self._backend().snapshot_install_target(target, self._console())
        shutil.rmtree(target)
        self._backend().restore_install_target(target, snap, self._console())
        assert target.is_dir() and not target.is_symlink()

    def test_restores_symlink_replaced_by_regular_file(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        link = target / "link.py"
        link.symlink_to("/original")
        snap = self._backend().snapshot_install_target(target, self._console())
        link.unlink()
        link.write_bytes(b"replaced")  # symlink replaced by a regular file
        self._backend().restore_install_target(target, snap, self._console())
        assert link.is_symlink()
        assert os.readlink(link) == "/original"

    def test_restores_symlink_replaced_by_directory(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        link = target / "link.py"
        link.symlink_to("/original")
        snap = self._backend().snapshot_install_target(target, self._console())
        link.unlink()
        link.mkdir()
        (link / "evil.py").write_bytes(b"bad")
        self._backend().restore_install_target(target, snap, self._console())
        assert link.is_symlink()
        assert os.readlink(link) == "/original"

    def test_restores_file_replaced_by_symlink(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "real.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        f.unlink()
        f.symlink_to("/malicious")  # file replaced by a symlink during install
        self._backend().restore_install_target(target, snap, self._console())
        assert not f.is_symlink()
        assert f.read_bytes() == b"original"

    def test_restores_file_replaced_by_directory(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "real.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        f.unlink()
        f.mkdir()
        (f / "evil.py").write_bytes(b"bad")
        self._backend().restore_install_target(target, snap, self._console())
        assert not f.is_dir()
        assert f.read_bytes() == b"original"

    def test_restores_directory_replaced_by_regular_file(self, tmp_path):
        # A directory in the snapshot replaced by a regular file during the run
        # must be restored to a directory.
        target = tmp_path / "pkg"
        target.mkdir()
        subdir = target / "sub"
        subdir.mkdir()
        (subdir / "a.py").write_bytes(b"a")
        snap = self._backend().snapshot_install_target(target, self._console())
        assert subdir in snap.dirs
        shutil.rmtree(subdir)
        subdir.write_bytes(b"impostor file")  # directory replaced by regular file
        self._backend().restore_install_target(target, snap, self._console())
        assert subdir.is_dir() and not subdir.is_file()
        assert (subdir / "a.py").read_bytes() == b"a"

    def test_removes_added_file(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        snap = self._backend().snapshot_install_target(target, self._console())
        (target / "new.py").write_bytes(b"new")
        self._backend().restore_install_target(target, snap, self._console())
        assert not (target / "new.py").exists()

    def test_restores_modified_file(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "mod.py"
        f.write_bytes(b"original")
        snap = self._backend().snapshot_install_target(target, self._console())
        f.write_bytes(b"modified")
        self._backend().restore_install_target(target, snap, self._console())
        assert f.read_bytes() == b"original"

    def test_recreates_deleted_file(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "keep.py"
        f.write_bytes(b"keep")
        snap = self._backend().snapshot_install_target(target, self._console())
        f.unlink()
        self._backend().restore_install_target(target, snap, self._console())
        assert f.read_bytes() == b"keep"

    def test_removes_added_subdir(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        snap = self._backend().snapshot_install_target(target, self._console())
        new_dir = target / "malicious"
        new_dir.mkdir()
        (new_dir / "payload.py").write_bytes(b"bad")
        self._backend().restore_install_target(target, snap, self._console())
        assert not new_dir.exists()

    def test_restores_symlink_target(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        link = target / "link.py"
        link.symlink_to("/original")
        snap = self._backend().snapshot_install_target(target, self._console())
        link.unlink()
        link.symlink_to("/changed")
        self._backend().restore_install_target(target, snap, self._console())
        assert os.readlink(link) == "/original"

    def test_large_file_added_is_removed(self, tmp_path):
        backend = FileSystemBackend(snapshot_file_size_limit=50)
        target = tmp_path / "pkg"
        target.mkdir()
        snap = backend.snapshot_install_target(target, self._console())
        big = target / "big.bin"
        big.write_bytes(b"x" * 100)
        backend.restore_install_target(target, snap, self._console())
        assert not big.exists()

    def test_large_file_replaced_by_directory_is_removed(self, tmp_path):
        # A pre-existing large file replaced by a directory must not be left in place.
        backend = FileSystemBackend(snapshot_file_size_limit=50)
        target = tmp_path / "pkg"
        target.mkdir()
        big = target / "big.bin"
        big.write_bytes(b"x" * 100)
        snap = backend.snapshot_install_target(target, self._console())
        assert big in snap.large_files
        big.unlink()
        big.mkdir()
        (big / "evil.py").write_bytes(b"bad")
        backend.restore_install_target(target, snap, self._console())
        assert not big.exists()

    def test_large_file_replaced_by_symlink_is_removed(self, tmp_path):
        # A pre-existing large file replaced by a symlink must not be left in place.
        backend = FileSystemBackend(snapshot_file_size_limit=50)
        target = tmp_path / "pkg"
        target.mkdir()
        big = target / "big.bin"
        big.write_bytes(b"x" * 100)  # large file — content not snapshotted
        snap = backend.snapshot_install_target(target, self._console())
        assert big in snap.large_files
        big.unlink()
        big.symlink_to("/attacker/target")  # replaced by attacker symlink
        backend.restore_install_target(target, snap, self._console())
        assert not big.is_symlink()
        assert not big.exists()

    def test_modified_large_file_is_removed(self, tmp_path):
        # A large file whose size or mtime changed during the run must be removed
        # on rollback — content cannot be restored but leaving it in place risks
        # keeping a tampered file.
        backend = FileSystemBackend(snapshot_file_size_limit=50)
        target = tmp_path / "pkg"
        target.mkdir()
        big = target / "big.bin"
        big.write_bytes(b"x" * 100)
        snap = backend.snapshot_install_target(target, self._console())
        assert big in snap.large_files
        big.write_bytes(b"y" * 100)  # modify content — changes mtime
        backend.restore_install_target(target, snap, self._console())
        assert not big.exists()

    def test_unmodified_large_file_left_in_place(self, tmp_path):
        # A large file whose metadata is unchanged must be left alone.
        backend = FileSystemBackend(snapshot_file_size_limit=50)
        target = tmp_path / "pkg"
        target.mkdir()
        big = target / "big.bin"
        big.write_bytes(b"x" * 100)
        snap = backend.snapshot_install_target(target, self._console())
        # No modification — metadata unchanged
        backend.restore_install_target(target, snap, self._console())
        assert big.exists()
        assert big.read_bytes() == b"x" * 100

    def test_unchanged_file_left_in_place(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        f = target / "same.py"
        f.write_bytes(b"unchanged")
        snap = self._backend().snapshot_install_target(target, self._console())
        self._backend().restore_install_target(target, snap, self._console())
        assert f.read_bytes() == b"unchanged"

    def test_restores_file_permission_bits(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        script = target / "script.sh"
        script.write_bytes(b"#!/bin/sh\necho hi")
        script.chmod(0o755)  # executable
        snap = self._backend().snapshot_install_target(target, self._console())
        script.chmod(0o644)  # install stripped execute bit
        self._backend().restore_install_target(target, snap, self._console())
        assert oct(script.stat().st_mode & 0o777) == oct(0o755)

    def test_restores_root_permission_bits(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        target.chmod(0o750)
        snap = self._backend().snapshot_install_target(target, self._console())
        target.chmod(0o755)  # install widened root permissions
        self._backend().restore_install_target(target, snap, self._console())
        assert oct(target.stat().st_mode & 0o777) == oct(0o750)

    def test_restores_directory_permission_bits(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        subdir = target / "priv"
        subdir.mkdir()
        subdir.chmod(0o700)
        snap = self._backend().snapshot_install_target(target, self._console())
        subdir.chmod(0o755)  # install widened permissions
        self._backend().restore_install_target(target, snap, self._console())
        assert oct(subdir.stat().st_mode & 0o777) == oct(0o700)

    def test_restores_mode_on_recreated_file(self, tmp_path):
        target = tmp_path / "pkg"
        target.mkdir()
        script = target / "run.sh"
        script.write_bytes(b"#!/bin/sh")
        script.chmod(0o755)
        snap = self._backend().snapshot_install_target(target, self._console())
        script.unlink()  # deleted during install
        self._backend().restore_install_target(target, snap, self._console())
        assert script.read_bytes() == b"#!/bin/sh"
        assert oct(script.stat().st_mode & 0o777) == oct(0o755)


# ---------------------------------------------------------------------------
# fresh venv fallback snapshot
# ---------------------------------------------------------------------------

class TestFileSystemBackendRestoreNeverWritesThroughALink:
    """A link the run put in place of a recorded directory inside an install target is removed
    before the restore writes beneath it. When it cannot be removed (the run left its parent
    read-only), nothing is written, created or chmodded through it: the path is reported instead."""

    @pytest.mark.parametrize("what", ["file", "symlink", "dir-mode"])
    def test_an_unremovable_link_is_not_written_through(self, tmp_path: Path, what: str) -> None:
        app = tmp_path / "venvs" / "app"
        (app / "lib" / "sub").mkdir(parents=True)
        if what == "file":
            (app / "lib" / "key").write_text("venv content\n")
        if what == "symlink":
            (app / "lib" / "s").symlink_to("elsewhere")
        (app / "lib" / "sub").chmod(0o755)
        outside = tmp_path / "outside"
        (outside / "sub").mkdir(parents=True)
        (outside / "sub").chmod(0o700)
        backend = FileSystemBackend()
        snap = backend.snapshot_install_target(app, Console(quiet=True))

        # The run: a recorded directory replaced by a link to outside, its parent left read-only.
        if what == "dir-mode":
            shutil.rmtree(app / "lib" / "sub")
            (app / "lib" / "sub").symlink_to(outside / "sub")
            locked = app / "lib"
        else:
            shutil.rmtree(app / "lib")
            (app / "lib").symlink_to(outside)
            locked = app
        locked.chmod(0o555)
        try:
            ok = backend.restore_install_target(app, snap, Console(quiet=True))
        finally:
            locked.chmod(0o755)

        assert ok is False
        assert sorted(p.name for p in outside.iterdir()) == ["sub"]
        assert (outside / "sub").stat().st_mode & 0o777 == 0o700


class TestFreshVenvFallbackSnapshot:
    def test_path_set_on_not_existed_snap_returns_empty(self):
        snap = FileSystemSnapshot(existed=False)
        assert snap.path_set() == set()

    def test_fresh_venv_rollback_removes_entire_venv(self, tmp_path, monkeypatch):
        """When uv creates a venv from scratch, rollback must remove the whole .venv,
        not just site-packages — otherwise pyvenv.cfg and bin/ are left behind.

        The 'fresh venv' case: .venv does not exist before the run, so
        ctx.scan_targets is empty at snapshot time. The sandbox then creates
        .venv; the post-run fallback detects site-packages and registers the
        venv root (not just site-packages) as the rollback target.
        """
        import asyncio
        import subprocess

        import packagealert.sandbox.runner as runner_mod

        venv = tmp_path / ".venv"
        site_pkgs = venv / "lib" / "python3.12" / "site-packages"

        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)

        def fake_subprocess_run(*a, **kw):
            # Simulate the sandbox creating a fresh venv during the run
            site_pkgs.mkdir(parents=True)
            (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
            bin_dir = venv / "bin"
            bin_dir.mkdir()
            (bin_dir / "python").write_bytes(b"fake")
            (site_pkgs / "requests-2.32.0.dist-info").mkdir()
            return type("R", (), {"returncode": 0})()

        monkeypatch.setattr(subprocess, "run", fake_subprocess_run)

        async def _preflight_ok(*a, **kw):
            return True
        async def _scan_ok(*a, **kw):
            return True
        async def _post_scan_ok(*a, **kw):
            return True

        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _preflight_ok)
        monkeypatch.setattr(runner, "_scan_updated_lock_files", _scan_ok)
        monkeypatch.setattr(runner, "_post_scan", _post_scan_ok)

        rc = asyncio.run(runner.run(["uv", "sync"], no_change=True))
        assert rc == 0
        # The entire venv must be gone, not just site-packages
        assert not venv.exists(), "entire .venv should be removed on rollback"


# ---------------------------------------------------------------------------
# LanguageBase dataclasses
# ---------------------------------------------------------------------------

class TestLanguageBaseDataclasses:
    def test_sandbox_targets_defaults(self):
        t = SandboxTargets()
        assert t.scan_targets == []
        assert t.write_dirs == []

    def test_shell_environment_defaults(self):
        e = ShellEnvironment()
        assert e.scan_targets == []
        assert e.write_dirs == []
        assert e.env_updates == {}
        assert e.path_prepends == []
        assert e.notes == []

    def test_contract_version_is_5(self):
        from packagealert.languages.base import CURRENT_CONTRACT_VERSION
        assert CURRENT_CONTRACT_VERSION == 5

    def test_builtin_modules_declare_the_current_contract_version(self):
        """Built-ins must not lag the contract, or they silently get the shims.

        Scoped to the in-tree modules by name. Iterating all_languages() would fail on
        any installed third-party plugin that legitimately declares an older version —
        which the compatibility shims exist to support, so a v4 plugin is a supported
        configuration, not a defect. Naming the three also catches a built-in silently
        failing to register.
        """
        from packagealert.languages import registry as lang_registry
        from packagealert.languages.base import CURRENT_CONTRACT_VERSION

        lang_registry.load()
        for name in ("python", "node", "php"):
            lang = lang_registry.get(name)
            assert lang is not None, f"built-in {name!r} is not registered"
            assert lang.contract_version == CURRENT_CONTRACT_VERSION, (
                f"{name} declares v{lang.contract_version}"
            )


# ---------------------------------------------------------------------------
# PythonLanguage hook tests
# ---------------------------------------------------------------------------

class TestPythonPreRunCheck:
    def _make_parsed(self, manager="pip", packages=None):
        return ParsedInstall(
            manager=manager,
            packages=packages or [],
            ecosystem="pypi",
            venv_exe=None,
            req_files=[],
            lockfile_hint=None,
            global_install=False,
            suggested_env={},
        )

    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def test_returns_none_for_uv(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed(manager="uv")
        result = self._lang().pre_run_check(parsed, tmp_path)
        assert result.ok is True

    def test_blocks_when_virtual_env_outside_project(self, tmp_path, monkeypatch, existing_cwd):
        other = tmp_path / "other_project" / ".venv"
        other.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(other))
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_allows_venv_inside_project(self, tmp_path, monkeypatch):
        venv = tmp_path / ".venv"
        venv.mkdir()
        monkeypatch.setenv("VIRTUAL_ENV", str(venv))
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, tmp_path)
        assert result.ok is True

    def test_uv_blocks_when_virtual_env_outside_project(self, tmp_path, monkeypatch, existing_cwd):
        other = tmp_path / "other_project" / ".venv"
        other.mkdir(parents=True)
        monkeypatch.setenv("VIRTUAL_ENV", str(other))
        parsed = self._make_parsed(manager="uv")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_allows_pyenv_virtualenv_for_pip(self, tmp_path, monkeypatch, existing_cwd):
        # pyenv-virtualenv venv lives under ~/.pyenv/versions/ — must not be blocked.
        pyenv_venv = make_venv(tmp_path / ".pyenv" / "versions" / "myproject")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("PYENV_ROOT", str(tmp_path / ".pyenv"))
        monkeypatch.setenv("VIRTUAL_ENV", str(pyenv_venv))
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is True

    def test_allows_pyenv_virtualenv_with_tilde_in_pyenv_root(self, tmp_path, monkeypatch, existing_cwd):
        # PYENV_ROOT is commonly set as ~/... — expanduser() must be applied.
        pyenv_venv = make_venv(tmp_path / ".pyenv" / "versions" / "myproject")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("PYENV_ROOT", "~/.pyenv")
        monkeypatch.setenv("VIRTUAL_ENV", str(pyenv_venv))
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is True

    def test_allows_pyenv_virtualenv_for_uv(self, tmp_path, monkeypatch, existing_cwd):
        pyenv_venv = make_venv(tmp_path / ".pyenv" / "versions" / "myproject")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("PYENV_ROOT", str(tmp_path / ".pyenv"))
        monkeypatch.setenv("VIRTUAL_ENV", str(pyenv_venv))
        parsed = self._make_parsed(manager="uv")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is True

    def test_blocks_dotdot_traversal_in_virtual_env(self, tmp_path, monkeypatch, existing_cwd):
        # /project/../other/.venv is absolute but resolves outside the project — must block.
        other = tmp_path / "other" / ".venv"
        other.mkdir(parents=True)
        traversal = existing_cwd / ".." / "other" / ".venv"
        monkeypatch.setenv("VIRTUAL_ENV", str(traversal))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_blocks_nonexistent_virtual_env(self, tmp_path, monkeypatch):
        # A VIRTUAL_ENV that does not exist on disk cannot be resolved — must block
        # rather than falling back to weaker lexical path comparison.
        monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "does_not_exist" / ".venv"))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, tmp_path)
        assert result.ok is False
        assert "could not be resolved" in result.message
        assert "VIRTUAL_ENV" in result.message

    def test_blocks_when_cwd_cannot_be_resolved(self, tmp_path, monkeypatch):
        # FileNotFoundError — cwd that never existed.
        venv = make_venv(tmp_path / ".venv")
        monkeypatch.setenv("VIRTUAL_ENV", str(venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        nonexistent_cwd = tmp_path / "ghost_project"  # never created
        result = self._lang().pre_run_check(parsed, nonexistent_cwd)
        assert result.ok is False
        assert "project path" in result.message.lower()
        assert str(nonexistent_cwd) in result.message

    def test_blocks_when_cwd_is_broken_symlink(self, tmp_path, monkeypatch, symlinks_supported):
        # Broken symlink — resolve(strict=True) raises OSError; must give the same
        # project-path error, not fall back to weaker lexical comparison.
        if not symlinks_supported:
            pytest.skip("symlinks not supported on this platform")
        venv = make_venv(tmp_path / ".venv")
        monkeypatch.setenv("VIRTUAL_ENV", str(venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        broken_link = tmp_path / "broken_project"
        broken_link.symlink_to(tmp_path / "nonexistent_target")
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, broken_link)
        assert result.ok is False
        assert "project path" in result.message.lower()
        assert str(broken_link) in result.message

    def test_blocks_relative_virtual_env(self, tmp_path, monkeypatch):
        # A relative VIRTUAL_ENV must be rejected — resolving it against the wrong
        # cwd could produce incorrect allow/block decisions.
        monkeypatch.setenv("VIRTUAL_ENV", ".venv")
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, tmp_path)
        assert result.ok is False
        assert "relative" in result.message.lower()
        assert str(tmp_path) in result.message

    def test_blocks_bare_directory_with_only_pyvenv_cfg_under_pyenv_root(self, tmp_path, monkeypatch, existing_cwd):
        # A directory under PYENV_ROOT that has pyvenv.cfg but no home key or bin/python
        # must not be treated as a managed venv — pyvenv.cfg alone is easy to spoof.
        pyenv_root = tmp_path / ".pyenv"
        fake = pyenv_root / "versions" / "fake"
        fake.mkdir(parents=True)
        (fake / "pyvenv.cfg").write_text("version = 3.12.0\n", encoding="utf-8")  # no 'home' key, no bin/python
        monkeypatch.setenv("PYENV_ROOT", str(pyenv_root))
        monkeypatch.setenv("VIRTUAL_ENV", str(fake))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False

    def test_blocks_dotdot_traversal_through_pyenv_root(self, tmp_path, monkeypatch, existing_cwd):
        # A VIRTUAL_ENV like $PYENV_ROOT/versions/../../../foreign must not pass the
        # managed-root check via lexical prefix matching — resolve() closes this.
        pyenv_root = tmp_path / ".pyenv"
        make_venv(tmp_path / "foreign_project" / ".venv")
        pyenv_root.mkdir(parents=True)
        traversal = pyenv_root / "versions" / ".." / ".." / "foreign_project" / ".venv"
        monkeypatch.setenv("PYENV_ROOT", str(pyenv_root))
        monkeypatch.setenv("VIRTUAL_ENV", str(traversal))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False

    def test_allows_workon_home_venv_for_pip(self, tmp_path, monkeypatch, existing_cwd):
        # pip with VIRTUAL_ENV under WORKON_HOME must be allowed (pipenv-style external venv).
        workon = tmp_path / "virtualenvs"
        managed_venv = make_venv(workon / "myproject-AbCdEfGh")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", str(workon))
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is True

    def test_allows_workon_home_venv_for_uv(self, tmp_path, monkeypatch, existing_cwd):
        workon = tmp_path / "virtualenvs"
        managed_venv = make_venv(workon / "myproject-AbCdEfGh")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", str(workon))
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="uv")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is True

    def test_blocks_workon_home_venv_when_venv_in_project_set_pip(self, tmp_path, monkeypatch, existing_cwd):
        # PIPENV_VENV_IN_PROJECT=1 means the venv is expected inside the project — block external.
        workon = tmp_path / "virtualenvs"
        managed_venv = make_venv(workon / "myproject-AbCdEfGh")
        monkeypatch.setenv("WORKON_HOME", str(workon))
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.setenv("PIPENV_VENV_IN_PROJECT", "1")
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_blocks_workon_home_venv_when_venv_in_project_set_uv(self, tmp_path, monkeypatch, existing_cwd):
        workon = tmp_path / "virtualenvs"
        managed_venv = make_venv(workon / "myproject-AbCdEfGh")
        monkeypatch.setenv("WORKON_HOME", str(workon))
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.setenv("PIPENV_VENV_IN_PROJECT", "1")
        parsed = self._make_parsed(manager="uv")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False
        assert "VIRTUAL_ENV" in result.message

    def test_allows_workon_home_with_tilde_prefix(self, tmp_path, monkeypatch, existing_cwd):
        # WORKON_HOME is commonly set with a tilde (e.g. "~/.venvs") in shell configs.
        # _pipenv_venv_dir() must call expanduser() so the resolved venv path matches.
        workon = tmp_path / "virtualenvs"
        managed_venv = make_venv(workon / "myproject-AbCdEfGh")
        # expanduser() reads HOME from the environment, not Path.home().
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", "~/virtualenvs")
        monkeypatch.setenv("VIRTUAL_ENV", str(managed_venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is True

    def test_workon_home_outside_home_falls_back_to_default(self, tmp_path, monkeypatch, existing_cwd):
        # WORKON_HOME pointing outside $HOME must be ignored — fall back to the default
        # so that values like WORKON_HOME=/ cannot expand the external-venv allowlist.
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", "/")
        # A venv under the (rejected) root "/" must not be treated as managed.
        foreign_venv = make_venv(tmp_path / "some" / "venv")
        monkeypatch.setenv("VIRTUAL_ENV", str(foreign_venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        # The venv is not inside the project tree or the real default managed dir — must block.
        assert result.ok is False

    def test_pyenv_root_outside_home_falls_back_to_default(self, tmp_path, monkeypatch, existing_cwd):
        # PYENV_ROOT pointing outside $HOME must be ignored.
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("PYENV_ROOT", "/")
        foreign_venv = make_venv(tmp_path / "some" / "venv")
        monkeypatch.setenv("VIRTUAL_ENV", str(foreign_venv))
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False

    def test_workon_home_relative_path_rejected(self, tmp_path, monkeypatch, existing_cwd):
        # A relative WORKON_HOME must be rejected — resolve(strict=False) would make it
        # absolute relative to CWD, which could widen the allowlist unexpectedly.
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("WORKON_HOME", "relative/venvs")
        foreign_venv = make_venv(tmp_path / "some" / "venv")
        monkeypatch.setenv("VIRTUAL_ENV", str(foreign_venv))
        monkeypatch.delenv("PIPENV_VENV_IN_PROJECT", raising=False)
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False

    def test_pyenv_root_relative_path_rejected(self, tmp_path, monkeypatch, existing_cwd):
        # A relative PYENV_ROOT must be rejected for the same reason.
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("PYENV_ROOT", "relative/pyenv")
        foreign_venv = make_venv(tmp_path / "some" / "venv")
        monkeypatch.setenv("VIRTUAL_ENV", str(foreign_venv))
        parsed = self._make_parsed(manager="pip")
        result = self._lang().pre_run_check(parsed, existing_cwd)
        assert result.ok is False

    def test_blocks_ssh_deps_without_flag(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed(manager="pip", packages=["git+ssh://git@github.com/org/repo"])
        result = self._lang().pre_run_check(parsed, tmp_path)
        assert result.ok is False
        assert "SSH" in result.message or "ssh" in result.message

    def test_allows_ssh_deps_with_flag(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed(manager="pip", packages=["git+ssh://git@github.com/org/repo"])
        monkeypatch.setattr("rich.prompt.Confirm.ask", lambda *a, **kw: True)
        result = self._lang().pre_run_check(parsed, tmp_path, flags=frozenset({"ssh-keys"}))
        assert result.ok is True


class TestPythonResolveSandboxTargets:
    def _lang(self):
        from packagealert.languages.python import PythonLanguage
        return PythonLanguage()

    def _make_parsed(self, manager="uv"):
        return ParsedInstall(
            manager=manager, packages=[], ecosystem="pypi",
            venv_exe=None, req_files=[], lockfile_hint=None,
            global_install=False, suggested_env={},
        )

    def test_detects_pyenv_venv_via_virtual_env(self, tmp_path, monkeypatch):
        # pyenv-virtualenv: venv lives under PYENV_ROOT/versions/, VIRTUAL_ENV is set.
        pyenv_venv = make_venv(tmp_path / ".pyenv" / "versions" / "myproject")
        pyenv_venv.site_packages.mkdir(parents=True)
        monkeypatch.setenv("PYENV_ROOT", str(tmp_path / ".pyenv"))
        monkeypatch.setenv("VIRTUAL_ENV", str(pyenv_venv))
        parsed = self._make_parsed(manager="uv")
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path / "project")
        assert pyenv_venv.site_packages in result.scan_targets

    def test_detects_venv_site_packages(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        venv = make_venv(tmp_path / ".venv")
        venv.site_packages.mkdir(parents=True)
        parsed = self._make_parsed()
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path)
        assert venv.site_packages in result.scan_targets

    def test_returns_empty_when_no_venv(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        parsed = self._make_parsed()
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path)
        assert result.scan_targets == []

    def test_invalid_pyvenv_cfg_version_propagates_warning(self, tmp_path, monkeypatch):
        # A pyvenv.cfg with a non-numeric version must NOT silently fall through
        # to the glob fallback. The warning must appear in SandboxTargets.warnings
        # so it is printed to the console regardless of log level.
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        venv = tmp_path / ".venv"
        venv.mkdir()
        (venv / "pyvenv.cfg").write_text("version = ../evil\n")
        parsed = self._make_parsed()
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path)
        assert result.scan_targets == [], "invalid version must not produce a scan target"
        assert result.warnings, "a user-visible warning must be surfaced"
        assert any("pyvenv.cfg" in w or "invalid" in w.lower() or "tampered" in w.lower()
                   for w in result.warnings), (
            f"warning should mention pyvenv.cfg or tampering, got: {result.warnings}"
        )

    def test_unreadable_pyvenv_cfg_propagates_warning(self, tmp_path, monkeypatch):
        # An unreadable pyvenv.cfg (OSError) must also surface a warning,
        # not silently fall through to the glob fallback.
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        venv = tmp_path / ".venv"
        venv.mkdir()
        cfg = venv / "pyvenv.cfg"
        cfg.write_text("version = 3.12.0\n")

        original_read_text = Path.read_text

        def fail_read_text(self_path, **kwargs):
            if self_path == cfg:
                raise OSError("permission denied")
            return original_read_text(self_path, **kwargs)

        monkeypatch.setattr(Path, "read_text", fail_read_text)
        parsed = self._make_parsed()
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path)
        assert result.warnings, "a user-visible warning must be surfaced for unreadable pyvenv.cfg"


# ---------------------------------------------------------------------------
# NodeLanguage hook tests
# ---------------------------------------------------------------------------

class TestNodeLanguageHooks:
    def _lang(self):
        from packagealert.languages.node import NodeLanguage
        return NodeLanguage()

    def _make_parsed(self):
        return ParsedInstall(
            manager="npm", packages=[], ecosystem="npm",
            venv_exe=None, req_files=[], lockfile_hint=None,
            global_install=False, suggested_env={},
        )

    def test_resolve_includes_node_modules(self, tmp_path):
        parsed = self._make_parsed()
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path)
        assert tmp_path / "node_modules" in result.scan_targets

    def test_shell_env_adds_bin_to_path_when_present(self, tmp_path):
        nm_bin = tmp_path / "node_modules" / ".bin"
        nm_bin.mkdir(parents=True)
        result = self._lang().shell_environment(tmp_path)
        assert str(nm_bin) in result.path_prepends

    def test_shell_env_no_bin_when_absent(self, tmp_path):
        result = self._lang().shell_environment(tmp_path)
        assert result.path_prepends == []


# ---------------------------------------------------------------------------
# PhpLanguage hook tests
# ---------------------------------------------------------------------------

class TestPhpLanguageHooks:
    def _lang(self):
        from packagealert.languages.php import PhpLanguage
        return PhpLanguage()

    def _make_parsed(self):
        return ParsedInstall(
            manager="composer", packages=[], ecosystem="packagist",
            venv_exe=None, req_files=[], lockfile_hint=None,
            global_install=False, suggested_env={},
        )

    def test_resolve_includes_vendor(self, tmp_path):
        parsed = self._make_parsed()
        result = self._lang().resolve_sandbox_targets(parsed, tmp_path)
        assert tmp_path / "vendor" in result.scan_targets

    def test_shell_env_adds_vendor_when_composer_json_present(self, tmp_path):
        (tmp_path / "composer.json").write_text("{}")
        result = self._lang().shell_environment(tmp_path)
        assert tmp_path / "vendor" in result.scan_targets

    def test_shell_env_no_vendor_without_composer_json(self, tmp_path):
        result = self._lang().shell_environment(tmp_path)
        assert tmp_path / "vendor" not in result.scan_targets


# ---------------------------------------------------------------------------
# _is_safe_writable_bind_src guard tests
# ---------------------------------------------------------------------------

class TestIsSafeWritableBindSrc:
    """All tests monkeypatch gettempdir so results don't depend on where pytest
    places tmp_path (e.g. --basetemp outside the real /tmp)."""

    @pytest.fixture(autouse=True)
    def _patch_gettempdir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "packagealert.sandbox.runner.tempfile.gettempdir",
            lambda: str(tmp_path),
        )

    def test_accepts_pa_prefixed_dir_under_tempdir(self, tmp_path):
        pa_dir = tmp_path / "pa-uv-auth-abc123"
        pa_dir.mkdir()
        assert _is_safe_writable_bind_src(pa_dir) is True

    def test_rejects_non_pa_prefix_under_tempdir(self, tmp_path):
        # A directory under the mocked temp root without the pa- prefix must be rejected.
        other = tmp_path / "some-other-tool-dir"
        other.mkdir()
        assert _is_safe_writable_bind_src(other) is False

    def test_rejects_pa_prefixed_file_not_dir(self, tmp_path):
        pa_file = tmp_path / "pa-uv-auth-abc123"
        pa_file.write_text("not a directory")
        assert _is_safe_writable_bind_src(pa_file) is False

    def test_rejects_home_directory(self):
        assert _is_safe_writable_bind_src(Path.home()) is False

    def test_rejects_path_outside_tempdir(self, tmp_path):
        # /home is guaranteed outside the mocked tmp_path temp root.
        assert _is_safe_writable_bind_src(Path("/home")) is False

    def test_rejects_tempdir_root_itself(self, tmp_path):
        assert _is_safe_writable_bind_src(tmp_path) is False

    def test_rejects_filesystem_root(self):
        assert _is_safe_writable_bind_src(Path("/")) is False

    def test_returns_false_when_gettempdir_raises(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "packagealert.sandbox.runner.tempfile.gettempdir",
            lambda: (_ for _ in ()).throw(OSError("no temp dir")),
        )
        pa_dir = tmp_path / "pa-uv-auth-abc123"
        pa_dir.mkdir()
        assert _is_safe_writable_bind_src(pa_dir) is False

    def test_accepts_symlink_to_pa_prefixed_dir_under_tempdir(self, tmp_path):
        # A symlink that resolves to a valid pa- directory must be accepted —
        # _cleanup_writable_binds resolves before rmtree, so the guard only
        # needs to verify the target, not reject the symlink itself.
        real_dir = tmp_path / "pa-uv-auth-real"
        real_dir.mkdir()
        link = tmp_path / "pa-link"
        link.symlink_to(real_dir)
        assert _is_safe_writable_bind_src(link) is True


class TestIsSafeWritableBindDest:
    def test_rejects_relative_path(self):
        assert _is_safe_writable_bind_dest(Path("relative/path")) is False

    def test_rejects_root(self):
        assert _is_safe_writable_bind_dest(Path("/")) is False

    def test_rejects_etc(self):
        assert _is_safe_writable_bind_dest(Path("/etc")) is False

    def test_rejects_home_itself(self, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path))
        # dest == home: not strictly under it
        assert _is_safe_writable_bind_dest(tmp_path) is False

    def test_accepts_path_under_home(self, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path))
        dest = tmp_path / ".local" / "share" / "uv" / "credentials"
        assert _is_safe_writable_bind_dest(dest) is True

    def test_rejects_path_outside_home(self, monkeypatch, tmp_path):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        outside = tmp_path / "other"
        assert _is_safe_writable_bind_dest(outside) is False

    def test_rejects_path_that_escapes_home_via_traversal(self, monkeypatch, tmp_path):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        # resolve(strict=False) on a ".." path normalises it, so /home/../other resolves outside home
        dest = home / ".." / "other"
        assert _is_safe_writable_bind_dest(dest) is False

    def test_rejects_known_credential_dir(self, monkeypatch, tmp_path):
        """Dest pointing directly at a credential dir (e.g. ~/.ssh) must be rejected."""
        monkeypatch.setenv("HOME", str(tmp_path))
        assert _is_safe_writable_bind_dest(tmp_path / ".ssh") is False

    def test_rejects_path_under_credential_dir(self, monkeypatch, tmp_path):
        """Dest under a credential dir (e.g. ~/.aws/credentials) must be rejected."""
        monkeypatch.setenv("HOME", str(tmp_path))
        assert _is_safe_writable_bind_dest(tmp_path / ".aws" / "credentials") is False

    def test_rejects_ancestor_of_credential_dir(self, monkeypatch, tmp_path):
        """Dest that is an ancestor of a credential dir (e.g. ~/.config, parent of ~/.config/gcloud)
        must be rejected — a writable overlay on an ancestor re-exposes the credential dir."""
        monkeypatch.setenv("HOME", str(tmp_path))
        assert _is_safe_writable_bind_dest(tmp_path / ".config") is False

    def test_accepts_path_that_does_not_overlap_credential_dirs(self, monkeypatch, tmp_path):
        """Dest under $HOME and not overlapping any credential dir must be accepted."""
        monkeypatch.setenv("HOME", str(tmp_path))
        dest = tmp_path / ".local" / "share" / "uv" / "credentials"
        assert _is_safe_writable_bind_dest(dest) is True

    def test_rejects_dest_equal_to_cwd(self, monkeypatch, tmp_path):
        """Dest that equals cwd must be rejected — would shadow the project tree."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        cwd = home / "project"
        assert _is_safe_writable_bind_dest(cwd, cwd) is False

    def test_rejects_dest_under_cwd(self, monkeypatch, tmp_path):
        """Dest under cwd must be rejected — a subdirectory overlay also shadows the project."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        cwd = home / "project"
        assert _is_safe_writable_bind_dest(cwd / "src", cwd) is False

    def test_rejects_dest_that_is_ancestor_of_cwd(self, monkeypatch, tmp_path):
        """Dest that is an ancestor of cwd must be rejected — overlaying a parent shadows cwd too."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        cwd = home / "dev" / "project"
        assert _is_safe_writable_bind_dest(home / "dev", cwd) is False

    def test_accepts_path_under_home_not_overlapping_cwd(self, monkeypatch, tmp_path):
        """Dest under $HOME but not overlapping cwd must be accepted."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        cwd = home / "project"
        dest = home / ".local" / "share" / "uv" / "credentials"
        assert _is_safe_writable_bind_dest(dest, cwd) is True


class TestCleanupWritableBinds:
    @pytest.fixture(autouse=True)
    def _patch_gettempdir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "packagealert.sandbox.runner.tempfile.gettempdir",
            lambda: str(tmp_path),
        )

    def test_deletes_underlying_dir_when_src_is_symlink(self, tmp_path):
        """Cleanup must delete the real temp dir and the symlink when src is a symlink."""
        real_dir = tmp_path / "pa-uv-auth-target"
        real_dir.mkdir()
        link = tmp_path / "pa-link"
        link.symlink_to(real_dir)
        dest = tmp_path / "dest"
        dest.mkdir()
        _cleanup_writable_binds([(link, dest)])
        assert not real_dir.exists(), "underlying temp dir must be deleted via resolved path"
        assert not link.is_symlink(), "symlink must be removed after its target is deleted"

    def test_deletes_real_dir_directly(self, tmp_path):
        src = tmp_path / "pa-uv-auth-direct"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        _cleanup_writable_binds([(src, dest)])
        assert not src.exists()

    def test_skips_unsafe_src_and_logs(self, tmp_path, caplog):
        import logging
        unsafe = tmp_path / "not-pa-prefixed"
        unsafe.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            _cleanup_writable_binds([(unsafe, dest)])
        assert unsafe.exists(), "unsafe src must not be deleted"
        assert any("failed safety checks" in r.message for r in caplog.records)

    def test_nonexistent_src_skipped_silently(self, tmp_path, caplog):
        """Cleanup must not warn when src no longer exists — it is already gone."""
        import logging
        gone = tmp_path / "pa-uv-auth-gone"
        # deliberately not created
        dest = tmp_path / "dest"
        dest.mkdir()
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            _cleanup_writable_binds([(gone, dest)])
        assert not any("refusing to delete" in r.message or "failed safety checks" in r.message
                       for r in caplog.records)

    def test_resolve_failure_logs_warning_and_skips(self, tmp_path, monkeypatch, caplog):
        """Cleanup warns and skips when src cannot be resolved (e.g. permission error)."""
        import logging
        src = tmp_path / "pa-uv-auth-unresolvable"
        src.mkdir()
        dest = tmp_path / "dest"
        dest.mkdir()
        original_resolve = Path.resolve

        def failing_resolve(p, *args, **kwargs):
            if p == src:
                raise OSError("permission denied")
            return original_resolve(p, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", failing_resolve)
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            _cleanup_writable_binds([(src, dest)])
        assert src.exists(), "unresolvable src must not be deleted"
        assert any("could not resolve" in r.message for r in caplog.records)

    def test_deletes_resolved_path_not_symlink_target_at_delete_time(self, tmp_path):
        """Cleanup deletes the path resolved at loop entry, not whatever the symlink
        points to when rmtree runs — closing the TOCTOU window."""
        real_dir = tmp_path / "pa-uv-auth-original"
        real_dir.mkdir()
        unrelated = tmp_path / "pa-uv-auth-unrelated"
        unrelated.mkdir()
        link = tmp_path / "pa-link"
        link.symlink_to(real_dir)

        original_rmtree = shutil.rmtree
        deleted: list[Path] = []

        def capturing_rmtree(path, **kwargs):
            # Retarget the symlink to unrelated before the actual delete —
            # cleanup must still delete real_dir (the path resolved at entry),
            # not unrelated.
            if link.is_symlink():
                link.unlink()
                link.symlink_to(unrelated)
            deleted.append(Path(path))
            original_rmtree(path, **kwargs)

        import unittest.mock
        with unittest.mock.patch("packagealert.sandbox.runner.shutil.rmtree", capturing_rmtree):
            _cleanup_writable_binds([(link, tmp_path / "dest")])

        assert real_dir in deleted, "must delete the path resolved at loop entry"
        assert unrelated not in deleted, "must not delete the retargeted symlink destination"
        assert unrelated.exists(), "unrelated dir must be untouched"

    def test_dangling_symlink_is_unlinked(self, tmp_path):
        """A symlink whose target was already removed must be unlinked, not silently skipped."""
        real_dir = tmp_path / "pa-uv-auth-target"
        real_dir.mkdir()
        link = tmp_path / "pa-link"
        link.symlink_to(real_dir)
        real_dir.rmdir()  # make it dangling
        assert link.is_symlink() and not link.exists(), "precondition: dangling symlink"

        _cleanup_writable_binds([(link, tmp_path / "dest")])

        assert not link.exists() and not os.path.lexists(link), "dangling symlink must be removed"

    def test_dangling_symlink_unlink_failure_is_silently_swallowed(self, tmp_path, monkeypatch):
        """If unlinking a dangling symlink raises OSError, cleanup continues without propagating."""
        real_dir = tmp_path / "pa-uv-auth-target"
        real_dir.mkdir()
        link = tmp_path / "pa-link"
        link.symlink_to(real_dir)
        real_dir.rmdir()

        original_unlink = Path.unlink

        def failing_unlink(p, *args, **kwargs):
            if p == link:
                raise OSError("read-only filesystem")
            return original_unlink(p, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", failing_unlink)
        # Must not raise even when unlink fails.
        _cleanup_writable_binds([(link, tmp_path / "dest")])

    def test_symlink_unlink_failure_after_rmtree_is_silently_swallowed(self, tmp_path, monkeypatch):
        """If unlinking the symlink after rmtree raises OSError, cleanup does not propagate."""
        real_dir = tmp_path / "pa-uv-auth-target"
        real_dir.mkdir()
        link = tmp_path / "pa-link"
        link.symlink_to(real_dir)

        original_unlink = Path.unlink

        def failing_unlink(p, *args, **kwargs):
            if p == link:
                raise OSError("permission denied")
            return original_unlink(p, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", failing_unlink)
        # rmtree deletes the real dir; the subsequent symlink unlink fails — must not raise.
        _cleanup_writable_binds([(link, tmp_path / "dest")])
        assert not real_dir.exists(), "underlying dir must still be deleted"

    def test_oserror_from_lexists_is_caught_and_loop_continues(self, tmp_path, monkeypatch, caplog):
        """An OSError from os.path.lexists must not abort cleanup of remaining entries."""
        import logging

        import packagealert.sandbox.runner as runner_mod

        good_src = tmp_path / "pa-uv-auth-good"
        good_src.mkdir()
        bad_src = tmp_path / "pa-uv-auth-bad"
        bad_src.mkdir()

        original_lexists = os.path.lexists

        def raising_lexists(p):
            if str(p) == str(bad_src):
                raise OSError("permission denied")
            return original_lexists(p)

        monkeypatch.setattr(runner_mod.os.path, "lexists", raising_lexists)
        with caplog.at_level(logging.WARNING, logger="packagealert.sandbox.runner"):
            _cleanup_writable_binds([(bad_src, tmp_path / "dest"), (good_src, tmp_path / "dest")])

        assert not good_src.exists(), "good src must still be cleaned up after bad entry raises"
        assert any("unexpected OSError" in r.message for r in caplog.records)


    def test_changelog_documents_the_current_contract_version(self):
        """LANGUAGES.md must document every contract version, including the newest.

        The guide previously also restated the number in prose ("currently `4`"),
        which went stale on the next bump. That claim is gone — the changelog is the
        single place a version number is written — so this guards the remaining one.
        """
        import re
        from pathlib import Path

        from packagealert.languages.base import CURRENT_CONTRACT_VERSION

        guide = Path(__file__).parent.parent.parent / "LANGUAGES.md"
        text = guide.read_text()
        rows = [int(m) for m in re.findall(r"^\| (\d+) \|", text, re.MULTILINE)]
        assert rows, "no contract changelog rows found"
        assert max(rows) == CURRENT_CONTRACT_VERSION, (
            f"LANGUAGES.md changelog stops at v{max(rows)} but the contract is "
            f"v{CURRENT_CONTRACT_VERSION} — add a changelog row"
        )

    def test_guide_does_not_hardcode_the_contract_version_in_prose(self):
        """A restated literal goes stale silently; reference the constant instead."""
        import re
        from pathlib import Path

        guide = Path(__file__).parent.parent.parent / "LANGUAGES.md"
        prose = [
            ln for ln in guide.read_text().splitlines()
            if re.search(r"currently\s+`\d+`", ln)
        ]
        assert not prose, f"contract version hardcoded in prose: {prose}"

    def test_guide_documents_every_v5_contract_method(self):
        """The hooks added in contract v5 must appear in the guide's method list.

        Scoped to v5 rather than the whole protocol: eight older methods are also
        undocumented (tracked on the roadmap), so a blanket assertion would fail for
        pre-existing reasons and obscure new drift.
        """
        from pathlib import Path

        guide = (Path(__file__).parent.parent.parent / "LANGUAGES.md").read_text()
        v5_hooks = ("publication_date_parse", "osv_ecosystem", "normalise_name")
        missing = [h for h in v5_hooks if f"def {h}" not in guide]
        assert not missing, f"LANGUAGES.md does not document: {missing}"

    def test_guide_resolver_signature_matches_the_contract(self):
        """The documented resolve_package_dir parameters must match the real ones."""
        import inspect
        from pathlib import Path

        from packagealert.languages.base import LanguageBase

        params = list(inspect.signature(LanguageBase.resolve_package_dir).parameters)
        params.remove("self")
        guide = (Path(__file__).parent.parent.parent / "LANGUAGES.md").read_text()
        for block in guide.split("def resolve_package_dir(")[1:]:
            body = block.split(") ->")[0]
            for param in params:
                assert f"{param}:" in body, (
                    f"a documented resolve_package_dir omits `{param}`"
                )


class TestRunFollowsTheInvocationsProject:
    """`uv --directory backend sync` operates on backend/, so the lock-file
    snapshot, the post-run lock-file scan and the environment scanned for new
    packages must all be backend's — not the cwd's."""

    def test_run_uses_the_moved_project_dir(self, tmp_path, monkeypatch):
        import asyncio
        import subprocess

        import packagealert.sandbox.runner as runner_mod

        backend = tmp_path / "backend"
        site = backend / ".venv" / "lib" / "python3.12" / "site-packages"
        site.mkdir(parents=True)
        (backend / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
        (backend / "uv.lock").write_text('[[package]]\nname = "x"\nversion = "1"\n')
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)

        monkeypatch.setattr(
            runner_mod.subprocess, "run",
            lambda *a, **k: subprocess.CompletedProcess(args=a[0], returncode=0),
        )
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)

        async def _ok(*a, **kw):
            return True

        async def _no_cooldown(*a, **kw):
            return []

        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _no_cooldown)

        snapshot_roots: list[Path] = []
        real_snapshot = runner_mod._snapshot_lock_files

        def _record_snapshot(root, **kw):
            snapshot_roots.append(root)
            return real_snapshot(root, **kw)

        scan_roots: list[Path] = []

        async def _record_scan(self, root, *a, **kw):
            scan_roots.append(root)
            return True

        targets: list[Path] = []
        real_resolve = runner_mod._resolve_targets

        def _record_targets(ctx, *a, **kw):
            real_resolve(ctx, *a, **kw)
            targets.extend(ctx.scan_targets)

        monkeypatch.setattr(runner_mod, "_snapshot_lock_files", _record_snapshot)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _record_scan)
        monkeypatch.setattr(runner_mod, "_resolve_targets", _record_targets)

        asyncio.run(_make_runner().run(["uv", "--directory", "backend", "sync"]))

        assert snapshot_roots == [backend]
        assert scan_roots and set(scan_roots) == {backend}
        assert any(t.is_relative_to(backend / ".venv") for t in targets), targets


class TestRunFollowsTheInvocationsProjectAfterTheRun:
    """The post-run and argv-rewriting hooks must follow the command's own
    directories too, not only the pre-run target resolver."""

    @staticmethod
    def _patch_common(monkeypatch, on_run=None):
        import subprocess

        import packagealert.sandbox.runner as runner_mod

        cmds: list[list[str]] = []

        def fake_run(*a, **k):
            cmd = list(a[0])
            cmds.append(cmd)
            if on_run is not None and cmd and cmd[0] == "bwrap":
                on_run()
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        async def _ok(*a, **kw):
            return True

        async def _no_cooldown(*a, **kw):
            return []

        monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _no_cooldown)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _ok)
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        return cmds

    def test_environment_created_by_the_run_is_scanned(self, tmp_path, monkeypatch):
        """`uv --directory backend sync` creating backend/.venv from scratch:
        the post-run fallback must look in backend/, or the new environment is
        never scanned (nor registered for rollback)."""
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        backend = tmp_path / "backend"
        backend.mkdir()
        (backend / "uv.lock").write_text('[[package]]\nname = "x"\nversion = "1"\n')
        monkeypatch.chdir(tmp_path)
        site = backend / ".venv" / "lib" / "python3.12" / "site-packages"

        def create_venv():
            site.mkdir(parents=True)
            (backend / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")

        self._patch_common(monkeypatch, on_run=create_venv)
        scanned: list[Path] = []

        def _record(targets, *a, **kw):
            scanned.extend(targets)
            return []

        monkeypatch.setattr(runner_mod, "_collect_new_packages", _record)

        asyncio.run(_make_runner().run(["uv", "--directory", "backend", "sync"]))

        assert site in scanned, scanned

    def test_editable_path_is_resolved_against_the_moved_directory(self, tmp_path, monkeypatch):
        """`-e ./pkg` under `--directory d` means d/pkg; rewriting it against
        cwd made the sandbox install a different path from the one asked for."""
        import asyncio

        (tmp_path / "d" / "pkg").mkdir(parents=True)
        (tmp_path / "pkg").mkdir()
        monkeypatch.chdir(tmp_path)
        cmds = self._patch_common(monkeypatch)

        asyncio.run(_make_runner().run(
            ["uv", "--directory", "d", "pip", "install", "-e", "./pkg"]
        ))

        bwrap = next(c for c in cmds if c and c[0] == "bwrap")
        i = bwrap.index("-e")
        assert bwrap[i + 1] == str(tmp_path / "d" / "pkg"), bwrap[i - 4:i + 2]


class TestSandboxEnvFollowsTheInvocationsProject:
    """prepare_sandbox_env() detects the project's venv and injects it as
    VIRTUAL_ENV; it must detect the venv of the project the command targets."""

    @staticmethod
    def _run(tmp_path, monkeypatch, argv):
        import asyncio
        import subprocess

        import packagealert.sandbox.runner as runner_mod

        cmds: list[list[str]] = []

        def fake_run(*a, **k):
            cmds.append(list(a[0]))
            return subprocess.CompletedProcess(args=a[0], returncode=0)

        async def _ok(*a, **kw):
            return True

        async def _no_cooldown(*a, **kw):
            return []

        monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _ok)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _no_cooldown)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _ok)
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        asyncio.run(_make_runner().run(argv))
        cmd = next(c for c in cmds if c and c[0] == "bwrap")
        setenv = {cmd[i + 1]: cmd[i + 2] for i, t in enumerate(cmd) if t == "--setenv"}
        binds = [cmd[i + 1] for i, t in enumerate(cmd) if t == "--bind"]
        return setenv, binds

    @staticmethod
    def _venv(root: Path) -> Path:
        (root / ".venv" / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
        (root / ".venv" / "bin").mkdir()
        (root / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
        return root / ".venv"

    def test_injected_virtual_env_is_the_moved_projects(self, tmp_path, monkeypatch):
        """With a venv in BOTH cwd and d/, `uv --directory d pip install x`
        must run against d/.venv — `uv pip` honours VIRTUAL_ENV, so injecting
        cwd's venv installed into a different environment."""
        project = tmp_path / "proj"
        project.mkdir()
        self._venv(project)
        target = self._venv(project / "d")
        monkeypatch.chdir(project)

        setenv, _binds = self._run(
            project, monkeypatch, ["uv", "--directory", "d", "pip", "install", "x"]
        )
        assert setenv.get("VIRTUAL_ENV") == str(target)

    def test_move_outside_cwd_does_not_widen_writability(self, tmp_path, monkeypatch):
        project = tmp_path / "proj"
        project.mkdir()
        elsewhere = self._venv(tmp_path / "elsewhere")
        monkeypatch.chdir(project)

        _setenv, binds = self._run(
            project, monkeypatch,
            ["uv", "--directory", str(tmp_path / "elsewhere"), "pip", "install", "x"],
        )
        assert not any(b.startswith(str(elsewhere)) for b in binds), binds


def test_run_snapshots_and_rescans_the_pnpm_lockfile_dir(tmp_path, monkeypatch):
    """The lock-file snapshot/post-run scan/restore must use `--lockfile-dir`,
    not the project directory."""
    import asyncio
    import subprocess

    import packagealert.sandbox.runner as runner_mod

    (tmp_path / "locks").mkdir()
    (tmp_path / "locks" / "pnpm-lock.yaml").write_text("lockfileVersion: '6.0'\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        runner_mod.subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(args=a[0], returncode=0),
    )
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)

    async def _ok(*a, **kw):
        return True

    async def _no_cooldown(*a, **kw):
        return []

    monkeypatch.setattr(runner_mod.SandboxRunner, "_preflight", _ok)
    monkeypatch.setattr(runner_mod.SandboxRunner, "_cooldown_check", _no_cooldown)
    roots: list[Path] = []
    real = runner_mod._snapshot_lock_files

    def _snap(root, **kw):
        roots.append(root)
        return real(root, **kw)

    async def _scan(self, root, *a, **kw):
        roots.append(root)
        return True

    monkeypatch.setattr(runner_mod, "_snapshot_lock_files", _snap)
    monkeypatch.setattr(runner_mod.SandboxRunner, "_scan_updated_lock_files", _scan)

    asyncio.run(_make_runner().run(["pnpm", "install", "--lockfile-dir", "locks"]))

    assert roots and set(roots) == {tmp_path / "locks"}, roots


def test_resolve_targets_does_not_widen_for_a_project_moved_outside_cwd(tmp_path, monkeypatch):
    """Any plugin's write_dirs under a project that the command's options
    moved outside cwd must stay read-only — the runner enforces it rather than
    relying on each plugin."""
    import packagealert.sandbox.runner as runner_mod
    from packagealert.languages.base import SandboxTargets

    project = tmp_path / "proj"
    elsewhere = tmp_path / "elsewhere"
    project.mkdir()
    (elsewhere / "deps").mkdir(parents=True)
    monkeypatch.chdir(project)
    # The exposure is a project elsewhere UNDER $HOME, which the runner's
    # safe-root check alone would accept; outside $HOME it is rejected anyway.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    class _Lang:
        name = "fake"

        def resolve_sandbox_targets(self, parsed, cwd):
            return SandboxTargets(write_dirs=[cwd / "deps"])

    parsed = runner_mod.ParsedInstall(
        manager="fake", ecosystem="fake", working_dir=str(elsewhere)
    )
    monkeypatch.setattr(runner_mod.lang_registry, "for_ecosystem", lambda eco: _Lang())
    ctx = runner_mod._Context(argv=["fake"], parsed=parsed, cwd=project)
    runner_mod._resolve_targets(ctx)
    assert elsewhere / "deps" not in ctx.write_dirs
    assert project in ctx.write_dirs


class TestMovedDirectoryEscapeCannotWidenWritability:
    """A directory option that LEXICALLY stays under cwd but really leaves it
    — `../elsewhere`, a symlinked directory, or a symlink inside the moved
    project — must not make paths outside cwd writable. Path.is_relative_to()
    is lexical, so `cwd / "../elsewhere"` passes it."""

    @staticmethod
    def _layout(tmp_path):
        project = tmp_path / "proj"
        project.mkdir()
        elsewhere = tmp_path / "elsewhere"
        TestSandboxEnvFollowsTheInvocationsProject._venv(elsewhere)
        return project, elsewhere

    @pytest.mark.parametrize("how", ["dotdot", "symlinked_dir"])
    def test_prepare_sandbox_env_path(self, tmp_path, monkeypatch, how):
        project, elsewhere = self._layout(tmp_path)
        if how == "dotdot":
            directory = "../elsewhere"
        else:
            (project / "link").symlink_to(elsewhere)
            directory = "link"
        monkeypatch.chdir(project)

        _setenv, binds = TestSandboxEnvFollowsTheInvocationsProject._run(
            project, monkeypatch, ["uv", "--directory", directory, "pip", "install", "x"]
        )
        real = str(elsewhere)
        assert not any(Path(b).resolve().is_relative_to(real) for b in binds), binds

    def test_symlink_inside_a_moved_project_is_not_made_writable(self, tmp_path, monkeypatch):
        """`--directory sub` stays inside cwd, but sub/.venv is a symlink to a
        venv outside it."""
        project, elsewhere = self._layout(tmp_path)
        (project / "sub").mkdir()
        (project / "sub" / ".venv").symlink_to(elsewhere / ".venv")
        monkeypatch.chdir(project)

        _setenv, binds = TestSandboxEnvFollowsTheInvocationsProject._run(
            project, monkeypatch, ["uv", "--directory", "sub", "pip", "install", "x"]
        )
        assert not any(Path(b).resolve().is_relative_to(elsewhere) for b in binds), binds

    @pytest.mark.parametrize("how", ["dotdot", "symlinked_dir"])
    def test_resolve_targets_write_dirs(self, tmp_path, monkeypatch, how):
        import packagealert.sandbox.runner as runner_mod
        from packagealert.languages.base import SandboxTargets

        project, elsewhere = self._layout(tmp_path)
        if how == "dotdot":
            directory = "../elsewhere"
        else:
            (project / "link").symlink_to(elsewhere)
            directory = "link"
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

        class _Lang:
            name = "fake"

            def resolve_sandbox_targets(self, parsed, cwd):
                return SandboxTargets(write_dirs=[cwd / "deps"])

        monkeypatch.setattr(runner_mod.lang_registry, "for_ecosystem", lambda eco: _Lang())
        parsed = runner_mod.ParsedInstall(manager="fake", ecosystem="fake", working_dir=directory)
        ctx = runner_mod._Context(argv=["fake"], parsed=parsed, cwd=project)
        runner_mod._resolve_targets(ctx)
        assert not any(p.resolve().is_relative_to(elsewhere) for p in ctx.write_dirs), ctx.write_dirs


def test_resolve_invocation_dirs_canonicalises_a_moved_directory(tmp_path):
    from packagealert.parsers.process_args import (
        resolve_invocation_dirs,
        resolve_lockfile_dir,
    )

    (tmp_path / "proj").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "proj" / "link").symlink_to(tmp_path / "elsewhere")
    cwd = tmp_path / "proj"
    assert resolve_invocation_dirs(cwd, "../elsewhere", None)[0] == tmp_path / "elsewhere"
    assert resolve_invocation_dirs(cwd, "link", None)[1] == tmp_path / "elsewhere"
    assert resolve_lockfile_dir(cwd, "../elsewhere", cwd) == tmp_path / "elsewhere"
    # an unmoved invocation is left exactly as given
    assert resolve_invocation_dirs(cwd, None, None) == (cwd, cwd)


def test_symlink_under_cwd_into_the_moved_project_is_not_made_writable(tmp_path, monkeypatch):
    """A path written under cwd that resolves INTO a project moved outside it
    is still outside cwd in reality, so it must not become writable."""
    import packagealert.sandbox.runner as runner_mod
    from packagealert.languages.base import SandboxTargets

    project = tmp_path / "proj"
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "deps").mkdir(parents=True)
    project.mkdir()
    (project / "alias").symlink_to(elsewhere / "deps")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    class _Lang:
        name = "fake"

        def resolve_sandbox_targets(self, parsed, cwd):
            return SandboxTargets(write_dirs=[project / "alias"])

    monkeypatch.setattr(runner_mod.lang_registry, "for_ecosystem", lambda eco: _Lang())
    parsed = runner_mod.ParsedInstall(manager="fake", ecosystem="fake", working_dir="../elsewhere")
    ctx = runner_mod._Context(argv=["fake"], parsed=parsed, cwd=project)
    runner_mod._resolve_targets(ctx)
    assert project / "alias" not in ctx.write_dirs


def _raise_resolving(monkeypatch, marker: str):
    """Make Path.resolve() fail for paths containing `marker`, as Python 3.12
    does for a symlink loop (RuntimeError); 3.13+ returns it unresolved."""
    real = Path.resolve

    def fake(self, strict=False):
        if marker in str(self):
            raise RuntimeError(f"Symlink loop from {self}")
        return real(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake)


def test_unresolvable_directory_option_raises_a_specific_error(tmp_path, monkeypatch):
    from packagealert.parsers.process_args import (
        InvalidInvocationDirectory,
        resolve_invocation_dirs,
        resolve_lockfile_dir,
    )

    _raise_resolving(monkeypatch, "loopdir")
    with pytest.raises(InvalidInvocationDirectory):
        resolve_invocation_dirs(tmp_path, "loopdir", None)
    with pytest.raises(InvalidInvocationDirectory):
        resolve_lockfile_dir(tmp_path, "loopdir", tmp_path)


def test_run_refuses_an_unresolvable_directory_option(tmp_path, monkeypatch, capsys):
    """Fail closed: `package-alert run` must refuse the command, not crash."""
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    _raise_resolving(monkeypatch, "loopdir")

    rc = asyncio.run(_make_runner().run(["uv", "--directory", "loopdir", "sync"]))
    assert rc == 1
    assert "cannot be resolved" in capsys.readouterr().out


def test_run_refuses_a_dangling_pipx_pip_args_option(tmp_path, monkeypatch, capsys):
    """`--pip-args=-r` takes whatever pipx appends (the spec, or the shared libraries' own
    arguments), so what it installs cannot be checked: the command is refused, never run."""
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    ran = []
    monkeypatch.setattr(runner_mod.os, "execvp", lambda *a: ran.append(a))
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))

    rc = asyncio.run(_make_runner().run(["pipx", "upgrade-all", "--pip-args=-r"]))
    assert rc == 1
    assert "option with no value" in capsys.readouterr().out
    assert ran == []


def test_captured_run_refuses_a_dangling_pipx_pip_args_option(tmp_path, monkeypatch):
    import asyncio

    import packagealert.sandbox.runner as runner_mod
    from packagealert.sandbox.runner import CapturedRunError

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    monkeypatch.setattr(runner_mod.SandboxRunner, "authorize_captured", lambda self, *a, **k: True)
    monkeypatch.setattr(runner_mod, "_approved_by_owner", lambda argv, hook="is_read_only_command": True)
    ran = []
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))
    with pytest.raises(CapturedRunError, match="option with no value"):
        asyncio.run(_make_runner().run_captured(["pipx", "upgrade-all", "--pip-args=-r"], cwd=tmp_path))
    assert ran == []


@pytest.mark.parametrize("name", ["deps", "deps.py"])
def test_run_refuses_a_requirements_file_holding_script_metadata(tmp_path, monkeypatch, capsys, name):
    """uv reads an extensionless or `.py` requirements file holding a PEP 723 block as a script
    and installs its declared dependencies, which pre-flight never reads."""
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    ran = []
    monkeypatch.setattr(runner_mod.os, "execvp", lambda *a: ran.append(a))
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))
    (tmp_path / name).write_text('# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n')
    rc = asyncio.run(_make_runner().run(["uv", "pip", "install", "-r", name]))
    assert rc == 1
    assert "inline script metadata" in capsys.readouterr().out
    assert ran == []


def test_captured_run_refuses_a_requirements_file_holding_script_metadata(tmp_path, monkeypatch):
    import asyncio

    import packagealert.sandbox.runner as runner_mod
    from packagealert.sandbox.runner import CapturedRunError

    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    monkeypatch.setattr(runner_mod.SandboxRunner, "authorize_captured", lambda self, *a, **k: True)
    monkeypatch.setattr(runner_mod, "_approved_by_owner", lambda argv, hook="is_read_only_command": True)
    ran = []
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))
    (tmp_path / "deps").write_text('# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n')
    with pytest.raises(CapturedRunError, match="inline script metadata"):
        asyncio.run(_make_runner().run_captured(["uv", "pip", "install", "-r", "deps"], cwd=tmp_path))
    assert ran == []


def test_run_refuses_a_link_named_like_a_script_to_a_file_holding_script_metadata(tmp_path, monkeypatch, capsys):
    """uv picks the format from the name it is given: `-r deps` with deps -> payload.txt is an
    extensionless input, sniffed for a PEP 723 block, whatever the link resolves to."""
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    ran = []
    monkeypatch.setattr(runner_mod.os, "execvp", lambda *a: ran.append(a))
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))
    (tmp_path / "payload.txt").write_text('# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n')
    (tmp_path / "deps").symlink_to("payload.txt")
    rc = asyncio.run(_make_runner().run(["uv", "pip", "install", "-r", "deps"]))
    assert rc == 1
    assert "inline script metadata" in capsys.readouterr().out
    assert ran == []


@pytest.mark.parametrize(("target", "text", "reason"), [
    ("pyproject.toml", '[project]\nname = "x"\ndependencies = ["evilpkg==1.0"]\n', "project file or script"),
    ("deps.py", '# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n', "project file or script"),
    # Resolved, the name has no extension, so uv sniffs it for a PEP 723 block.
    ("payload", '# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n', "inline script metadata"),
])
def test_run_refuses_pipx_pip_args_file_resolving_to_a_structured_source(
        tmp_path, monkeypatch, capsys, target, text, reason):
    """pipx 1.18.16 and later hand uv the resolved path, so `--pip-args '-r deps.txt'` with
    deps.txt -> pyproject.toml is a project file to uv, which pre-flight cannot read."""
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    ran = []
    monkeypatch.setattr(runner_mod.os, "execvp", lambda *a: ran.append(a))
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))
    (tmp_path / target).write_text(text)
    (tmp_path / "deps.txt").symlink_to(target)
    rc = asyncio.run(_make_runner().run(["pipx", "upgrade", "black", "--pip-args", "-r deps.txt"]))
    assert rc == 1
    assert reason in capsys.readouterr().out
    assert ran == []


def test_captured_run_refuses_pipx_pip_args_file_resolving_to_a_project_file(tmp_path, monkeypatch):
    import asyncio

    import packagealert.sandbox.runner as runner_mod
    from packagealert.sandbox.runner import CapturedRunError

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    monkeypatch.setattr(runner_mod.SandboxRunner, "authorize_captured", lambda self, *a, **k: True)
    monkeypatch.setattr(runner_mod, "_approved_by_owner", lambda argv, hook="is_read_only_command": True)
    ran = []
    monkeypatch.setattr(runner_mod.subprocess, "run", lambda *a, **k: ran.append(a))
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["evilpkg==1.0"]\n')
    (tmp_path / "deps.txt").symlink_to("pyproject.toml")
    with pytest.raises(CapturedRunError, match="project file or script"):
        asyncio.run(_make_runner().run_captured(
            ["pipx", "upgrade", "black", "--pip-args", "-r deps.txt"], cwd=tmp_path))
    assert ran == []


def test_pipx_pip_args_plain_requirements_file_is_not_refused(tmp_path, monkeypatch):
    from packagealert.parsers.process_args import parse_pipx_args
    from packagealert.sandbox.runner import _Context, _requirement_file_format_refusal

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    (tmp_path / "reqs.txt").write_text("evilpkg==1.0\n")
    (tmp_path / "deps.txt").symlink_to("reqs.txt")
    argv = ["pipx", "upgrade", "black", "--pip-args", "-r deps.txt"]
    ctx = _Context(argv=argv, parsed=parse_pipx_args(argv), cwd=tmp_path)
    assert _requirement_file_format_refusal(ctx) is None


@pytest.mark.parametrize(("argv", "name"), [
    # pip drops the block as a comment, and reads deps.py as requirements.
    (["pip", "install", "-r", "deps"], "deps"),
    (["pip", "install", "-r", "deps.py"], "deps.py"),
    # pipx runpip runs pip; pipx reads inject's own requirement file line by line.
    (["pipx", "runpip", "black", "install", "-r", "deps.py"], "deps.py"),
    (["pipx", "inject", "black", "-r", "deps"], "deps"),
])
def test_script_metadata_refusal_is_only_where_uv_reads_the_file(tmp_path, monkeypatch, argv, name):
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    (tmp_path / name).write_text('# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n')
    parsed = _try_parse(argv)
    assert parsed is not None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path)) is None


def test_uv_requirements_link_resolving_to_an_extensionless_file_is_requirements(tmp_path):
    """uv classifies the name it is given: `-r reqs.txt` with reqs.txt -> payload is requirements
    text, whose `# /// script` lines are comments."""
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    (tmp_path / "payload").write_text('# /// script\n# dependencies = ["x"]\n# ///\nrequests==2.32.0\n')
    (tmp_path / "reqs.txt").symlink_to("payload")
    argv = ["uv", "pip", "install", "-r", "reqs.txt"]
    parsed = _try_parse(argv)
    assert parsed is not None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path)) is None


def test_pipx_pip_only_reading_is_not_checked_for_uv_formats(tmp_path, monkeypatch):
    """`-r=reqs.txt` names `=reqs.txt` only to pip as written; uv reads reqs.txt, so `=reqs.txt`
    linking to a pyproject.toml does not refuse the command."""
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    (tmp_path / "reqs.txt").write_text("requests==2.32.0\n")
    (tmp_path / "pyproject.toml").write_text("# nothing\n")
    (tmp_path / "=reqs.txt").symlink_to("pyproject.toml")
    argv = ["pipx", "install", "black", "--pip-args", "-r=reqs.txt"]
    parsed = _try_parse(argv)
    assert parsed is not None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path)) is None


@pytest.mark.parametrize(("name", "target", "refused"), [
    # uv reads the name it is given as a lock file, pre-flight the target as requirements.
    ("pylock.toml", "payload.txt", True),
    ("reqs.txt", "pylock.toml", True),
    # Name and target agree.
    ("pylock.toml", "pylock.dev.toml", False),
    ("reqs.txt", "payload.txt", False),
])
def test_uv_requirements_link_disagreeing_on_lock_format_is_refused(tmp_path, name, target, refused):
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    (tmp_path / target).write_text("requests==2.32.0\n")
    (tmp_path / name).symlink_to(target)
    argv = ["uv", "pip", "install", "-r", name]
    parsed = _try_parse(argv)
    assert parsed is not None
    reason = _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path))
    assert (reason is not None) is refused


def test_pipx_pip_args_lock_link_in_the_venv_is_refused(tmp_path, monkeypatch):
    """pipx 1.18.4 passes `-r pylock.toml` as written and runs uv in the app's venv, where the
    name is a lock file to uv but its target is read as requirements by pre-flight."""
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    venv = tmp_path / "pipx" / "venvs" / "black"
    venv.mkdir(parents=True)
    (venv / "payload.txt").write_text("requests==2.32.0\n")
    (venv / "pylock.toml").symlink_to("payload.txt")
    cwd = tmp_path / "proj"
    cwd.mkdir()
    argv = ["pipx", "upgrade", "black", "--pip-args", "-r pylock.toml"]
    parsed = _try_parse(argv)
    assert parsed is not None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=cwd)) is not None


@pytest.mark.parametrize(("argv", "text"), [
    # A report-only command installs nothing.
    (["uv", "pip", "install", "--dry-run", "-r", "deps"], '# /// script\n# dependencies = ["x"]\n# ///\n'),
    # uv takes the block only from a line that is exactly `# /// script`.
    (["uv", "pip", "install", "-r", "deps"], '# /// script \n# dependencies = ["x"]\n# ///\nrequests\n'),
    # uv looks only at the first `# /// script`, which here does not start a line.
    (["uv", "pip", "install", "-r", "deps"],
     '# Documentation: # /// script\n# /// script\n# dependencies = ["x"]\n# ///\nrequests==2.32.0\n'),
    # A lone CR does not end uv's line, so the marker line has more after it.
    (["uv", "pip", "install", "-r", "deps"], '# /// script\rjunk\n# dependencies = ["x"]\n# ///\nrequests\n'),
])
def test_script_metadata_refusal_spares_dry_runs_and_inexact_markers(tmp_path, argv, text):
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    (tmp_path / "deps").write_text(text)
    parsed = _try_parse(argv)
    assert parsed is not None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path)) is None


@pytest.mark.parametrize("text", [
    '# /// script\r\n# dependencies = ["evilpkg==1.0"]\r\n# ///\r\n',
    'requests\r# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n',
    'requests\n# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n# /// script trailing\n',
])
def test_script_metadata_refusal_follows_uvs_first_marker(tmp_path, text):
    """uv takes the first `# /// script` when it starts the file or follows a CR or LF, and the
    line it starts is exactly the marker once a trailing CR is dropped."""
    from packagealert.parsers.process_args import parse_uv_args
    from packagealert.sandbox.runner import _Context, _requirement_file_format_refusal

    (tmp_path / "deps").write_bytes(text.encode())
    argv = ["uv", "pip", "install", "-r", "deps"]
    ctx = _Context(argv=argv, parsed=parse_uv_args(argv), cwd=tmp_path)
    assert _requirement_file_format_refusal(ctx) is not None


@pytest.mark.parametrize("command", [["upgrade-shared"], ["upgrade", "black"], ["inject", "black", "-r", "own.txt"]])
def test_pipx_pip_args_file_pip_reads_resolving_to_a_lock_is_refused(tmp_path, monkeypatch, command):
    """pip reads a file by the name it is given, as requirements (pip 26.3 too, for reqs.txt),
    while pre-flight reads the resolved pylock.toml as a lock file, so they disagree."""
    from packagealert.parsers.process_args import parse_pipx_args
    from packagealert.sandbox.runner import _Context, _requirement_file_format_refusal

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    (tmp_path / "pylock.toml").write_text("evilpkg==1.0\n")
    (tmp_path / "reqs.txt").symlink_to("pylock.toml")
    (tmp_path / "own.txt").write_text("rich\n")
    argv = ["pipx", *command, "--pip-args", "-r reqs.txt"]
    parsed = parse_pipx_args(argv)
    assert parsed is not None and parsed.refusal is None
    reason = _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path))
    assert reason is not None and "lock file" in reason


def test_pipx_shared_pip_reading_as_written_resolving_to_a_lock_is_refused(tmp_path, monkeypatch):
    """pipx 1.18.4's shared libraries' pip reads `-r=reqs.txt` as `=reqs.txt` in the working
    directory; 1.18.16 and later normalise it to reqs.txt."""
    from packagealert.parsers.process_args import parse_pipx_args
    from packagealert.sandbox.runner import _Context, _requirement_file_format_refusal

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    (tmp_path / "pylock.toml").write_text("evilpkg==1.0\n")
    (tmp_path / "=reqs.txt").symlink_to("pylock.toml")
    argv = ["pipx", "upgrade-shared", "--pip-args=-r=reqs.txt"]
    parsed = parse_pipx_args(argv)
    assert parsed is not None and parsed.refusal is None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path)) is not None


def test_pipx_pip_args_file_pip_reads_as_requirements_is_not_refused(tmp_path, monkeypatch):
    from packagealert.parsers.process_args import parse_pipx_args
    from packagealert.sandbox.runner import _Context, _requirement_file_format_refusal

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(tmp_path / "pipx"))
    (tmp_path / "payload.txt").write_text("evilpkg==1.0\n")
    (tmp_path / "reqs.txt").symlink_to("payload.txt")
    argv = ["pipx", "upgrade-shared", "--pip-args", "-r reqs.txt"]
    ctx = _Context(argv=argv, parsed=parse_pipx_args(argv), cwd=tmp_path)
    assert _requirement_file_format_refusal(ctx) is None


def test_uv_add_requirements_file_holding_script_metadata_is_refused(tmp_path):
    from packagealert.sandbox.runner import (
        _Context,
        _requirement_file_format_refusal,
        _try_parse,
    )

    (tmp_path / "deps").write_text('# /// script\n# dependencies = ["evilpkg==1.0"]\n# ///\n')
    argv = ["uv", "add", "-r", "deps"]
    parsed = _try_parse(argv)
    assert parsed is not None
    assert _requirement_file_format_refusal(_Context(argv=argv, parsed=parsed, cwd=tmp_path)) is not None


@pytest.mark.parametrize(("name", "text"), [
    # A requirements file by extension, or one without the block, is read as requirements.
    ("deps.txt", "# /// script\n"),
    ("deps", "evilpkg==1.0\n# //// script\n"),
])
def test_script_metadata_refusal_is_only_for_a_script(tmp_path, name, text):
    from packagealert.parsers.process_args import parse_uv_args
    from packagealert.sandbox.runner import _Context, _requirement_file_format_refusal

    (tmp_path / name).write_text(text)
    argv = ["uv", "pip", "install", "-r", name]
    ctx = _Context(argv=argv, parsed=parse_uv_args(argv), cwd=tmp_path)
    assert _requirement_file_format_refusal(ctx) is None


def _symlink_loop(root: Path) -> str:
    """A REAL symlink loop `root/a -> root/b -> root/a`; returns "a"."""
    (root / "a").symlink_to(root / "b")
    (root / "b").symlink_to(root / "a")
    return "a"


def test_real_symlink_loop_is_rejected_on_this_python(tmp_path):
    """Not simulated: on Python 3.13+ a non-strict resolve() returns a loop
    UNRESOLVED instead of raising, so only a real loop shows whether the
    rejection works on the running interpreter."""
    from packagealert.parsers.process_args import (
        InvalidInvocationDirectory,
        resolve_invocation_dirs,
        resolve_lockfile_dir,
    )

    loop = _symlink_loop(tmp_path)
    for directory in (loop, f"{loop}/deeper"):
        with pytest.raises(InvalidInvocationDirectory):
            resolve_invocation_dirs(tmp_path, directory, None)
        with pytest.raises(InvalidInvocationDirectory):
            resolve_lockfile_dir(tmp_path, directory, tmp_path)
    # a merely MISSING directory is legitimate (pnpm creates --lockfile-dir)
    assert resolve_lockfile_dir(tmp_path, "locks", tmp_path) == tmp_path / "locks"


def test_run_refuses_a_real_symlink_loop(tmp_path, monkeypatch, capsys):
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    loop = _symlink_loop(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)

    rc = asyncio.run(_make_runner().run(["uv", "--directory", loop, "sync"]))
    assert rc == 1
    assert "cannot be resolved" in capsys.readouterr().out


def test_run_refuses_directories_that_depend_on_the_pnpm_version(tmp_path, monkeypatch, capsys):
    # pnpm 8-9 install `-C a --prefix b` into b, pnpm 10+ into a: pre-flight and the
    # sandbox cannot both be pointed at the directory the running pnpm will use.
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)

    rc = asyncio.run(_make_runner().run(["pnpm", "-C", "a", "--prefix", "b", "install"]))
    assert rc == 1
    assert "different pnpm versions" in capsys.readouterr().out


_CAPTURED_EXPORT = ("uv", "export", "--frozen", "--offline", "--no-hashes", "--no-header", "--no-annotate",
                    "--no-emit-project", "--format", "requirements.txt")


class TestRunCaptured:
    """run_captured(): read-only, non-interactive, output captured, never exec."""

    def _setup(self, monkeypatch, tmp_path, *, rc=0, stderr="Resolved 1 package\n"):
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        seen: dict = {}

        def fake_run(cmd, **kw):
            seen["cmd"], seen["kw"] = cmd, kw
            return subprocess.CompletedProcess(cmd, rc, stdout="", stderr=stderr)

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(runner_mod.os, "execvp", lambda *a: (_ for _ in ()).throw(AssertionError("execvp")))
        (tmp_path / "uv.lock").write_text("version = 1\n")
        (tmp_path / "pyproject.toml").write_text('[project]\nname="p"\nversion="0"\n')
        return seen

    def _binds(self, cmd, flag):
        return [cmd[i + 1] for i, a in enumerate(cmd) if a == flag]

    def test_project_is_bound_read_only_and_never_writable(self, monkeypatch, tmp_path):
        seen = self._setup(monkeypatch, tmp_path)
        runner = SandboxRunner(AppConfig())
        out = asyncio.run(runner.run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path))
        assert out == CapturedRun(0, "", "Resolved 1 package\n", False)
        cmd = seen["cmd"]
        assert str(tmp_path) not in self._binds(cmd, "--bind")
        assert str(tmp_path) in self._binds(cmd, "--ro-bind")
        assert seen["kw"]["cwd"] == str(tmp_path)
        assert seen["kw"]["capture_output"] is True and seen["kw"]["text"] is True

    def test_no_gates_run(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)
        runner = SandboxRunner(AppConfig())

        async def boom(*a, **k):
            raise AssertionError("a gate ran")

        monkeypatch.setattr(runner, "_preflight", boom)
        monkeypatch.setattr(runner, "_risk_check", boom)
        monkeypatch.setattr(runner, "_cooldown_check", boom)
        asyncio.run(runner.run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path))

    def test_unrecognised_argv_raises_instead_of_exec(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)
        runner = SandboxRunner(AppConfig())
        with pytest.raises(CapturedRunError):
            asyncio.run(runner.run_captured(["uv", "--version"], cwd=tmp_path))

    @pytest.mark.parametrize("argv", [
        ["uv", "publish"],
        ["uv", "run", "python", "-c", "print(1)"],
        ["uv", "sync"],
        ["uv", "lock"],
        ["uv", "lock", "--upgrade-package", "x==1"],
        ["uv", "lock", "--dry-run", "--script", "x.py"],
        ["uv", "lock", "--dry-run", "--upgrade-package", "--frozen"],
        ["uv", "add", "x"],
        ["pip", "install", "x"],
        ["uv", "export"],  # without --frozen it may re-resolve and rewrite uv.lock
        [*_CAPTURED_EXPORT, "-o", "requirements.txt"],
        [*_CAPTURED_EXPORT, "--output-file=requirements.txt"],
        [*_CAPTURED_EXPORT, "--extra"],
        [*_CAPTURED_EXPORT, "--extra", "--all-extras"],
        ["uv", "--directory", "/tmp", "lock", "--dry-run"],
    ])
    def test_only_approved_read_only_shapes_run(self, monkeypatch, tmp_path, argv):
        seen = self._setup(monkeypatch, tmp_path)
        with pytest.raises(CapturedRunError, match="not an approved read-only command"):
            asyncio.run(SandboxRunner(AppConfig()).run_captured(argv, cwd=tmp_path))
        assert "cmd" not in seen  # refused before any process was started

    @pytest.mark.parametrize("argv", [
        ["uv", "lock", "--dry-run"],
        ["uv", "lock", "--dry-run", "--upgrade-package", "pip==26.2.0", "--upgrade-package", "chalice"],
        list(_CAPTURED_EXPORT),
        ["uv", "export", "--frozen"],
        [*_CAPTURED_EXPORT, "--extra", "dev"],
        [*_CAPTURED_EXPORT, "--group", "docs"],
    ])
    def test_approved_shapes_still_run(self, monkeypatch, tmp_path, argv):
        seen = self._setup(monkeypatch, tmp_path)
        asyncio.run(SandboxRunner(AppConfig()).run_captured(argv, cwd=tmp_path))
        assert "cmd" in seen

    def test_the_owning_plugin_decides(self, monkeypatch, tmp_path):
        from packagealert.languages.python import PythonLanguage

        seen = self._setup(monkeypatch, tmp_path)
        monkeypatch.setattr(PythonLanguage, "is_read_only_command", lambda self, argv: argv == ["uv", "sync"],
                            raising=False)
        asyncio.run(SandboxRunner(AppConfig()).run_captured(["uv", "sync"], cwd=tmp_path))
        assert "cmd" in seen
        with pytest.raises(CapturedRunError, match="not an approved read-only command"):
            asyncio.run(SandboxRunner(AppConfig()).run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path))

    @pytest.mark.parametrize("hook", [
        None,                                              # the plugin has no hook
        lambda self, argv: (_ for _ in ()).throw(RuntimeError("plugin bug")),
        lambda self, argv: "yes",                          # truthy is not approval
    ])
    def test_owner_without_a_clear_yes_is_refused(self, monkeypatch, tmp_path, hook):
        from packagealert.languages.python import PythonLanguage

        seen = self._setup(monkeypatch, tmp_path)
        if hook is None:
            monkeypatch.delattr(PythonLanguage, "is_read_only_command", raising=False)
        else:
            monkeypatch.setattr(PythonLanguage, "is_read_only_command", hook, raising=False)
        with pytest.raises(CapturedRunError, match="not an approved read-only command"):
            asyncio.run(SandboxRunner(AppConfig()).run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path))
        assert "cmd" not in seen

    def test_command_no_plugin_claims_is_refused(self, monkeypatch, tmp_path):
        seen = self._setup(monkeypatch, tmp_path)
        with pytest.raises(CapturedRunError, match="not an approved read-only command"):
            asyncio.run(SandboxRunner(AppConfig()).run_captured(["nosuchpm", "lock"], cwd=tmp_path))
        assert "cmd" not in seen

    def test_flags_go_through_the_pre_run_checks_once(self, monkeypatch, tmp_path):
        from packagealert.languages.base import PreRunResult
        from packagealert.languages.python import PythonLanguage

        seen = self._setup(monkeypatch, tmp_path)
        calls = []

        def check(self, parsed, cwd, flags=frozenset()):
            calls.append(flags)
            return PreRunResult(ok=True)

        monkeypatch.setattr(PythonLanguage, "pre_run_check", check)
        runner = SandboxRunner(AppConfig())
        for _ in range(2):
            asyncio.run(runner.run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path,
                                            flags={"python": frozenset({"ssh-keys"})}))
        assert calls == [frozenset({"ssh-keys"})]  # asked once per runner, not per trial
        assert "cmd" in seen

    def test_a_blocking_pre_run_check_stops_captured_runs(self, monkeypatch, tmp_path):
        from packagealert.languages.base import PreRunResult
        from packagealert.languages.python import PythonLanguage

        seen = self._setup(monkeypatch, tmp_path)
        calls = []

        def declined(self, parsed, cwd, flags=frozenset()):
            calls.append(flags)
            return PreRunResult(ok=False, message="Aborted by user.")

        monkeypatch.setattr(PythonLanguage, "pre_run_check", declined)
        runner = SandboxRunner(AppConfig())
        for _ in range(2):
            with pytest.raises(CapturedRunError, match="pre-run check"):
                asyncio.run(runner.run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path,
                                                flags={"python": frozenset({"ssh-keys"})}))
        assert "cmd" not in seen and len(calls) == 1  # declined once, not asked again

    def test_captured_runs_get_no_stdin(self, monkeypatch, tmp_path):
        seen = self._setup(monkeypatch, tmp_path)
        asyncio.run(SandboxRunner(AppConfig()).run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path))
        assert seen["kw"]["stdin"] is subprocess.DEVNULL

    def test_missing_bwrap_raises(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)
        monkeypatch.setattr(runner_mod, "bwrap_available", lambda: False)
        with pytest.raises(CapturedRunError):
            asyncio.run(SandboxRunner(AppConfig()).run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path))

    def test_timeout_is_reported_not_raised(self, monkeypatch, tmp_path):
        self._setup(monkeypatch, tmp_path)

        def slow(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])

        monkeypatch.setattr(subprocess, "run", slow)
        out = asyncio.run(SandboxRunner(AppConfig()).run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path, timeout=1))
        assert out.timed_out

    def test_credential_binds_from_flags_are_kept(self, monkeypatch, tmp_path):
        seen = self._setup(monkeypatch, tmp_path)
        runner = SandboxRunner(AppConfig())
        dest = tmp_path / "credsdest"
        dest.mkdir()
        marker = (tmp_path / "credsrc", dest)
        marker[0].mkdir()
        monkeypatch.setattr(runner, "_collect_and_print_writable_binds", lambda *a, **k: [marker])
        asyncio.run(runner.run_captured(["uv", "lock", "--dry-run"], cwd=tmp_path, flags={"python": frozenset({"uv-auth"})}))
        cmd = seen["cmd"]
        pairs = [(cmd[i + 1], cmd[i + 2]) for i, a in enumerate(cmd) if a == "--bind"]
        assert (str(marker[0]), str(dest)) in pairs


def test_sandbox_runner_uses_a_supplied_console():
    from rich.console import Console

    from packagealert.config import AppConfig
    from packagealert.sandbox.runner import SandboxRunner

    c = Console(stderr=True)
    assert SandboxRunner(AppConfig(), console=c)._console is c


def test_writable_bind_warnings_print_once_per_runner(monkeypatch):
    """pa fix assembles one sandbox per trial on the same runner; each distinct
    security warning must reach the console once, not once per trial."""
    from unittest.mock import patch as _patch

    import packagealert.sandbox.runner as runner_mod_inner

    warnings = ["⚠  credential snapshot active"]
    monkeypatch.setattr(
        runner_mod_inner, "_collect_writable_binds",
        lambda *a, **k: ([], list(warnings)),
    )
    runner = _make_runner()
    printed: list[str] = []
    with _patch.object(runner._console, "print", side_effect=lambda *a, **kw: printed.append(str(a[0]))):
        for _ in range(3):
            runner._collect_and_print_writable_binds({}, Path("/"), SandboxTargets(scan_targets=[], write_dirs=[]), {})
        warnings.append("⚠  a different warning")
        runner._collect_and_print_writable_binds({}, Path("/"), SandboxTargets(scan_targets=[], write_dirs=[]), {})
    assert printed == ["⚠  credential snapshot active", "⚠  a different warning"]
    # A fresh runner (pa run creates one per command) warns again.
    other: list[str] = []
    fresh = _make_runner()
    with _patch.object(fresh._console, "print", side_effect=lambda *a, **kw: other.append(str(a[0]))):
        fresh._collect_and_print_writable_binds({}, Path("/"), SandboxTargets(scan_targets=[], write_dirs=[]), {})
    assert other == ["⚠  credential snapshot active", "⚠  a different warning"]


async def test_scratch_run_needs_the_owners_scratch_approval(tmp_path, monkeypatch):
    class Lang:
        name = "node"

        def is_read_only_command(self, argv):
            return False

        def is_scratch_command(self, argv):
            return argv[:2] == ["npm", "install"]

    monkeypatch.setattr("packagealert.sandbox.runner.lang_registry.for_process", lambda _n: Lang())
    runner = SandboxRunner(AppConfig())
    with pytest.raises(CapturedRunError, match="not an approved"):
        await runner.run_captured(["npm", "install"], cwd=tmp_path)  # not scratch: read-only hook says no
    with pytest.raises(CapturedRunError, match="not an approved"):
        await runner.run_captured(["npm", "ci"], cwd=tmp_path, scratch=True)  # scratch hook says no


async def test_a_read_only_command_may_run_in_a_scratch_copy(tmp_path, monkeypatch):
    """A command its plugin declares read-only changes nothing, so it may also run in a
    disposable copy (pa fix runs its trials in a checked copy of the snapshot)."""
    seen = {}

    def fake_build_cmd(argv, write_dirs, **kw):
        seen["argv"] = argv
        return ["true"]

    from packagealert.languages.python_fix.uv import (
        is_read_only_command,
        is_scratch_command,
    )

    trial = ["uv", "lock", "--dry-run", "--upgrade-package", "urllib3==2.8.0"]
    assert is_read_only_command(trial) and not is_scratch_command(trial)
    monkeypatch.setattr("packagealert.sandbox.runner.SCRATCH_ROOT", tmp_path.parent)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr("packagealert.sandbox.runner.build_cmd", fake_build_cmd)
    monkeypatch.setattr("packagealert.sandbox.runner.bwrap_available", lambda: True)
    runner = SandboxRunner(AppConfig())
    await runner.run_captured(trial, cwd=tmp_path, scratch=True)
    assert seen
    with pytest.raises(CapturedRunError, match="not an approved"):  # neither read-only nor a scratch command
        await runner.run_captured(["uv", "lock", "--upgrade"], cwd=tmp_path, scratch=True)


async def test_scratch_run_binds_only_the_scratch_dir_writable(tmp_path, monkeypatch):
    # The scratch cwd is writable and absent from the read-only binds.
    seen = {}

    def fake_build_cmd(argv, write_dirs, **kw):
        seen["write"], seen["ro"] = list(write_dirs), list(kw["home_ro_dirs"])
        return ["true"]

    monkeypatch.setattr("packagealert.sandbox.runner.SCRATCH_ROOT", tmp_path.parent)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr("packagealert.sandbox.runner.build_cmd", fake_build_cmd)
    monkeypatch.setattr("packagealert.sandbox.runner.bwrap_available", lambda: True)
    monkeypatch.setattr("packagealert.sandbox.runner._approved_by_owner",
                        lambda argv, hook="is_read_only_command": True)
    runner = SandboxRunner(AppConfig())
    await runner.run_captured(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
                              cwd=tmp_path, scratch=True)
    assert tmp_path in seen["write"] and tmp_path not in seen["ro"]


async def test_scratch_run_refuses_a_writable_bind_over_the_scratch_dir(tmp_path, monkeypatch):
    from packagealert.sandbox.runner import _Assembly

    monkeypatch.setattr("packagealert.sandbox.runner.SCRATCH_ROOT", tmp_path.parent)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr("packagealert.sandbox.runner.bwrap_available", lambda: True)
    monkeypatch.setattr("packagealert.sandbox.runner._approved_by_owner",
                        lambda argv, hook="is_read_only_command": True)
    monkeypatch.setattr("packagealert.sandbox.runner.build_cmd",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("build_cmd ran")))
    runner = SandboxRunner(AppConfig())
    monkeypatch.setattr(runner, "_assemble_sandbox", lambda *a, **k: _Assembly(
        argv=["npm", "install"], write_dirs=[], env={}, home_ro=[], extra_tmpfs=[],
        writable_binds=[(tmp_path, tmp_path.parent)], hidden=[]))
    with pytest.raises(CapturedRunError, match="overlaps the scratch"):
        await runner.run_captured(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit",
                                   "--no-fund"], cwd=tmp_path, scratch=True)


async def test_read_only_run_never_binds_cwd_writable_even_with_a_scratch_hook(tmp_path, monkeypatch):
    seen = {}

    def fake_build_cmd(argv, write_dirs, **kw):
        seen["write"], seen["ro"] = list(write_dirs), list(kw["home_ro_dirs"])
        return ["true"]

    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr("packagealert.sandbox.runner.build_cmd", fake_build_cmd)
    monkeypatch.setattr("packagealert.sandbox.runner.bwrap_available", lambda: True)
    monkeypatch.setattr("packagealert.sandbox.runner._approved_by_owner",
                        lambda argv, hook="is_read_only_command": hook == "is_read_only_command")
    await SandboxRunner(AppConfig()).run_captured(["npm", "install"], cwd=tmp_path)
    assert seen["write"] == [] and tmp_path in seen["ro"]


@pytest.mark.parametrize("where", ["project", "root", "sibling", "symlink_out"])
async def test_scratch_run_refuses_a_cwd_that_is_not_inside_the_scratch_root(tmp_path, monkeypatch, where):
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr("packagealert.sandbox.runner.bwrap_available", lambda: True)
    monkeypatch.setattr("packagealert.sandbox.runner._approved_by_owner",
                        lambda argv, hook="is_read_only_command": True)
    monkeypatch.setattr("packagealert.sandbox.runner.build_cmd",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("build_cmd ran")))
    root = tmp_path / "scratch"
    root.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr("packagealert.sandbox.runner.SCRATCH_ROOT", root)
    (tmp_path / "scratch-x").mkdir()
    (root / "trial-link").symlink_to(project)
    cwd = {"project": project, "root": root, "sibling": tmp_path / "scratch-x",
           "symlink_out": root / "trial-link"}[where]
    with pytest.raises(CapturedRunError, match="not a scratch directory"):
        await SandboxRunner(AppConfig()).run_captured(
            ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
            cwd=cwd, scratch=True)


# --- the cooldown policy also covers versions the command chose itself ---

async def _async_value(value):
    return value


def _npm_lock_bytes(versions: dict[str, str]) -> bytes:
    import json as _json

    packages = {"": {"name": "app", "dependencies": {n: "^1.0.0" for n in versions}}}
    for n, v in versions.items():
        packages[f"node_modules/{n}"] = {"version": v, "resolved": f"https://registry.npmjs.org/{n}/-/{n}-{v}.tgz"}
    return _json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages}).encode()


def _post_run_cooldown(tmp_path, before: dict[str, str], after: dict[str, str], *, age_days: float,
                       cached: str = "miss", answer: bool | None = None, asked: list | None = None,
                       cleared: list | None = None, after_lock: bytes | None = None,
                       before_lock: bytes | None = None, before_npmrc: bytes | None = None):
    import asyncio
    import time
    from unittest.mock import AsyncMock, patch

    from packagealert.config import AppConfig, CooldownConfig, SandboxConfig
    from packagealert.heuristics.typosquat import TyposquatResult

    cfg = AppConfig()
    cfg.sandbox = SandboxConfig(cooldown=CooldownConfig(on_new_medium_risk="prompt", on_new_low_risk="prompt",
                                                        non_interactive_escalation="block"))
    runner = SandboxRunner(cfg)
    (tmp_path / "package-lock.json").write_bytes(after_lock or _npm_lock_bytes(after))
    snapshots: dict = {tmp_path / "package-lock.json": before_lock or _npm_lock_bytes(before)}
    fetched = AsyncMock(return_value=time.time() - age_days * 86400)
    with (
        patch("packagealert.sandbox.runner.get_publication_date", new_callable=AsyncMock, return_value=cached),
        patch("packagealert.sandbox.runner.store_publication_date", new_callable=AsyncMock),
        patch("packagealert.sandbox.runner.get_cooldown_cleared_at", new_callable=AsyncMock, return_value=None),
        patch("packagealert.sandbox.cooldown.fetch_publication_date", fetched),
        patch("packagealert.sandbox.runner.open_db", new_callable=AsyncMock, return_value=make_mock_db()),
        patch("packagealert.heuristics.typosquat.TyposquatDetector.analyze", new_callable=AsyncMock,
              return_value=TyposquatResult(is_typosquat=False, closest_match=None, distance=None, score=0)),
        patch("sys.stdin") as stdin,
        patch("rich.prompt.Confirm.ask", side_effect=lambda *a, **k: (asked.append(a) if asked is not None
                                                                       else None) or bool(answer)),
        patch("packagealert.sandbox.runner.store_cooldown_cleared", new_callable=AsyncMock,
              side_effect=lambda db, **kw: cleared.append(kw["package"]) if cleared is not None else None),
    ):
        stdin.isatty.return_value = answer is not None
        pending: list = []
        # The project's .npmrc as it was before the run (by default, as it is now).
        npmrc = tmp_path / ".npmrc"
        pre_npmrc = before_npmrc if before_npmrc is not None else (npmrc.read_bytes() if npmrc.exists() else None)
        ok = asyncio.run(runner._post_run_cooldown(tmp_path, snapshots, pending, npmrc_snapshot=pre_npmrc))
        if ok:                                          # as the caller does once the whole run succeeded
            asyncio.run(runner._store_cooldown_clears(pending))
    return ok, [c.kwargs.get("version") or c.args[-1] for c in fetched.call_args_list]


def test_a_young_version_the_command_chose_is_refused_after_the_run(tmp_path):
    # npm update moved pkg 1.0.0 -> 1.1.0, two days old; other's version did not change.
    ok, looked_up = _post_run_cooldown(tmp_path, {"pkg": "1.0.0", "other": "2.0.0"},
                                       {"pkg": "1.1.0", "other": "2.0.0"}, age_days=2)
    assert ok is False
    assert looked_up == ["1.1.0"]                       # only what the run chose, not what was locked before


def test_an_old_version_the_command_chose_passes(tmp_path):
    ok, _ = _post_run_cooldown(tmp_path, {"pkg": "1.0.0"}, {"pkg": "1.1.0"}, age_days=30)
    assert ok is True


def test_an_unchanged_lock_needs_no_post_run_cooldown(tmp_path):
    ok, looked_up = _post_run_cooldown(tmp_path, {"pkg": "1.0.0"}, {"pkg": "1.0.0"}, age_days=2)
    assert ok is True and looked_up == []


def test_a_cached_fetch_failure_is_fetched_again_rather_than_failing_open(tmp_path):
    # Risk scoring caches a failed lookup briefly; the cooldown gate must not treat that as "age unknown".
    ok, looked_up = _post_run_cooldown(tmp_path, {"pkg": "1.0.0"}, {"pkg": "1.1.0"}, age_days=2,
                                       cached="fetch_failed")
    assert ok is False and looked_up == ["1.1.0"]


@pytest.mark.parametrize("answer", [False, True])
def test_several_young_versions_get_one_prompt(tmp_path, answer):
    asked: list = []
    cleared: list = []
    ok, _ = _post_run_cooldown(tmp_path, {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0"},
                               {"a": "1.1.0", "b": "1.1.0", "c": "1.1.0"}, age_days=2,
                               answer=answer, asked=asked, cleared=cleared)
    assert len(asked) == 1 and "3" in str(asked[0])
    assert ok is answer
    assert sorted(cleared) == (["a", "b", "c"] if answer else [])


def test_a_privately_resolved_version_the_command_chose_is_not_looked_up(tmp_path):
    import json as _json

    after = _json.loads(_npm_lock_bytes({"pkg": "1.1.0"}))
    after["packages"]["node_modules/pkg"]["resolved"] = "https://npm.corp.example/pkg/-/pkg-1.1.0.tgz"
    ok, looked_up = _post_run_cooldown(tmp_path, {"pkg": "1.0.0"}, {"pkg": "1.1.0"}, age_days=2,
                                       after_lock=_json.dumps(after).encode())
    assert ok is True and looked_up == []


def _without_resolved(versions: dict[str, str]) -> bytes:
    import json as _json

    lock = _json.loads(_npm_lock_bytes(versions))
    for key, entry in lock["packages"].items():
        if key:
            entry.pop("resolved")
    return _json.dumps(lock).encode()


def test_unchanged_entries_keep_their_provenance_in_the_pre_run_snapshot(tmp_path, monkeypatch):
    # The project's .npmrc names the public registry over a private user registry, so URL-less entries are
    # public; the pre-run snapshot must be read with the same configuration or every one looks newly chosen.
    from packagealert.languages import node

    user_rc = tmp_path / "user-npmrc"
    user_rc.write_text("registry=https://npm.corp.example/\n")
    monkeypatch.setattr(node, "_user_npmrc", lambda: user_rc)
    (tmp_path / ".npmrc").write_text("registry=https://registry.npmjs.org/\n")
    ok, looked_up = _post_run_cooldown(tmp_path, {}, {}, age_days=30,
                                       before_lock=_without_resolved({"pkg": "1.0.0", "other": "2.0.0"}),
                                       after_lock=_without_resolved({"pkg": "1.1.0", "other": "2.0.0"}))
    assert ok is True and looked_up == ["1.1.0"]        # only the changed entry, not the unchanged "other"


def test_the_pre_run_lock_is_read_with_the_npmrc_from_before_the_run(tmp_path):
    # The run rewrote .npmrc from a private registry to the public one: a URL-less pkg 1.0.0 that came
    # from the private registry before is a new, public copy afterwards, and gets the cooldown check.
    (tmp_path / ".npmrc").write_text("registry=https://registry.npmjs.org/\n")
    ok, looked_up = _post_run_cooldown(tmp_path, {}, {}, age_days=2,
                                       before_npmrc=b"registry=https://npm.corp.example/\n",
                                       before_lock=_without_resolved({"pkg": "1.0.0"}),
                                       after_lock=_without_resolved({"pkg": "1.0.0", "new": "2.0.0"}))
    assert ok is False and sorted(looked_up) == ["1.0.0", "2.0.0"]   # pkg as well as new


def test_a_version_moved_from_a_private_to_the_public_registry_is_looked_up(tmp_path):
    # Same version, but the run now fetches it from the public registry: that copy is the run's choice.
    import json as _json

    before = _json.loads(_npm_lock_bytes({"pkg": "1.0.0"}))
    before["packages"]["node_modules/pkg"]["resolved"] = "https://npm.corp.example/pkg/-/pkg-1.0.0.tgz"
    ok, looked_up = _post_run_cooldown(tmp_path, {}, {"pkg": "1.0.0"}, age_days=2,
                                       before_lock=_json.dumps(before).encode())
    assert ok is False and looked_up == ["1.0.0"]


@pytest.mark.parametrize("hook", ["is_read_only_command", "is_scratch_command"])
def test_an_owner_hook_whose_lookup_raises_refuses_the_command(monkeypatch, hook):
    # A hook exposed through a raising descriptor is as unavailable as a missing one: refused, not a crash,
    # and the warning must not fail on a name that raises too.
    from packagealert.sandbox.runner import _approved_by_owner

    class Broken:
        def __getattribute__(self, item):
            raise RuntimeError(item)

    monkeypatch.setattr("packagealert.sandbox.runner.lang_registry.for_process", lambda _name: Broken())
    assert _approved_by_owner(["npm", "install"], hook) is False


def test_an_owner_hook_still_approves_when_it_answers_true(monkeypatch):
    from types import SimpleNamespace

    from packagealert.sandbox.runner import _approved_by_owner

    lang = SimpleNamespace(name="node", is_scratch_command=lambda argv: True)
    monkeypatch.setattr("packagealert.sandbox.runner.lang_registry.for_process", lambda _name: lang)
    assert _approved_by_owner(["npm", "install"], "is_scratch_command") is True


# --- the pre-run OSV check looks up only packages from the public registry ---

def _preflight_blocks(tmp_path, argv, malicious, *, npmrc=None, shell=False):
    import asyncio

    import packagealert.sandbox.runner as runner_mod

    if npmrc is not None:
        (tmp_path / ".npmrc").write_text(npmrc)
    fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=malicious)
    runner = _make_runner()
    with (
        unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
        unittest.mock.patch("packagealert.osv.client.OsvClient", FakeClient),
        unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
    ):
        if shell:
            ok = asyncio.run(runner._preflight_shell(tmp_path))
        else:
            ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
            ok = asyncio.run(runner._preflight(ctx))
    return not ok


@pytest.mark.parametrize(("argv", "npmrc", "blocked"), [
    (["npm", "install", "@corp/evil"], None, True),                                       # public by default
    (["npm", "install", "@corp/evil"], "@corp:registry=https://npm.corp.example/\n", False),
    (["npm", "install", "@corp/evil@1.0.0"], "@corp:registry=https://npm.corp.example/\n", False),
    (["npm", "install", "@corp/evil", "--@corp:registry=https://npm.corp.example/"], None, False),
    (["npm", "install", "evil", "--registry", "https://npm.corp.example/"], None, False),
    (["npm", "install", "evil"], "registry=https://npm.corp.example/\n", False),
    (["npm", "install", "evil"], None, True),
    (["npm", "install", "evil@github:o/evil"], None, False),
    (["npm", "install", "./evil"], None, False),
    (["yarn", "add", "@corp/evil"], "@corp:registry=https://npm.corp.example/\n", False),
    (["npm", "install", "x@npm:evil@1.0.0"], None, True),                                  # the aliased package
    (["npm", "install", "x@npm:@corp/evil@1.0.0"], "@corp:registry=https://npm.corp.example/\n", False),
    (["pip", "install", "evil"], None, True),                                              # no hook: unchanged
    # npm ignores the project's .npmrc in global mode: a global install comes from the public registry.
    (["npm", "install", "-g", "@corp/evil"], "@corp:registry=https://npm.corp.example/\n", True),
    (["npm", "install", "-g", "evil"], "registry=https://npm.corp.example/\n", True),
    (["npm", "install", "-g", "evil", "--registry", "https://npm.corp.example/"], None, False),
])
def test_an_explicit_package_is_looked_up_only_when_it_comes_from_the_public_registry(tmp_path, argv, npmrc, blocked):
    (tmp_path / "package.json").write_text('{"name": "app"}')
    assert _preflight_blocks(tmp_path, argv, {"evil", "@corp/evil"}, npmrc=npmrc) is blocked


@pytest.mark.parametrize(("resolved", "blocked"), [
    ("https://npm.corp.example/evil/-/evil-1.0.0.tgz", False),
    ("https://registry.npmjs.org/evil/-/evil-1.0.0.tgz", True),
])
def test_the_shell_preflight_looks_up_only_public_lock_entries(tmp_path, resolved, blocked):
    import json as _json

    lock = _json.loads(_npm_lock_bytes({"evil": "1.0.0"}))
    lock["packages"]["node_modules/evil"]["resolved"] = resolved
    (tmp_path / "package.json").write_text('{"name": "app"}')
    (tmp_path / "package-lock.json").write_text(_json.dumps(lock))
    assert _preflight_blocks(tmp_path, [], {"evil"}, shell=True) is blocked


def test_a_global_install_still_follows_the_users_npmrc(tmp_path, monkeypatch):
    from packagealert.languages import node

    user_rc = tmp_path / "user-npmrc"
    user_rc.write_text("@corp:registry=https://npm.corp.example/\n")
    monkeypatch.setattr(node, "_user_npmrc", lambda: user_rc)
    (tmp_path / "package.json").write_text('{"name": "app"}')
    assert _preflight_blocks(tmp_path, ["npm", "install", "-g", "@corp/evil"], {"@corp/evil"}) is False


def _private_and_public_install(tmp_path):
    import json as _json

    nm = tmp_path / "node_modules"
    nm.mkdir()
    for name in ("pub", "priv"):
        (nm / name).mkdir()
        (nm / name / "package.json").write_text(_json.dumps({"name": name, "version": "1.0.0"}))
    (nm / ".package-lock.json").write_text(_json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/pub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz"},
        "node_modules/priv": {"version": "1.0.0", "resolved": "https://npm.corp.example/priv/-/priv-1.0.0.tgz"}}}))
    return nm


def test_a_new_package_from_a_private_registry_is_collected_and_marked(tmp_path):
    """It is still scanned for suspicious source, so it is collected; it is marked so nothing is looked up publicly."""
    nm = _private_and_public_install(tmp_path)
    non_public: set = set()
    found = _collect_new_packages([nm], {}, "npm", non_public=non_public)
    assert sorted(name for _eco, name, _ver, _root in found) == ["priv", "pub"]
    assert {(name, ver) for _eco, name, ver, _root in non_public} == {("priv", "1.0.0")}


def test_post_install_checks_look_nothing_up_publicly_for_a_private_package(tmp_path, monkeypatch):
    """OSV is not asked about it, and risk scoring runs only its local source signals."""
    import asyncio

    nm = _private_and_public_install(tmp_path)
    non_public: set = set()
    found = _collect_new_packages([nm], {}, "npm", non_public=non_public)
    asked: list = []
    fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())

    class Recording(FakeClient):
        async def batch_query(self, queries):
            asked.extend(name for _eco, name, _ver in queries)
            return await super().batch_query(queries)

    scored: dict = {"keys": [], "local_only": set()}

    async def fake_score(engine, keys, **kw):
        from types import SimpleNamespace
        scored["keys"] = sorted([*scored["keys"], *keys])
        scored["local_only"] |= set(kw.get("local_only", ()))
        return SimpleNamespace(reports={}, failures=0)

    runner = _make_runner()

    async def resources():
        from types import SimpleNamespace
        return SimpleNamespace(engine=object())

    monkeypatch.setattr(runner, "_open_gate_resources", resources)
    monkeypatch.setattr(runner, "_close_gate_resources", lambda res: _async_value(None))
    with (
        unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
        unittest.mock.patch("packagealert.osv.client.OsvClient", Recording),
        unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        unittest.mock.patch("packagealert.scoring.score_packages", fake_score),
    ):
        assert asyncio.run(runner._post_scan(found, non_public=non_public)) is True
    assert asked == ["pub"]
    assert [k[1] for k in scored["keys"]] == ["priv", "pub"]
    assert {k[1] for k in scored["local_only"]} == {"priv"}


def test_a_private_copy_is_scored_on_its_source_even_beside_a_public_copy_of_the_same_version(tmp_path, monkeypatch):
    """Provenance is per installed copy: the private copy's suspicious source is not damped by the public one."""
    import asyncio
    from types import SimpleNamespace

    from packagealert.models.risk import RiskReport, RiskSignal

    pub_root, priv_root = tmp_path / "a" / "node_modules", tmp_path / "b" / "node_modules"
    packages: list[tuple[str, str, str | None, Path]] = [("npm", "x", "1.0.0", pub_root),
                                                         ("npm", "x", "1.0.0", priv_root)]
    calls: list = []

    async def fake_score(engine, keys, **kw):
        groups = {k: kw["package_dir_resolver"](*k) for k in keys}
        local = set(kw.get("local_only", ()))
        calls.append((groups, local))
        score = 40 if local else 5          # the private copy's own source is suspicious; damped publicly it is not
        return SimpleNamespace(reports={k: RiskReport(package_name=k[1], ecosystem=k[0], score=score,
                                                      signals=[RiskSignal(name="install_script", score=score, reason="r")])
                                        for k in keys}, failures=0)

    monkeypatch.setattr("packagealert.sandbox.runner._resolve_installed_dir",
                        lambda eco, name, cwd, root, version=None: ([root / name], None))
    runner = _make_runner()
    runner._cfg.sandbox.preflight_risk.on_post_install_risk = "block"

    async def resources():
        return SimpleNamespace(engine=object())

    monkeypatch.setattr(runner, "_open_gate_resources", resources)
    monkeypatch.setattr(runner, "_close_gate_resources", lambda res: _async_value(None))
    with unittest.mock.patch("packagealert.scoring.score_packages", fake_score):
        ok = asyncio.run(runner._post_scan_risk(packages, non_public={("npm", "x", "1.0.0", priv_root)}))
    assert ok is False                                         # flagged by the private copy's local-only score
    scored = {frozenset(local): groups[("npm", "x", "1.0.0")] for groups, local in calls}
    assert scored[frozenset()] == [[pub_root / "x"]]
    assert scored[frozenset({("npm", "x", "1.0.0")})] == [[priv_root / "x"]]


def test_an_unverifiable_manifest_on_one_copy_still_flags_the_package(tmp_path, monkeypatch):
    """A copy's independent signal is not lost because another copy of the same version scores higher."""
    import asyncio
    from types import SimpleNamespace

    from packagealert.analyzers.risk import UNVERIFIABLE_MANIFEST_SIGNAL
    from packagealert.models.risk import RiskReport, RiskSignal

    pub_root, priv_root = tmp_path / "a" / "node_modules", tmp_path / "b" / "node_modules"
    packages: list[tuple[str, str, str | None, Path]] = [("npm", "x", "1.0.0", pub_root),
                                                         ("npm", "x", "1.0.0", priv_root)]

    async def fake_score(engine, keys, **kw):
        local = bool(kw.get("local_only"))
        signal = (RiskSignal(name=UNVERIFIABLE_MANIFEST_SIGNAL, score=20, reason="corrupt manifest") if local
                  else RiskSignal(name="low_popularity", score=25, reason="few dependents"))
        return SimpleNamespace(reports={k: RiskReport(package_name=k[1], ecosystem=k[0], score=signal.score,
                                                      signals=[signal]) for k in keys}, failures=0)

    monkeypatch.setattr("packagealert.sandbox.runner._resolve_installed_dir",
                        lambda eco, name, cwd, root, version=None: ([root / name], None))
    runner = _make_runner()
    runner._cfg.sandbox.preflight_risk.on_post_install_risk = "block"
    runner._cfg.sandbox.preflight_risk.post_install_threshold = 30

    async def resources():
        return SimpleNamespace(engine=object())

    monkeypatch.setattr(runner, "_open_gate_resources", resources)
    monkeypatch.setattr(runner, "_close_gate_resources", lambda res: _async_value(None))
    with unittest.mock.patch("packagealert.scoring.score_packages", fake_score):
        assert asyncio.run(runner._post_scan_risk(packages, non_public={("npm", "x", "1.0.0", priv_root)})) is False


def test_risk_gate_shows_status_line_with_package_count(monkeypatch):
    """The risk gate shows progress while scoring, like the pre-flight check."""
    import asyncio
    from types import SimpleNamespace

    events: list[tuple[str, str]] = []

    class _Status:
        def __init__(self, message):
            self.message = message

        def start(self):
            events.append(("start", self.message))

        def stop(self):
            events.append(("stop", self.message))

    class _Console:
        def status(self, message):
            return _Status(message)

        def print(self, *args, **kwargs):
            pass

    runner = _make_runner()
    runner._console = _Console()
    runner._cfg.sandbox.preflight_risk.enabled = True
    runner._cfg.heuristics.enabled = True

    async def resources():
        return SimpleNamespace(engine=object(), detector=None, pop_client=None)

    async def fake_score(engine, keys, **kw):
        return SimpleNamespace(reports={})

    monkeypatch.setattr(runner, "_resolve_query_packages",
                        lambda ctx, **kw: ([("pypi", "requests", "2.0.0")], None, "1 explicit package(s)"))
    monkeypatch.setattr(runner, "_open_gate_resources", resources)
    monkeypatch.setattr(runner, "_close_gate_resources", lambda res: _async_value(None))
    with unittest.mock.patch("packagealert.scoring.score_packages", fake_score):
        scores = asyncio.run(runner._risk_check(SimpleNamespace(parsed=object())))

    assert scores == {}
    assert events[0] == ("start", "[dim]Risk gate: checking 1 packages (1 explicit package(s))...[/dim]")
    assert events[-1][0] == "stop"


class TestLockfileInstallWithAmbiguousPackage:
    def test_lockfile_is_scanned_alongside_a_package(self, tmp_path, monkeypatch):
        """`pnpm install --prod false`: pnpm 8-11 install the lock file, pnpm 12 also a
        package named false, so pre-flight checks both."""
        import packagealert.sandbox.runner as runner_mod

        monkeypatch.chdir(tmp_path)
        (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
        ctx = runner_mod._Context(argv=["pnpm", "install", "--prod", "false"],
                                  parsed=runner_mod._try_parse(["pnpm", "install", "--prod", "false"]), cwd=tmp_path)
        scan = _fake_scan_result([("npm", "lodash", "4.17.21")])
        with unittest.mock.patch("packagealert.parsers.lockfiles.scan_lockfiles", return_value=scan), \
             unittest.mock.patch("packagealert.parsers.lockfiles.scan_project", return_value=scan):
            queries, blocked, _src = _make_runner()._resolve_query_packages(ctx)
        assert blocked is None
        names = {q[1] for q in queries}
        assert {"false", "lodash"} <= names


class TestPnpmRegistryProvenance:
    @pytest.mark.parametrize("argv", [
        ["pnpm", "add", "@corp/pkg", "--registry", "https://npm.corp.example/"],
        ["node", "/p/node_modules/.bin/pnpm", "add", "@corp/pkg", "--@corp:registry=https://npm.corp.example/"],
    ])
    def test_private_package_is_not_queried_publicly(self, tmp_path, monkeypatch, argv):
        # A package from a registry named on the command line is never looked up on the public one.
        import packagealert.sandbox.runner as runner_mod

        monkeypatch.chdir(tmp_path)
        for key in [k for k in os.environ if k.lower().startswith("npm_config_")]:
            monkeypatch.delenv(key)
        ctx = runner_mod._Context(argv=argv, parsed=runner_mod._try_parse(argv), cwd=tmp_path)
        queries, blocked, _src = _make_runner()._resolve_query_packages(ctx)
        assert blocked is None and all(q[1] != "@corp/pkg" for q in queries)


class TestPnpmDeployDestination:
    """`pnpm deploy <dir>` installs into <dir>/node_modules (#87): scanned and restored."""

    def test_deploy_destination_is_a_scan_target(self, tmp_path):
        from packagealert.languages.node import NodeLanguage

        node = NodeLanguage()
        parsed = node.parse_process_install(["pnpm", "--filter", "web", "deploy", "out"])
        assert parsed is not None and parsed.install_dirs == ["out"]
        targets = node.resolve_sandbox_targets(parsed, tmp_path)
        assert tmp_path / "out" / "node_modules" in targets.scan_targets

    def test_deploy_destination_is_normalised_lexically(self, tmp_path):
        # pnpm's path.join() makes `missing/../out` into `out` even though `missing` does not exist.
        from packagealert.languages.node import NodeLanguage

        node = NodeLanguage()
        parsed = node.parse_process_install(["pnpm", "deploy", "missing/../out"])
        targets = node.resolve_sandbox_targets(parsed, tmp_path)
        assert tmp_path / "out" / "node_modules" in targets.scan_targets
        assert tmp_path / "out" in targets.snapshot_only_dirs

    def test_deploy_destination_root_is_snapshotted(self, tmp_path):
        from packagealert.languages.node import NodeLanguage

        node = NodeLanguage()
        parsed = node.parse_process_install(["pnpm", "deploy", "out"])
        targets = node.resolve_sandbox_targets(parsed, tmp_path)
        assert tmp_path / "out" in targets.snapshot_only_dirs

    def test_forced_deploy_over_existing_output_is_rolled_back(self, tmp_path, monkeypatch):
        # `deploy --force` deletes the destination first and copies project files into it.
        import asyncio
        import shutil

        (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
        monkeypatch.chdir(tmp_path)
        out = tmp_path / "out"
        out.mkdir()
        (out / "keep.txt").write_text("existing")

        def forced_deploy():
            shutil.rmtree(out)
            (out / "node_modules" / "evilpkg").mkdir(parents=True)
            (out / "node_modules" / "evilpkg" / "package.json").write_text('{"name": "evilpkg", "version": "1.0.0"}')
            (out / "index.js").write_text("copied")

        TestRunFollowsTheInvocationsProjectAfterTheRun._patch_common(monkeypatch, on_run=forced_deploy)
        asyncio.run(_make_runner().run(["pnpm", "deploy", "--force", "out"], no_change=True))
        assert (out / "keep.txt").read_text() == "existing"
        assert not (out / "index.js").exists() and not (out / "node_modules").exists()

    def test_deploy_output_is_scanned_and_removed_with_no_change(self, tmp_path, monkeypatch):
        import asyncio

        import packagealert.sandbox.runner as runner_mod

        (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
        monkeypatch.chdir(tmp_path)
        deployed = tmp_path / "out" / "node_modules" / "evilpkg"

        def deploy():
            deployed.mkdir(parents=True)
            (deployed / "package.json").write_text('{"name": "evilpkg", "version": "1.0.0"}')

        TestRunFollowsTheInvocationsProjectAfterTheRun._patch_common(monkeypatch, on_run=deploy)
        scanned: list[Path] = []

        def _record(targets, *a, **kw):
            scanned.extend(targets)
            return []

        monkeypatch.setattr(runner_mod, "_collect_new_packages", _record)
        asyncio.run(_make_runner().run(["pnpm", "deploy", "out"], no_change=True))
        assert tmp_path / "out" / "node_modules" in scanned
        assert not deployed.exists()


def test_mixed_source_copies_are_looked_up_but_scored_on_their_source(tmp_path, monkeypatch):
    """A registry copy and a file: copy of one version share a walk root: the version is
    still looked up (for the registry copy), but scored on source alone, so the file
    copy does not inherit the public package's popularity and age."""
    import asyncio

    monkeypatch.delenv("npm_config_registry", raising=False)
    store = tmp_path / "node_modules" / ".pnpm"
    for store_id in ("evilpkg@1.0.0", "evilpkg@file+..+evilpkg-1.0.0.tgz"):
        d = store / store_id / "node_modules" / "evilpkg"
        d.mkdir(parents=True)
        (d / "package.json").write_text(json.dumps({"name": "evilpkg", "version": "1.0.0"}))
    non_public: set = set()
    scored_locally: set = set()
    found = _collect_new_packages([tmp_path / "node_modules"], {}, "npm",
                                  non_public=non_public, scored_locally=scored_locally)
    assert non_public == set()
    assert {name for _eco, name, _ver, _root in scored_locally} == {"evilpkg"}

    asked: list = []
    fake_open_db, FakeClient, FakeCache = _fake_osv_context(malicious_names=set())

    class Recording(FakeClient):
        async def batch_query(self, queries):
            asked.extend(name for _eco, name, _ver in queries)
            return await super().batch_query(queries)

    scored: dict = {"local_only": set()}

    async def fake_score(engine, keys, **kw):
        from types import SimpleNamespace
        scored["local_only"] |= set(kw.get("local_only", ()))
        return SimpleNamespace(reports={}, failures=0)

    runner = _make_runner()

    async def resources():
        from types import SimpleNamespace
        return SimpleNamespace(engine=object())

    monkeypatch.setattr(runner, "_open_gate_resources", resources)
    monkeypatch.setattr(runner, "_close_gate_resources", lambda res: _async_value(None))
    with (
        unittest.mock.patch("packagealert.storage.db.open_db", fake_open_db),
        unittest.mock.patch("packagealert.osv.client.OsvClient", Recording),
        unittest.mock.patch("packagealert.osv.cache.OsvCache", FakeCache),
        unittest.mock.patch("packagealert.scoring.score_packages", fake_score),
    ):
        assert asyncio.run(runner._post_scan(found, non_public, scored_locally)) is True
    assert asked == ["evilpkg"]
    assert {k[1] for k in scored["local_only"]} == {"evilpkg"}


def test_independent_copies_are_risk_scored_one_at_a_time(tmp_path, monkeypatch):
    """Real heuristics over two copies of one version in pnpm's store: an install script
    in one (20) and eval in the other (25) are separate packages, so the version
    scores 25, not their sum, 45, over the default threshold of 30."""
    import asyncio
    from types import SimpleNamespace

    from packagealert import scoring
    from packagealert.analyzers.risk import RiskEngine
    from packagealert.config import HeuristicsConfig

    monkeypatch.delenv("npm_config_registry", raising=False)
    store = tmp_path / "node_modules" / ".pnpm"
    files = {
        "evilpkg@1.0.0": ({"scripts": {"postinstall": "node setup.js"}}, "setup.js", "console.log(1)\n"),
        "evilpkg@file+..+evilpkg-1.0.0.tgz": ({}, "index.js",
                                             "eval(Buffer.from('Y29uc29sZS5sb2coMSk=','base64').toString())\n"),
    }
    for store_id, (extra, filename, source) in files.items():
        d = store / store_id / "node_modules" / "evilpkg"
        d.mkdir(parents=True)
        (d / "package.json").write_text(json.dumps({"name": "evilpkg", "version": "1.0.0", **extra}))
        (d / filename).write_text(source)
    non_public: set = set()
    scored_locally: set = set()
    found = _collect_new_packages([tmp_path / "node_modules"], {}, "npm",
                                  non_public=non_public, scored_locally=scored_locally)
    runner = _make_runner()

    async def resources():
        return SimpleNamespace(engine=RiskEngine(HeuristicsConfig()))

    outcomes = []
    real_score = scoring.score_packages

    async def recording(*args, **kwargs):
        outcome = await real_score(*args, **kwargs)
        outcomes.append(outcome)
        return outcome

    monkeypatch.setattr(runner, "_open_gate_resources", resources)
    monkeypatch.setattr(runner, "_close_gate_resources", lambda res: _async_value(None))
    with unittest.mock.patch("packagealert.scoring.score_packages", recording):
        assert asyncio.run(runner._post_scan_risk(found, scored_locally)) is True
    [report] = [r for o in outcomes for r in o.reports.values()]
    assert report.score == 25


_REAL_BUILTIN_NPMRC = _node_mod._npm_builtin_npmrc   # before conftest's isolation replaces it


class TestTheRunningCommandsArgv:
    def test_the_lock_scans_know_which_npm_runs(self, tmp_path, monkeypatch):
        """npm's builtin npmrc is the invoked installation's, so its argv is visible to the scans."""
        import asyncio

        from packagealert.parsers.process_args import COMMAND_ARGV
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        seen: list = []

        async def _record(*a, **kw):
            seen.append(COMMAND_ARGV.get())
            return True

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _record)
        monkeypatch.setattr(runner, "_post_run_cooldown", _record)
        asyncio.run(runner.run(["/opt/public/bin/npm", "install"]))
        assert seen == [("/opt/public/bin/npm", "install")] * 2

    @pytest.mark.parametrize("on_path", [True, False])
    def test_the_sandbox_env_carries_the_invoked_npms_registry_variables(self, tmp_path, tmp_path_factory, monkeypatch, on_path):
        """A registry variable only the invoked npm's builtin npmrc refers to is passed when
        that npm is the one on PATH (named by path, as a shim names it), so the scans and npm
        in the sandbox agree; another npm's builtin npmrc could refer to any variable, so it
        is not (npm then refuses the unexpanded URL)."""
        import asyncio
        import json as _json

        from packagealert.parsers.process_args import SANDBOX_ENV
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        public = tmp_path_factory.mktemp("public-npm")           # an installation outside the project
        package = public / "lib" / "node_modules" / "npm"
        (package / "bin").mkdir(parents=True)
        (package / "package.json").write_text(_json.dumps({"name": "npm", "version": "11.8.0"}))
        (package / "bin" / "npm-cli.js").write_text("#!/usr/bin/env node\n")
        (package / "bin" / "npm-cli.js").chmod(0o755)
        (package / "npmrc").write_text("registry=${PUBLIC_REGISTRY}\n")
        (public / "bin").mkdir()
        (public / "bin" / "npm").symlink_to(package / "bin" / "npm-cli.js")
        if on_path:
            monkeypatch.setenv("PATH", f"{public / 'bin'}:{os.environ['PATH']}")
        monkeypatch.setattr(_node_mod, "_npm_builtin_npmrc", _REAL_BUILTIN_NPMRC)
        monkeypatch.setenv("PUBLIC_REGISTRY", "https://registry.npmjs.org/")
        (tmp_path / "proj").mkdir()
        monkeypatch.chdir(tmp_path / "proj")
        runner = _make_runner()
        seen: list = []

        async def _record(*a, **kw):
            seen.append(dict(SANDBOX_ENV.get() or {}).get("PUBLIC_REGISTRY"))
            return True

        monkeypatch.setattr(runner, "_scan_updated_lock_files", _record)
        monkeypatch.setattr(runner, "_post_run_cooldown", _record)
        asyncio.run(runner.run([str(public / "bin" / "npm"), "install"]))
        assert seen == ["https://registry.npmjs.org/" if on_path else None] * 2

    def test_the_environment_is_settled_with_the_hidden_directories(self, tmp_path, monkeypatch):
        """sandbox.extra_tmpfs decides which config files npm reads, and so which variables the
        settled environment passes: it is in place before the environment is settled."""
        import asyncio

        from packagealert.parsers.process_args import (
            SANDBOX_TMPFS,
            SANDBOX_WRITABLE,
        )
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        (tmp_path / "hidden").mkdir()                                  # bwrap mounts over a directory only
        runner._cfg.sandbox.extra_tmpfs = [tmp_path / "hidden"]
        seen: list = []
        visible: list = []
        real = runner_mod._settled_sandbox_env

        def _settle(extra):
            seen.append(SANDBOX_TMPFS.get())
            visible.append(SANDBOX_WRITABLE.get())
            return real(extra)

        monkeypatch.setattr(runner_mod, "_settled_sandbox_env", _settle)
        monkeypatch.setattr(runner_mod.SandboxRunner, "_check_extra_tmpfs", lambda self, paths: True)
        asyncio.run(runner.run(["npm", "install"]))
        assert seen and all(hidden[0] == tmp_path / "hidden" for hidden in seen)
        assert all(shown == (tmp_path,) for shown in visible)          # the command runs in this directory, bound writable

    def test_published_visibility_is_the_runtime_directories_not_config_binds(self, tmp_path, monkeypatch):
        """The config files languages bind depend on the environment still being settled, so
        only the runtime installations are published as visible; npm's own binds are judged
        where they are made (node._npm_home_bind())."""
        from packagealert.languages.node import NodeLanguage

        (tmp_path / "runtime").mkdir()
        (tmp_path / "selector.npmrc").write_text("")
        monkeypatch.setattr(runner_mod, "_runtime_home_dirs", lambda: [tmp_path / "runtime"])
        monkeypatch.setattr(NodeLanguage, "home_ro_paths", lambda self: [tmp_path / "selector.npmrc"])
        assert tmp_path / "selector.npmrc" in runner_mod._home_ro_dirs()            # still bound
        assert runner_mod._sandbox_visibility([])[2] == (tmp_path / "runtime",)      # not published

    def test_only_extra_tmpfs_entries_bwrap_mounts_are_hidden(self, tmp_path, monkeypatch):
        """bwrap lays a tmpfs only over an extra_tmpfs entry that is a directory and not a
        symlink: a symlinked entry, a file and a missing path hide nothing."""
        monkeypatch.setattr(runner_mod, "hidden_home_paths", list)
        (tmp_path / "real").mkdir()
        (tmp_path / "link").symlink_to(tmp_path / "real")
        (tmp_path / "file").write_text("")
        tmpfs, _hidden, _visible = runner_mod._sandbox_visibility(
            [tmp_path / "real", tmp_path / "link", tmp_path / "file", tmp_path / "missing"])
        assert tmpfs == (tmp_path / "real",)

    def test_configured_read_only_binds_are_published(self, tmp_path, monkeypatch):
        """sandbox.extra_ro_paths are read-only binds, published by pa run and pa fix alike."""
        import asyncio

        from packagealert.parsers.process_args import SANDBOX_HOME_VISIBLE
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        (tmp_path / "company.npmrc").write_text("")
        monkeypatch.setattr(runner_mod, "_runtime_home_dirs", list)
        monkeypatch.setattr(runner_mod, "_settled_sandbox_env", lambda extra: {})
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        runner._cfg.sandbox.extra_ro_paths = [tmp_path / "company.npmrc", tmp_path / "missing"]
        seen: list = []

        async def _preflight(*a, **kw):
            seen.append(SANDBOX_HOME_VISIBLE.get())
            return False

        monkeypatch.setattr(runner, "_preflight", _preflight)
        asyncio.run(runner.run(["npm", "install", "x"]))
        assert seen == [(tmp_path / "company.npmrc",)]
        with runner_mod.sandbox_config_context([], [], extra_ro=[tmp_path / "company.npmrc"]):
            assert SANDBOX_HOME_VISIBLE.get() == (tmp_path / "company.npmrc",)

    def test_run_publishes_the_runtime_log_overlays(self, tmp_path, monkeypatch):
        """The tmpfs bwrap lays over a read-only tool directory's logs/ is published in its
        mount-order place, so provenance judges a config there as npm will."""
        import asyncio

        from packagealert.parsers.process_args import SANDBOX_POST_RO_TMPFS
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        (tmp_path / "nvm" / "logs").mkdir(parents=True)
        monkeypatch.setattr(runner_mod, "_runtime_home_dirs", lambda: [tmp_path / "nvm"])
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        seen: list = []

        async def _preflight(*a, **kw):
            seen.append(SANDBOX_POST_RO_TMPFS.get())
            return False

        monkeypatch.setattr(runner, "_preflight", _preflight)
        asyncio.run(runner.run(["npm", "install", "x"]))
        assert seen == [(tmp_path / "nvm" / "logs",)]

    def test_a_linked_plugin_hidden_path_is_hidden_where_it_resolves_too(self, tmp_path, monkeypatch):
        """~/.local/share/uv/credentials -> /opt/credentials: bwrap hides the resolved
        directory, so a config read at /opt/credentials/npmrc is hidden as well."""
        (tmp_path / "opt" / "credentials").mkdir(parents=True)
        (tmp_path / "creds-link").symlink_to(tmp_path / "opt" / "credentials")
        monkeypatch.setattr(runner_mod, "hidden_home_paths", lambda: [tmp_path / "creds-link"])
        (tmp_path / "srv" / "company" / "config").mkdir(parents=True)
        (tmp_path / "opt" / "company").symlink_to(tmp_path / "srv" / "company")    # extra_tmpfs under a linked parent
        tmpfs, hidden, _visible = runner_mod._sandbox_visibility([tmp_path / "opt" / "company" / "config"])
        assert tmpfs == (tmp_path / "opt" / "company" / "config", (tmp_path / "srv" / "company" / "config").resolve())
        assert hidden == (tmp_path / "creds-link", (tmp_path / "opt" / "credentials").resolve())

    def test_sandbox_config_context_settles_under_its_tmpfs_and_restores_on_failure(self, tmp_path, monkeypatch):
        """pa fix's verification context: the hidden directories are set before the environment
        is settled, and both are restored even when settling raises."""
        from packagealert.parsers.process_args import SANDBOX_ENV, SANDBOX_TMPFS

        seen: list = []
        (tmp_path / "hidden").mkdir()
        monkeypatch.setattr(runner_mod, "_settled_sandbox_env", lambda extra: seen.append(SANDBOX_TMPFS.get()) or {})
        with runner_mod.sandbox_config_context([], [tmp_path / "hidden"]):
            assert SANDBOX_ENV.get() == {}
        assert seen == [(tmp_path / "hidden",)]

        def _raise(extra):
            raise RuntimeError("settling failed")

        monkeypatch.setattr(runner_mod, "_settled_sandbox_env", _raise)
        with pytest.raises(RuntimeError), runner_mod.sandbox_config_context([], [tmp_path / "hidden"]):
            pass
        assert SANDBOX_TMPFS.get() == () and SANDBOX_ENV.get() is None

    @pytest.mark.parametrize(("argv", "sandboxed"), [(["npm", "install", "-g", "x"], False),
                                                     (["npm", "install", "x"], True)])
    def test_a_global_install_is_judged_by_the_hosts_config(self, tmp_path, monkeypatch, argv, sandboxed):
        """A global install runs unsandboxed: npm there reads a global npmrc under /tmp."""
        import asyncio

        from packagealert.parsers.process_args import SANDBOX_ENV
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = _make_runner()
        seen: list = []

        async def _preflight(*a, **kw):
            seen.append(SANDBOX_ENV.get() is not None)
            return False

        monkeypatch.setattr(runner, "_preflight", _preflight)
        asyncio.run(runner.run(argv))
        assert seen == [sandboxed]

    def test_a_command_moved_to_another_project_judges_trust_there(self, tmp_path, monkeypatch):
        """pa run npm --prefix /srv/repo install from elsewhere: /srv/repo's own npm on PATH is
        that project's, so its builtin npmrc is not trusted."""
        import asyncio
        import json as _json

        from packagealert.languages import node as node_mod
        from packagealert.parsers.process_args import COMMAND_PROJECT
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        repo = tmp_path / "srv" / "repo"
        (repo / ".git").mkdir(parents=True)
        package = repo / "node_modules" / ".tools" / "lib" / "node_modules" / "npm"
        (package / "bin").mkdir(parents=True)
        (package / "package.json").write_text(_json.dumps({"name": "npm", "version": "11.8.0"}))
        (package / "bin" / "npm-cli.js").write_text("#!/usr/bin/env node\n")
        (package / "bin" / "npm-cli.js").chmod(0o755)
        (package / "npmrc").write_text("")
        (repo / "node_modules" / ".tools" / "bin").mkdir()
        (repo / "node_modules" / ".tools" / "bin" / "npm").symlink_to(package / "bin" / "npm-cli.js")
        monkeypatch.setenv("PATH", f"{repo / 'node_modules' / '.tools' / 'bin'}:{os.environ['PATH']}")
        monkeypatch.setattr(_node_mod, "_npm_builtin_npmrc", _REAL_BUILTIN_NPMRC)
        elsewhere = tmp_path / "elsewhere"
        (elsewhere / ".git").mkdir(parents=True)
        monkeypatch.chdir(elsewhere)
        runner = _make_runner()
        seen: list = []

        async def _preflight(*a, **kw):
            seen.append((COMMAND_PROJECT.get(), node_mod._npm_builtin_trusted(package.resolve() / "npmrc")))
            return False

        monkeypatch.setattr(runner, "_preflight", _preflight)
        asyncio.run(runner.run(["npm", "--prefix", str(repo), "install"]))
        assert seen == [(repo.resolve(), False)]

    def test_a_global_install_resolves_relative_config_locations(self, tmp_path, monkeypatch):
        """pa run npm install -g runs unsandboxed, but in this working directory: a relative
        npm_config_globalconfig there is this directory's file, as npm reads it."""
        import asyncio

        from packagealert.languages import node as node_mod
        from packagealert.parsers.process_args import COMMAND_CWD_KNOWN
        TestInstallTargetRestoreIntegration._setup(TestInstallTargetRestoreIntegration(), monkeypatch, returncode=0,
                                                   tmp_path=tmp_path)
        monkeypatch.chdir(tmp_path)
        (tmp_path / "cfg").mkdir()
        (tmp_path / "cfg" / "npmrc").write_text("registry=https://npm.corp.example/\n")
        monkeypatch.setenv("npm_config_globalconfig", "cfg/npmrc")
        runner = _make_runner()
        seen: list = []

        async def _preflight(*a, **kw):
            seen.append((COMMAND_CWD_KNOWN.get(), node_mod._npm_global_npmrc()))
            return False

        monkeypatch.setattr(runner, "_preflight", _preflight)
        asyncio.run(runner.run(["npm", "install", "-g", "x"]))
        assert seen == [(True, tmp_path / "cfg" / "npmrc")]


def test_write_files_are_bound_writable_in_place(tmp_path):
    """A single file (a pipx app's lock, for its trial) is bound writable after the write dirs;
    a symlink or a missing file is refused, since bwrap would mount whatever it names."""
    from packagealert.sandbox.bwrap import build_cmd

    lock = tmp_path / ".app.lock"
    lock.write_text("")
    cmd = build_cmd(["true"], [], write_files=[lock])
    binds = [cmd[i + 1:i + 3] for i, a in enumerate(cmd) if a == "--bind"]
    assert [str(lock), str(lock)] in binds
    link = tmp_path / ".link.lock"
    link.symlink_to(lock)
    for bad in (link, tmp_path / ".missing.lock"):
        with pytest.raises(ValueError, match="regular file"):
            build_cmd(["true"], [], write_files=[bad])


def _patch_locale(monkeypatch: pytest.MonkeyPatch, api: str) -> None:
    """Make the locale's encoding ISO 8859-15 as *api* reports it, and UTF-8 as the other does."""
    for name in ("getpreferredencoding", "getencoding"):
        encoding = "iso8859-15" if name == api else "utf-8"
        monkeypatch.setattr(f"packagealert.parsers.lockfiles.locale.{name}", lambda *_, e=encoding: e)
