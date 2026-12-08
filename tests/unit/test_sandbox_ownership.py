"""The host-side port of pipx 1.19.3's ownership rule, and when the sandbox runs as the overflow uid."""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from packagealert.sandbox import ownership, runner
from packagealert.sandbox.bwrap import RootLayout

_SYSTEM = Path("/usr/bin/env")


def _private(*paths: Path) -> None:
    """Writable by the user alone, whatever the umask made them."""
    for p in paths:
        p.chmod(stat.S_IMODE(p.lstat().st_mode) & ~(stat.S_IWGRP | stat.S_IWOTH))


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "t"
    (root / "dir").mkdir(parents=True)
    (root / "dir" / "file").write_text("")
    _private(tmp_path, root, root / "dir", root / "dir" / "file")
    return root


def test_a_path_only_the_user_can_change_passes(tree: Path) -> None:
    assert ownership.changeable_by_others(tree / "dir" / "file") is None


def test_a_missing_path_is_judged_by_its_existing_ancestors(tree: Path) -> None:
    assert ownership.changeable_by_others(tree / "dir" / "missing" / "deeper") is None
    (tree / "dir").chmod(0o775)
    assert ownership.changeable_by_others(tree / "dir" / "missing") == tree / "dir"


@pytest.mark.parametrize("mode", [0o664, 0o646])
def test_a_group_or_other_writable_file_is_changeable(tree: Path, mode: int) -> None:
    (tree / "dir" / "file").chmod(mode)
    assert ownership.changeable_by_others(tree / "dir" / "file") == tree / "dir" / "file"


def test_a_writable_ancestor_is_changeable(tree: Path) -> None:
    (tree / "dir").chmod(0o777)
    assert ownership.changeable_by_others(tree / "dir" / "file") == tree / "dir"


def test_a_sticky_directory_protects_what_is_below_it_but_not_itself(tree: Path) -> None:
    (tree / "dir").chmod(0o1777)
    assert ownership.changeable_by_others(tree / "dir" / "file") is None
    assert ownership.changeable_by_others(tree / "dir") == tree / "dir"


def test_a_links_target_is_checked(tree: Path) -> None:
    target = tree / "target"
    target.mkdir()
    (target / "python").write_text("")
    _private(target / "python")
    target.chmod(0o777)
    (tree / "dir" / "python").symlink_to(target / "python")
    assert ownership.changeable_by_others(tree / "dir" / "python") == target
    target.chmod(0o755)
    assert ownership.changeable_by_others(tree / "dir" / "python") is None


def test_a_link_in_an_ancestor_is_followed(tree: Path) -> None:
    target = tree / "target"
    (target / "bin").mkdir(parents=True)
    target.chmod(0o777)
    _private(target / "bin")
    (tree / "dir" / "venv").symlink_to(target)
    assert ownership.changeable_by_others(tree / "dir" / "venv" / "bin" / "python") == target


def test_a_relative_link_resolves_from_its_own_directory(tree: Path) -> None:
    (tree / "other").mkdir()
    (tree / "other" / "python").write_text("")
    _private(tree / "other" / "python")
    (tree / "other").chmod(0o777)
    (tree / "dir" / "python").symlink_to("../other/python")
    # As pipx reports it: the link's directory joined with its target, not normalised.
    assert ownership.changeable_by_others(tree / "dir" / "python") == tree / "dir" / ".." / "other"


def test_a_link_loop_ends(tree: Path) -> None:
    (tree / "dir" / "a").symlink_to("b")
    (tree / "dir" / "b").symlink_to("a")
    assert ownership.changeable_by_others(tree / "dir" / "a") is None


def test_another_accounts_location_is_changeable(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The user's own files, as another user (euid not theirs) sees them."""
    me = os.geteuid()
    monkeypatch.setattr(ownership.os, "geteuid", lambda: me + 1)
    first = next(p for p in [tree / "dir" / "file", *(tree / "dir" / "file").parents]
                 if p.lstat().st_uid == me)
    assert ownership.changeable_by_others(tree / "dir" / "file") is not None
    assert ownership.changeable_by_others(tree / "dir" / "file") == first


@pytest.mark.skipif(not _SYSTEM.exists() or _SYSTEM.stat().st_uid != 0, reason="needs a root-owned /usr/bin/env")
def test_roots_location_is_not_changeable() -> None:
    assert ownership.changeable_by_others(_SYSTEM) is None


@pytest.mark.skipif(not _SYSTEM.exists() or _SYSTEM.stat().st_uid != 0, reason="needs a root-owned /usr/bin/env")
def test_the_overflow_uid_is_needed_only_for_a_location_the_sandbox_does_not_own() -> None:
    visited = [location for location, _, _ in ownership._locations(_SYSTEM)]
    assert ownership.needs_overflow_identity([_SYSTEM], frozenset())
    assert not ownership.needs_overflow_identity([_SYSTEM], frozenset(visited))
    assert ownership.needs_overflow_identity([_SYSTEM], frozenset(visited[1:]))


def test_the_users_own_paths_never_need_the_overflow_uid(tree: Path) -> None:
    mine = tree / "dir" / "file"
    others = frozenset(p for p in mine.parents if p.lstat().st_uid != os.geteuid())
    assert not ownership.needs_overflow_identity([mine], others)


# --- the runner's choice ---------------------------------------------------------------------------

@pytest.fixture
def layout(monkeypatch: pytest.MonkeyPatch) -> None:
    """A root layout owning only the root itself."""
    monkeypatch.setattr(runner, "root_layout", lambda home: RootLayout([], frozenset({Path("/")})))


def _identity(paths: list[Path], *, argv: list[str] | None = None, env: dict[str, str] | None = None,
              cwd: Path = Path("/"), incomplete: bool = False, fallbacks: list[Path] | None = None):
    """runner._sandbox_identity() for a command checking the owners of *paths*, and of
    *fallbacks* only in some runs."""
    from types import SimpleNamespace

    ctx = SimpleNamespace(owner_checked=paths, owner_checks_incomplete=incomplete,
                          owner_checked_fallbacks=fallbacks or [], cwd=cwd)
    asm = SimpleNamespace(argv=["pipx", *(argv or [])], env=env or {})
    return runner._sandbox_identity(ctx, asm)  # type: ignore[arg-type]


def _owned_by_another(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """Show *path* (to lstat) as owned by an account other than root and the user."""
    lstat = Path.lstat

    def fake(self: Path) -> os.stat_result:
        st = lstat(self)
        if self != path:
            return st
        fields = list(st)
        fields[stat.ST_UID] = os.geteuid() + 7
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", fake)


_ROOT_OWNED = pytest.mark.skipif(not _SYSTEM.exists() or _SYSTEM.stat().st_uid != 0,
                                 reason="needs a root-owned /usr/bin/env")


@_ROOT_OWNED
def test_a_fallback_interpreter_is_checked_for_another_owner_but_needs_no_overflow_uid(
        layout: None, tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An interpreter pipx uses only when a package rules out its own is checked for an owner the
    overflow uid would hide, but a root-owned one is no reason to run as it."""
    mine = tree / "dir" / "file"
    with monkeypatch.context() as m:  # a layout owning the way to mine
        m.setattr(runner, "root_layout", lambda home: RootLayout([], frozenset(mine.parents)))
        with _identity([mine]) as identity:
            assert identity is None
        with _identity([mine], fallbacks=[_SYSTEM]) as identity:
            assert identity is None
    with _identity([mine, _SYSTEM], fallbacks=[mine]) as identity:
        assert identity is not None
    _owned_by_another(monkeypatch, mine)
    with _identity([_SYSTEM], fallbacks=[mine]) as identity:
        assert identity is None


def test_no_owner_checked_paths_run_as_the_user(layout: None) -> None:
    with _identity([]) as identity:
        assert identity is None


@_ROOT_OWNED
def test_a_root_owned_path_runs_as_the_overflow_uid(layout: None, tree: Path) -> None:
    with _identity([tree / "dir" / "file", _SYSTEM]) as identity:
        assert identity is not None
        files = (identity.passwd, identity.group)
        assert all(f.is_file() for f in files)
        import pwd

        name = identity.passwd.read_text().splitlines()[0].split(":")
        assert name[2] == str(identity.uid) and name[5] == pwd.getpwuid(os.getuid()).pw_dir
    assert not any(f.exists() for f in files)


@_ROOT_OWNED
def test_a_group_writable_path_is_shown_as_it_is(layout: None, tree: Path) -> None:
    """Running as the overflow uid changes only who owns a path, not its mode, so the command
    still refuses a location others can write, as it would on the host."""
    (tree / "dir").chmod(0o775)
    with _identity([tree / "dir" / "file", _SYSTEM]) as identity:
        assert identity is not None


@_ROOT_OWNED
@pytest.mark.parametrize("where", ["checked", "argument", "environment", "config"])
def test_a_path_another_account_owns_runs_as_the_user(layout: None, tree: Path, monkeypatch: pytest.MonkeyPatch,
                                                      where: str) -> None:
    """Running as the overflow uid would show it as the user's: whether the command checks it
    (SandboxTargets.owner_checked), an argument or an installer's variable names it, or uv would
    find its configuration walking up from one, the command runs as the user and refuses it."""
    theirs = tree / "dir"
    source = theirs / "file"
    if where == "config":
        (tree / "pyproject.toml").write_text("")
        _owned_by_another(monkeypatch, tree / "pyproject.toml")
    else:
        _owned_by_another(monkeypatch, theirs)
    checked = [_SYSTEM, source] if where == "checked" else [_SYSTEM]
    argv = ["install", f"--pip-args=--find-links {source}"] if where in ("argument", "config") else []
    env = {"PIP_FIND_LINKS": f"file://{source}"} if where == "environment" else {}
    with _identity(checked, argv=argv, env=env) as identity:
        assert identity is None
    with _identity([_SYSTEM], argv=["install", "cowsay"], env={"PATH": str(source)}) as identity:
        assert identity is not None, "only the installers' variables count"


@_ROOT_OWNED
def test_a_pip_wheel_another_account_owns_runs_as_the_user(layout: None, tree: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """pipx checks each pip wheel in a --find-links directory when it repairs its shared pip: one
    another account owns, in a directory of the user's, rules the overflow uid out."""
    wheel = tree / "dir" / "pip-24.0-py3-none-any.whl"
    wheel.write_text("")
    _private(wheel)
    argv = ["install", f"--pip-args=--find-links {tree / 'dir'}"]
    with _identity([_SYSTEM], argv=argv) as identity:
        assert identity is not None
    _owned_by_another(monkeypatch, wheel)
    with _identity([_SYSTEM], argv=argv) as identity:
        assert identity is None


def test_pip_wheels(tmp_path: Path) -> None:
    (tmp_path / "pip-24.0-py3-none-any.whl").write_text("")
    (tmp_path / "six-1.16.0-py2.py3-none-any.whl").write_text("")
    assert ownership.pip_wheels([tmp_path, tmp_path / "missing", tmp_path / "pip-24.0-py3-none-any.whl"]) == [
        tmp_path / "pip-24.0-py3-none-any.whl"]


@_ROOT_OWNED
def test_an_unlisted_check_never_runs_as_the_overflow_uid(layout: None) -> None:
    """A plugin that could not list every path the command checks (an unreadable pipx record)."""
    with _identity([_SYSTEM], incomplete=True) as identity:
        assert identity is None


@_ROOT_OWNED
def test_a_value_naming_an_unparseable_path_never_runs_as_the_overflow_uid(layout: None, tree: Path) -> None:
    """What it names is not known, so neither is who owns it: the command runs as the user, and
    one whose way leads through a directory the sandbox creates is refused."""
    from types import SimpleNamespace

    with _identity([_SYSTEM], argv=["install", "--pip-args=--find-links file://["]) as identity:
        assert identity is None
    ctx = SimpleNamespace(owner_checked=[_SYSTEM], owner_checks_incomplete=False, owner_checked_fallbacks=[], cwd=tree)
    asm = SimpleNamespace(argv=["pipx", "install", "--pip-args=-f file://["], env={}, home_ro=[], write_dirs=[],
                          transient_dirs=[], writable_binds=[], extra_tmpfs=[], hidden=[])
    why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
    assert why is not None and "cannot parse" in why and "file://[" not in why


def test_paths_the_sandbox_shows_as_the_users_run_as_the_user(layout: None, tree: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    mine = tree / "dir" / "file"
    own = frozenset({Path("/"), *(p for p in mine.parents if p.lstat().st_uid != os.geteuid())})
    monkeypatch.setattr(runner, "root_layout", lambda home: RootLayout([], own))
    with _identity([mine]) as identity:
        assert identity is None


@_ROOT_OWNED
def test_a_root_owned_path_an_argument_names_runs_as_the_overflow_uid(layout: None, tree: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """pipx checks the owners of what its arguments and the installers' variables name too: a
    root-owned --find-links directory outside $HOME needs the overflow uid even when everything
    the plugin names is the sandbox's own."""
    mine = tree / "dir" / "file"
    own = frozenset({Path("/"), *(p for p in mine.parents if p.lstat().st_uid != os.geteuid())})
    monkeypatch.setattr(runner, "root_layout", lambda home: RootLayout([], own))
    with _identity([mine]) as identity:
        assert identity is None
    with _identity([mine], argv=["install", f"--pip-args=--find-links {_SYSTEM.parent}"]) as identity:
        assert identity is not None
    with _identity([mine], env={"PIP_FIND_LINKS": str(_SYSTEM.parent)}) as identity:
        assert identity is not None


# --- what the sandbox creates itself ---------------------------------------------------------------

def test_a_directory_the_sandbox_creates_is_refused_when_another_account_owns_it(
        tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """$HOME and the directories between it and what is bound there are the sandbox's: the user's,
    with the host's mode. One another account owns on the host would look like the user's."""
    from types import SimpleNamespace

    home = tree / "dir"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    bound = home / "a" / "b" / "pipx"
    bound.mkdir(parents=True)
    ctx = SimpleNamespace(owner_checked=[bound / "venvs"], owner_checks_incomplete=False, owner_checked_fallbacks=[], cwd=tree)
    asm = SimpleNamespace(argv=["pipx"], env={}, home_ro=[bound], write_dirs=[], transient_dirs=[],
                          writable_binds=[], extra_tmpfs=[], hidden=[])
    assert runner._concealed_by_sandbox(ctx, asm, []) is None  # type: ignore[arg-type]
    for theirs in (home, home / "a", home / "a" / "b"):
        with monkeypatch.context() as m:
            _owned_by_another(m, theirs)
            why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
            assert why is not None and f"owns {theirs} " in why
    with monkeypatch.context() as m:
        _owned_by_another(m, bound)
        assert runner._concealed_by_sandbox(ctx, asm, []) is None, "bound from the host, its owner shows"  # type: ignore[arg-type]
    asm.transient_dirs = [bound / "venvs"]
    (bound / "venvs").mkdir()
    with monkeypatch.context() as m:
        _owned_by_another(m, bound / "venvs")
        why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
        assert why is not None and f"owns {bound / 'venvs'} " in why, "a private directory takes its place"
    ctx.owner_checked = []
    with monkeypatch.context() as m:
        _owned_by_another(m, home)
        assert runner._concealed_by_sandbox(ctx, asm, []) is None, "only for a command that checks owners"  # type: ignore[arg-type]


def test_a_directory_the_sandbox_creates_under_another_tmpfs_is_refused_when_another_account_owns_it(
        tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """/tmp's tmpfs and each one mounted over a path hide the host's directories as $HOME's does."""
    import shutil
    import tempfile
    from types import SimpleNamespace

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tree / "dir"))
    scratch = Path(tempfile.mkdtemp(dir="/tmp"))
    try:
        team = scratch / "team"
        (team / "w").mkdir(parents=True)
        over = tree / "over"
        (over / "shared" / "w").mkdir(parents=True)
        for bound, theirs, tmpfs in ((team / "w", team, []), (over / "shared" / "w", over / "shared", [over])):
            ctx = SimpleNamespace(owner_checked=[bound / "venvs"], owner_checks_incomplete=False, owner_checked_fallbacks=[], cwd=tree)
            asm = SimpleNamespace(argv=["pipx"], env={}, home_ro=[], write_dirs=[bound], transient_dirs=[],
                                  writable_binds=[], extra_tmpfs=tmpfs, hidden=[])
            assert runner._concealed_by_sandbox(ctx, asm, []) is None  # type: ignore[arg-type]
            with monkeypatch.context() as m:
                _owned_by_another(m, theirs)
                why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
                assert why is not None and f"owns {theirs} " in why
    finally:
        shutil.rmtree(scratch)


def test_a_link_another_account_owns_mounted_over_in_home_is_refused(
        tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pipx refuses a path through a link another account owns; bwrap makes a link it mounts over
    in a tmpfs a directory showing its target's owner, so such a command is refused."""
    from types import SimpleNamespace

    home = tree / "dir"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    (home / "real-pipx" / "venvs").mkdir(parents=True)
    link = home / "pipx"
    link.symlink_to(home / "real-pipx")
    ctx = SimpleNamespace(owner_checked=[link / "venvs"], owner_checks_incomplete=False, owner_checked_fallbacks=[], cwd=tree)
    for where in ("home_ro", "write_dirs"):
        asm = SimpleNamespace(argv=["pipx"], env={}, home_ro=[], write_dirs=[], transient_dirs=[],
                              writable_binds=[], extra_tmpfs=[], hidden=[])
        setattr(asm, where, [link])
        assert runner._concealed_by_sandbox(ctx, asm, []) is None  # type: ignore[arg-type]
        with monkeypatch.context() as m:
            _owned_by_another(m, link)
            why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
            assert why is not None and f"owns {link} " in why


def test_a_directory_created_under_a_linked_home_named_through_its_target_is_refused(
        tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """$HOME's tmpfs is mounted where its link leads, so a directory between that place and what
    is mounted there, named through the target, is the sandbox's too. Outside /tmp, whose own
    tmpfs would cover it."""
    import shutil
    import tempfile
    from types import SimpleNamespace

    if not os.access("/dev/shm", os.W_OK):
        pytest.skip("needs a writable /dev/shm")
    base = Path(tempfile.mkdtemp(dir="/dev/shm"))
    try:
        real = base / "srv-me"
        pipx = real / "shared" / "pipx"
        pipx.mkdir(parents=True)
        home = base / "home"
        home.symlink_to(real)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        ctx = SimpleNamespace(owner_checked=[pipx / "venvs"], owner_checks_incomplete=False, owner_checked_fallbacks=[], cwd=tree)
        asm = SimpleNamespace(argv=["pipx"], env={}, home_ro=[pipx], write_dirs=[], transient_dirs=[],
                              writable_binds=[], extra_tmpfs=[], hidden=[])
        assert runner._concealed_by_sandbox(ctx, asm, []) is None  # type: ignore[arg-type]
        with monkeypatch.context() as m:
            _owned_by_another(m, real / "shared")
            why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
            assert why is not None and f"owns {real / 'shared'} " in why
    finally:
        shutil.rmtree(base)


def test_the_directories_the_sandbox_creates_in_home() -> None:
    from packagealert.sandbox.bwrap import created_home_dirs

    home = Path("/h")
    got = created_home_dirs(home, [home / ".local" / "share" / "pipx", home / ".local" / "share" / "pipx" / "v",
                                   home / ".cache" / "pip", Path("/elsewhere"), home])
    assert got[0] == home and got[-1] == home / ".local" / "share", "top down"
    assert set(got) == {home, home / ".cache", home / ".local", home / ".local" / "share"}


# --- the paths a value may name --------------------------------------------------------------------

def test_named_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/h")
    (tmp_path / "reqs.txt").write_text("")
    (tmp_path / "pkg").mkdir()
    got = ownership.named_paths([
        "--pip-args=--find-links /srv/w -r reqs.txt", "--index-url=file:///srv/i%20x",
        "name=file:///srv/named", "git+file:///srv/repo@v1", "./pkg[cli]", "~/w", "a,/srv/c",
        "cowsay", "https://example.org/simple", "",
    ], tmp_path)
    # A bare word naming nothing (cowsay) stands for its nearest existing ancestor, the base.
    assert set(got) == {Path("/srv/w"), tmp_path / "reqs.txt", Path("/srv/i x"), Path("/srv/named"),
                        Path("/srv/repo"), tmp_path / "pkg", Path("/h/w"), Path("/srv/c"), tmp_path}


@pytest.mark.parametrize("values", [
    ["--pip-args='--find-links /srv/wheels'"],
    ["--pip-args", "'--find-links /srv/wheels'"],
    ["--pip-args='--find-links=/srv/wheels -c /srv/c.txt'"],
])
def test_named_paths_splits_a_quoted_pip_args_value_as_pipx_does(tmp_path: Path, values: list[str]) -> None:
    """pipx drops a pair of single quotes wrapping a --pip-args value before splitting it, so
    what was a single shell word reaches pip as several arguments."""
    got = ownership.named_paths(values, tmp_path)
    assert Path("/srv/wheels") in got
    if "/srv/c.txt" in values[0]:
        assert Path("/srv/c.txt") in got


def test_named_paths_reads_a_short_options_attached_value(tmp_path: Path) -> None:
    """pip and uv take a short option's value attached, alone or after a cluster of flags."""
    (tmp_path / "reqs.txt").write_text("")
    got = ownership.named_paths(["--pip-args=-f/srv/wheels", "--pip-args=-qf/srv/q -rreqs.txt", "-c/srv/c.txt"],
                                tmp_path)
    assert {Path("/srv/wheels"), Path("/srv/q"), tmp_path / "reqs.txt", Path("/srv/c.txt")} <= set(got)


def test_named_paths_keeps_a_quoted_names_spaces(tmp_path: Path) -> None:
    """A quoted value may end in a space, which is part of the name: it is read as written, and
    trimmed."""
    got = ownership.named_paths(["--pip-args=-f '/srv/wheels '"], tmp_path)
    assert {Path("/srv/wheels "), Path("/srv/wheels")} <= set(got)


def test_named_paths_keeps_a_names_brackets(tmp_path: Path) -> None:
    """A directory's name may end in brackets, which a requirement would read as its extras: it is
    read both ways."""
    got = ownership.named_paths(["--pip-args=--find-links '/srv/wheels[private]'"], tmp_path)
    assert {Path("/srv/wheels[private]"), Path("/srv/wheels")} <= set(got)


def test_named_paths_reads_a_path_as_it_resolves(tmp_path: Path) -> None:
    """pipx resolves a path before checking it, so ``missing/../wheels`` is ``wheels`` there, and a
    link is its target."""
    (tmp_path / "wheels").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "wheels")
    got = ownership.named_paths(["--pip-args=-f missing/../wheels", "--pip-args=-f link"], tmp_path)
    assert {tmp_path / "wheels", tmp_path / "link"} <= set(got)
    assert tmp_path / "missing" / ".." / "wheels" not in got


def test_named_paths_reads_a_direct_reference_without_spaces(tmp_path: Path) -> None:
    """A recorded source may be ``name@url``, whose URL pipx takes out before checking it."""
    got = ownership.named_paths(["demo@file:///srv/foreign.whl", "vcs@git+file:///srv/repo@v1"], tmp_path)
    assert {Path("/srv/foreign.whl"), Path("/srv/repo")} <= set(got)


def test_named_paths_reads_a_file_url_as_pipx_does(tmp_path: Path) -> None:
    """A VCS URL's revision is taken off before its path is decoded (``%40`` is part of the
    name); a ``file:`` URL naming a host is that path under the host; a relative one is relative
    to the directory the tool runs in."""
    (tmp_path / "wheelhouse").mkdir()
    got = ownership.named_paths(["git+file:///srv/a%40b", "git+file:///srv/c%40d@v1",
                                 "file://srv/x.whl", "--find-links=file:wheelhouse"], tmp_path)
    assert {Path("/srv/a@b"), Path("/srv/c@d"), Path("/srv/x.whl"), tmp_path / "wheelhouse"} <= set(got)


def test_named_paths_keeps_a_file_url_naming_a_missing_path(tmp_path: Path) -> None:
    """A tool checks the existing ancestors of a missing path, so a ``file:`` URL is kept, as named
    and as its existing ancestors' links resolve, whether or not what it names exists."""
    (tmp_path / "real").mkdir()
    (tmp_path / "foreign").symlink_to(tmp_path / "real")
    got = ownership.named_paths(["--find-links=file:foreign/missing"], tmp_path)
    assert {tmp_path / "foreign" / "missing", tmp_path / "real" / "missing"} <= set(got)



def test_named_paths_reads_a_missing_relative_path_as_its_nearest_existing_ancestor(tmp_path: Path) -> None:
    """pipx checks a recorded ``--find-links other/missing`` (relative to the venv) through the
    locations that exist on the way to it, so a bare relative value naming nothing stands for its
    nearest existing ancestor, as named and as its links resolve; a word naming a path that exists
    stands for itself."""
    (tmp_path / "real").mkdir()
    (tmp_path / "foreign").symlink_to(tmp_path / "real")
    (tmp_path / "other").mkdir()
    got = ownership.named_paths(["--find-links", "other/missing", "foreign/missing/deeper"], tmp_path)
    assert {tmp_path / "other", tmp_path / "foreign", tmp_path / "real"} <= set(got)
    assert not {p for p in got if "missing" in p.parts}, "only locations that exist stand for it"
    assert ownership.named_paths(["other"], tmp_path) == [tmp_path / "other"]


def test_named_paths_refuses_a_url_it_cannot_parse(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        ownership.named_paths(["--pip-args=--find-links file://[", "cowsay"], tmp_path)
    assert ownership.named_paths(["nul\0here"], tmp_path) == []


def test_a_path_holding_a_nul_cannot_be_read() -> None:
    assert ownership.concealed_owner([Path("/srv/nul\0here")]) == Path("/srv/nul\0here")


def test_discovered_configs(tmp_path: Path) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "uv.toml").write_text("")
    (tmp_path / "a" / "pyproject.toml").write_text("")
    assert set(ownership.discovered_configs([tmp_path / "a" / "b" / "src"])) >= {
        tmp_path / "uv.toml", tmp_path / "a" / "pyproject.toml"}


# --- what pipx checks -------------------------------------------------------------------------------

def _exe(directory: Path, name: str, text: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    exe = directory / name
    exe.write_text(text)
    exe.chmod(0o755)
    return exe


@pytest.mark.parametrize(("text", "want"), [
    ("#!/opt/py/bin/python3\nimport sys\n", "/opt/py/bin/python3"),
    ("#!/opt/py/bin/python3 -I\n", "/opt/py/bin/python3"),
    ("#!/bin/sh\n'''exec' \"/very/long/venv/bin/python\" \"$0\" \"$@\"\n' '''\n", "/very/long/venv/bin/python"),
    ("#!/bin/sh\n'''exec' \"/home/me/my env/bin/python\" \"$0\" \"$@\"\n' '''\n", "/home/me/my env/bin/python"),
    ("#!/bin/sh\n'''exec' /plain/venv/bin/python \"$0\" \"$@\"\n' '''\n", "/plain/venv/bin/python"),
    ("#!/bin/sh\n'''exec' \"relative/python\" \"$0\" \"$@\"\n' '''\n", None),
    ("#!/bin/sh\necho no launcher\n", None),
    ("#!/bin/bash\nexec /srv/foreign-python/bin/python -m pipx \"$@\"\n", None),
    ("#!/opt/py/bin/python3.13t\n", "/opt/py/bin/python3.13t"),
    ("#!/opt/pypy/bin/pypy3.10\n", "/opt/pypy/bin/pypy3.10"),
    ("#!/bin/sh\n'''exec' \"/srv/run-python.sh\" \"$0\" \"$@\"\n' '''\n", None),
    ("#!python\n", None),
    ("import sys\n", None),
])
def test_an_executables_interpreter_is_read_from_its_shebang(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            text: str, want: str | None) -> None:
    from packagealert.languages.python import _shebang_interpreters

    _exe(tmp_path / "bin", "pipx", text)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert _shebang_interpreters("pipx") == ([Path(want)] if want else None)


def test_an_env_shebang_is_looked_up_on_the_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from packagealert.languages.python import _shebang_interpreters

    python = _exe(tmp_path / "bin", "python3", "")
    _exe(tmp_path / "bin", "pipx", "#!/usr/bin/env python3\n")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert _shebang_interpreters("pipx") == [python]
    assert _shebang_interpreters("missing") is None
    _exe(tmp_path / "bin", "bash", "")
    _exe(tmp_path / "bin", "pipx", "#!/usr/bin/env bash\nexec /srv/py/bin/python -m pipx \"$@\"\n")
    assert _shebang_interpreters("pipx") is None


@pytest.fixture
def pipx_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "pipx"
    for name in ("PIPX_SHARED_LIBS", "PIPX_DEFAULT_PYTHON", "PIPX_BIN_DIR", "PIPX_MAN_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PIPX_HOME", str(home))
    for app in ("httpie", "black"):
        (home / "venvs" / app / "bin").mkdir(parents=True)
    _exe(tmp_path / "bin", "pipx", "#!/opt/pipx/bin/python\n")
    _exe(tmp_path / "bin", "python3.12", "")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    return home


def _checked(argv: list[str], cwd: Path) -> list[Path]:
    from packagealert.languages.python import _pipx_owner_checked
    from packagealert.parsers.process_args import parse_pipx_args

    return _pipx_owner_checked(parse_pipx_args(argv), cwd)[0]


def _complete(argv: list[str], cwd: Path) -> bool:
    from packagealert.languages.python import _pipx_owner_checked
    from packagealert.parsers.process_args import parse_pipx_args

    return _pipx_owner_checked(parse_pipx_args(argv), cwd)[1]


def test_pipx_checks_the_bin_and_man_directories_it_writes(pipx_env: Path, tmp_path: Path) -> None:
    """pipx removes a launcher or manual page only when no other account can change the way to
    it (_can_remove_resource()), so a command writing them checks those directories too."""
    bin_dir, man = tmp_path / ".local" / "bin", tmp_path / ".local" / "share" / "man"
    (man / "man1").mkdir(parents=True)
    checked = _checked(["pipx", "install", "cowsay"], tmp_path)
    assert {bin_dir, man, man / "man1"} <= set(checked)
    assert bin_dir not in _checked(["pipx", "runpip", "httpie", "install", "x"], tmp_path)


def test_a_fetched_python_is_the_standalone_one_pipx_keeps(pipx_env: Path, tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """With --fetch-python=always pipx takes --python's version from its cache of standalone
    builds, not the PATH; with missing, only when the PATH has none (and no py launcher)."""
    standalone = pipx_env / "py" / "3.12" / "bin" / "python3"
    on_path = tmp_path / "bin" / "python3.12"
    for argv in (["pipx", "install", "--python", "3.12", "--fetch-python=always", "cowsay"],
                 ["pipx", "install", "--python", "python3.12", "--fetch-python", "always", "cowsay"]):
        assert standalone in _checked(argv, tmp_path) and on_path not in _checked(argv, tmp_path)
        assert _complete(argv, tmp_path)
    monkeypatch.setenv("PIPX_FETCH_PYTHON", "always")
    assert standalone in _checked(["pipx", "install", "--python", "3.12", "cowsay"], tmp_path)
    monkeypatch.delenv("PIPX_FETCH_PYTHON")
    missing = ["pipx", "install", "--python", "3.11", "--fetch-missing-python", "cowsay"]
    assert pipx_env / "py" / "3.11" / "bin" / "python3" in _checked(missing, tmp_path)
    assert _complete(missing, tmp_path)
    assert not _complete(["pipx", "install", "--python", "3.11", "cowsay"], tmp_path)
    _exe(tmp_path / "bin", "py", "")
    assert not _complete(missing, tmp_path), "the py launcher may find one pa cannot name"


def test_pipx_fallback_interpreters(pipx_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without --python, pipx may use any python3.X it finds (or fetches) for a package whose
    requires-python rules out its own Python."""
    from packagealert.languages.python import _pipx_fallback_interpreters
    from packagealert.parsers.process_args import parse_pipx_args

    install = parse_pipx_args(["pipx", "install", "cowsay"])
    assert _pipx_fallback_interpreters(install) == ([tmp_path / "bin" / "python3.12"], True)
    assert _pipx_fallback_interpreters(parse_pipx_args(["pipx", "install", "--python", "3.12", "cowsay"])) == ([], True)
    assert _pipx_fallback_interpreters(parse_pipx_args(["pipx", "runpip", "httpie", "install", "x"])) == ([], True)
    monkeypatch.setenv("PIPX_FETCH_MISSING_PYTHON", "1")
    paths, complete = _pipx_fallback_interpreters(install)
    assert complete and pipx_env / "py" / "3.13" / "bin" / "python3" in paths
    _exe(tmp_path / "bin", "py", "")
    assert _pipx_fallback_interpreters(install)[1] is False


def test_the_fetch_policy_reaches_the_runner(pipx_env: Path, tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """The fetch policy survives the runner's own parse (ProcessInstall and back)."""
    from packagealert.languages.python import PythonLanguage

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    parsed = runner._try_parse(["pipx", "install", "--python", "3.12", "--fetch-python=always", "cowsay"])
    assert parsed is not None and parsed.pipx_fetch_python == "always"
    targets = PythonLanguage().resolve_sandbox_targets(parsed, tmp_path)
    assert pipx_env / "py" / "3.12" / "bin" / "python3" in targets.owner_checked
    assert tmp_path / "bin" / "python3.12" not in targets.owner_checked


def test_the_fallback_interpreters_reach_the_runner(pipx_env: Path, tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    from packagealert.languages.python import PythonLanguage

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "install", "cowsay"]), tmp_path)
    assert tmp_path / "bin" / "python3.12" in targets.owner_checked_fallbacks
    assert tmp_path / "bin" / "python3.12" not in targets.owner_checked


def test_the_path_walk_does_not_stop_at_a_link_into_a_hidden_directory(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A link in a shown directory leading into a hidden one is broken in the sandbox, which then
    runs a later match."""
    from packagealert.languages.python import _on_path
    from packagealert.parsers import process_args as pa

    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    real = _exe(home / "private", "python3", "")
    shm = Path(tempfile.mkdtemp(dir="/dev/shm"))
    try:
        shown, later = shm / "shown", shm / "later"
        shown.mkdir()
        (shown / "python3").symlink_to(real)
        _exe(later, "python3", "")
        monkeypatch.setenv("PATH", f"{shown}:{later}")
        env = pa.SANDBOX_ENV.set({})
        try:
            assert _on_path("python3") == [shown / "python3", later / "python3"]
            (shown / "python3").unlink()
            (shown / "python3").symlink_to(later / "python3")
            assert _on_path("python3") == [shown / "python3"]
            # A link in an ancestor, hidden in the home, breaks the way there too.
            real = _exe(shm / "real", "python3", "")
            (home / "bridge").symlink_to(real.parent)
            (shm / "alias").symlink_to(home / "bridge")
            monkeypatch.setenv("PATH", f"{shm / 'alias'}:{later}")
            assert _on_path("python3") == [shm / "alias" / "python3", later / "python3"]
        finally:
            pa.SANDBOX_ENV.reset(env)
    finally:
        shutil.rmtree(shm)


def test_a_relative_pipx_launcher_names_its_python(pipx_env: Path, tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """``./.venv/bin/pipx`` is a launcher in the working directory, not a name on the PATH."""
    from packagealert.languages.python import _shebang_interpreters

    _exe(tmp_path / ".venv" / "bin", "pipx", "#!/usr/bin/python3.13\n")
    monkeypatch.chdir(tmp_path)
    assert _shebang_interpreters("./.venv/bin/pipx") == [Path("/usr/bin/python3.13")]
    assert _shebang_interpreters(".venv/bin/pipx") == [Path("/usr/bin/python3.13")]


def test_pipx_checks_its_home_and_the_named_apps_python(pipx_env: Path, tmp_path: Path) -> None:
    checked = _checked(["pipx", "runpip", "httpie", "install", "x"], tmp_path)
    for p in (pipx_env, pipx_env / "venvs", pipx_env / "shared", pipx_env / "shared" / "bin" / "python",
              pipx_env / "venvs" / "httpie" / "bin" / "python"):
        assert p in checked
    assert pipx_env / "venvs" / "black" / "bin" / "python" not in checked
    assert Path("/opt/pipx/bin/python") not in checked, "runpip creates no environment"


@pytest.mark.parametrize("argv", [["install-all", "spec.json"], ["upgrade", "--install", "httpie"],
                                  ["upgrade", "--inst", "httpie"]])
def test_pipx_commands_creating_venvs_without_the_whole_home_check_their_interpreter(
        pipx_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    """install-all and upgrade --install create venvs without making the whole pipx home
    writable: the interpreter they create them with is checked as for install, an explicit
    --python, else PIPX_DEFAULT_PYTHON, else pipx's own; a plain upgrade creates none."""
    from packagealert.sandbox.runner import _try_parse

    assert Path("/opt/pipx/bin/python") in _checked(["pipx", *argv], tmp_path)
    assert Path("/srv/other/python3") in _checked(["pipx", *argv, "--python", "/srv/other/python3"], tmp_path)
    monkeypatch.setenv("PIPX_DEFAULT_PYTHON", "/srv/py/bin/python3")
    assert Path("/srv/py/bin/python3") in _checked(["pipx", *argv], tmp_path)
    monkeypatch.delenv("PIPX_DEFAULT_PYTHON")
    assert Path("/opt/pipx/bin/python") not in _checked(["pipx", "upgrade", "httpie"], tmp_path)
    assert Path("/opt/pipx/bin/python") not in _checked(["pipx", "upgrade", "--", "--install"], tmp_path)
    parsed = _try_parse(["pipx", *argv])
    assert parsed is not None and parsed.pipx_creates_envs, "pa run keeps it"


def test_pipx_checks_the_named_apps_site_packages(pipx_env: Path, tmp_path: Path) -> None:
    """pipx checks an app's site-packages, resolved, before pointing it at the shared libraries:
    a ``lib`` another account owns does not lie on the way to ``bin/python``."""
    site = pipx_env / "venvs" / "httpie" / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    real = tmp_path / "elsewhere" / "site-packages"
    real.mkdir(parents=True)
    linked = pipx_env / "venvs" / "httpie" / "lib64" / "python3.12" / "site-packages"
    linked.parent.mkdir(parents=True)
    linked.symlink_to(real)
    pypy = pipx_env / "venvs" / "httpie" / "lib" / "pypy3.10" / "site-packages"
    pypy.mkdir(parents=True)
    checked = _checked(["pipx", "runpip", "httpie", "install", "x"], tmp_path)
    assert {site, linked, real, pypy} <= set(checked)
    assert not [p for p in checked if p.is_relative_to(pipx_env / "venvs" / "black")]


def test_pipx_upgrade_all_checks_every_apps_python(pipx_env: Path, tmp_path: Path) -> None:
    checked = _checked(["pipx", "upgrade-all"], tmp_path)
    assert {pipx_env / "venvs" / a / "bin" / "python" for a in ("httpie", "black")} <= set(checked)


def test_pipx_upgrade_shared_checks_the_shared_libraries_and_the_default_python(pipx_env: Path,
                                                                               tmp_path: Path) -> None:
    checked = _checked(["pipx", "upgrade-shared"], tmp_path)
    assert pipx_env / "shared" / "bin" / "python" in checked
    assert Path("/opt/pipx/bin/python") in checked
    assert not [p for p in checked if p.is_relative_to(pipx_env / "venvs") and p != pipx_env / "venvs"]


def test_pipx_install_checks_the_python_it_runs_on(pipx_env: Path, tmp_path: Path) -> None:
    assert Path("/opt/pipx/bin/python") in _checked(["pipx", "install", "cowsay"], tmp_path)


def test_pipx_default_python_replaces_pipxs_own(pipx_env: Path, tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PIPX_DEFAULT_PYTHON", "/srv/py/bin/python3")
    checked = _checked(["pipx", "reinstall", "httpie"], tmp_path)
    assert Path("/srv/py/bin/python3") in checked and Path("/opt/pipx/bin/python") not in checked


@pytest.mark.parametrize(("option", "want"), [
    (["--python", "/srv/py/bin/python3"], "/srv/py/bin/python3"),
    (["--python=rel/python3"], "CWD/rel/python3"),
    (["--python", "3.12"], "BIN/python3.12"),
    (["--pyth", "/srv/py/bin/python3"], "/srv/py/bin/python3"),
])
def test_pipx_python_option_replaces_the_default(pipx_env: Path, tmp_path: Path, option: list[str],
                                                 want: str) -> None:
    checked = _checked(["pipx", "install", *option, "cowsay"], tmp_path)
    path = Path(want.replace("CWD", str(tmp_path)).replace("BIN", str(tmp_path / "bin")))
    assert path in checked and Path("/opt/pipx/bin/python") not in checked


def test_a_python_pipx_finds_some_other_way_leaves_the_checks_incomplete(pipx_env: Path, tmp_path: Path) -> None:
    """Under the overflow uid an interpreter pa never checked would look like the user's, so one
    it cannot find makes the list incomplete; one it finds does not."""
    argv = ["pipx", "install", "--python", "3.99", "cowsay"]
    checked = _checked(argv, tmp_path)
    assert not [p for p in checked if "3.99" in p.name] and Path("/opt/pipx/bin/python") not in checked
    assert not _complete(argv, tmp_path)
    assert _complete(["pipx", "install", "--python", "3.12", "cowsay"], tmp_path)
    assert _complete(["pipx", "install", "cowsay"], tmp_path)
    assert _complete(["pipx", "runpip", "httpie", "install", "x"], tmp_path), "runpip creates no environment"


def test_every_python_on_the_path_is_checked(pipx_env: Path, tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """The sandbox passes the PATH on but may hide a directory in it (one under $HOME), so pipx
    may run a later match than the host would: --python, PIPX_DEFAULT_PYTHON, pipx itself and
    the Python its env shebang names are each checked wherever they are on the PATH."""
    from packagealert.languages.python import _shebang_interpreters

    private, team = tmp_path / "private-bin", tmp_path / "team-bin"
    for d in (private, team):
        _exe(d, "python3", "")
        _exe(d, "python3.12", "")
    monkeypatch.setenv("PATH", f"{private}:{team}:{tmp_path / 'bin'}")
    for argv in (["pipx", "install", "--python", "python3", "cowsay"], ["pipx", "install", "--python", "3.12", "cowsay"]):
        checked = _checked(argv, tmp_path)
        want = argv[3] if argv[3].startswith("python") else "python3.12"
        assert {private / want, team / want} <= set(checked)
    monkeypatch.setenv("PIPX_DEFAULT_PYTHON", "python3")
    assert {private / "python3", team / "python3"} <= set(_checked(["pipx", "install", "cowsay"], tmp_path))
    monkeypatch.delenv("PIPX_DEFAULT_PYTHON")
    # pipx found twice on the PATH, one run by the env shebang: every Python either may run.
    _exe(private, "pipx", "#!/usr/bin/env python3\n")
    _exe(team, "pipx", "#!/opt/team/python3\n")
    assert _shebang_interpreters("pipx") == [private / "python3", team / "python3", Path("/opt/team/python3"),
                                             Path("/opt/pipx/bin/python")]
    _exe(team, "pipx", "#!/bin/bash\nexec python3 -m pipx\n")
    assert _shebang_interpreters("pipx") is None, "one of them runs a Python pa cannot name"


def test_the_path_walk_stops_at_a_directory_the_sandbox_shows(tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """A match in a directory the sandbox shows is what it runs, so later ones are not checked:
    outside the home, /tmp and each sandbox.extra_tmpfs directory, or in a runtime directory bound
    back into the home, and under no hidden path. Outside a sandboxed command every match is."""
    from packagealert.languages.python import _on_path
    from packagealert.parsers import process_args as pa

    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    hidden, local, logs = home / "private-bin", home / ".local" / "bin", home / ".local" / "logs"
    shm = Path(tempfile.mkdtemp(dir="/dev/shm"))
    try:
        covered, shown, later = shm / "covered", shm / "shown", shm / "later"
        for d in (hidden, local, logs, covered, shown, later):
            _exe(d, "python3", "")
        monkeypatch.setenv("PATH", f"{hidden}:{covered}:{shown}:{later}")
        assert _on_path("python3") == [hidden / "python3", covered / "python3", shown / "python3",
                                        later / "python3"], "the layout is not known"
        env = pa.SANDBOX_ENV.set({})
        tmpfs = pa.SANDBOX_TMPFS.set((covered,))
        visible = pa.SANDBOX_HOME_VISIBLE.set((home / ".local",))
        post_ro = pa.SANDBOX_POST_RO_TMPFS.set((logs,))
        try:
            assert _on_path("python3") == [hidden / "python3", covered / "python3", shown / "python3"]
            monkeypatch.setenv("PATH", f"{hidden}:{logs}:{local}:{shown}")
            assert _on_path("python3") == [hidden / "python3", logs / "python3", local / "python3"]
        finally:
            pa.SANDBOX_POST_RO_TMPFS.reset(post_ro)
            pa.SANDBOX_HOME_VISIBLE.reset(visible)
            pa.SANDBOX_TMPFS.reset(tmpfs)
            pa.SANDBOX_ENV.reset(env)
    finally:
        shutil.rmtree(shm)


@pytest.mark.parametrize(("python", "want"), [
    ("3.12.4", "python3.12"), ("3.12", "python3.12"), ("python3.12", "python3.12"), ("3.12.0rc1", None),
    ("1!3.12", None), ("3.99", None),
])
def test_pipx_finds_a_versions_python_by_its_minor_version(pipx_env: Path, tmp_path: Path, python: str,
                                                           want: str | None) -> None:
    """pipx runs a final release's ``pythonX.Y`` for ``--python X.Y.Z``, and finds nothing on the
    PATH for any other version."""
    from packagealert.languages.python import _pipx_python_commands

    assert _pipx_python_commands(python) == ([tmp_path / "bin" / want] if want else [])
    argv = ["pipx", "install", "--python", python, "cowsay"]
    assert (tmp_path / "bin" / "python3.12" in _checked(argv, tmp_path)) == (want is not None)
    assert _complete(argv, tmp_path) == (want is not None)


def test_pipx_install_all_checks_what_its_spec_file_names(pipx_env: Path, tmp_path: Path) -> None:
    """pipx checks the owners of the sources, interpreters and pip arguments install-all replays
    from its spec file, relative ones in the entry's venv; one it cannot read leaves the checks
    incomplete."""
    import json

    spec = tmp_path / "spec.json"
    main = {"package": "Foo_Bar", "suffix": "", "package_or_url": "/srv/src/foo",
            "pip_args": ["--find-links", "wheels"]}
    spec.write_text(json.dumps({"venvs": {"exported-name": {"metadata": {
        "main_package": main, "source_interpreter": {"__type__": "Path", "__Path__": "/srv/py/bin/python3"}}}}}))
    (pipx_env / "venvs" / "foo-bar" / "wheels").mkdir(parents=True)
    argv = ["pipx", "install-all", "spec.json"]
    checked = _checked(argv, tmp_path)
    assert {Path("/srv/src/foo"), Path("/srv/py/bin/python3"), pipx_env / "venvs" / "foo-bar" / "wheels"} <= set(checked)
    assert _complete(argv, tmp_path)
    assert not _complete(["pipx", "install-all", "missing.json"], tmp_path)
    spec.write_text("{")
    assert not _complete(argv, tmp_path)
    from packagealert.languages.python import PythonLanguage
    from packagealert.sandbox.runner import _try_parse

    parsed = _try_parse(argv)
    assert parsed is not None and parsed.pipx_spec_file == "spec.json"
    assert PythonLanguage().resolve_sandbox_targets(parsed, tmp_path).owner_checks_incomplete


def test_a_pipx_wrapper_run_by_a_shell_leaves_the_checks_incomplete(pipx_env: Path, tmp_path: Path) -> None:
    """A wrapper whose own interpreter is a shell names the Python it runs only in its body,
    which pa does not read: that Python is not known, so neither is who owns it."""
    assert _complete(["pipx", "install", "cowsay"], tmp_path)
    _exe(tmp_path / "bin", "pipx", '#!/bin/bash\nexec /srv/foreign-python/bin/python -m pipx "$@"\n')
    assert not _complete(["pipx", "install", "cowsay"], tmp_path)


def test_pipxs_own_python_unknown_leaves_the_checks_incomplete(pipx_env: Path, tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    from packagealert.languages.python import PythonLanguage

    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    assert not _complete(["pipx", "install", "cowsay"], tmp_path)
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "install", "cowsay"]), tmp_path)
    assert targets.owner_checks_incomplete
    monkeypatch.setenv("PIPX_DEFAULT_PYTHON", "/srv/py/bin/python3")
    assert _complete(["pipx", "install", "cowsay"], tmp_path)


def test_a_record_nested_too_deeply_leaves_the_list_incomplete(pipx_env: Path, tmp_path: Path) -> None:
    """The rest of the targets stand; only the owner checks are incomplete."""
    from packagealert.languages.python import PythonLanguage

    (pipx_env / "venvs" / "black" / "pipx_metadata.json").write_text("[" * 100_000 + "]" * 100_000)
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "runpip", "httpie", "install", "x"]),
                                           tmp_path)
    assert targets.owner_checks_incomplete
    assert pipx_env / "venvs" / "httpie" / "bin" / "python" in targets.owner_checked


def test_resolve_sandbox_targets_lists_what_pipx_checks(pipx_env: Path, tmp_path: Path) -> None:
    from packagealert.languages.python import PythonLanguage

    lang = PythonLanguage()
    parsed = lang.parse_process_install(["pipx", "runpip", "httpie", "install", "x"])
    targets = lang.resolve_sandbox_targets(parsed, tmp_path)
    assert pipx_env / "venvs" / "httpie" / "bin" / "python" in targets.owner_checked
    install = lang.parse_process_install(["pipx", "install", "--python", "/srv/py/bin/python3", "cowsay"])
    assert Path("/srv/py/bin/python3") in lang.resolve_sandbox_targets(install, tmp_path).owner_checked
    other = lang.parse_process_install(["pip", "install", "x"])
    assert lang.resolve_sandbox_targets(other, tmp_path).owner_checked == []


def test_shutil_which_is_what_finds_a_bare_python(pipx_env: Path, tmp_path: Path) -> None:
    """--python NAME is looked up as pipx looks a command up: on the PATH."""
    assert shutil.which("python3.12") == str(tmp_path / "bin" / "python3.12")


def test_pipx_records_name_the_paths_pipx_replays(pipx_env: Path, tmp_path: Path) -> None:
    """pipx 1.19.3 checks the owners of an app's recorded sources and pip arguments when it
    replays them; an unreadable record leaves the list incomplete."""
    import json

    from packagealert.languages.python import PythonLanguage

    (pipx_env / "venvs" / "httpie" / "pipx_metadata.json").write_text(json.dumps({
        "main_package": {"package_or_url": "/srv/src/httpie", "pip_args": ["--find-links", "wheels"]},
        "source_interpreter": "/usr/bin/python3.12"}))
    (pipx_env / "venvs" / "httpie" / "wheels").mkdir()
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "runpip", "black", "install", "x"]), tmp_path)
    assert {Path("/srv/src/httpie"), pipx_env / "venvs" / "httpie" / "wheels",
            Path("/usr/bin/python3.12"), pipx_env / "venvs" / "httpie" / "pipx_metadata.json"} <= set(targets.owner_checked)
    assert not targets.owner_checks_incomplete
    (pipx_env / "venvs" / "black" / "pipx_metadata.json").write_text("{not json")
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "runpip", "black", "install", "x"]), tmp_path)
    assert targets.owner_checks_incomplete


def test_pipx_records_are_checked_when_other_paths_are_unknown(pipx_env: Path, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """With pipx's own Python unknown, the list is incomplete, but what the records name is still
    checked: run as the user, the sandbox refuses a way it would show as the user's."""
    import json

    from packagealert.languages.python import PythonLanguage

    (pipx_env / "venvs" / "httpie" / "pipx_metadata.json").write_text(json.dumps({
        "main_package": {"package_or_url": "/srv/src/httpie"}}))
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "install", "cowsay"]), tmp_path)
    assert targets.owner_checks_incomplete and Path("/srv/src/httpie") in targets.owner_checked


def test_pipx_recovery_records_name_the_paths_pipx_replays(pipx_env: Path, tmp_path: Path) -> None:
    """An interrupted pipx 1.19.3 leaves venvs/.<app>.txn, which pipx then reads in place of the
    app's record, even for an app whose venv is gone; one it would not read (not a regular file)
    is not, and one that cannot be read or parsed leaves the list incomplete."""
    import json

    from packagealert.languages.python import _pipx_recorded_paths

    venvs = pipx_env / "venvs"
    (venvs / ".httpie.txn").write_text(json.dumps({"main_package": {"package_or_url": "/srv/recovered",
                                                                    "pip_args": ["-f/srv/txn-wheels"]}}))
    (venvs / ".gone.txn").write_text(json.dumps({"main_package": {"package_or_url": "/srv/gone"}}))
    (venvs / ".new.txn").write_text("")
    (tmp_path / "elsewhere.json").write_text(json.dumps({"main_package": {"package_or_url": "/srv/linked"}}))
    (venvs / ".linked.txn").symlink_to(tmp_path / "elsewhere.json")
    got, complete = _pipx_recorded_paths(venvs)
    assert complete
    assert {Path("/srv/recovered"), Path("/srv/txn-wheels"), Path("/srv/gone")} <= set(got)
    # pipx checks the owner of the record itself before reading it.
    assert {venvs / ".httpie.txn", venvs / ".gone.txn"} <= set(got)
    assert Path("/srv/linked") not in got
    (venvs / ".black.txn").write_text("{not json")
    got, complete = _pipx_recorded_paths(venvs)
    assert not complete
    assert {Path("/srv/recovered"), venvs / ".black.txn"} <= set(got), "the other records' paths stand"


def test_a_record_naming_an_unparseable_url_leaves_the_list_incomplete(pipx_env: Path, tmp_path: Path) -> None:
    """The rest of the targets stand; only the owner checks are incomplete."""
    import json

    from packagealert.languages.python import PythonLanguage

    (pipx_env / "venvs" / "black" / "pipx_metadata.json").write_text(json.dumps({
        "main_package": {"pip_args": ["--find-links", "file://["]}}))
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "runpip", "httpie", "install", "x"]),
                                           tmp_path)
    assert targets.owner_checks_incomplete
    assert pipx_env / "venvs" / "httpie" / "bin" / "python" in targets.owner_checked


def test_a_corrupt_record_keeps_the_other_apps_paths_checked(pipx_env: Path, tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """One app's record that cannot be read leaves the owner checks incomplete, but the paths the
    other apps' records name are still checked: a local reinstall whose recorded checkout lies
    under a directory the sandbox creates, which another account owns on the host, is refused."""
    import json
    from types import SimpleNamespace

    from packagealert.languages.python import PythonLanguage

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    checkout = tmp_path / "theirs" / "src" / "httpie"
    checkout.mkdir(parents=True)
    (pipx_env / "venvs" / "httpie" / "pipx_metadata.json").write_text(json.dumps({
        "main_package": {"package_or_url": str(checkout)}}))
    (pipx_env / "venvs" / "black" / "pipx_metadata.json").write_text("{not json")
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "reinstall", "httpie"]), tmp_path)
    assert targets.owner_checks_incomplete
    assert checkout in targets.owner_checked
    ctx = SimpleNamespace(owner_checked=targets.owner_checked, owner_checks_incomplete=True, owner_checked_fallbacks=[], cwd=tmp_path)
    asm = SimpleNamespace(argv=["pipx"], env={}, home_ro=[pipx_env, checkout], write_dirs=[], transient_dirs=[],
                          writable_binds=[], extra_tmpfs=[], hidden=[])
    _owned_by_another(monkeypatch, tmp_path / "theirs")
    why = runner._concealed_by_sandbox(ctx, asm, [])  # type: ignore[arg-type]
    assert why is not None and f"owns {tmp_path / 'theirs'} " in why


def test_only_the_backups_pipx_restores_are_read(tmp_path: Path) -> None:
    """pipx 1.19.3 restores a -pipx-recovery backup until its .pipx-complete marker appears, and a
    -pipx-backup one only beside its .pipx-backup or .pipx-publish marker; any other directory in
    its trash is something it deleted, and never read."""
    from packagealert.languages.python import _pipx_pending_backups

    trash = tmp_path / ".trash"
    for name in ("httpie-k2j4x9-pipx-recovery", "done-a1b2c3-pipx-recovery", "my-app-k2j4x9-pipx-backup",
                 "published-z9y8x7-pipx-backup", "deleted-q1w2e3-pipx-backup", "old-r4t5y6-pipx-reinstall",
                 "plain-dir", "-pipx-recovery"):
        (trash / name).mkdir(parents=True)
    for marker in ("done-a1b2c3.pipx-complete", "my-app-k2j4x9.pipx-backup", "published-z9y8x7.pipx-publish"):
        (trash / marker).write_text("")
    (trash / "linked-k2j4x9-pipx-recovery").symlink_to(trash / "plain-dir")
    assert _pipx_pending_backups(trash) == [
        ("httpie", trash / "httpie-k2j4x9-pipx-recovery"),
        ("my-app", trash / "my-app-k2j4x9-pipx-backup"),
        ("published", trash / "published-z9y8x7-pipx-backup"),
    ]
    assert _pipx_pending_backups(tmp_path / "missing") == []
    (tmp_path / "linked-trash").symlink_to(trash)
    assert _pipx_pending_backups(tmp_path / "linked-trash") == []


def test_pipx_reinstall_backups_in_the_trash_are_checked(pipx_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An interrupted pipx 1.19.3 reinstall leaves the app's venv backed up in pipx's trash, which
    the next pipx command for the app restores after checking the backup's owner: each backup, and
    what its record names, is checked; links and files there are not, as pipx skips them; a trash
    that cannot be listed leaves the list incomplete."""
    import json

    from packagealert.languages.python import _pipx_recorded_paths

    venvs = pipx_env / "venvs"
    backup = pipx_env / ".trash" / "httpie-k2j4x9-pipx-backup"
    backup.mkdir(parents=True)
    (pipx_env / ".trash" / "httpie-k2j4x9.pipx-backup").write_text("")  # pipx's restore marker
    (backup / "pipx_metadata.json").write_text(json.dumps({"main_package": {"package_or_url": "/srv/backed-up",
                                                                             "pip_args": ["-f", "wheels"]}}))
    (venvs / "httpie" / "wheels").mkdir()
    (pipx_env / ".trash" / "stray.txt").write_text("")
    (pipx_env / ".trash" / "linked-pipx-backup").symlink_to(venvs)
    got, complete = _pipx_recorded_paths(venvs)
    assert complete
    assert {backup, backup / "pipx_metadata.json", Path("/srv/backed-up"), venvs / "httpie" / "wheels"} <= set(got)
    assert pipx_env / ".trash" / "stray.txt" not in got and pipx_env / ".trash" / "linked-pipx-backup" not in got
    with monkeypatch.context() as m:
        _owned_by_another(m, backup)
        assert ownership.concealed_owner(got) == backup
    # pipx then runs the restored venv: its Python, followed where it links, and site-packages.
    theirs = pipx_env.parent / "theirs-python"
    (theirs / "bin").mkdir(parents=True)
    (theirs / "bin" / "python3").write_text("")
    (backup / "bin").mkdir()
    (backup / "bin" / "python").symlink_to(theirs / "bin" / "python3")
    (backup / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
    got, complete = _pipx_recorded_paths(venvs)
    assert complete and {backup / "bin" / "python", backup / "lib" / "python3.12" / "site-packages"} <= set(got)
    with monkeypatch.context() as m:
        _owned_by_another(m, theirs)
        assert ownership.concealed_owner(got) == theirs
    (pipx_env / ".trash").chmod(0o300)
    try:
        assert _pipx_recorded_paths(venvs)[1] is False
    finally:
        (pipx_env / ".trash").chmod(0o700)


@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("where", ["bin", "man/man1"])
def test_launchers_not_the_users_rule_out_the_overflow_uid(pipx_env: Path, tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch, where: str,
                                                         linked: bool) -> None:
    """pipx removes a launcher or manual page only when the user owns it, root's included; under
    the overflow uid root's would look like the user's, so a command that exposes apps never runs
    as it while pipx's bin or man directories hold one that is not the user's, a directory that is
    a link included (pipx resolves it, and the sandbox binds its target). runpip exposes
    nothing."""
    from packagealert.languages.python import PythonLanguage

    bin_dir, man = tmp_path / ".local" / "bin", tmp_path / ".local" / "share" / "man"
    for d in (bin_dir, man / "man1"):
        if linked and not d.exists():
            real = tmp_path / "real" / d.name
            real.mkdir(parents=True)
            d.parent.mkdir(parents=True, exist_ok=True)
            d.symlink_to(real)
        d.mkdir(parents=True, exist_ok=True)
    (bin_dir / "mine").write_text("")
    entry = (bin_dir if where == "bin" else man / "man1") / "roots"
    entry.symlink_to(pipx_env / "venvs" / "httpie" / "bin" / "http")
    lang = PythonLanguage()

    def incomplete(argv: list[str]) -> bool:
        return lang.resolve_sandbox_targets(lang.parse_process_install(argv), tmp_path).owner_checks_incomplete

    assert not incomplete(["pipx", "manifest", "sync", "--prune"])
    lstat = Path.lstat

    def as_roots(self: Path) -> os.stat_result:
        st = lstat(self)
        if self != entry:
            return st
        fields = list(st)
        fields[stat.ST_UID] = 0
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", as_roots)
    assert incomplete(["pipx", "manifest", "sync", "--prune"])
    assert incomplete(["pipx", "upgrade", "httpie"])
    assert not incomplete(["pipx", "runpip", "httpie", "install", "x"])


def test_a_launcher_removed_during_the_check_does_not_end_it(pipx_env: Path, tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """A launcher another pipx command removes while the bin directory is checked is skipped; the
    rest, and the man pages, are still checked."""
    from packagealert.languages.python import PythonLanguage

    bin_dir, man1 = tmp_path / ".local" / "bin", tmp_path / ".local" / "share" / "man" / "man1"
    for d in (bin_dir, man1):
        d.mkdir(parents=True, exist_ok=True)
    gone, roots = bin_dir / "gone", man1 / "roots.1"
    gone.write_text("")
    roots.write_text("")
    lstat = Path.lstat

    def racing(self: Path) -> os.stat_result:
        if self == gone:
            raise FileNotFoundError(self)
        st = lstat(self)
        if self != roots:
            return st
        fields = list(st)
        fields[stat.ST_UID] = 0
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", racing)
    lang = PythonLanguage()
    targets = lang.resolve_sandbox_targets(lang.parse_process_install(["pipx", "upgrade", "httpie"]), tmp_path)
    assert targets.owner_checks_incomplete


def test_a_site_packages_that_cannot_be_listed_leaves_the_checks_incomplete(
        pipx_env: Path, tmp_path: Path) -> None:
    """A glob skips a directory it cannot list without saying so: a venv's or a trash backup's
    lib directory that can be searched but not read rules the overflow uid out."""
    from packagealert.languages.python import _pipx_recorded_paths, _site_packages_dirs

    lib = pipx_env / "venvs" / "httpie" / "lib"
    (lib / "python3.12" / "site-packages").mkdir(parents=True)
    backup = pipx_env / ".trash" / "black-k2j4x9-pipx-recovery"
    (backup / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
    assert lib / "python3.12" / "site-packages" in _site_packages_dirs(lib.parent)
    assert _site_packages_dirs(pipx_env / "venvs" / "missing") == []
    assert _checked(["pipx", "upgrade", "httpie"], tmp_path)
    for locked in (lib, backup / "lib"):
        locked.chmod(0o311)
        try:
            with pytest.raises(PermissionError):
                _site_packages_dirs(locked.parent)
        finally:
            locked.chmod(0o755)
    from packagealert.languages.python import _pipx_owner_checked
    from packagealert.parsers.process_args import parse_pipx_args

    for locked, check in ((lib, lambda: _pipx_owner_checked(parse_pipx_args(["pipx", "upgrade", "httpie"]),
                                                             tmp_path)[1]),
                          (backup / "lib", lambda: _pipx_recorded_paths(pipx_env / "venvs")[1])):
        assert check()
        locked.chmod(0o311)
        try:
            assert not check()
        finally:
            locked.chmod(0o755)


def test_a_shims_interpreter_is_the_originals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pa run starts the original a package-alert shim replaced (its .__pa_real sibling)."""
    from packagealert.languages.python import _shebang_interpreters

    _exe(tmp_path / "bin", "pipx", "#!/bin/sh\n# __pa_shim__\nexec pa run pipx \"$@\"\n")
    _exe(tmp_path / "bin", "pipx.__pa_real", "#!/usr/bin/python3.13\n")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert _shebang_interpreters("pipx") == [Path("/usr/bin/python3.13")]
    assert _shebang_interpreters(str(tmp_path / "bin" / "pipx")) == [Path("/usr/bin/python3.13")]
