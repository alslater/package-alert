"""The working directory's repository in pa run (#131).

The working directory is bound writable, so anything git reads there to find or configure the
repository could be planted by build code and run outside the sandbox the next time the user
runs git there. This module records what git follows, before the run, so the runner can bind it
read-only and find what changed afterwards:

- every link met on the way to each place is recorded with its text, and the place it ends
  with its identity (or as missing), so a link inside the working directory retargeted, or a
  missing file created, is a change;
- git's search for the repository is followed as git does it: from the working directory up,
  each directory's ``.git`` and whether git would take that ``.git``, or the directory itself,
  for a git directory, so a repository planted in a writable directory above is a change;
- the places are the working directory and each directory searched, each ``.git`` met (for the
  one git uses, the git directory and common directory it leads to: a ``.git`` file's
  ``gitdir:``, a git directory's ``commondir``, and the ``commondir`` file itself), each git
  directory's ``config``, ``config.worktree`` and ``hooks`` (and each hook that is a link), the
  system and global config files, every file a config includes (``include.path``,
  ``includeIf.*.path``, followed into included files) and ``core.hooksPath`` (and each hook in it
  that is a link), relative to the top of the working tree and to any ``core.worktree``.

Config files are read with a port of git's own parser (``config.c``), never by running git: a
``git`` found on ``PATH`` could be one the command planted in the working directory. Each is
parsed once, before the run; every place git follows is bound read-only, so what it says cannot
change during the run, and a config file that appears is itself a change.

Before the run, anything that cannot be traced, and a config or hook file with another hard link
(an alias the read-only bind would not cover), refuses the run.

Other config values that name a program in the working tree (a filter, ``core.fsmonitor``) are
not followed: they are files of the working tree, like a Makefile.
"""

from __future__ import annotations

import errno
import itertools
import os
import stat
import string
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from packagealert import safe_read

# The identity recorded for each place: ("link", text), ("missing",), ("error", reason) or
# (dev, ino, file type).
Identity = tuple[object, ...]
# What a config file says: (key, value) of each include path, core.hooksPath and core.worktree.
References = list[tuple[str, str]]

_MAX_LINKS = 40
_MAX_INCLUDE_DEPTH = 10  # git's own limit (config.c MAX_INCLUDE_DEPTH)
_MAX_QUARANTINE = 10_000
_MAX_POINTER = 1 << 20  # a .git file git reads (setup.c read_gitfile_gently(): max_file_size)
_MAX_LATE_CONFIG = 16 << 20  # a config file first reached after the run is read no further
# A file's ctime comes from the kernel's coarse clock, which can lag time.time_ns() by a tick:
# anything changed this close before the snapshot counts as changed by the run.
_CTIME_MARGIN_NS = 1_000_000_000

# git's hook names (Documentation/githooks.adoc), looked up by name when a hooks directory cannot
# be listed: git runs a hook by opening it by name, which needs only search permission.
_HOOK_NAMES = (
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
    "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
    "pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite",
    "sendemail-validate", "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist",
    "p4-post-changelist", "p4-pre-submit", "post-index-change",
)


@dataclass
class WorkingRepository:
    """What git follows to find and configure the working directory's repository."""

    cwd: Path
    references: dict[Path, Identity] = field(default_factory=dict)
    # Whether git would take each directory it searches, and each .git directory met, for a git
    # directory: one answer per environment in *environments*.
    git_dirs: dict[Path, tuple[bool, ...]] = field(default_factory=dict)
    # The environments repository discovery is followed under (_environments()).
    environments: list[dict[str, str]] = field(default_factory=list)
    # Where each place ends when it exists (resolved): bound read-only over the writable mounts.
    ends: list[Path] = field(default_factory=list)
    # Hooks that are files in a hooks directory: checked for other hard links.
    hook_files: list[Path] = field(default_factory=list)
    # A place that is the working directory or lies above it (core.hooksPath = .): it cannot be
    # bound read-only without the whole working directory, so the run is refused.
    whole: Path | None = None
    # What each config file read says, by the file's identity.
    configs: dict[Identity, References] = field(default_factory=dict)
    # What the config set in the environment says.
    environment: References = field(default_factory=list)
    # When snapshot() was taken (time.time_ns()).
    taken_ns: int = 0


class UncheckableError(OSError):
    """Something git reads could not be checked: a directory above the working directory, a
    place git follows, or a config file git would read."""


class ConfigSyntaxError(ValueError):
    """A config file git would refuse to read."""


_DISCOVERY_ENV = ("GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY")


def _environments() -> list[dict[str, str]]:
    """The environments git may later search for the repository under: pa's own (only the
    variables that change git's test for a git directory), and each with some or all of those it
    sets left out, as a git run elsewhere (another terminal, an editor), in the sandbox's cleaned
    environment, or with only some forwarded (``pa run --env``) searches."""
    env = {k: os.environ[k] for k in _DISCOVERY_ENV if k in os.environ}
    names = list(env)
    return [{k: env[k] for k in kept}
            for n in range(len(names), -1, -1) for kept in itertools.combinations(names, n)]


def looks_like_git_dir(d: Path, env: Mapping[str, str] | None = None) -> bool:
    """Whether git would take *d* for a git directory, as git's ``is_git_directory()`` (setup.c)
    decides: a valid ``HEAD`` (``validate_headref()``), and in its common directory
    (``GIT_COMMON_DIR``, or the one its ``commondir`` names, or *d*) searchable ``refs`` and
    ``objects`` (or ``GIT_OBJECT_DIRECTORY`` instead, when set), taken from *env* (pa's
    environment by default). Environment paths are relative to the process's working directory,
    as for git. Looked up by name, so a directory that can be searched but not listed is still
    judged. OSError when git itself could not decide."""
    if not _valid_head(d / "HEAD"):
        return False
    if env is None:
        env = os.environ
    try:
        if (common_env := env.get("GIT_COMMON_DIR")) is not None:
            common = Path(common_env)
        else:
            common = _common_dir(d)
        objects = env.get("GIT_OBJECT_DIRECTORY")
        return (os.access(objects if objects is not None else common / "objects", os.X_OK)
                and os.access(common / "refs", os.X_OK))
    except ValueError as exc:  # a NUL byte in a path
        raise OSError(f"{d} names an invalid common or object directory") from exc


def _common_dir(d: Path) -> Path:
    """git's ``get_common_dir_noenv()``: the directory *d*'s ``commondir`` file names (relative to
    *d*), or *d* when git's ``file_exists()`` (a stat) finds no such file."""
    try:
        os.stat(d / "commondir")
    except OSError:
        return d
    common_rel = _read(d / "commondir", _MAX_POINTER).rstrip("\r\n")
    if not common_rel:
        raise OSError(f"{d / 'commondir'} is empty")  # git dies reading it
    return _literal(common_rel, d)


_HEX = frozenset(string.hexdigits)


def _valid_head(head: Path) -> bool:
    """git's ``validate_headref()``: a link whose text starts ``refs/``, or a file holding a
    symbolic ref to ``refs/`` or an object id. Whatever git cannot read (a missing or unreadable
    file, a directory) is not one, so git searches on. OSError only for a FIFO or device, which
    git's read would block on."""
    try:
        st = os.lstat(head)
        if stat.S_ISLNK(st.st_mode):
            return os.readlink(head).startswith("refs/")
    except OSError:
        return False
    if stat.S_ISDIR(st.st_mode):
        return False  # git's read() fails
    try:
        with safe_read.open_regular(head) as f:
            text = f.read(255).decode("latin-1")
    except safe_read.NotARegularFile:
        if os.path.isdir(head):
            return False
        raise  # a FIFO or device: cannot tell
    except OSError:
        return False  # git's open() or read() fails
    if text.startswith("ref:") and text[4:].lstrip(_SPACE).startswith("refs/"):
        return True
    return len(text) >= 40 and all(c in _HEX for c in text[:40])  # SHA-1, or a SHA-256's start


def _has(p: Path) -> bool:
    try:
        os.lstat(p)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def enclosing_git_directory(path: Path) -> Path | None:
    """The git directory *path* is, or lies inside, or None: the nearest of *path* (resolved) and
    its ancestors that looks like one. The working directory is bound writable whole, so a git
    directory there cannot be kept read-only. UncheckableError when one cannot be checked."""
    real = Path(os.path.realpath(path))
    for d in (real, *real.parents):
        try:
            if any(looks_like_git_dir(d, env) for env in _environments()):
                return d
        except OSError as exc:
            raise UncheckableError(f"cannot check {d} for a git directory: {exc}") from exc
    return None


def _identity(st: os.stat_result) -> Identity:
    return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


def _reason(exc: Exception) -> str:
    return (exc.strerror if isinstance(exc, OSError) else None) or str(exc)


def _trace(path: Path, out: dict[Path, Identity]) -> Path | None:
    """Follow absolute *path* one component at a time, as the kernel does, recording each link
    met (with its text), each directory a ``..`` leaves (with its identity: creating or replacing
    one changes where the path leads without changing anything recorded after it), and where the
    path ends (with its identity, missing, or the error that
    stopped it: a path with a NUL byte included). A relative *path* is relative to the process's
    working directory, as the kernel takes it, its ``..`` components still followed after any
    link. Returns where it ends when that exists."""
    if not path.is_absolute():
        path = Path(os.getcwd()) / path
    cur = Path("/")
    pending = list(path.parts[1:])
    links = 0
    while pending:
        name = pending.pop(0)
        if name in ("", "."):
            continue
        if name == "..":
            if cur != cur.parent:
                try:
                    out[cur] = _identity(os.lstat(cur))
                except OSError as exc:
                    out[cur] = ("error", _reason(exc))
                    return None
            cur = cur.parent
            continue
        nxt = cur / name
        try:
            st = os.lstat(nxt)
        except (FileNotFoundError, NotADirectoryError):
            out[nxt.joinpath(*pending)] = ("missing",)
            return None
        except (OSError, ValueError) as exc:
            out[nxt] = ("error", _reason(exc))
            return None
        if stat.S_ISLNK(st.st_mode):
            links += 1
            try:
                target = os.readlink(nxt)
            except OSError as exc:
                out[nxt] = ("error", _reason(exc))
                return None
            if links > _MAX_LINKS:
                out[nxt] = ("error", "too many levels of symbolic links")
                return None
            out[nxt] = ("link", target)
            t = Path(target)
            if t.is_absolute():
                cur = Path("/")
                pending = [*t.parts[1:], *pending]
            else:
                pending = [*t.parts, *pending]
            continue
        cur = nxt
        if not pending:
            out[cur] = _identity(st)
            return cur
        if not stat.S_ISDIR(st.st_mode):
            out[cur.joinpath(*pending)] = ("missing",)
            return None
    try:
        out[cur] = _identity(os.lstat(cur))
    except OSError as exc:
        out[cur] = ("error", _reason(exc))
        return None
    return cur


def _expand(value: str, base: Path) -> Path:
    """A path from a config value git interpolates (``include.path``, ``core.hooksPath``: ``~`` and
    ``~user``), resolved against *base* when relative."""
    if value.startswith("~"):
        value = os.path.expanduser(value)
    return _literal(value, base)


def _literal(value: str, base: Path) -> Path:
    """A path git takes as written (``gitdir:``, ``commondir``, ``core.worktree``), resolved
    against *base* when relative."""
    p = Path(value)
    return p if p.is_absolute() else base / p


def _read(path: Path, limit: int | None = None) -> str:
    """A file git reads, as git sees it: bytes, with no newline translation (a lone carriage
    return is part of a value). OSError when it holds more than *limit* bytes: a pointer file
    (``.git``, ``commondir``) the run may have planted is never read whole."""
    with safe_read.open_regular(path) as f:
        data = f.read() if limit is None else f.read(limit + 1)
    if limit is not None and len(data) > limit:
        raise OSError(errno.EFBIG, f"more than {limit} bytes", str(path))
    return data.decode("utf-8", "surrogateescape")


# --- git's config parser (config.c: git_parse_source, get_base_var, get_value, parse_value) ---

_SPACE = " \t\n\r"  # git's isspace() (ctype.c): \v and \f are not space
_ALPHA = frozenset(string.ascii_letters)
_KEYCHARS = frozenset(string.ascii_letters + string.digits + "-")
_ESCAPES = {"t": "\t", "b": "\b", "n": "\n", "\\": "\\", '"': '"'}


def parse_config(text: str) -> list[tuple[str, str | None]]:
    """(name, value) of each variable in config file *text*, in order, as git reads it: names
    in git's canonical form (section and key lowercased, a quoted subsection as written), value
    None for a bare key. ConfigSyntaxError where git would refuse the file."""
    text = text.removeprefix("﻿")  # a UTF-8 byte order mark
    text = text.replace("\r\n", "\n")
    n = len(text)
    pos = 0
    eof = False

    def nxt() -> str:
        nonlocal pos, eof
        if pos >= n:
            eof = True
            return "\n"
        c = text[pos]
        pos += 1
        return c

    def bad() -> ConfigSyntaxError:
        return ConfigSyntaxError(f"bad config line {text.count(chr(10), 0, pos) + 1}")

    def base_var() -> str:
        name = ""
        while True:
            c = nxt()
            if eof:
                raise bad()
            if c == "]":
                return name
            if c in _SPACE:
                return extended_base_var(name, c)
            if c not in _KEYCHARS and c != ".":
                raise bad()
            name += c.lower()

    def extended_base_var(name: str, c: str) -> str:
        while True:
            if c == "\n":
                raise bad()
            c = nxt()
            if c not in _SPACE:
                break
        if c != '"':
            raise bad()
        name += "."
        while True:
            c = nxt()
            if c == "\n":
                raise bad()
            if c == '"':
                break
            if c == "\\":
                c = nxt()
                if c == "\n":
                    raise bad()
            name += c
        if nxt() != "]":
            raise bad()
        return name

    def value() -> str:
        quote = comment = False
        trim = 0
        out: list[str] = []
        while True:
            c = nxt()
            if c == "\n":
                if quote:
                    raise bad()
                if trim:
                    del out[trim:]
                return "".join(out)
            if comment:
                continue
            if c in _SPACE and not quote:
                if not trim:
                    trim = len(out)
                if out:
                    out.append(c)
                continue
            if not quote and c in ";#":
                comment = True
                continue
            trim = 0
            if c == "\\":
                c = nxt()
                if c == "\n":
                    continue
                if c not in _ESCAPES:
                    raise bad()
                out.append(_ESCAPES[c])
                continue
            if c == '"':
                quote = not quote
                continue
            out.append(c)

    found: list[tuple[str, str | None]] = []
    base = ""
    comment = False
    while True:
        c = nxt()
        if c == "\n":
            if eof:
                return found
            comment = False
            continue
        if comment or c in _SPACE:
            continue
        if c in "#;":
            comment = True
            continue
        if c == "[":
            name = base_var()
            if not name:
                raise bad()
            base = name + "."
            continue
        if c not in _ALPHA:
            raise bad()
        var = base + c.lower()
        while True:
            c = nxt()
            if eof or c not in _KEYCHARS:
                break
            var += c.lower()
        while c in " \t":
            c = nxt()
        val = None
        if c != "\n":
            if c != "=":
                raise bad()
            val = value()
        found.append((var, val))


def _references(variables: list[tuple[str, str | None]]) -> References:
    """The include paths, core.hooksPath and core.worktree among *variables*, as git's config.c
    picks them out: ``include.path``, ``includeif.<anything>.path``, ``core.hookspath``,
    ``core.worktree``. A bare key, which git refuses for these, names nothing."""
    out: References = []
    for key, val in variables:
        if val is None:
            continue
        if key in ("include.path", "core.hookspath", "core.worktree") or (
                key.startswith("includeif.") and key.endswith(".path") and len(key) > len("includeif.path")):
            out.append((key, val))
    return out


_NULL_DEVICE = os.makedev(1, 3)  # Linux's /dev/null


def _null_device(path: Path) -> bool:
    """Whether *path* is the null device (``GIT_CONFIG_GLOBAL=/dev/null``), which git reads as an
    empty config; any other device, a FIFO or a directory is not."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == _NULL_DEVICE


def _read_references(config: Path) -> References:
    try:
        if _null_device(config):
            return []
        return _references(parse_config(_read(config)))
    except (OSError, ConfigSyntaxError) as exc:
        raise UncheckableError(f"cannot read git config {config}: {exc}") from exc


def _read_late_references(config: Path) -> References:
    """A config file first reached after the run (an include retargeted to it), read for what it
    leads to. The run may have planted it, so it is read no further than _MAX_LATE_CONFIG; one that
    cannot be read or parsed leads nowhere further (git would stop at a syntax error too), and the
    change that reached it is reported regardless."""
    try:
        if _null_device(config):
            return []
        return _references(parse_config(_read(config, _MAX_LATE_CONFIG)))
    except (OSError, ConfigSyntaxError):
        return []


def _hooks(repo: WorkingRepository, d: Path) -> None:
    """Each hook in directory *d*: a link is traced, as its target is read wherever it lies; a
    file is traced and noted, to be checked for other hard links. When *d* cannot be listed, git's hook
    names are looked up instead."""
    try:
        names = [e.name for e in os.scandir(d)]
    except OSError:
        names = list(_HOOK_NAMES)
    for name in names:
        hook = d / name
        if os.path.islink(hook):
            if (end := _trace(hook, repo.references)) is not None:
                repo.ends.append(end)
        elif os.path.isfile(hook):
            repo.hook_files.append(hook)
            # Recorded too, though not bound on its own (its directory is): one reached only
            # through a change after the run, which the run rewrote, is then moved aside.
            _trace(hook, repo.references)


def _global_configs() -> list[Path]:
    """The system and global config files git reads (git-config(1), FILES): those pa's
    environment names, and the default ones too, which a git run without its overrides
    (another terminal, an editor) reads."""
    env = os.environ
    found = [Path("/etc/gitconfig"), Path("/usr/local/etc/gitconfig")]
    if system := env.get("GIT_CONFIG_SYSTEM"):
        # git normalizes this one, and only this one, as text (git_system_config():
        # normalize_path_copy()), so a/link/../config is a/config; the name as given is followed
        # too, for a ".." that would climb above the root, where git leaves the name partly
        # normalized. A relative one is traced from the working directory.
        found += [Path(os.path.normpath(system)), Path(system)]
    if glob := env.get("GIT_CONFIG_GLOBAL"):
        found.append(Path(glob))
    if xdg := env.get("XDG_CONFIG_HOME"):
        found.append(Path(xdg) / "git" / "config")
    found += [Path.home() / ".config" / "git" / "config", Path.home() / ".gitconfig"]
    return list(dict.fromkeys(found))


def _environment_references() -> References:
    """The include paths, core.hooksPath and core.worktree set in the environment, which git
    reads as config too (``GIT_CONFIG_COUNT`` with ``GIT_CONFIG_KEY_<n>``/``GIT_CONFIG_VALUE_<n>``,
    and ``GIT_CONFIG_PARAMETERS``, which ``git -c`` passes on). UncheckableError when git would
    refuse them."""
    env = os.environ
    variables: list[tuple[str, str | None]] = []
    if (count := env.get("GIT_CONFIG_COUNT")) is not None:
        try:
            n = int(count)
        except ValueError as exc:
            raise UncheckableError(f"GIT_CONFIG_COUNT is not a number: {count!r}") from exc
        for i in range(n):
            key = env.get(f"GIT_CONFIG_KEY_{i}")
            if key is None:
                raise UncheckableError(f"GIT_CONFIG_KEY_{i} is not set, though GIT_CONFIG_COUNT is {n}")
            variables.append((_canonical_key(key), env.get(f"GIT_CONFIG_VALUE_{i}", "")))
    if params := env.get("GIT_CONFIG_PARAMETERS"):
        try:
            variables += [(_canonical_key(k), v) for k, v in _parameters(params)]
        except ValueError as exc:
            raise UncheckableError(f"cannot read GIT_CONFIG_PARAMETERS: {exc}") from exc
    return _references(variables)


def _canonical_key(key: str) -> str:
    """git's canonical form of a config key: section and name lowercased, a subsection as written."""
    first, last = key.find("."), key.rfind(".")
    if first == last:
        return key.lower()
    return key[:first].lower() + key[first:last] + key[last:].lower()


def _parameters(text: str) -> list[tuple[str, str | None]]:
    """``GIT_CONFIG_PARAMETERS`` as git's ``parse_config_env_list()`` reads it: shell-quoted
    ``'key=value'`` or ``'key'='value'`` entries separated by whitespace."""
    out: list[tuple[str, str | None]] = []
    i, n = 0, len(text)

    def quoted(i: int) -> tuple[str, int]:
        if i >= n or text[i] != "'":
            raise ValueError("expected a quoted string")
        i += 1
        buf: list[str] = []
        while True:
            if i >= n:
                raise ValueError("unterminated quoted string")
            c = text[i]
            i += 1
            if c != "'":
                buf.append(c)
            elif text[i:i + 1] == "\\" and text[i + 1:i + 2] in ("'", "!") and text[i + 2:i + 3] == "'":
                # '\'' and '\!': a quote or ! inside a quoted string (sq_quote_buf()).
                buf.append(text[i + 1])
                i += 3
            else:
                return "".join(buf), i

    while True:
        while i < n and text[i] in _SPACE:
            i += 1
        if i >= n:
            return out
        key, i = quoted(i)
        if i < n and text[i] == "=":
            value, i = quoted(i + 1) if i + 1 < n and text[i + 1] == "'" else (None, i + 1)
            out.append((key, value))
        else:
            k, sep, v = key.partition("=")
            out.append((k, v if sep else None))


def snapshot(cwd: Path) -> WorkingRepository:
    """What git follows to find and configure the repository of working directory *cwd*
    (resolved), reading each config file it meets. UncheckableError when a place cannot be
    traced, a config file or the config in the environment cannot be read, or a config or hook
    file has another hard link."""
    taken_ns = time.time_ns()
    repo = _snapshot(Path(os.path.realpath(cwd)), _read_references, {}, _environment_references())
    repo.taken_ns = taken_ns
    for p, identity in repo.references.items():
        if identity[0] == "error":
            raise UncheckableError(f"cannot check {p}, which git reads: {identity[1]}")
    for p in [*repo.ends, *repo.hook_files]:
        try:
            st = os.lstat(p)
        except OSError as exc:
            raise UncheckableError(f"cannot check {p}, which git reads: {_reason(exc)}") from exc
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            raise UncheckableError(f"{p}, which git reads, has another hard link, which could be written "
                                   "where the sandbox cannot keep it read-only")
    return repo


def _prefixes() -> list[Path]:
    """Where git may be installed, for ``%(prefix)/``: the usual prefixes, and that of each ``git``
    on ``PATH`` (the directory above its ``bin``). Nothing is run."""
    found = [Path("/usr"), Path("/usr/local")]
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d and os.path.lexists(git := os.path.join(d, "git")):
            found.append(Path(os.path.realpath(git)).parent.parent)
    return list(dict.fromkeys(found))


def _expansions(value: str, base: Path) -> list[Path]:
    """The paths a config value git interpolates may name: ``%(prefix)/`` under each possible
    prefix, otherwise _expand()."""
    if value.startswith("%(prefix)/"):
        # git's system_path() keeps an absolute remainder as it is (%(prefix)//etc/x is /etc/x),
        # as joining it to a Path does.
        return [prefix / value.removeprefix("%(prefix)/") for prefix in _prefixes()]
    return [_expand(value, base)]


def _snapshot(cwd: Path, read: Callable[[Path], References],
              configs: dict[Identity, References], environment: References) -> WorkingRepository:
    """snapshot() of *cwd* as named, so a link that has replaced it is a change. A config file not
    already in *configs* (by identity) is read with *read* and added there. *environment* is the
    config the environment sets."""
    repo = WorkingRepository(cwd=cwd, configs=configs, environment=environment,
                             environments=_environments())
    out, ends = repo.references, repo.ends
    env = os.environ
    # git's search (setup.c): in each directory from the working directory up, a .git file, or a
    # .git that is a git directory (under any of the environments), ends it; then the directory
    # itself being one does. Every directory up to the root is followed, not only up to where the
    # search ends: once the run's change there is moved aside (a retargeted .git link), git falls
    # back to the repository above, which must have been read-only, and recorded, throughout.
    tops: list[Path] = []
    git_dirs: list[Path] = []
    for d in (cwd, *cwd.parents):
        if (end := _trace(d, out)) is not None:
            repo.git_dirs[d] = _bare(end, repo.environments)
        used, found = _pointer(repo, d / ".git")
        if used:
            tops.append(d)
            git_dirs += found
    tops = tops or [cwd]
    # GIT_DIR (and GIT_COMMON_DIR, GIT_WORK_TREE) in the environment replace the search for git
    # commands run with it; both are followed. With GIT_DIR and no work tree set, the working
    # directory is the top of the working tree.
    if git_dir := env.get("GIT_DIR"):
        git_dirs += _pointer(repo, _literal(git_dir, cwd))[1]
        tops.append(cwd)
    if common := env.get("GIT_COMMON_DIR"):
        named = _literal(common, cwd)
        if (end := _trace(named, out)) is not None:
            ends.append(end)
            git_dirs.append(named)
    if work_tree := env.get("GIT_WORK_TREE"):
        tops.append(_literal(work_tree, cwd))
    git_dirs = list(dict.fromkeys(git_dirs))
    # Paths are kept as git names them (an include is relative to the config file's path as git
    # opened it); _trace() resolves each as the kernel does when git opens it.
    queue = [(c, 0) for c in _global_configs()]
    for g in git_dirs:
        queue += [(g / "config", 0), (g / "config.worktree", 0)]
        if (hooks := _trace(g / "hooks", out)) is not None:
            ends.append(hooks)
            _hooks(repo, hooks)
    hooks_paths: list[str] = []
    worktrees: list[str] = []

    def note(refs: References, base: Path | None, depth: int) -> None:
        for k, value in refs:
            if k == "core.hookspath":
                hooks_paths.append(value)
                # git reads it as a pathname (git_config_pathname()), which drops a leading
                # ":(optional)"; a git without that reads the name as written.
                if value.startswith(":(optional)"):
                    hooks_paths.append(value.removeprefix(":(optional)"))
            elif k == "core.worktree":
                worktrees.append(value)
            else:
                # An include set in the environment must be absolute (git refuses a relative one).
                for named in _expansions(value, base or cwd):
                    if base is not None or named.is_absolute() and value[:1] in ("/", "~", "%"):
                        queue.append((named, depth + 1))

    note(environment, None, 0)
    seen: set[Path] = set()
    while queue:
        config, depth = queue.pop(0)
        # The same name always reads the same file the same way; a file reached by two names is
        # read under each, since its relative includes resolve from the name.
        if config in seen or depth > _MAX_INCLUDE_DEPTH:
            continue
        seen.add(config)
        # Anything there but a regular file (a directory, a FIFO) is refused by the reader below,
        # as git refuses it or blocks on it.
        if (real := _trace(config, out)) is None:
            continue
        ends.append(real)
        key = out[real]
        if key not in configs:
            configs[key] = read(real)
        note(configs[key], config.parent, depth)
    # A relative core.hooksPath is relative to where hooks run: the top of the working tree (which
    # core.worktree, relative to the git directory, moves), or the git directory for the hooks a
    # push runs.
    bases = [*tops, *(_literal(w, g) for w in worktrees for g in git_dirs), *git_dirs]
    for named in dict.fromkeys(n for v in hooks_paths for b in bases for n in _expansions(v, b)):
        if (hooks := _trace(named, out)) is not None:
            ends.append(hooks)
            _hooks(repo, hooks)
    repo.ends = list(dict.fromkeys(ends))
    repo.whole = next((e for e in repo.ends if e == cwd or cwd.is_relative_to(e)), None)
    return repo


def _bare(d: Path, environments: list[dict[str, str]]) -> tuple[bool, ...]:
    """Whether git takes *d* for a git directory, under each of *environments*."""
    out: list[bool] = []
    for env in environments:
        try:
            out.append(looks_like_git_dir(d, env))
        except OSError:
            out.append(True)  # cannot tell: counted as one, so a later change is still seen
    return tuple(out)


def _pointer(repo: WorkingRepository, named: Path) -> tuple[bool, list[Path]]:
    """Whether git uses *named* (a ``.git``, or ``GIT_DIR``) as a repository pointer: a file, or a
    directory that is a git directory under any of the repository's environments; and the git
    directories it leads to, as named: the directory itself, or the git directory a ``gitdir:``
    file names (relative to the file's directory), each with the common directory its
    ``commondir`` names."""
    out, ends = repo.references, repo.ends
    end = _trace(named, out)
    if end is None:
        return False, []
    ends.append(end)
    if end.is_dir():
        repo.git_dirs[end] = judged = _bare(end, repo.environments)
        return any(judged), (_git_dir(repo, named) if any(judged) else [])
    if not end.is_file():
        return False, []
    # read_gitfile_gently(): "gitdir: <path>", trailing newlines and carriage returns dropped.
    try:
        text = _read(end, _MAX_POINTER).rstrip("\r\n")
    except (OSError, ValueError):
        return True, []
    if not text.startswith("gitdir: "):
        return True, []
    gitdir_named = _literal(text.removeprefix("gitdir: "), named.parent)
    if (gitdir := _trace(gitdir_named, out)) is None:
        return True, []
    ends.append(gitdir)
    return True, _git_dir(repo, gitdir_named)


def _git_dir(repo: WorkingRepository, named: Path) -> list[Path]:
    """Git directory *named* and the common directory its ``commondir`` file names."""
    out, ends = repo.references, repo.ends
    if (commondir := _trace(named / "commondir", out)) is None:
        return [named]
    ends.append(commondir)
    try:
        common_rel = _read(commondir, _MAX_POINTER).rstrip("\r\n")
    except (OSError, ValueError) as exc:
        # git reads it whole (and dies when it cannot): recorded as an error, so the run is
        # refused before it starts, and afterwards a change is seen.
        out[commondir] = ("error", _reason(exc))
        return [named]
    if not common_rel or (common := _trace(_literal(common_rel, named), out)) is None:
        return [named]
    ends.append(common)
    return [named, _literal(common_rel, named)]


def changes(before: WorkingRepository) -> list[Path]:
    """The places git follows now that differ from *before* (changed or new, or now taken for a
    git directory, or no longer), in the order git meets them. A place git no longer reaches is
    not one: whatever made git stop reaching it is. Runs nothing. A config file *before* read is
    followed as it read it (the run cannot change what git reads there without changing what is
    traced); one first reached now is read, apart from *before*'s, so the places it leads to (a
    hooks directory the run rewrote) are followed too."""
    now = _snapshot(before.cwd, _read_late_references, dict(before.configs), before.environment)
    found = [p for p, identity in now.references.items() if before.references.get(p) != identity]
    found += [p for p, is_git_dir in now.git_dirs.items()
              if before.git_dirs.get(p, (False,) * len(is_git_dir)) != is_git_dir and p not in found]
    return found


def _replaced(before: WorkingRepository, changed: list[Path]) -> bool:
    """Whether the working directory, or a directory above it, is not what it was: anything
    reached through it may now lie somewhere else."""
    cwd = before.cwd
    for p in changed:
        if p == cwd or cwd.is_relative_to(p):
            out: dict[Path, Identity] = {}
            end = _trace(p, out)
            if end is None or end != p or before.references.get(p) != out[p]:
                return True
    return False


def _changed_since(p: Path, since_ns: int) -> bool:
    """Whether *p* itself (not what a link names) changed at or after *since_ns*, less the clock
    margin: its ctime, which no process can set back. True when it cannot be told."""
    try:
        return os.lstat(p).st_ctime_ns >= since_ns - _CTIME_MARGIN_NS
    except OSError:
        return True


def quarantine(before: WorkingRepository, changed: list[Path]) -> list[tuple[Path, Path | None, str | None]]:
    """Move aside what the run planted, at once, before anything is printed. The first changed
    place git meets is the cause: inside the working directory it is renamed
    ``<name>.pa-quarantine-<time>`` (a link itself, never what it names; for the working directory
    that came to look like a bare repository, its ``HEAD``), then the places are traced again, until
    nothing git follows differs. So a retargeted link is moved, not the repository it leads to or
    the one it led to. Nothing is moved when the working directory, or a directory above it, was
    replaced, nor outside it. (place, where it went or None, why not or None) for each."""
    cwd = before.cwd
    if _replaced(before, changed):
        why = "the working directory, or a directory above it, was replaced"
        return [(p, None, why) for p in changed]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    handled: set[Path] = set()
    out: list[tuple[Path, Path | None, str | None]] = []
    while pending := [p for p in changes(before) if p not in handled]:
        if len(handled) >= _MAX_QUARANTINE:
            out += [(p, None, "too many changes to move aside") for p in pending]
            break
        p = pending[0]
        handled.add(p)
        if p == cwd:
            src, dest = cwd / "HEAD", cwd / f"HEAD.pa-quarantine-{stamp}"
        elif not p.is_relative_to(cwd):
            out.append((p, None, "it is outside the working directory"))
            continue
        elif not os.path.lexists(p):
            out.append((p, None, "it is gone"))
            continue
        elif p not in before.references and not _changed_since(p, before.taken_ns):
            # Reached only through another change (a link outside the working directory,
            # retargeted), and untouched by the run: the user's own file, not the cause.
            out.append((p, None, "the run did not change it; it is only reached through another change"))
            continue
        else:
            src, dest = p, p.with_name(f"{p.name}.pa-quarantine-{stamp}")
        try:
            if os.path.lexists(dest):
                raise FileExistsError(f"{dest} exists")
            os.rename(src, dest)
        except OSError as exc:
            out.append((p, None, str(exc)))
        else:
            out.append((p, dest, None))
    return out
