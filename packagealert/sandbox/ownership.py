"""Ownership of the paths a tool trusts only when root or the invoking user owns them.

pipx 1.19.3 and later refuse an interpreter, a recorded source or a directory they write into
when any location on the way to it (each ancestor, and each symlink's target in turn) is owned
by an account other than root and the user, or is writable by its group or by others without a
sticky parent protecting the next component (``changeable_by_others()`` in pipx's
package_specifier.py). Inside the bwrap sandbox an unprivileged user namespace shows every
owner but the user, root included, as the overflow uid, so those checks refuse the host's own
root. The sandbox's root layout makes the root and $HOME's ancestors its own where the host's
are trusted (bwrap.root_layout()); a path that still leads through a location the host's root
or another account owns needs the sandbox to run as the overflow uid
(bwrap.overflow_identity()), under which every such owner looks like the user. That is only
done once no location on the way to any path the command may check is owned, on the host, by
an account other than root and the user (concealed_owner()). Directories the sandbox creates
itself ($HOME and those between it and what is bound there) keep the host's mode but are the
user's, so a path leading through one another account owns on the host is refused before the
run (concealed_by_sandbox())."""
from __future__ import annotations

import os
import re
import shlex
import stat
import urllib.parse
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

# How many symlinks one path may lead through before it counts as unverifiable.
_MAX_LINKS = 40


def _locations(path: Path) -> Iterator[tuple[Path, os.stat_result | None, bool]]:
    """Each location on the way to *path* as (location, its lstat or None when it cannot be
    read, whether it leads to a further component): *path* and each of its ancestors, then
    the same for each symlink's target, a symlink in an ancestor included."""
    pending: list[tuple[Path, bool]] = [(path.absolute(), False)]
    followed: set[tuple[int, int, int, int, bool]] = set()
    links = 0
    while pending:
        current, has_child = pending.pop()
        for location in (current, *current.parents):
            try:
                status = location.lstat()
            except (FileNotFoundError, NotADirectoryError):
                has_child = False
                continue
            except (OSError, ValueError):  # ValueError: a NUL in the path
                yield location, None, has_child
                return
            yield location, status, has_child
            leads_on = has_child
            has_child = True
            if not stat.S_ISLNK(status.st_mode):
                continue
            try:
                parent = location.parent.stat()
                target = location.readlink()
            except OSError:
                yield location, None, leads_on
                return
            identity = (parent.st_dev, parent.st_ino, status.st_dev, status.st_ino, leads_on)
            if identity not in followed:
                links += 1
                if links > _MAX_LINKS:
                    yield location, None, leads_on
                    return
                followed.add(identity)
                pending.append((location.parent / target, leads_on))


def _changeable(status: os.stat_result | None, has_child: bool) -> bool:
    """Whether a location with lstat *status* (None: unreadable) is one another account could
    change: owned by neither root nor this user, or writable by its group or by others unless it
    is a sticky directory with a further component below it."""
    if status is None or status.st_uid not in {0, os.geteuid()}:
        return True
    if stat.S_ISLNK(status.st_mode):
        return False
    sticky = has_child and stat.S_ISDIR(status.st_mode) and status.st_mode & stat.S_ISVTX
    return bool(status.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) and not sticky


def changeable_by_others(path: Path) -> Path | None:
    """The first location on the way to *path* that another account could change, on the host
    with the real owners (_changeable()). None when there is none. A location that cannot be
    read counts as changeable."""
    for location, status, has_child in _locations(path):
        if _changeable(status, has_child):
            return location
    return None


def needs_overflow_identity(paths: Iterable[Path], own: frozenset[Path]) -> bool:
    """Whether a path in *paths* leads through a location the sandbox shows as owned by the
    overflow uid: one owned by an account other than this user that is not among the
    sandbox's own paths (*own*, bwrap.RootLayout.own)."""
    euid = os.geteuid()
    for path in paths:
        for location, status, _ in _locations(path):
            if status is not None and status.st_uid != euid and location not in own:
                return True
    return False


def concealed_owner(paths: Iterable[Path]) -> Path | None:
    """The first location on the way to a path in *paths* that running as the overflow uid would
    show as the user's although another account owns it on the host: owned by neither root nor
    this user, or unreadable. None when there is none."""
    trusted = {0, os.geteuid()}
    for path in paths:
        for location, status, _ in _locations(path):
            if status is None or status.st_uid not in trusted:
                return location
    return None


def concealed_by_sandbox(paths: Iterable[Path], created: Callable[[Path], bool]) -> Path | None:
    """The first location on the way to a path in *paths* that the sandbox creates itself
    (*created*: its $HOME, the directories between it and what is bound there, a tmpfs) and that
    another account owns on the host, or that cannot be read: the sandbox makes it the user's
    (keeping the host's mode, bwrap.created_home_dirs()), so a tool would trust what it refuses
    on the host. None when there is none."""
    trusted = {0, os.geteuid()}
    for path in paths:
        for location, status, _ in _locations(path):
            if created(location) and (status is None or status.st_uid not in trusted):
                return location
    return None


# A requirement's VCS scheme over a local repository (git+file:).
_VCS_FILE = re.compile(r"[a-z][a-z0-9.-]*\+file:", re.IGNORECASE)
_EXTRAS = re.compile(r"\[[^\]]*\]$")  # a requirement's: ./pkg[cli]


def named_paths(values: Iterable[str], base: Path) -> list[Path]:
    """The local paths *values* may name, generously: each value, each word of it (a quoted
    argument list, split again while a word is one, as pipx splits a ``--pip-args`` value), what
    follows an ``=``, each comma-separated part, and what follows each letter of a short option
    or a cluster of them (``-f/srv/wheels``, ``-qf/srv/wheels``), taken as a path when it is
    absolute, starts with ``~``, or is a ``file:`` (or VCS ``+file:``) URL, and as one relative
    to *base* when that exists; each also with its links and ``..`` resolved
    (``missing/../wheels`` is ``wheels``), as a tool resolving it reads it, when that exists.
    Used to find every location a tool may check, so a value that is not a path costs at most a
    needless check. ValueError when a ``file:`` URL cannot be parsed, so what it names is not
    known."""
    out: list[Path] = []
    for value in values:
        # Split again until nothing new appears: a word, or what follows its ``=``, may itself be
        # an argument list (``--pip-args='--find-links /srv/wheels'``, quoted once more).
        pieces: set[str] = set()
        pending = [value]
        while pending:
            if (word := pending.pop()) in pieces:
                continue
            pieces.add(word)
            pending += _words(word)
            pending += [word[i + 1:] for i, c in enumerate(word) if c == "="]
            pending += word.split(",")
            pending += _short_option_values(word)
            # A direct reference written without spaces (name@file:///x.whl).
            pending += [word[i + 1:] for i, c in enumerate(word) if c == "@"]
        # Each as written (a quoted name may end in a space, or in brackets), trimmed, and without
        # the extras a requirement may name (./pkg[cli]).
        pieces |= {p.strip() for p in pieces}
        pieces |= {_EXTRAS.sub("", p) for p in pieces}
        for piece in sorted(pieces):
            for path in _local_paths(piece, base):
                if path not in out:
                    out.append(path)
    return out


def _words(value: str) -> list[str]:
    """*value*'s shell words, as a shell splits them and as pipx splits a ``--pip-args`` value
    (main.py _split_pip_args(): a pair of single quotes wrapping the whole value dropped first,
    ``#`` an ordinary character); split at whitespace when a quote is left open."""
    out: list[str] = []
    unwrapped = value[1:-1] if (len(value) > 1 and value[0] == "'"
                                and value.find("'", 1) == len(value) - 1) else value
    for text, comments in ((value, True), (unwrapped, False)):
        lexer = shlex.shlex(text, posix=True)
        lexer.whitespace_split = True
        if not comments:
            lexer.commenters = ""
        try:
            out += list(lexer)
        except ValueError:
            out += text.split()
    return out


def _short_option_values(word: str) -> list[str]:
    """What follows each letter of *word* when it is a short option or a cluster of them, any of
    which may take the rest as its value: ``-qf/x`` gives ``f/x`` and ``/x``."""
    if not word.startswith("-") or word.startswith("--"):
        return []
    out: list[str] = []
    for i in range(1, len(word)):
        if not (word[i].isascii() and word[i].isalpha()):
            break
        if word[i + 1:]:
            out.append(word[i + 1:])
    return out


def _local_paths(value: str, base: Path) -> list[Path]:
    """The paths *value* names (named_paths()), each also resolved when that differs. A tool
    checks the ancestors of a missing path too, so an absolute path, ``~`` or a ``file:`` URL is
    kept whether or not it exists. A bare relative value, which may be no path at all, is kept
    where it exists, and otherwise stands for its nearest existing ancestor, the first location
    such a check reaches (a recorded ``--find-links other/missing`` leads through ``other``)."""
    out: list[Path] = []
    for path, relative in _local_path(value, base):
        try:
            found = [path, Path(os.path.realpath(path))]
            if relative and not os.path.lexists(path):
                found = [p for p in found[1:] if os.path.lexists(p)]
                if (above := next((a for a in path.parents if os.path.lexists(a)), None)) is not None:
                    found += [above, Path(os.path.realpath(above))]
        except (OSError, ValueError):  # a NUL: no such file
            continue
        out += [p for p in dict.fromkeys(found) if p not in out]
    return out


def _local_path(value: str, base: Path) -> list[tuple[Path, bool]]:
    """The paths *value* names, each with whether it is a bare relative value (relative to
    *base*). A ``file:`` URL names its decoded path, under *base* when it is relative (as pipx
    reads a recorded index location), and, when it names a host other than localhost, that path under the host too (as
    pipx reads a recorded source: ``file://srv/x`` is ``//srv/x``). A VCS ``+file:`` URL names its
    path without the revision after its last ``@``, taken off before the path is decoded."""
    if not value:
        return []
    is_file = value.lower().startswith("file:")
    if is_file or _VCS_FILE.match(value):
        url = urllib.parse.urlsplit(value)
        raw = urllib.parse.unquote(url.path if is_file else url.path.rsplit("@", 1)[0])
        out: list[tuple[Path, bool]] = []
        if url.netloc and url.netloc.lower() != "localhost":
            out.append((Path(f"/{urllib.parse.unquote(url.netloc)}{raw}"), False))
        if raw.startswith("/"):
            out.append((Path(raw), False))
        elif is_file and raw:
            out.append((base / raw, False))
        return out
    if value.startswith("~"):
        expanded = os.path.expanduser(value)
        return [(Path(expanded), False)] if expanded.startswith("/") else []
    if value.startswith("/"):
        return [(Path(value), False)]
    if "://" in value:
        return []
    return [(base / value, True)]


def pip_wheels(paths: Iterable[Path]) -> list[Path]:
    """The pip wheels (``pip-*.whl``) in each directory of *paths*: pipx checks the owner of each
    it finds in a ``--find-links`` location when it repairs its shared libraries' pip. A directory
    that cannot be listed gives none, as it gives pipx none."""
    out: list[Path] = []
    for path in paths:
        try:
            if path.is_dir():
                out += [w for w in sorted(path.glob("pip-*.whl")) if w not in out]
        except (OSError, ValueError):
            continue
    return out


def discovered_configs(paths: Iterable[Path]) -> list[Path]:
    """The configuration files a tool finds by walking up from each of *paths* (uv's uv.toml and
    pyproject.toml, which pipx checks when it hands uv a local source or directory): each one
    that exists in a directory on the way."""
    out: list[Path] = []
    for path in paths:
        for directory in (path, *path.parents):
            for name in ("uv.toml", "pyproject.toml"):
                config = directory / name
                if config not in out and os.path.lexists(config):
                    out.append(config)
    return out
