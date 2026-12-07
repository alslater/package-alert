from __future__ import annotations

import grp
import logging
import os
import pwd
import shutil
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)


def available() -> bool:
    """Return True if bwrap (bubblewrap) is installed and on PATH."""
    return shutil.which("bwrap") is not None


@dataclass(frozen=True)
class OverflowIdentity:
    """Who the sandboxed process is when it runs as the kernel's overflow user (build_cmd()'s
    *identity*): the overflow uid and gid, and the passwd and group files bound over
    /etc/passwd and /etc/group so that this uid has the invoking user's name and home."""

    uid: int
    gid: int
    passwd: Path
    group: Path


def overflow_identity(directory: Path) -> OverflowIdentity:
    """Write the passwd and group files of an OverflowIdentity into *directory* (which the
    caller owns and removes after the run).

    In an unprivileged user namespace only the invoking user's own uid can be mapped, so every
    other owner (root included) shows as the overflow uid. Running as that uid makes the
    invoking user's files and root's look alike, which tools that trust only root and
    themselves need. The overflow uid's first passwd entry carries the invoking user's name,
    home and shell, so tools that find home through the password database (ssh) still find it;
    the host's entries follow unchanged."""
    uid = _overflow_id("overflowuid")
    gid = _overflow_id("overflowgid")
    entry = pwd.getpwuid(os.getuid())
    try:
        group_name = grp.getgrgid(os.getgid()).gr_name
    except KeyError:
        group_name = entry.pw_name
    passwd_lines = [f"{entry.pw_name}:x:{uid}:{gid}:{entry.pw_gecos}:{entry.pw_dir}:{entry.pw_shell}"]
    group_lines = [f"{group_name}:x:{gid}:"]
    for host, lines in (("/etc/passwd", passwd_lines), ("/etc/group", group_lines)):
        try:
            lines += Path(host).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            pass
    passwd = directory / "passwd"
    group = directory / "group"
    passwd.write_text("\n".join(passwd_lines) + "\n", encoding="utf-8")
    group.write_text("\n".join(group_lines) + "\n", encoding="utf-8")
    return OverflowIdentity(uid, gid, passwd, group)


def _overflow_id(name: str) -> int:
    try:
        return int(Path(f"/proc/sys/kernel/{name}").read_text().strip())
    except (OSError, ValueError):
        return 65534


@dataclass(frozen=True)
class RootLayout:
    """The mounts that make up the sandbox's root (root_layout()), and the paths among them that
    are the sandbox's own: owned by the sandboxed user, whoever owns them on the host."""

    args: list[str]
    own: frozenset[Path]


def root_layout(home: Path) -> RootLayout | None:
    """The sandbox's root, or None to bind the host's root whole.

    The root and each ancestor of $HOME are the sandbox's own directories (so owned by the
    sandboxed user, as tools that trust only root and themselves need: an unprivileged user
    namespace shows the host's root as the overflow uid), and every other entry in them is the
    host's, bound read-only (a symlink copied as a symlink, so the sandbox's own too); $HOME
    itself is left for its tmpfs. Only a directory the host's own rules already trust is taken
    over (_host_trusted()): one another account could change, or holding a symlink another
    account owns, is bound whole instead, as is one holding more than _ROOT_LAYOUT_ENTRIES
    entries (a /home with an account per user, keeping the command line within the kernel's
    limit), ending the sandbox's own directories there. None when $HOME cannot be resolved, an
    ancestor listed, or the root itself is one of those."""
    try:
        real = home.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if real == Path(real.anchor):
        return None
    args: list[str] = []
    own: set[Path] = set()
    for ancestor in reversed(real.parents):
        toward = real.parts[len(ancestor.parts)]
        try:
            names = sorted(os.listdir(ancestor))
            # Judged before any entry is looked at: a crowded or untrusted one is bound whole.
            whole = len(names) > _ROOT_LAYOUT_ENTRIES or not _host_trusted(ancestor)
            entries = [] if whole else [
                (ancestor / name, (ancestor / name).lstat()) for name in names
                # /proc and /dev are mounted fresh below.
                if name != toward and not (ancestor == Path(ancestor.anchor) and name in ("proc", "dev"))]
        except OSError:
            return None
        if whole or any(stat.S_ISLNK(st.st_mode) and st.st_uid not in _trusted_uids() for _, st in entries):
            if ancestor == Path(ancestor.anchor):
                return None
            args += ["--ro-bind", str(ancestor), str(ancestor)]
            return RootLayout(args, frozenset(own))
        if ancestor != Path(ancestor.anchor):
            args += ["--dir", str(ancestor)]
        own.add(ancestor)
        for entry, st in entries:
            if stat.S_ISLNK(st.st_mode):
                try:
                    args += ["--symlink", os.readlink(entry), str(entry)]
                except OSError:
                    return None
                own.add(entry)
            else:
                args += ["--ro-bind", str(entry), str(entry)]
    own.add(real)
    return RootLayout(args, frozenset(own))


def _trusted_uids() -> frozenset[int]:
    return frozenset({0, os.geteuid()})


def _host_trusted(directory: Path) -> bool:
    """Whether *directory* is one no account but root and the user could change on the host:
    owned by one of them and writable by neither its group nor others. OSError when it cannot
    be read."""
    status = directory.lstat()
    return status.st_uid in _trusted_uids() and not status.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def created_home_dirs(home: Path, destinations: Iterable[Path]) -> list[Path]:
    """The directories the sandbox creates itself in place of the host's under the tmpfs at
    *home* ($HOME, /tmp or another), which hides the host's: *home* first, then, top down, each
    directory between it and a path in *destinations* mounted inside it that is not itself one of
    them or inside one. A tmpfs at a link is mounted where the link leads, so what is mounted
    under that place is inside it too (``/srv/me/shared/pipx`` for $HOME ``/home/me`` ->
    ``/srv/me``)."""
    destinations = list(destinations)
    out = [home]
    for root in dict.fromkeys([home, _resolved(home)]):
        inside = [d for d in destinations if d != root and d.is_relative_to(root)]
        for d in inside:
            for parent in reversed(d.parents):
                if (parent != root and parent.is_relative_to(root) and parent not in out
                        and not any(parent.is_relative_to(b) for b in inside)):
                    out.append(parent)
    return [home, *sorted(out[1:], key=lambda p: len(p.parts))]


def created_dirs(home: Path, tmpfs: Iterable[Path], destinations: Iterable[Path]) -> dict[Path, list[Path]]:
    """For each tmpfs the sandbox mounts (/tmp, $HOME (*home*) and each of *tmpfs*), the
    directories it creates itself under it (created_home_dirs()) on the way to what is mounted
    there (*destinations*, and the other tmpfs: what lies below one nested in it is that one's)."""
    roots = list(dict.fromkeys([Path("/tmp"), home, *tmpfs]))
    mounted = [*destinations, *roots]
    return {r: created_home_dirs(r, mounted) for r in roots}


def _host_perms(directory: Path) -> list[str]:
    """``--perms`` for the next mount at *directory*, giving it the host's mode when that lets
    its group or others write, or sets the sticky bit (bwrap's own default lets no one but the
    user write); otherwise nothing. A symlink's is that of the directory it names, where bwrap
    mounts."""
    try:
        status = directory.stat()
    except OSError:
        return []
    if not stat.S_ISDIR(status.st_mode) or not status.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISVTX):
        return []
    return ["--perms", f"{stat.S_IMODE(status.st_mode):04o}"]


# The most entries root_layout() binds one by one in a directory; one holding more is bound whole.
_ROOT_LAYOUT_ENTRIES = 256


def build_cmd(
    argv: list[str],
    write_dirs: list[Path],
    *,
    allow_network: bool = True,
    env: dict[str, str] | None = None,
    home_ro_dirs: list[Path] | None = None,
    extra_tmpfs: list[Path] | None = None,
    post_ro_tmpfs: list[Path] | None = None,
    writable_binds: list[tuple[Path, Path]] | None = None,
    hidden_paths: list[Path] | None = None,
    write_files: list[Path] | None = None,
    ro_over_write: list[Path] | None = None,
    identity: OverflowIdentity | None = None,
    transient_dirs: list[tuple[Path, Path]] | None = None,
) -> list[str]:
    """Return a bwrap command list that runs *argv* with *write_dirs* writable.

    Filesystem isolation:
    - The entire filesystem is bound read-only as a baseline: each entry of the root and of
      each ancestor of $HOME is bound separately, so those directories are the sandbox's own
      (owned by the sandboxed user, not shown as the overflow uid), and the root is made
      read-only again once everything is mounted (root_layout(); the host's root is bound
      whole when that layout cannot be built).
    - The home directory is then hidden with a fresh tmpfs so that credentials,
      SSH keys, and secrets in sibling directories are not accessible.
    - Only the paths in *home_ro_dirs* are re-exposed inside the home tmpfs
      (read-only), covering just what package managers need (Python/Node
      runtimes, package manager configs, pyenv/nvm installations, etc.).
    - *write_dirs* (project dir, site-packages, caches) are bound writable on
      top of the above, overriding the tmpfs where necessary.
    - *write_files* are single existing regular files bound writable in place
      after *write_dirs* (a pipx app's lock file for its trial); a symlink or a
      missing file raises ValueError.
    - *extra_tmpfs* and *post_ro_tmpfs* entries that are not an existing,
      non-symlink directory are silently skipped — bwrap cannot create a missing
      mount point under the read-only root bind, and mounting a tmpfs over a
      symlink or regular file would produce confusing behaviour. Callers are
      responsible for pre-validating paths (the runner uses ``_check_extra_tmpfs``
      for this). *post_ro_tmpfs* mounts are applied after *home_ro_dirs* ro-binds,
      overlaying subdirectories of ro-bound paths with a fresh writable tmpfs; use
      this for tool log directories whose parent is ro-bound (e.g. ~/.local/pipx/logs).

    When *env* is provided, ``--clearenv`` strips the parent environment and
    only the given variables are re-injected via ``--setenv``.

    All path arguments (*write_dirs*, *home_ro_dirs*, *extra_tmpfs*,
    *post_ro_tmpfs*) must be absolute; a relative path passed to bwrap would be
    interpreted relative to the sandbox's working directory and almost certainly
    wrong.

    - *writable_binds* is a list of (src, dest) pairs bound writably into
      the sandbox after *write_dirs* (i.e. after home_ro_dirs, post_ro_tmpfs,
      and write_dirs), so they take precedence over all earlier mounts.
      Both src and dest must be absolute paths.

    - *hidden_paths* (language plugins' sandbox_hidden_home_paths(): uv's credential store)
      are overlaid with an empty tmpfs after *write_dirs* and before *writable_binds*, so no
      read-only or writable bind can expose them and only a writable bind (python:uv-auth's
      snapshot) may provide them. Each existing directory is hidden at every name the sandbox
      shows it under: its resolved path (the read-only root bind shows anything outside $HOME)
      and its place inside each *home_ro_dirs* or *write_dirs* entry whose target contains it
      (an entry is bound at its own, possibly symlinked, name). An entry that resolves to or
      into a hidden directory is left out with a warning, since its separate bind would show
      that content under its own name. A writable
      bind whose dest is a hidden directory is mounted at each of those names too.

    - *ro_over_write* are bound read-only over the writable mounts: each existing path is
      bound at every name a bound *write_dirs* or *write_files* entry or *writable_binds*
      destination shows it under (that entry's own name joined with the path's place in its target). A path no
      writable mount shows is left alone, so this only ever makes writable paths read-only and
      never exposes anything (a checkout's ``.git``, a tool home's shared libraries). Those
      over *write_dirs* and *write_files* come before the hidden directories' tmpfs and the *writable_binds*, so
      neither is undone by an overlay on an ancestor; those inside a writable bind's source
      come after that bind.

    - *transient_dirs* holds (source, destination) pairs: a private directory of the caller's,
      bound writable at each destination after every one of *write_dirs* at or above it and
      before every one inside it, so what the command writes there never reaches the host's
      directory, even from a writable working directory above it, and a write directory inside
      one is still its own mount point, which the command cannot rename or remove. The caller
      binds the host's entries there read-only (*ro_over_write*, each found in the destination's
      host directory). ValueError for a *writable_binds* destination at or above one.

    - *identity* (overflow_identity()) runs the command as the kernel's overflow uid and gid
      instead of the invoking user's, with that identity's passwd and group files bound over
      /etc/passwd and /etc/group.
    """
    for _param, _paths in (
        ("write_dirs", write_dirs),
        ("write_files", write_files or []),
        ("home_ro_dirs", home_ro_dirs or []),
        ("extra_tmpfs", extra_tmpfs or []),
        ("post_ro_tmpfs", post_ro_tmpfs or []),
        ("hidden_paths", hidden_paths or []),
        ("ro_over_write", ro_over_write or []),
        ("transient_dirs", [p for pair in transient_dirs or [] for p in pair]),
    ):
        for _p in _paths:
            if not _p.is_absolute():
                raise ValueError(
                    f"build_cmd: {_param} paths must be absolute, got: {_p!r}"
                )
    for _i, _entry in enumerate(writable_binds or []):
        if (
            not isinstance(_entry, tuple)
            or len(_entry) != 2
            or not isinstance(_entry[0], Path)
            or not isinstance(_entry[1], Path)
        ):
            raise ValueError(
                f"build_cmd: writable_binds[{_i}] must be a (Path, Path) tuple, got: {_entry!r}"
            )
        _src, _dest = _entry
        if not _src.is_absolute():
            raise ValueError(
                f"build_cmd: writable_binds[{_i}] src must be absolute, got: {_src!r}"
            )
        if not _dest.is_absolute():
            raise ValueError(
                f"build_cmd: writable_binds[{_i}] dest must be absolute, got: {_dest!r}"
            )

    hidden_real = _hidden_dirs(hidden_paths or [])
    home = str(Path.home())
    root = root_layout(Path.home())
    extra = [p for p in (extra_tmpfs or []) if not p.is_symlink() and p.is_dir()]
    post_ro = [p for p in (post_ro_tmpfs or []) if not p.is_symlink() and p.is_dir()]
    created_in = created_dirs(Path.home(), [*extra, *post_ro], [
        *(home_ro_dirs or []), *write_dirs, *(write_files or []), *(dest for _src, dest in transient_dirs or []),
        *(dest for _src, dest in (writable_binds or []))])

    def host_modes(tmpfs: Path) -> list[str]:
        # The directories the sandbox creates under a tmpfs on the way to what it mounts there,
        # each with the host's mode where that lets others write, as tools that check who can
        # change a path need (others' are created as the kernel makes them, writable by the user
        # alone).
        return [a for d in created_in[tmpfs][1:] if (perms := _host_perms(d)) for a in (*perms, "--dir", str(d))]

    cmd = [
        "bwrap",
        *(root.args if root is not None else ["--ro-bind", "/", "/"]),  # entire fs read-only baseline
        "--dev", "/dev",                 # real device files
        "--proc", "/proc",               # proc filesystem
        *_host_perms(Path("/tmp")), "--tmpfs", "/tmp",  # fresh scratch space, with the host's mode
        *host_modes(Path("/tmp")),
        *_host_perms(Path(home)), "--tmpfs", home,  # hide home dir — blocks credential access
        "--unshare-pid",                 # isolated PID namespace
        "--die-with-parent",             # clean up on parent exit
    ]
    cmd += host_modes(Path(home))
    # Hide systemd SSH proxy config whose root ownership appears as nobody inside
    # bwrap's user namespace, causing SSH to reject it as an insecure config file.
    # Only added when the directory exists — bwrap cannot create a missing mount
    # point under the read-only /etc bind.
    if Path("/etc/ssh/ssh_config.d").exists():
        cmd += ["--tmpfs", "/etc/ssh/ssh_config.d"]
    for p in extra:
        cmd += [*_host_perms(p), "--tmpfs", str(p), *host_modes(p)]
    for p in (home_ro_dirs or []):
        if _inside_hidden(p, hidden_real):
            continue
        # Resolve symlinks so the bind source is the real path — bwrap follows
        # the symlink anyway, and using the resolved path makes the mount
        # explicit and prevents a changed symlink target from silently altering
        # what is exposed inside the sandbox.  Skip if resolution fails (broken
        # symlink or permission error on an ancestor directory).
        try:
            rp = p.resolve()
        except (OSError, RuntimeError):
            continue
        if rp.exists():
            cmd += ["--ro-bind", str(rp), str(p)]
    # post_ro_tmpfs overlays come after the ro-binds so they shadow subdirs of
    # ro-bound paths with a fresh writable tmpfs (e.g. pipx logs inside ~/.local/pipx).
    for p in post_ro:
        cmd += [*_host_perms(p), "--tmpfs", str(p), *host_modes(p)]
    transient: list[tuple[Path, Path]] = []
    for src, d in (transient_dirs or []):
        if any(p.is_symlink() or not p.is_dir() for p in (src, d)):
            raise ValueError(f"a transient directory and its source must be existing directories: {d}, {src}")
        if not _inside_hidden(d, hidden_real):
            transient.append((src, d))
    # A read-only entry bound at a linked name (~/.local/pipx -> ~/real-pipx) shows what lies in
    # its target under that name too, where the command may reach it: each private directory and
    # writable file is bound at every such name as well.
    exposed = [p for p in (home_ro_dirs or []) if not _inside_hidden(p, hidden_real)]
    transient = [(src, at) for src, d in transient for at in (d, *_linked_names(d, exposed))]
    bound_transient = [d for _src, d in transient]
    candidates: list[Path] = []
    for d in write_dirs:
        d.mkdir(parents=True, exist_ok=True)
        if not _inside_hidden(d, hidden_real):
            candidates.append(d)
    bound_write_dirs: list[Path] = []

    def bind_write_dirs(group: list[Path]) -> None:
        for i, d in enumerate(group):
            # A directory another writable bind already exposes, at the same real place, is not
            # bound again: its own mount point could not be removed (`uv tool install --force`
            # deletes and recreates the tool's venv, whose site-packages is a target too).
            if any(_covers(b, d) and (b != d or j < i) for j, b in enumerate(group) if j != i):
                continue
            bound_write_dirs.append(d)
            cmd.extend(["--bind", str(d), str(d)])

    # Each private directory in place of a transient one goes over every writable directory at or
    # above it (a working directory in pipx's home), and under every one inside it (the app's
    # venv), which a writable directory above it no longer exposes once it is mounted.
    # Judged by name and by where each leads: a writable directory named through a link the
    # sandbox shows as one (in a writable $HOME) is mounted at its target.
    transient_real = [_resolved(t) for t in bound_transient]
    inside = [d for d in candidates
              if any(d != t and d.is_relative_to(t) for t in bound_transient)
              or any(_resolved(d) != t and _resolved(d).is_relative_to(t) for t in transient_real)]
    bind_write_dirs([d for d in candidates if d not in inside])
    for src, d in transient:
        cmd += ["--bind", str(src), str(d)]
    bind_write_dirs(inside)
    # One inside a private directory is bound again at each other name that private directory has
    # (its resolved place, and its place under a linked read-only home entry), where the command
    # would otherwise find only the mount point left for it.
    alias_mounts: list[tuple[Path, Path]] = []  # (name, source)
    for d in [b for b in bound_write_dirs if b in inside]:
        real = _resolved(d)
        for at in dict.fromkeys([real, *_linked_names(real, exposed)]):
            if (at != d and any(at != t and at.is_relative_to(t) for t in bound_transient)
                    and not _inside_hidden(at, hidden_real)):
                cmd += ["--bind", str(real), str(at)]
                alias_mounts.append((at, d))
    # Single files bound writable in place (a pipx app's lock, for its trial): each must already
    # exist as a regular file, not a symlink, since bwrap would otherwise mount whatever it names.
    bound_write_files: list[Path] = []
    for f in (write_files or []):
        if f.is_symlink() or not f.is_file():
            raise ValueError(f"a writable file must be an existing regular file: {f}")
        if not _inside_hidden(f, hidden_real):
            for at in (f, *_linked_names(f, exposed)):
                cmd += ["--bind", str(f), str(at)]
                bound_write_files.append(at)
    # Never one inside a hidden directory: binding it would show what the tmpfs below hides.
    ro_paths = [p for p in (ro_over_write or []) if not _inside_hidden(p, hidden_real)]
    # Read-only over the writable directories before the hiding tmpfs and the writable binds, so
    # an overlay on a hidden directory's ancestor cannot show it again, and a credential snapshot
    # bound over a hidden directory stays in place.
    writable_mounts = [*bound_transient, *bound_write_dirs, *bound_write_files]
    for src, dest in _ro_over_write_locations(ro_paths, [*((d, d) for d in writable_mounts), *alias_mounts]):
        cmd += ["--ro-bind", str(src), str(dest)]
    hide_at = _hide_locations(hidden_real, [*(home_ro_dirs or []), *bound_transient, *bound_write_dirs,
                                            *(name for name, _src in alias_mounts)])
    for p in hide_at:
        cmd += ["--tmpfs", str(p)]
    bound_binds: list[tuple[Path, Path]] = []  # (name, source) of each writable bind emitted
    for src, dest in (writable_binds or []):
        # Resolve src so bwrap receives the real filesystem path, not a symlink
        # that could silently redirect what is mounted.  dest is the mount point
        # inside the sandbox namespace and must be passed as the caller provided
        # it — resolving it could change the path the sandboxed process expects.
        # dest must not be a symlink: is_dir() follows symlinks and would pass
        # for a symlink-to-dir, silently redirecting the bind to an unintended path.
        _orig_src = src
        try:
            src = src.resolve(strict=False)
        except (OSError, RuntimeError):
            log.warning(
                "build_cmd: writable_binds src could not be resolved, skipping bind: %s -> %s",
                _orig_src,
                dest,
            )
            continue
        if not src.exists():
            log.warning(
                "build_cmd: writable_binds src does not exist, skipping bind: %s -> %s",
                src,
                dest,
            )
            continue
        if not src.is_dir():
            log.warning(
                "build_cmd: writable_binds src is not a directory, skipping bind: %s -> %s",
                src,
                dest,
            )
            continue
        # bwrap requires the destination mount point to exist in the sandbox
        # mount namespace — not just on the host.  Because $HOME is replaced
        # with a fresh tmpfs early in the command, any dest under $HOME that
        # is not re-exposed via home_ro_dirs or write_dirs will be absent at
        # the time this bind is applied, causing a silent skip or bwrap error.
        # build_cmd only has visibility of the host filesystem; ensuring the
        # namespace path exists is the caller's responsibility (e.g. by
        # including dest's parent in home_ro_dirs).  The check below is a
        # best-effort host guard only.
        if not dest.exists():
            log.warning(
                "build_cmd: writable_binds dest does not exist, skipping bind: %s -> %s",
                src,
                dest,
            )
            continue
        if dest.is_symlink():
            log.warning(
                "build_cmd: writable_binds dest is a symlink, skipping bind: %s -> %s",
                src,
                dest,
            )
            continue
        if not dest.is_dir():
            log.warning(
                "build_cmd: writable_binds dest is not a directory, skipping bind: %s -> %s",
                src,
                dest,
            )
            continue
        if any(t.is_relative_to(dest) for t in bound_transient) or any(
                t.is_relative_to(_resolved(dest)) for t in transient_real):
            # Mounted after it, it would show the real directory in the private one's place.
            raise ValueError(f"a writable bind must not cover a transient directory: {dest}")
        cmd += ["--bind", str(src), str(dest)]
        bound_binds.append((dest, src))
        try:
            dest_real = dest.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        for alias in hide_at:
            if alias != dest and alias.resolve(strict=False) == dest_real:
                cmd += ["--bind", str(src), str(alias)]
                bound_binds.append((alias, src))
    # Read-only inside each writable bind's source, after it; only the binds really made, since
    # a bind skipped above shows nothing to keep read-only.
    for src, dest in _ro_over_write_locations(ro_paths, bound_binds):
        cmd += ["--ro-bind", str(src), str(dest)]
    if identity is not None:
        cmd += ["--ro-bind", str(identity.passwd), "/etc/passwd", "--ro-bind", str(identity.group), "/etc/group",
                "--unshare-user", "--uid", str(identity.uid), "--gid", str(identity.gid)]
    if root is not None:
        # Every mount point now exists: the sandbox's own root becomes read-only like the host's.
        cmd += ["--remount-ro", "/"]
    if not allow_network:
        cmd += ["--unshare-net"]
    if env is not None:
        cmd += ["--clearenv"]
        for key, value in env.items():
            cmd += ["--setenv", key, value]
    cmd += ["--"]
    cmd += argv
    return cmd


def _ro_over_write_locations(paths: list[Path], writable: list[tuple[Path, Path]]) -> list[tuple[Path, Path]]:
    """(source, name) for each existing path in *paths* at every name a writable mount shows it
    under. *writable* holds (name, source) per mount: the path's place in the source's resolved
    target, joined onto the mount's name. A mount whose source lies inside the path instead (the
    working directory a repository's ``hooks``, say) is made read-only whole, at its name; one
    only named there writes its source, not the path."""
    out: list[tuple[Path, Path]] = []
    for p in paths:
        try:
            real = p.resolve(strict=True)
        except (OSError, RuntimeError):
            continue  # missing, or a symlink loop: nothing to keep read-only
        for name, source in writable:
            try:
                source_real = source.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if real.is_relative_to(source_real):
                pair = (real, name / real.relative_to(source_real))
            elif source_real.is_relative_to(real):
                pair = (source_real, name)
            else:
                continue
            if pair not in out:
                out.append(pair)
    return out


def _hidden_dirs(hidden: list[Path]) -> list[Path]:
    """The resolved, existing directories among *hidden*."""
    out: list[Path] = []
    for h in hidden:
        try:
            real = h.resolve(strict=True)
        except (OSError, RuntimeError):
            continue  # missing, or a symlink loop: nothing readable to hide
        if real.is_dir() and real not in out:
            out.append(real)
    return out


def _covers(outer: Path, inner: Path) -> bool:
    """Whether binding *outer* already exposes *inner* at the same real location (no symlink
    on the way from *outer* to *inner* leads elsewhere)."""
    if not inner.is_relative_to(outer):
        return False
    try:
        return inner.resolve(strict=True) == outer.resolve(strict=True) / inner.relative_to(outer)
    except (OSError, RuntimeError):
        return False


def _inside_hidden(entry: Path, hidden_real: list[Path]) -> bool:
    """True, with a warning, when *entry* resolves to or into a hidden directory.

    Such an entry is a separate bind of hidden content (a file or a subdirectory of uv's
    credential store, say), which a tmpfs over the directory itself would not cover, so it is
    left out rather than bound.
    """
    try:
        real = entry.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    for h in hidden_real:
        if real.is_relative_to(h):
            log.warning("build_cmd: %s resolves into hidden path %s, leaving it out of the sandbox", entry, h)
            return True
    return False


def _resolved(path: Path) -> Path:
    """*path* with every link on the way followed, or as given when that fails (a loop)."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path


def _linked_names(path: Path, entries: list[Path]) -> list[Path]:
    """The other names *path* has in the sandbox: its place under each of *entries* (bound at its
    own name, resolved as its source) that is a link, or lies under one, to a directory holding it."""
    out: list[Path] = []
    for entry in entries:
        try:
            entry_real = entry.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if path.is_relative_to(entry_real):
            name = entry / path.relative_to(entry_real)
            if name != path and name not in out:
                out.append(name)
    return out


def _hide_locations(hidden_real: list[Path], bound: list[Path]) -> list[Path]:
    """Every name under which the sandbox would show each hidden directory.

    Its resolved path, and its place inside each *bound* entry (read-only or writable, bound at
    its own, possibly symlinked, name) whose target contains it.
    """
    out: list[Path] = []
    for real in hidden_real:
        candidates = [real]
        for entry in bound:
            try:
                entry_real = entry.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if real.is_relative_to(entry_real):
                candidates.append(entry / real.relative_to(entry_real))
        out.extend(c for c in candidates if c not in out)
    return out
