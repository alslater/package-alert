from __future__ import annotations

import asyncio
import contextlib
import enum
import errno
import logging
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from dataclasses import replace as dataclass_replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from rich.console import Console
from rich.text import Text

from packagealert import safe_read
from packagealert.fs_identity import dir_identity, entry_names
from packagealert.languages import registry as lang_registry
from packagealert.languages.base import (
    PackageSpec,
    SandboxEnvError,
    SandboxScanError,
    SandboxTargets,
    ShellEnvironment,
)
from packagealert.parsers.process_args import (
    COMMAND_ARGV,
    COMMAND_CWD_KNOWN,
    COMMAND_LINE_REGISTRIES,
    COMMAND_PROJECT,
    SANDBOX_ENV,
    SANDBOX_HIDDEN,
    SANDBOX_HOME_VISIBLE,
    SANDBOX_POST_RO_TMPFS,
    SANDBOX_TMPFS,
    SANDBOX_WRITABLE,
    InvalidInvocationDirectory,
    ParsedInstall,
    parse_package_spec,
    resolve_invocation_dirs,
    resolve_lockfile_dir,
)
from packagealert.safe_output import harden, make_console, redacted
from packagealert.sandbox import cwd_repository, dir_backup, isolation, ownership
from packagealert.sandbox.backend import InstallSnapshot, SandboxBackend
from packagealert.sandbox.backends.registry import build_backend
from packagealert.sandbox.bwrap import (
    OverflowIdentity,
    build_cmd,
    created_dirs,
    overflow_identity,
    root_layout,
)
from packagealert.sandbox.bwrap import available as bwrap_available
from packagealert.sandbox.hidden import HiddenPathsError, hidden_home_paths
from packagealert.storage.db import (
    get_cooldown_cleared_at,
    get_publication_date,
    open_db,
    store_cooldown_cleared,
    store_publication_date,
)

if TYPE_CHECKING:
    from packagealert.config import AppConfig

log = logging.getLogger(__name__)
_PA_REAL_SUFFIX = ".__pa_real"

_SHELL_NAMES: frozenset[str] = frozenset({
    "bash", "zsh", "sh", "fish", "dash", "ksh", "csh", "tcsh",
})

# RC files to re-expose inside the home tmpfs so the shell initialises properly.
_SHELL_RC_FILES: dict[str, list[str]] = {
    "bash": [".bashrc", ".bash_profile", ".profile", ".bash_aliases"],
    "sh":   [".profile"],
    "zsh":  [".zshenv", ".zprofile", ".zshrc", ".zlogin"],
    "fish": [".config/fish/config.fish", ".config/fish"],
    "ksh":  [".kshrc", ".profile"],
    "csh":  [".cshrc", ".login"],
    "tcsh": [".tcshrc", ".cshrc", ".login"],
    "dash": [".profile"],
}

# Environment variable names that are always forwarded into the sandbox regardless
# of which package manager is being used.  Language-specific names are contributed
# at runtime by each language module via LanguageBase.sandbox_env().
_SANDBOX_ENV_COMMON: frozenset[str] = frozenset({
    # Core POSIX
    "PATH", "HOME", "USER", "LOGNAME", "SHELL",
    # Locale / terminal
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES",
    "LC_COLLATE", "LC_NUMERIC", "LC_TIME", "LC_MONETARY", "LC_PAPER",
    "TERM", "COLORTERM",
    # Network proxies (package managers respect these)
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy",
    # SSL / TLS
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    # Git (uv may invoke git for VCS deps; GIT_SSH_COMMAND set by --expose-ssh-keys)
    "GIT_CONFIG_GLOBAL", "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_SSH_COMMAND",
})


@dataclass
class _Context:
    argv: list[str]
    parsed: ParsedInstall | None
    cwd: Path
    # Directories that must be writable inside the sandbox (superset of scan_targets)
    write_dirs: list[Path] = field(default_factory=list)
    # Directories to snapshot before and diff after to detect new packages
    scan_targets: list[Path] = field(default_factory=list)
    # Directories to snapshot+restore for rollback but not scanned for new packages
    snapshot_only_dirs: list[Path] = field(default_factory=list)
    # Paths inside a writable directory that stay read-only (SandboxTargets.read_only_over_write)
    read_only_over_write: list[Path] = field(default_factory=list)
    # Directories backed up whole before the run (SandboxTargets.backup_dirs)
    backup_dirs: list[Path] = field(default_factory=list)
    # Backup directories _resolve_targets() dropped as unsafe: the run is refused
    unsafe_backup_dirs: list[Path] = field(default_factory=list)
    # Directories that must stay the same real directory through the run (SandboxTargets.stable_dirs)
    stable_dirs: list[Path] = field(default_factory=list)
    # Directories whose entries created by the run are scanned after it (SandboxTargets.env_parents)
    env_parents: list[Path] = field(default_factory=list)
    # Environments the command may remove (SandboxTargets.removable_envs)
    removable_envs: list[Path] = field(default_factory=list)
    # Environments the command may change that could not be scanned (SandboxTargets.unscanned)
    unscanned: list[Path] = field(default_factory=list)
    # Single files bound writable in place (SandboxTargets.write_files)
    write_files: list[Path] = field(default_factory=list)
    # Single files saved before the run and put back on rollback (SandboxTargets.rollback_files)
    rollback_files: list[Path] = field(default_factory=list)
    # Paths the command checks the owners of, and whether others it may check could not be listed
    # (SandboxTargets.owner_checked and owner_checks_incomplete)
    owner_checked: list[Path] = field(default_factory=list)
    owner_checks_incomplete: bool = False
    # Paths it checks the owners of only in some runs (SandboxTargets.owner_checked_fallbacks)
    owner_checked_fallbacks: list[Path] = field(default_factory=list)
    # Directories holding only the run's transient entries, and those it may leave
    # (SandboxTargets.transient_dirs and transient_keep)
    transient_dirs: list[Path] = field(default_factory=list)
    transient_keep: list[Path] = field(default_factory=list)
    # Where the command effectively runs and discovers its project, when the
    # invocation moves either away from cwd (uv's `--directory`/`--project`);
    # both are cwd otherwise. Used for what the command READS — requirement
    # files, lock files, the environment it installs into. Never for where
    # the process itself starts: that stays cwd, since the command re-applies
    # its own `--directory` on top of it.
    work_dir: Path = field(init=False)
    project_dir: Path = field(init=False)
    # Where the lock file lives: project_dir, unless the invocation moves the
    # lock file alone (pnpm's `--lockfile-dir`). Every lock-file operation —
    # pre-flight scan, containment check, snapshot, post-run scan, restore —
    # uses this; environment discovery keeps project_dir.
    lockfile_root: Path = field(init=False)

    def __post_init__(self) -> None:
        if self.parsed is not None and getattr(self.parsed, "ambiguous_dirs", False) is True:
            raise InvalidInvocationDirectory(
                "its directory options mean different directories to different "
                f"{self.parsed.manager} versions; give each directory once")
        self.work_dir, self.project_dir = resolve_invocation_dirs(
            self.cwd,
            self.parsed.working_dir if self.parsed else None,
            self.parsed.project_dir if self.parsed else None,
        )
        self.lockfile_root = resolve_lockfile_dir(
            self.cwd,
            self.parsed.lockfile_dir if self.parsed else None,
            self.project_dir,
        )


@dataclass
class _Assembly:
    """The build_cmd() arguments assembled for one sandboxed run."""

    argv: list[str]
    write_dirs: list[Path]
    env: dict[str, str]
    home_ro: list[Path]
    extra_tmpfs: list[Path]
    writable_binds: list[tuple[Path, Path]]
    hidden: list[Path]
    # Bound read-only over the writable paths (build_cmd()'s ro_over_write): what the plugin
    # keeps read-only, and the repositories in every editable or local source bound writable.
    ro_over_write: list[Path] = field(default_factory=list)
    # The editable or local sources bound writable (sandbox_extra_write_paths()), resolved:
    # checked for repositories build code planted (repository_changes()).
    checkouts: list[Path] = field(default_factory=list)
    # What git follows to find and configure the working directory's repository, when it is
    # writable: bound read-only (its ends) and compared after the run (cwd_repository).
    working: cwd_repository.WorkingRepository | None = None
    # Bound writable before write_dirs, their entries read-only (build_cmd()'s transient_dirs)
    transient_dirs: list[Path] = field(default_factory=list)


@dataclass
class _ScratchWrites:
    """The extra writable paths a plugin asks for a scratch run (``sandbox_extra_write_paths()``):
    those sandbox.editable_roots allows, and those it refuses."""

    dirs: list[Path] = field(default_factory=list)
    refused: list[Path] = field(default_factory=list)


@dataclass
class _OsvVerdicts:
    """What an OSV gate found, by package (see SandboxRunner._osv_check())."""

    malicious: list[tuple[str, str]] = field(default_factory=list)  # (name, advisory id)
    vulnerable: list[tuple[str, str | None]] = field(default_factory=list)  # (name, version)
    # Lookups that gave no complete answer: never reported clean.
    unchecked: list[str] = field(default_factory=list)
    # Queried without a version, with advisories against some versions, where the version
    # to be installed is not known: neither called vulnerable nor clean.
    unversioned: list[str] = field(default_factory=list)
    # Queried without a version and judged at the latest version, which has no advisories
    # although older ones do: (name, latest).
    older_only: list[tuple[str, str]] = field(default_factory=list)


# How many known-vulnerable packages an OSV gate lists before summarising the rest.
_VULNERABLE_SHOWN = 10
# The one directory under which run_captured(scratch=True) accepts a cwd: each
# scratch run gets its own fresh directory inside it (pa fix's trial copies).
SCRATCH_ROOT = Path.home() / ".cache" / "package-alert" / "fix-scratch"
# How long a cancelled container-isolation run waits for its worker to kill the command and
# remove the fresh home (it polls every isolation._POLL seconds, so this is ample).
_CANCEL_GRACE = 5.0


@dataclass(frozen=True)
class CapturedRun:
    """The outcome of SandboxRunner.run_captured()."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class CapturedRunError(Exception):
    """The command could not be run in the sandbox at all."""


# run_captured() is for commands that change nothing, but the sandbox only
# makes the filesystem read-only: the network stays open and credentials may be
# bound in, so a recognised command such as `uv publish` or `uv run` could still
# act on the outside world. The language plugin that owns the command decides
# which of its commands are read-only (its optional is_read_only_command()
# hook), or, for a scratch run, which are safe to run in a disposable copy of
# the project's files (its optional is_scratch_command() hook); a command no
# plugin claims, or whose plugin does not answer a clear True, is refused.
def _approved_by_owner(argv: list[str], hook: str = "is_read_only_command") -> bool:
    if not argv:
        return False
    lang_registry.load()
    lang = lang_registry.for_process(re.split(r"[/\\]", argv[0])[-1])
    if lang is None:
        return False
    # The lookup is guarded too: a hook exposed through a descriptor or a
    # custom __getattribute__ can raise something other than AttributeError.
    try:
        fn = getattr(lang, hook, None)
        return callable(fn) and fn(list(argv)) is True
    except Exception:
        try:
            lang_name = getattr(lang, "name", "?")
        except Exception:  # noqa: BLE001 — logging path only, must not itself raise
            lang_name = "?"
        log.warning("%s raised for lang=%s argv=%r", hook, lang_name, argv, exc_info=True)
        return False


class _GateResourcesUnavailable(enum.Enum):
    """Sentinel: gate resources could not be opened, so both gates must skip.

    Distinct from None, which on the gates' `res` parameter means "not supplied —
    open your own". Conflating the two made a locked DB be retried by every gate
    in turn: three connection attempts per run, each able to burn SQLite's lock
    timeout, for a subsystem that is purely advisory.

    A single-member Enum rather than a plain sentinel class so that
    ``res is GATE_RESOURCES_UNAVAILABLE`` narrows the union for a type checker. With
    an ordinary instance the guard is opaque, and every subsequent ``res.engine`` /
    ``res.db`` access reported an attribute error on the sentinel type — noise that
    hides real findings in the same file.
    """

    TOKEN = "GATE_RESOURCES_UNAVAILABLE"

    def __repr__(self) -> str:  # pragma: no cover — debugging aid
        return "GATE_RESOURCES_UNAVAILABLE"


GATE_RESOURCES_UNAVAILABLE = _GateResourcesUnavailable.TOKEN


@dataclass
class _GateResources:
    """State shared by the risk gate and the cooldown gate for one run.

    Both gates iterate the same package list and need the same DB connection,
    top-packages corpus, risk engine and typosquat detector. `detector` is the
    engine's own instance, and it memoises internally, so the O(corpus) typosquat
    scan runs once per distinct package name across both gates and the engine.
    """

    db: Any
    # engine/detector/pop_client are None when risk scoring is disabled: the
    # cooldown gate needs only `db`, so the engine and its httpx client are not
    # constructed at all in that case.
    engine: Any | None
    detector: Any | None
    pop_client: Any | None


class SandboxRunner:
    def __init__(self, cfg: AppConfig, console: Console | None = None) -> None:
        self._cfg = cfg
        self._console = harden(console) if console is not None else make_console()
        # Security warnings already shown by this runner. pa fix assembles a
        # sandbox per trial on one runner, and repeating the same notice for
        # every trial buries it; pa run uses a fresh runner per command.
        self._shown_warnings: set[str] = set()
        self._captured_authorized: dict[frozenset[tuple[str, frozenset[str]]], bool] = {}
        # Each unpinned package's latest version, looked up once per runner and shared by
        # the cooldown gate and the OSV pre-flight: (ecosystem, name) -> version or None.
        self._latest_versions: dict[tuple[str, str], str | None] = {}
        # Reason the last run refused the command before executing it (a gate or
        # command check), or None. pa fix uses this to tell a refusal apart from
        # a sync command that ran and exited non-zero.
        self.last_refusal: str | None = None
        lang_registry.load()
        self._backend: SandboxBackend = build_backend(cfg.sandbox)

    async def run(self, argv: list[str], *, allow_network: bool = True, extra_env: list[str] | None = None, flags: dict[str, frozenset[str]] | None = None, allow_external_lockfiles: bool = False, no_change: bool = False) -> int:
        self.last_refusal = None
        # Whole-directory backups made for this run (SandboxTargets.backup_dirs): removed when it
        # ends, unless one could not be put back.
        state = _RunState()
        try:
            return await self._run(argv, state, allow_network=allow_network, extra_env=extra_env, flags=flags,
                                   allow_external_lockfiles=allow_external_lockfiles, no_change=no_change)
        except BaseException:
            # Interrupted or failed after the command started: nothing has put its directories
            # back, so the backups are the only full copies left.
            if state.started:
                for b in state.backups:
                    b.keep = True
                    self._console.print(f"Backup of {b.target} kept in {b.copy / 'tree'}", style="yellow",
                                        markup=False)
                # What the command left of its records stands, unless the install was rolled back.
                state.keep_records = not state.rolled_back
            raise
        finally:
            _settle_transient(state.transient, state.left_records, state.keep_records, self._console)
            state.locks.close()
            for b in state.backups:
                if not b.keep:
                    dir_backup.discard(b)

    async def _run(self, argv: list[str], state: _RunState, *, allow_network: bool,
                   extra_env: list[str] | None, flags: dict[str, frozenset[str]] | None,
                   allow_external_lockfiles: bool, no_change: bool) -> int:
        backups = state.backups
        try:
            mode = isolation.selected()
        except isolation.IsolationError as exc:
            self._console.print(str(exc), style="red", markup=False)
            return 1
        if mode == isolation.CONTAINER:
            # pa run installs; its rollback assumes bwrap confined writes (SANDBOX.md).
            self._console.print("pa run is not supported with PA_SANDBOX_ISOLATION=container",
                                style="red", markup=False)
            return 1
        if not bwrap_available():
            self._console.print("[red]bwrap not found. Install bubblewrap to use 'package-alert run'.[/red]")
            self._console.print("[dim]  Ubuntu/Debian: sudo apt install bubblewrap[/dim]")
            self._console.print("[dim]  Fedora/RHEL:   sudo dnf install bubblewrap[/dim]")
            self._console.print("[dim]  Arch:          sudo pacman -S bubblewrap[/dim]")
            return 1

        if flags is None:
            flags = {}

        cwd = Path.cwd()

        # Which installation of the tool runs (npm's builtin npmrc is that one's, and its
        # registry variables are among those the sandbox environment passes).
        COMMAND_ARGV.set(tuple(argv) if argv else None)
        # A project config's ${VAR}s (npm's .npmrc) are judged as the sandbox will expand them.
        COMMAND_CWD_KNOWN.set(True)
        # What the sandbox hides and exposes first: it decides which config files the
        # environment is settled with.
        tmpfs, hidden, visible = _sandbox_visibility(self._cfg.sandbox.extra_tmpfs, self._cfg.sandbox.extra_ro_paths)
        SANDBOX_TMPFS.set(tmpfs)
        SANDBOX_HIDDEN.set(hidden)
        SANDBOX_HOME_VISIBLE.set(visible)
        SANDBOX_POST_RO_TMPFS.set(tuple(_post_ro_tmpfs_dirs(list(visible))))
        SANDBOX_WRITABLE.set((cwd,))  # the command runs here, which is bound
        SANDBOX_ENV.set(_settled_sandbox_env([*self._cfg.sandbox.extra_env, *(extra_env or [])]))
        if argv and Path(argv[0]).name in _SHELL_NAMES:
            COMMAND_LINE_REGISTRIES.set({})
            return await self._run_shell(argv, cwd=cwd, allow_network=allow_network, extra_env=extra_env, flags=flags, allow_external_lockfiles=allow_external_lockfiles, no_change=no_change)

        parsed = _try_parse(argv)
        # Every lock-file scan for this command (before and after it runs) judges an
        # entry without a resolved URL by the registry this command was given.
        COMMAND_LINE_REGISTRIES.set(dict(parsed.registries) if parsed is not None else {})
        # A command moved to another project (npm --prefix, uv --directory) is that
        # project's too: its repository's tools are not trusted either. The environment
        # is settled again under it, before anything is assembled.
        target = _command_project(cwd, parsed)
        if target is not None:
            COMMAND_PROJECT.set(target)
            SANDBOX_ENV.set(_settled_sandbox_env([*self._cfg.sandbox.extra_env, *(extra_env or [])]))

        # Apply any environment variables suggested by the language module (e.g.
        # VIRTUAL_ENV derived from a venv shim path in python.py).
        if parsed is not None:
            for key, value in parsed.suggested_env.items():
                os.environ.setdefault(key, value)

        if parsed is None:
            # Unrecognised command (e.g. bare `pip`, `npm --version`) — nothing to
            # sandbox or scan, so exec the real binary directly.
            real_argv = _resolve_real_binary(argv)
            # Guard against infinite recursion: if the binary we are about to exec
            # is a package-alert shim without a .__pa_real sibling (inconsistent
            # state), exec'ing it would call back into us. Check the fingerprint.
            tool_path = shutil.which(real_argv[0])
            if tool_path:
                # Resolve symlinks first — python3 -> python means __pa_real
                # lives next to python, not python3. Fall back to the unresolved
                # path if resolve() fails (permission error, broken symlink, etc.)
                try:
                    tool_resolved = Path(tool_path).resolve()
                except OSError:
                    tool_resolved = Path(tool_path)
                real_sibling = tool_resolved.parent / f"{tool_resolved.name}{_PA_REAL_SUFFIX}"
                if not real_sibling.exists():
                    try:
                        content = safe_read.read_text(tool_path)
                        if "# __pa_shim__" in content:
                            self._console.print(
                                f"[red]✗ {tool_resolved} is a package-alert shim but "
                                f"{real_sibling} is missing — infinite recursion prevented.[/red]"
                            )
                            self._console.print(
                                "[dim]Run 'package-alert setup project --uninstall' "
                                "and reinstall the tool.[/dim]"
                            )
                            return 1
                    except (UnicodeDecodeError, OSError):
                        pass  # ELF binary — safe to exec
            try:
                os.execvp(real_argv[0], real_argv)
            except FileNotFoundError:
                self._console.print(f"[red]✗ Command not found: {real_argv[0]}[/red]")
                return 127
            return 0  # unreachable; satisfies type checker

        if parsed.refusal:
            # Fail closed: pre-flight cannot check what it cannot name.
            self.last_refusal = f"pre-flight check: {parsed.refusal}"
            self._console.print(f"✗ Blocked — {parsed.refusal}.", style="bold red", markup=False)
            return 1
        try:
            ctx = _Context(argv=argv, parsed=parsed, cwd=cwd)
        except InvalidInvocationDirectory as exc:
            # Fail closed: without the directory the command names, neither
            # pre-flight nor the sandbox can be pointed at the right project.
            self.last_refusal = f"pre-flight check: {exc}"
            self._console.print(
                f"✗ Blocked — a directory option in this command cannot be resolved ({exc}).",
                style="bold red", markup=False,
            )
            return 1
        if script_refusal := _requirement_file_format_refusal(ctx):
            self.last_refusal = f"pre-flight check: {script_refusal}"
            self._console.print(f"✗ Blocked — {script_refusal}.", style="bold red", markup=False)
            return 1

        # Show the interception banner only when invoked through a shim or shell
        # function — when the user types `package-alert run ...` directly they
        # already know we're running.
        real_argv = _resolve_real_binary(argv)
        via_project_shim = real_argv is not argv
        via_shim = via_project_shim or bool(os.environ.get("_PA_VIA_SHELL"))
        is_global = parsed.global_install
        if is_global:
            # It runs unsandboxed, so its config is judged as the host reads it.
            SANDBOX_ENV.set(None)

        # Shown with any credentials in its URLs hidden; the command runs as given.
        shown = " ".join(redacted(argv))
        if via_shim:
            self._console.print(Text.assemble(("[package-alert]", "bold cyan"), " ", shown))
        if is_global:
            self._console.print("[dim]Global install: pre-flight check only (not sandboxed)[/dim]")
        elif not via_shim:
            self._console.print(Text.assemble("\n", ("Sandbox:", "bold"), " ", shown))

        if not self._pre_run_checks(parsed, cwd, flags):
            return 1

        # Both gates iterate the same package list and need the same DB, corpus,
        # engine and detector, so construct that state once and share it — but only
        # when a gate will actually use it. Constructing unconditionally would open
        # a DB connection and an httpx client for runs that skip both gates
        # entirely (no explicit packages, e.g. `pip install -r`), letting resource
        # initialisation fail an install that risk scoring does not even apply to.
        #
        # Never pass None here: on a gate's `res` parameter that means "not
        # supplied, open your own", so a failed or skipped open would be retried
        # once per gate. GATE_RESOURCES_UNAVAILABLE says "skip" and stays skipped.
        gate_res: _GateResources | _GateResourcesUnavailable = (
            await self._open_gate_resources()
            if self._gate_resources_needed(
                ctx, allow_external_lockfiles=allow_external_lockfiles
            )
            else GATE_RESOURCES_UNAVAILABLE
        )
        try:
            # Risk gate runs before cooldown: if a package is a typosquat, the user
            # should not be asked to answer a cooldown prompt about a package they
            # are then told is a typosquat.
            risk_result = await self._risk_check(
                ctx, res=gate_res, allow_external_lockfiles=allow_external_lockfiles
            )
            if risk_result is False:
                self.last_refusal = self.last_refusal or "risk gate"
                return 1
            risk_scores: dict[tuple[str, str], int] = risk_result  # type: ignore[assignment]

            cooldown_result = await self._cooldown_check(
                ctx,
                risk_scores=risk_scores,
                res=gate_res,
                allow_external_lockfiles=allow_external_lockfiles,
            )
            if cooldown_result is False:
                self.last_refusal = "cooldown gate"
                return 1
        finally:
            await self._close_gate_resources(gate_res)
        pending_clears: list[tuple[str, str, str]] = cooldown_result  # type: ignore[assignment]

        if not await self._preflight(ctx, allow_external_lockfiles=allow_external_lockfiles):
            self.last_refusal = "pre-flight gate"
            return 1

        if is_global:
            real_argv = _resolve_real_binary(argv)
            try:
                os.execvp(real_argv[0], real_argv)
            except FileNotFoundError:
                self._console.print(f"[red]✗ Command not found: {real_argv[0]}[/red]")
                return 127
            return 0  # unreachable

        _resolve_targets(ctx, self._console)

        # pipx's lock for the app (beside its record) is held by pa from before the app is
        # snapshotted until its record is carried over, so no other pipx command changes either
        # meanwhile, and neither a rollback nor the record undoes what one did before; the command
        # gets a lock file of its own in the private directory (_stage_transient()).
        try:
            record_locks = _create_write_files(_record_locks(ctx.write_files, ctx.transient_dirs))
            state.locks.enter_context(_locked(record_locks, self._console))
            if record_locks:
                # Another pipx command for the app may have finished while pa waited (a reinstall
                # on another Python moves its site-packages), so the targets are found again.
                ctx = _Context(argv=argv, parsed=parsed, cwd=cwd)
                _resolve_targets(ctx)
                if _create_write_files(_record_locks(ctx.write_files, ctx.transient_dirs)) != record_locks:
                    raise CapturedRunError("the app's lock moved while pa waited for it")
        except (CapturedRunError, OSError, InvalidInvocationDirectory) as exc:
            self._console.print(f"✗ Cannot lock pipx's lock for the app: {exc}", style="bold red", markup=False)
            return 1

        targets_label = ", ".join(str(t) for t in ctx.scan_targets) or "none detected"
        self._console.print(f"[dim]Scan targets: {targets_label}[/dim]")
        network_label = "allowed" if allow_network else "blocked"
        if no_change:
            self._console.print("[dim]Mode: dry run (--no-change) — lock files and install targets will be restored after the run[/dim]")
        self._console.print(f"[dim]Running in sandbox (network: {network_label})...[/dim]\n")

        # Snapshot scan targets and lock files before execution.
        # Abort if any snapshot fails — rollback guarantees depend on having one.
        snapshots: dict[Path, InstallSnapshot] = {}
        for _t in ctx.scan_targets:
            try:
                snapshots[_t] = self._backend.snapshot_install_target(_t, self._console, cwd)
            except Exception as exc:  # noqa: BLE001 — filesystem snapshot failure, abort with clear message
                self._console.print(f"✗ Cannot snapshot install target {_t}: {exc}", style="bold red", markup=False)
                self._console.print("Aborting — rollback cannot be guaranteed without a snapshot.", style="dim")
                return 1
        for _t in ctx.snapshot_only_dirs:
            if _t not in snapshots:
                try:
                    # Use $HOME as the containment root for home-local dirs (e.g. pipx/uv
                    # tool venvs under ~/.local/share/) so that symlinks relocated elsewhere
                    # under $HOME are accepted.  Dirs under cwd keep the tighter cwd root.
                    _home = Path.home()
                    _snap_root = _home if _t.is_relative_to(_home) else cwd
                    snapshots[_t] = self._backend.snapshot_install_target(_t, self._console, _snap_root)
                except Exception as exc:  # noqa: BLE001 — filesystem snapshot failure, abort with clear message
                    self._console.print(f"✗ Cannot snapshot rollback target {_t}: {exc}", style="bold red", markup=False)
                    self._console.print("Aborting — rollback cannot be guaranteed without a snapshot.", style="dim")
                    return 1
        for _f in ctx.rollback_files:
            try:
                state.files[_f] = _record_state(_f)
            except OSError as exc:
                self._console.print(f"✗ Cannot save rollback target {_f}: {exc}", style="bold red", markup=False)
                self._console.print("Aborting — rollback cannot be guaranteed without a copy.", style="dim")
                return 1
        if ctx.unsafe_backup_dirs:
            self._console.print(f"✗ Cannot back up {ctx.unsafe_backup_dirs[0]}: not a path the sandbox may write.",
                                style="bold red", markup=False)
            self._console.print("Aborting — rollback cannot be guaranteed without a backup.", style="dim")
            return 1
        stable_before = {p: dir_identity(p) for p in ctx.stable_dirs}
        env_entries_before = {p: entry_names(p) for p in ctx.env_parents}
        for _t in ctx.backup_dirs:
            if not _t.is_dir():
                continue  # nothing to put back: a snapshot_only entry removes what the run creates
            try:
                backups.append(dir_backup.make(_t, [cwd, *ctx.write_dirs]))
            except dir_backup.BackupError as exc:
                self._console.print(f"✗ {exc}", style="bold red", markup=False)
                self._console.print("Aborting — rollback cannot be guaranteed without a backup.", style="dim")
                return 1
        lock_snapshots = _snapshot_lock_files(ctx.lockfile_root, allow_external_lockfiles=allow_external_lockfiles)
        lock_root = _lock_root(ctx.lockfile_root)
        npmrc_snapshot = _snapshot_npmrc(ctx.lockfile_root)

        def _snapshot_extra(p: Path) -> bool:
            # Snapshot extra writable paths so rollback covers them.
            if p in snapshots:
                return True
            try:
                snapshots[p] = self._backend.snapshot_install_target(p, self._console, cwd)
            except Exception as exc:  # noqa: BLE001 — filesystem snapshot failure, abort with clear message
                self._console.print(
                    f"✗ Cannot snapshot extra write target {p}: {exc}",
                    style="bold red", markup=False,
                )
                self._console.print(
                    "Aborting — rollback cannot be guaranteed without a snapshot.",
                    style="dim",
                )
                return False
            return True

        try:
            asm = self._assemble_sandbox(
                ctx, argv, flags, extra_env,
                on_extra_write=_snapshot_extra, read_only=False,
            )
        except HiddenPathsError as exc:
            self._refuse_unhidden(exc)
            return 1
        if asm is None:
            return 1
        try:
            transient, transient_ro = _transient_entries(ctx.transient_dirs, ctx.transient_keep,
                                                         [*asm.write_dirs, *ctx.write_files])
        except CapturedRunError as exc:
            _cleanup_writable_binds(asm.writable_binds)
            self._console.print(f"✗ {exc}", style="bold red", markup=False)
            return 1
        asm.transient_dirs = list(transient)
        asm.ro_over_write += transient_ro
        if (why := _concealed_by_sandbox(ctx, asm, ctx.write_files)) is not None:
            _cleanup_writable_binds(asm.writable_binds)
            self._console.print(f"✗ {why}", style="bold red", markup=False)
            return 1
        if backups:
            # The final writable set: nothing the command can write may hold a backup.
            dests = [p for pair in asm.writable_binds for p in pair]
            if (w := dir_backup.overlap(dir_backup.BACKUP_ROOT,
                                        [cwd, *asm.write_dirs, *asm.transient_dirs, *dests])) is not None:
                _cleanup_writable_binds(asm.writable_binds)
                self._console.print(f"✗ {dir_backup.overlap_message(dir_backup.BACKUP_ROOT, w)}",
                                    style="bold red", markup=False)
                return 1
            try:
                # The links to check after a rollback, judged against everything the command can
                # now write (the checkouts and binds the assembly added included).
                for b in backups:
                    dir_backup.track(b, [cwd, *asm.write_dirs, *asm.transient_dirs, *dests, *ctx.write_files])
            except OSError as exc:
                _cleanup_writable_binds(asm.writable_binds)
                self._console.print(f"✗ Cannot check the links in a backed-up directory ({exc}); refusing to run.",
                                    style="bold red", markup=False)
                return 1
        for c in asm.checkouts:
            if not c.is_relative_to(cwd):
                # A rebuild's source can come from a record (pipx_metadata.json) rather than argv.
                self._console.print(f"Writable for this build (its repositories stay read-only): {c}",
                                    style="dim", markup=False)
        try:
            repositories = {c: repository_entries(c) for c in asm.checkouts}
        except OSError as exc:
            _cleanup_writable_binds(asm.writable_binds)
            self._console.print(f"✗ Cannot check the repositories in a writable source ({exc}); refusing to run.",
                                style="bold red", markup=False)
            return 1
        # What a rollback may write below, as it is now: every snapshot root, backup target and
        # directory the command may write (a later snapshot root lies under one of these).
        state.guard.record(*_rollback_roots(snapshots), *(b.target for b in backups), *ctx.stable_dirs, cwd,
                           *asm.write_dirs, *asm.transient_dirs, *state.files)
        state.guard.pin(cwd)
        try:
            # Checked and bound in two steps; see _create_write_files() for that window.
            write_files = _create_write_files(ctx.write_files)
        except CapturedRunError as exc:
            _cleanup_writable_binds(asm.writable_binds)
            self._console.print(f"✗ {exc}", style="bold red", markup=False)
            return 1
        def roll_back_planted() -> bool:
            """Move aside any repository the command planted or changed, and roll the install
            back; whether there was one."""
            planted = repository_changes(repositories)
            working_changed = cwd_repository.changes(asm.working) if asm.working is not None else []
            if not (planted or working_changed):
                return False
            if planted:
                self._report_planted_repositories(quarantine_repositories(planted), repositories)
            if working_changed and asm.working is not None:
                self._report_working_repository(cwd_repository.quarantine(asm.working, working_changed))
            self._console.print("Rolling back the install.", style="bold red", markup=False)
            state.rolled_back = True
            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
            return True

        try:
            staged = _stage_transient(transient, ctx.transient_keep,
                                      [cwd, *asm.write_dirs, *write_files,
                                       *(p for pair in asm.writable_binds for p in pair)], record_locks)
        except CapturedRunError as exc:
            _cleanup_writable_binds(asm.writable_binds)
            self._console.print(f"✗ {exc}", style="bold red", markup=False)
            return 1
        state.transient = staged
        state.started = True

        def roll_back_left(left: list[Path]) -> None:
            """Roll the install back for entries the command left where it only keeps a record."""
            self._console.print(
                f"✗ The command changed {', '.join(map(str, left))}, where it only keeps a record of its own "
                "while it runs; undone. Rolling back.", style="bold red", markup=False)
            state.rolled_back = True
            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)

        left: list[Path] = []
        interrupted = False
        try:
            with _sandbox_identity(ctx, asm) as identity:
                result = subprocess.run(build_cmd(  # noqa: ASYNC221 — single-shot CLI command, this blocking call is the program's main work
                    asm.argv, asm.write_dirs,
                    allow_network=allow_network,
                    env=asm.env,
                    home_ro_dirs=asm.home_ro,
                    extra_tmpfs=asm.extra_tmpfs,
                    post_ro_tmpfs=_post_ro_tmpfs_dirs(asm.home_ro),
                    writable_binds=asm.writable_binds,
                    hidden_paths=asm.hidden,
                    ro_over_write=asm.ro_over_write,
                    write_files=[w for w in write_files if w not in record_locks],
                    identity=identity,
                    transient_dirs=[(t.private, t.real) for t in staged],
                ), check=False)
        except BaseException:
            interrupted = True
            raise
        finally:
            _cleanup_writable_binds(asm.writable_binds)
            left, state.left_records = _inspect_transient(staged, self._console)
            if interrupted:
                # Interrupted (Ctrl-C) while the command ran: subprocess.run() has killed bwrap,
                # and with it everything in the sandbox (--unshare-pid, --die-with-parent). A
                # repository it planted is still moved aside, and what it left where it only keeps
                # a record still rolls the install back, before the interruption goes on; otherwise
                # what it did stands, its record included.
                state.rolled_back = roll_back_planted()
                if left and not state.rolled_back:
                    roll_back_left(left)
        print()

        if roll_back_planted():
            return 1
        if left:
            roll_back_left(left)
            return 1

        for p, before in stable_before.items():
            if not _still_same_dir(p, before):
                self._console.print(
                    f"✗ {p} is not the directory it was before the run (replaced, possibly with a link). "
                    "Rolling back; inspect it before running the command again.", style="bold red", markup=False)
                state.rolled_back = True
                _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
                return 1

        if result.returncode != 0:
            self._console.print(f"[yellow]Command exited with code {result.returncode}[/yellow]")
            # A failing install can still write or modify lock files, so run the
            # lock-file scan and restore unconditionally — exiting non-zero must
            # not be a way to evade the check.
            scan_ok = await self._scan_updated_lock_files(ctx.lockfile_root, lock_snapshots, allow_external_lockfiles=allow_external_lockfiles)
            # A failed run records no clearances: those accepted here are discarded.
            scan_ok = scan_ok and await self._post_run_cooldown(
                ctx.lockfile_root, lock_snapshots, [], npmrc_snapshot=npmrc_snapshot,
                allow_external_lockfiles=allow_external_lockfiles)
            if no_change:
                state.rolled_back = True
                _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                restore_ok = _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
                return result.returncode if (scan_ok and restore_ok) else 1
            elif not scan_ok:
                state.rolled_back = True
                _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
                return 1
            elif backups:
                # A directory is backed up whole only for a command that can fail with it half
                # rebuilt (pipx reinstall moves the venv away first), and run() discards the backup
                # afterwards: a failed run puts it back now.
                self._console.print("Restoring what the failed command was rebuilding.", style="yellow", markup=False)
                state.rolled_back = True
                _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                if not _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files):
                    return 1
            else:
                # Nothing is put back (an interrupted command): what it left of its records stands.
                state.keep_records = True
            return result.returncode

        scan_ok = await self._scan_updated_lock_files(ctx.lockfile_root, lock_snapshots, allow_external_lockfiles=allow_external_lockfiles)
        # Versions the command chose while it ran get the cooldown check the pre-run gate could not give them.
        scan_ok = scan_ok and await self._post_run_cooldown(
            ctx.lockfile_root, lock_snapshots, pending_clears, npmrc_snapshot=npmrc_snapshot,
            allow_external_lockfiles=allow_external_lockfiles)
        if not no_change and not scan_ok:
            state.rolled_back = True
            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
            return 1

        if not scan_ok:
            # no_change=True: lock file scan failed — restore everything and exit.
            state.rolled_back = True
            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
            return 1

        # Re-detect scan targets that may have been created during the run
        # (e.g. uv sync creating .venv from scratch). Delegate to the language
        # module so the logic stays out of the runner.
        if parsed and not ctx.scan_targets:
            lang = lang_registry.for_ecosystem(parsed.ecosystem)
            if lang is not None:
                try:
                    post_run_fn = getattr(lang, "post_run_scan_targets", None)
                    # The environment belongs to the command's project, as
                    # for _resolve_targets() before the run.
                    raw_targets = post_run_fn(parsed, ctx.project_dir) if callable(post_run_fn) else []
                    targets = (
                        raw_targets
                        if isinstance(raw_targets, list) and all(isinstance(t, Path) for t in raw_targets)
                        else []
                    )
                except SandboxScanError as exc:
                    # The environment the run left cannot be scanned safely.
                    self._console.print(f"✗ {exc} — treating as scan failure.", style="bold red", markup=False)
                    state.rolled_back = True
                    _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                    _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
                    return 1
                except Exception:
                    log.warning(
                        "post_run_scan_targets raised for lang=%s — skipping",
                        getattr(lang, "name", "?"), exc_info=True,
                    )
                    targets = []
                if targets:
                    # First path is the rollback root (e.g. venv root),
                    # last path is the scan target (e.g. site-packages).
                    rollback_root = targets[0]
                    scan_target = targets[-1]
                    if scan_target.exists():
                        if rollback_root not in snapshots:
                            snapshots[rollback_root] = self._backend.absent_snapshot()
                        if not _resolves_within(scan_target, rollback_root):
                            # A link the run left (lib -> elsewhere) would point the scan at
                            # another directory than the environment's own.
                            self._console.print(
                                f"✗ Post-run scan target {scan_target} leads outside {rollback_root} after the "
                                "run — treating as scan failure.", style="bold red", markup=False)
                            state.rolled_back = True
                            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                            _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
                            return 1
                        ctx.scan_targets.append(scan_target)
        if parsed:
            self._add_new_env_targets(ctx, parsed, env_entries_before, snapshots, backups)
        _drop_removed_envs(ctx, self._console, env_entries_before)

        ecosystem = parsed.ecosystem if parsed else None
        non_public: set[tuple[str, str, str | None, Path]] = set()
        scored_locally: set[tuple[str, str, str | None, Path]] = set()
        try:
            new_pkgs = _collect_new_packages(
                ctx.scan_targets,
                snapshots,
                ecosystem,
                non_public=non_public,
                scored_locally=scored_locally,
            )
        except SandboxScanError as exc:
            self._console.print(str(exc), style="bold red", markup=False)
            state.rolled_back = True
            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
            return 1

        if new_pkgs:
            self._console.print(f"[dim]Post-install scan: {len(new_pkgs)} new package(s)...[/dim]")
            post_ok = await self._post_scan(new_pkgs, non_public, scored_locally)
            if not post_ok:
                state.rolled_back = True
                _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
                _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
                return 1
        if ctx.unscanned:
            names = ", ".join(str(p) for p in dict.fromkeys(ctx.unscanned))
            self._console.print(f"⚠ Post-install scan: not scanned: {names} — packages installed there were not checked.",
                                style="bold yellow", markup=False)
        elif not new_pkgs and not ctx.scan_targets:
            self._console.print("⚠ Post-install scan: nothing was scanned — no install target was found.",
                                style="bold yellow", markup=False)
        elif not new_pkgs:
            self._console.print("[dim]Post-install scan: no new packages detected[/dim]")

        # --no-change: restore lock files and install targets after all checks pass.
        if no_change:
            # Undone from here on, whatever happens next.
            state.rolled_back = True
            _restore_lock_files(lock_snapshots, ctx.lockfile_root, self._console, root_before=lock_root)
            restore_ok = _restore_install_targets(self._backend, snapshots, self._console, backups, state.guard, state.files)
            if not restore_ok:
                return 1
        else:
            state.keep_records = True

        await self._store_cooldown_clears(pending_clears)
        return 0

    def _add_new_env_targets(self, ctx: _Context, parsed: ParsedInstall,
                             before: dict[Path, list[str] | None],
                             snapshots: dict[Path, InstallSnapshot],
                             backups: list[dir_backup.DirBackup]) -> None:
        """Scan the environments the run created under each of ctx.env_parents (a venv whose name
        only the build told): every entry new since *before* that the language says is one, its
        scan target inside it. One it cannot scan, or a directory that cannot be read, goes to
        ctx.unscanned. A new venv no backup covers gets an absent snapshot, so a rollback removes it.
        An environment there that could not be scanned before the run (a damaged venv with no
        site-packages, which pipx repair rebuilds) is looked up again: scanned whole once it can be."""
        lang = lang_registry.for_ecosystem(parsed.ecosystem)
        fn = getattr(lang, "post_run_new_env_targets", None) if lang is not None else None
        for parent, names_before in before.items():
            names_now = entry_names(parent)
            if names_before is None or names_now is None:
                ctx.unscanned.append(parent)
                continue
            new = sorted(set(names_now) - set(names_before))
            retry = sorted({p.name for p in ctx.unscanned if p.parent == parent and p.name in names_now} - set(new))
            if not new and not retry:
                continue
            try:
                found = fn(parsed, parent, [*new, *retry]) if callable(fn) else None
            except Exception:
                log.warning("post_run_new_env_targets raised for lang=%s — skipping",
                            getattr(lang, "name", "?"), exc_info=True)
                found = None
            if not isinstance(found, list):
                ctx.unscanned.append(parent)
                continue
            for item in found:
                venv, site = item if isinstance(item, tuple) and len(item) == 2 else (None, None)
                if not isinstance(venv, Path) or venv.parent != parent:
                    ctx.unscanned.append(parent)
                    continue
                if (not isinstance(site, Path) or not site.is_relative_to(venv)
                        or not _is_safe_sandbox_path(site, editable_roots=[ctx.cwd, Path.home()])):
                    if venv not in ctx.unscanned:
                        ctx.unscanned.append(venv)
                    continue
                if site not in ctx.scan_targets:
                    ctx.scan_targets.append(site)
                if venv.name in retry:
                    # It existed before the run: scanned, but not removed on a rollback.
                    ctx.unscanned[:] = [u for u in ctx.unscanned if u != venv]
                    continue
                if venv not in snapshots and not any(venv.is_relative_to(b.target) for b in backups):
                    snapshots[venv] = self._backend.absent_snapshot()

    def _pre_run_checks(self, parsed: ParsedInstall | None, cwd: Path, flags: dict[str, frozenset[str]]) -> bool:
        """Run every flagged language's pre_run_check (warnings, confirmations); False if one blocks.

        Shared by run() and run_captured(): a flag such as python:ssh-keys
        mounts secrets into the sandbox, and the same confirmation must come
        first whichever way the sandbox is entered.
        """
        import inspect as _inspect

        from packagealert.languages.base import PreRunResult as _PreRunResult

        def _run_pre_check(lang, parsed_arg, lang_flags):
            """Invoke pre_run_check on *lang*, handling legacy signatures.

            *parsed_arg* is None when the language is not the primary ecosystem
            (mirrors configure_sandbox behaviour for cross-namespace flags).
            Returns 1 if the check blocked, 0 to continue.
            """
            _lang_name = getattr(lang, "name", "?")
            try:
                pre_check_fn = getattr(lang, "pre_run_check", None)
                if not callable(pre_check_fn):
                    return 0
                try:
                    _sig = _inspect.signature(pre_check_fn)
                    _params = _sig.parameters
                    _has_flags_param = "flags" in _params or any(
                        p.kind == _inspect.Parameter.VAR_KEYWORD
                        for p in _params.values()
                    )
                    # expose_ssh_keys was in the old LanguageBase signature, so any
                    # plugin overriding pre_run_check before contract v3 will have it.
                    # Only Python ever acted on it — and the built-in Python plugin is
                    # already on v3, so this path is only hit by third-party legacy
                    # plugins that never used the value. Always pass False.
                    _has_legacy_expose = "expose_ssh_keys" in _params
                except (ValueError, TypeError):
                    _has_flags_param = True
                    _has_legacy_expose = False
                if _has_legacy_expose:
                    # expose_ssh_keys is always False here. The parameter existed in the
                    # old LanguageBase signature so every pre-v3 plugin declared it, but
                    # only the built-in Python plugin ever read it — and that plugin is
                    # already on contract v3 (no expose_ssh_keys in its signature), so
                    # it will never reach this branch. No third-party plugin shipped that
                    # acted on this value; passing False is safe and correct.
                    if _has_flags_param:
                        result = pre_check_fn(parsed_arg, cwd, False, flags=lang_flags)
                    else:
                        result = pre_check_fn(parsed_arg, cwd, False)
                elif _has_flags_param:
                    result = pre_check_fn(parsed_arg, cwd, flags=lang_flags)
                else:
                    result = pre_check_fn(parsed_arg, cwd)
            except Exception:
                log.warning("pre_run_check raised for lang=%s — skipping",
                            _lang_name, exc_info=True)
                result = None
            if isinstance(result, str):
                # Legacy v1/v2 contract: non-empty string = error message (block);
                # empty string or None = allow. Truthy non-string = block (old sentinel).
                if result:
                    result = _PreRunResult(ok=False, message=result)
                else:
                    result = _PreRunResult(ok=True)
            elif result is None:
                result = _PreRunResult(ok=True)
            elif not isinstance(result, _PreRunResult):
                # Any other truthy value was a legacy block sentinel; falsy = allow.
                if result:
                    log.warning(
                        "pre_run_check for lang=%s returned unexpected truthy type %s — blocking",
                        _lang_name, type(result).__name__,
                    )
                    result = _PreRunResult(ok=False, message="Run blocked by language plugin.")
                else:
                    log.warning(
                        "pre_run_check for lang=%s returned unexpected falsy type %s — allowing",
                        _lang_name, type(result).__name__,
                    )
                    result = _PreRunResult(ok=True)
            if not result.ok:
                self._console.print(result.message, style="bold red", markup=False)
                if result.required_flag:
                    self._console.print(
                        f"Re-run with --flags {result.required_flag} to grant this capability.",
                        style="dim",
                        markup=False,
                    )
                return 1
            return 0

        # Run pre_run_check for the primary ecosystem language.
        _primary_lang_name: str | None = None
        if parsed is not None:
            lang = lang_registry.for_ecosystem(parsed.ecosystem)
            if lang is not None:
                _primary_lang_name = getattr(lang, "name", None)
                lang_flags = flags.get(_primary_lang_name or "", frozenset())
                if _run_pre_check(lang, parsed, lang_flags):
                    return False

        # Also run pre_run_check for any other flagged namespace so that e.g.
        # --flags python:ssh-keys during `npm install` still triggers the Python
        # confirmation prompt before configure_sandbox mounts ~/.ssh.
        for _ns, _ns_flags in flags.items():
            if not _ns_flags:
                continue
            _lang = lang_registry.get(_ns)
            if _lang is None:
                continue
            if getattr(_lang, "name", _ns) == _primary_lang_name:
                continue  # already handled above
            if _run_pre_check(_lang, None, _ns_flags):
                return False
        return True

    def authorize_captured(self, argv: list[str], *, cwd: Path, flags: dict[str, frozenset[str]] | None) -> bool:
        """Run the pre-run checks for captured runs with *flags*, once per runner and flag set.

        The same warnings and confirmations run() gives (python:ssh-keys asks
        before mounting ~/.ssh) apply, because a captured run can execute
        package build code with network access. The answer is remembered, so a
        caller making many captured runs asks once. Call it up front to choose
        when any prompt appears; run_captured() calls it otherwise.
        """
        flags = flags or {}
        key = frozenset((ns, caps) for ns, caps in flags.items() if caps)
        if key not in self._captured_authorized:
            self._captured_authorized[key] = self._pre_run_checks(_try_parse(argv), cwd, flags)
        return self._captured_authorized[key]

    async def run_captured(
        self,
        argv: list[str],
        *,
        cwd: Path,
        flags: dict[str, frozenset[str]] | None = None,
        extra_env: list[str] | None = None,
        allow_network: bool = True,
        timeout: float = 120.0,
        scratch: bool = False,
    ) -> CapturedRun:
        """Run a read-only command in the sandbox and capture its output.

        Only for commands the owning language plugin declares read-only
        (`_approved_by_owner()`), such as pa fix's `uv lock --dry-run` trials: no risk,
        cooldown or OSV gates, no snapshot or restore, the project bound
        read-only, and never an exec of the real binary — an argv this module
        does not recognise raises CapturedRunError instead. A timeout is
        reported as CapturedRun(timed_out=True), not raised.

        With scratch, *cwd* is a disposable copy: it must lie strictly inside
        SCRATCH_ROOT (after resolving symlinks), it is bound writable, and the
        owning plugin must approve the argv through is_scratch_command(), or
        through is_read_only_command() (a command that changes nothing may run
        in a copy too). Every other path stays exactly as in a read-only run, so
        the copy is the one writable directory the command gains.
        """
        approved = _approved_by_owner(argv, "is_read_only_command")
        if scratch and not approved:
            approved = _approved_by_owner(argv, "is_scratch_command")
        if not approved:
            kind = "scratch" if scratch else "read-only"
            raise CapturedRunError(f"not an approved {kind} command: {' '.join(argv)}")
        unavailable = sandbox_unavailable_reason()
        if unavailable is not None:
            raise CapturedRunError(unavailable)
        if scratch:
            # Canonical, so the writable bind, the read-only binds it is
            # compared with and the directory bwrap starts in are one path.
            try:
                cwd = cwd.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise CapturedRunError(f"scratch directory unusable: {exc}") from exc
            if not cwd.is_dir():
                raise CapturedRunError(f"scratch directory is not a directory: {cwd}")
            # Only a directory strictly inside the scratch root may be made
            # writable, so no caller can turn a scratch run on a real project.
            try:
                root = SCRATCH_ROOT.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise CapturedRunError(f"scratch root unusable: {exc}") from exc
            if cwd == root or not cwd.is_relative_to(root):
                raise CapturedRunError(f"not a scratch directory under {root}: {cwd}")
        cwd = cwd.absolute()
        # The files the command writes in place outside its copy (a pipx app's trial and its
        # lock), and the directories it keeps records of its own in, asked for before anything
        # is read or written: only such a command gets writable paths beyond its copy.
        in_place = _scratch_write_paths(argv, cwd) if scratch else []
        transient_in_place = _scratch_transient_paths(argv, cwd) if scratch else []
        if (in_place or transient_in_place) and isolation.selected() == isolation.CONTAINER:
            # Container isolation has no mount namespace: nothing it runs is kept read-only.
            raise CapturedRunError(CONTAINER_IN_PLACE_REFUSAL)
        parsed = _try_parse(argv)
        if parsed is None or parsed.global_install:
            raise CapturedRunError(f"not a recognised project command: {' '.join(argv)}")
        if parsed.refusal:
            raise CapturedRunError(parsed.refusal)
        if not self.authorize_captured(argv, cwd=cwd, flags=flags):
            raise CapturedRunError("a pre-run check did not allow these sandbox flags")
        try:
            ctx = _Context(argv=argv, parsed=parsed, cwd=cwd)
        except InvalidInvocationDirectory as exc:
            raise CapturedRunError(str(exc)) from exc
        if script_refusal := _requirement_file_format_refusal(ctx):
            raise CapturedRunError(script_refusal)
        _resolve_targets(ctx, None)
        scratch_writes = _ScratchWrites() if in_place else None
        write_files: list[Path] = []
        staged: list[_TransientDir] = []
        try:
            asm = self._assemble_sandbox(
                ctx, list(argv), flags or {}, extra_env,
                on_extra_write=None, read_only=True, scratch_writes=scratch_writes,
            )
        except HiddenPathsError as exc:
            raise CapturedRunError(f"{exc}; refusing rather than risk exposing credentials") from exc
        if asm is None:
            raise CapturedRunError("sandbox setup was aborted")
        try:
            if scratch_writes is not None:
                # A command that writes in place outside its copy (a pipx app's trial) also builds
                # its local checkouts there, so its plugin's extra writable paths are bound, as for
                # an install, and one sandbox.editable_roots refuses fails the run rather than run
                # without it. Every other scratch command gets only its copy.
                if scratch_writes.refused:
                    raise CapturedRunError(
                        f"sandbox.editable_roots does not include {scratch_writes.refused[0]}, which this "
                        "command builds in place")
                for d in scratch_writes.dirs:
                    if d == cwd or d.is_relative_to(cwd) or cwd.is_relative_to(d):
                        raise CapturedRunError(f"a writable path overlaps the scratch directory: {d}")
                write_files = _create_write_files(in_place)
            if scratch:
                # The scratch copy is the one writable path; everything else
                # stays read-only. build_cmd() applies write_dirs after every
                # read-only bind, so an ancestor bound read-only (~/.cache)
                # cannot shadow it; a writable bind is applied later still, so
                # one at, above or inside the copy is refused.
                for _src, dest in asm.writable_binds:
                    dest = dest.resolve(strict=False)  # a destination is kept as written
                    if dest == cwd or dest.is_relative_to(cwd) or cwd.is_relative_to(dest):
                        raise CapturedRunError(f"a sandbox flag's writable bind overlaps the scratch directory: {dest}")
                asm.home_ro[:] = [p for p in asm.home_ro if not p.is_relative_to(cwd)]
                asm.write_dirs.append(cwd)
                if scratch_writes is not None:
                    asm.write_dirs.extend(d for d in scratch_writes.dirs if d not in asm.write_dirs)
            if isolation.selected() == isolation.CONTAINER:
                # The command runs in its own session, so neither Ctrl-C nor cancelling this
                # coroutine reaches it: on cancellation tell the worker thread to kill its process
                # group, and wait (bounded) for it to do so and remove the fresh home.
                cancel = threading.Event()
                worker = asyncio.ensure_future(asyncio.to_thread(
                    isolation.run_container, asm.argv, asm.write_dirs, env=asm.env,
                    home_ro_dirs=asm.home_ro, extra_tmpfs=asm.extra_tmpfs,
                    writable_binds=asm.writable_binds, allow_network=allow_network, cwd=cwd,
                    timeout=timeout, exclude=(cwd, ctx.project_dir, ctx.lockfile_root), cancel=cancel,
                ))
                try:
                    await asyncio.wait({worker})  # unlike awaiting it, never cancels the worker
                except (asyncio.CancelledError, KeyboardInterrupt):
                    cancel.set()
                    await asyncio.wait({worker}, timeout=_CANCEL_GRACE)
                    if worker.done() and not worker.cancelled():
                        worker.exception()  # retrieved: it is the expected isolation.Cancelled
                    raise
                try:
                    res = worker.result()
                except isolation.IsolationRefused as exc:
                    raise CapturedRunError(str(exc)) from exc
                except OSError as exc:
                    raise CapturedRunError(f"could not start the command: {exc}") from exc
                return CapturedRun(res.returncode, res.stdout, res.stderr, res.timed_out)
            writable = [*asm.write_dirs, *write_files, *(p for pair in asm.writable_binds for p in pair)]
            # Every entry the host directory holds stays read-only over the private copy, and
            # nothing the command writes there is carried back.
            transient, transient_ro = _transient_entries(transient_in_place, [], writable)
            asm.transient_dirs = list(transient)
            asm.ro_over_write += transient_ro
            if (why := _concealed_by_sandbox(ctx, asm, write_files)) is not None:
                raise CapturedRunError(why)
            staged = _stage_transient(transient, [], writable)
            with _sandbox_identity(ctx, asm) as identity:
                try:
                    cmd = build_cmd(
                        asm.argv, asm.write_dirs,
                        allow_network=allow_network,
                        env=asm.env,
                        home_ro_dirs=asm.home_ro,
                        extra_tmpfs=asm.extra_tmpfs,
                        post_ro_tmpfs=_post_ro_tmpfs_dirs(asm.home_ro),
                        writable_binds=asm.writable_binds,
                        hidden_paths=asm.hidden,
                        # Checked and bound in two steps; see _create_write_files() for that window.
                        write_files=write_files,
                        ro_over_write=asm.ro_over_write,
                        identity=identity,
                        transient_dirs=[(t.private, t.real) for t in staged],
                    )
                except ValueError as exc:
                    raise CapturedRunError(str(exc)) from exc
                try:
                    repositories = {c: repository_entries(c) for c in asm.checkouts}
                except OSError as exc:
                    raise CapturedRunError(f"cannot check the repositories in a writable source ({exc})") from exc
                try:
                    proc = await asyncio.to_thread(
                        subprocess.run, cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                        timeout=timeout, cwd=str(cwd), check=False,
                    )
                except subprocess.TimeoutExpired:
                    proc = None
                except OSError as exc:
                    raise CapturedRunError(f"could not start the sandbox: {exc}") from exc
            if planted := repository_changes(repositories):
                raise CapturedRunError(self._report_planted_repositories(quarantine_repositories(planted),
                                                                         repositories))
            if proc is None:
                return CapturedRun(-1, "", "", timed_out=True)
            return CapturedRun(proc.returncode, proc.stdout or "", proc.stderr or "")
        finally:
            _cleanup_writable_binds(asm.writable_binds)
            for t in staged:
                os.close(t.fd)
                if not _remove_private(t.private.parent):
                    log.warning("could not remove the private directory %s", t.private.parent)

    def _assemble_sandbox(
        self,
        ctx: _Context,
        argv: list[str],
        flags: dict[str, frozenset[str]],
        extra_env: list[str] | None,
        *,
        on_extra_write: Callable[[Path], bool] | None,
        read_only: bool,
        scratch_writes: _ScratchWrites | None = None,
    ) -> _Assembly | None:
        """Turn a resolved context into build_cmd()'s arguments; None = abort (already reported).

        Shared by run() and run_captured() so isolation and credential rules
        cannot drift between them. With read_only the project, cwd and
        lock-file root are bound read-only instead of writable, and no path a
        hook returns is made writable. $HOME is a tmpfs inside the sandbox, so
        a project under it would otherwise be invisible.

        *on_extra_write* is called for each extra writable path
        prepare_sandbox_env() adds; returning False aborts the assembly.

        With *scratch_writes* (a read-only scratch run), the paths the plugin's
        sandbox_extra_write_paths() returns are collected there instead of dropped:
        the caller binds them writable beside the scratch copy.

        On success the caller owns the returned writable binds and must pass
        them to _cleanup_writable_binds(). On abort, or if this method raises,
        any writable binds already collected have been cleaned up.
        """
        combined_extra = list(self._cfg.sandbox.extra_env)
        if extra_env:
            combined_extra.extend(extra_env)
        sandbox_env = _settled_sandbox_env(combined_extra)

        if ctx.parsed is not None:
            lang = lang_registry.for_ecosystem(ctx.parsed.ecosystem)
            if lang is not None:
                try:
                    prepare_env_fn = getattr(lang, "prepare_sandbox_env", None)
                except Exception:
                    log.warning("prepare_sandbox_env lookup raised for lang=%s — skipping",
                                getattr(lang, "name", "?"), exc_info=True)
                    prepare_env_fn = None
                if callable(prepare_env_fn):
                    try:
                        # The project's own environment: with no virtualenv
                        # active this hook DETECTS `<dir>/.venv` and injects it
                        # as VIRTUAL_ENV, so passing cwd under uv's
                        # `--directory d` pointed `uv pip` at cwd's venv — the
                        # install landed in a different environment from the
                        # one the command targets.
                        raw_extra_write = prepare_env_fn(ctx.parsed, ctx.project_dir, sandbox_env)
                    except SandboxEnvError as exc:
                        self._console.print(str(exc), style="bold red", markup=False)
                        return None
                    except Exception:
                        log.warning("prepare_sandbox_env raised for lang=%s — skipping",
                                    getattr(lang, "name", "?"), exc_info=True)
                        raw_extra_write = []
                    else:
                        extra_write: list[Path] = (
                            [p for p in raw_extra_write if isinstance(p, Path)]
                            if isinstance(raw_extra_write, list)
                            else []
                        )
                        # Never let the directory move widen what is writable:
                        # a path the hook found only because it was pointed at
                        # a project outside cwd stays read-only, so such an
                        # install still fails closed (see _resolve_targets()).
                        extra_write = [
                            p for p in extra_write if not _introduced_by_move(ctx, p)
                        ]
                        for p in extra_write:
                            if read_only:
                                continue
                            if p not in ctx.write_dirs:
                                ctx.write_dirs.append(p)
                            # Snapshot extra writable paths so rollback covers them.
                            # These may be modified by the sandbox (e.g. venv/bin/)
                            # but are not in ctx.scan_targets, so without a snapshot
                            # they would not be restored on rollback.
                            if on_extra_write is not None and not on_extra_write(p):
                                return None

        # home_ro: paths under cwd are already covered by the cwd write bind —
        # a more-specific ro-bind on any of them would silently shadow it.
        # In read-only mode nothing is bound writable, so the project, cwd and
        # lock-file root are bound read-only instead: $HOME is a tmpfs inside
        # the sandbox, so a project under it would otherwise be invisible.
        if read_only:
            home_ro = list(_home_ro_dirs())
            for p in (ctx.cwd, ctx.project_dir, ctx.lockfile_root):
                if p not in home_ro:
                    home_ro.append(p)
        else:
            home_ro = [p for p in _home_ro_dirs() if not p.is_relative_to(ctx.cwd)]

        _cs_targets = SandboxTargets(
            scan_targets=list(ctx.scan_targets),
            write_dirs=list(ctx.write_dirs),
        )
        _primary_lang_name: str | None = None
        if ctx.parsed is not None:
            lang_for_cs = lang_registry.for_ecosystem(ctx.parsed.ecosystem)
            if lang_for_cs is not None:
                _primary_lang_name = getattr(lang_for_cs, "name", None)
                try:
                    configure_fn = getattr(lang_for_cs, "configure_sandbox", None)
                    if callable(configure_fn):
                        lang_flags_cs = flags.get(_primary_lang_name or "", frozenset())
                        configure_fn(ctx.parsed, ctx.cwd, lang_flags_cs, _cs_targets, home_ro, sandbox_env)
                except Exception:
                    log.warning("configure_sandbox raised for lang=%s — skipping",
                                _primary_lang_name, exc_info=True)

        # Also invoke configure_sandbox for any other language namespace that has
        # active flags — so e.g. --flags python:ssh-keys mounts ~/.ssh even when
        # running npm install (node ecosystem, not python).
        for _ns, _ns_flags in flags.items():
            if not _ns_flags:
                continue
            _lang = lang_registry.get(_ns)
            if _lang is None:
                continue
            _ns_name = getattr(_lang, "name", _ns)
            if _ns_name == _primary_lang_name:
                continue  # already handled above
            try:
                _configure_fn = getattr(_lang, "configure_sandbox", None)
                if callable(_configure_fn):
                    _configure_fn(None, ctx.cwd, _ns_flags, _cs_targets, home_ro, sandbox_env)
            except Exception:
                log.warning("configure_sandbox raised for lang=%s — skipping",
                            _ns_name, exc_info=True)

        # Collect writable bind pairs from configure_sandbox_writable.
        _parsed_by_lang = {_primary_lang_name: ctx.parsed} if _primary_lang_name and ctx.parsed else {}
        _writable_binds = self._collect_and_print_writable_binds(
            flags, ctx.cwd, _cs_targets, _parsed_by_lang,
        )

        try:
            extra_tmpfs = list(self._cfg.sandbox.extra_tmpfs)
            if not self._check_extra_tmpfs(extra_tmpfs):
                _cleanup_writable_binds(_writable_binds)
                return None
            hidden = hidden_home_paths()  # HiddenPathsError: the caller refuses

            home_ro.extend(self._cfg.sandbox.extra_ro_paths)
            # The working directory is writable, its repository is not: hooks or config planted
            # there would run outside the sandbox the next time the user runs git in it.
            working: cwd_repository.WorkingRepository | None = None
            ro_over_write: list[Path] = []
            if not read_only:
                working = self._working_repository(ctx.cwd)
                if working is None:
                    _cleanup_writable_binds(_writable_binds)
                    return None
                ro_over_write += working.ends
            checkouts: list[Path] = []

            argv = _resolve_real_binary(argv)
            if ctx.parsed is not None:
                lang = lang_registry.for_ecosystem(ctx.parsed.ecosystem)
                if lang is not None:
                    lang_name = getattr(lang, "name", "?")
                    try:
                        prepare_fn = getattr(lang, "prepare_sandbox_argv", None)
                        if callable(prepare_fn):
                            # Relative paths in argv (`-e ./pkg`) are made
                            # absolute against where the COMMAND resolves them
                            # — uv's `--directory` moves that off cwd, and
                            # rewriting against cwd made the sandbox install a
                            # different path from the one requested. The
                            # extra-path hooks below keep cwd: they receive
                            # this already-absolute argv, and their "outside
                            # cwd" test is about the writable cwd bind.
                            raw_argv = prepare_fn(argv, ctx.work_dir)
                            if isinstance(raw_argv, list) and all(isinstance(a, str) for a in raw_argv):
                                argv = raw_argv
                    except Exception:
                        log.warning("prepare_sandbox_argv raised for lang=%s — using original argv", lang_name, exc_info=True)
                    editable_roots = self._cfg.sandbox.editable_roots
                    try:
                        extra_ro_fn = getattr(lang, "sandbox_extra_ro_paths", None)
                        if callable(extra_ro_fn):
                            extra_ro_paths = extra_ro_fn(argv, ctx.cwd)
                            for p in (
                                [q for q in extra_ro_paths if isinstance(q, Path)]
                                if isinstance(extra_ro_paths, list)
                                else []
                            ):
                                if _is_safe_sandbox_path(p, editable_roots):
                                    home_ro.append(p.resolve())
                                else:
                                    log.warning("sandbox_extra_ro_paths: rejecting path %s from lang=%s", p, lang_name)
                                    self._print_editable_rejection(p, editable_roots)
                    except Exception:
                        log.warning("sandbox_extra_ro_paths raised for lang=%s — skipping", lang_name, exc_info=True)
                    try:
                        extra_write_fn = getattr(lang, "sandbox_extra_write_paths", None)
                        if callable(extra_write_fn):
                            extra_write_paths = extra_write_fn(argv, ctx.cwd)
                            for p in (
                                [q for q in extra_write_paths if isinstance(q, Path)]
                                if isinstance(extra_write_paths, list)
                                else []
                            ):
                                if _is_safe_sandbox_path(p, editable_roots):
                                    if not read_only:
                                        ctx.write_dirs.append(p.resolve())
                                    elif scratch_writes is not None:
                                        scratch_writes.dirs.append(p.resolve())
                                    # Build code may write the source, but not its repositories:
                                    # hooks or config planted there would run outside the sandbox.
                                    if not read_only or scratch_writes is not None:
                                        ro_over_write += checkout_git_dirs(p.resolve())
                                        checkouts.append(p.resolve())
                                else:
                                    log.warning("sandbox_extra_write_paths: rejecting path %s from lang=%s", p, lang_name)
                                    self._print_editable_rejection(p, editable_roots)
                                    if scratch_writes is not None:
                                        scratch_writes.refused.append(p)
                    except Exception:
                        log.warning("sandbox_extra_write_paths raised for lang=%s — skipping", lang_name, exc_info=True)
        except BaseException:
            _cleanup_writable_binds(_writable_binds)
            raise

        write_dirs = [] if read_only else list(ctx.write_dirs)
        return _Assembly(
            argv=argv, write_dirs=write_dirs, env=sandbox_env, home_ro=home_ro,
            extra_tmpfs=extra_tmpfs, writable_binds=_writable_binds, hidden=hidden,
            ro_over_write=[*ctx.read_only_over_write, *ro_over_write], checkouts=checkouts,
            working=working,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _print_editable_rejection(self, p: Path, editable_roots: list[Path]) -> None:
        """Print a user-facing explanation for why an editable path was blocked."""
        try:
            resolved = p.resolve()
        except OSError:
            resolved = p
        # Check if it's a credential/system directory violation — including ancestors
        # (e.g. $HOME would expose ~/.ssh as a subdirectory of the bind mount).
        for cred in credential_dirs():
            if resolved == cred or resolved.is_relative_to(cred) or cred.is_relative_to(resolved):
                if cred.is_relative_to(resolved):
                    self._console.print(f"✗  Editable path blocked — would expose {cred.name} inside the sandbox: {p}", style="red bold", markup=False)
                else:
                    self._console.print(f"✗  Editable path blocked — credential directory: {p}", style="red bold", markup=False)
                self._console.print("  package-alert never exposes credential directories inside the sandbox.", style="dim")
                return
        for prefix in _UNSAFE_PREFIXES:
            if resolved == prefix or resolved.is_relative_to(prefix):
                self._console.print(f"✗  Editable path blocked — system directory: {p}", style="red bold", markup=False)
                return
        # editable_roots restriction
        self._console.print(f"⚠  Editable install blocked: {p}", style="yellow", markup=False)
        if not editable_roots:
            self._console.print("  Editable installs require sandbox.editable_roots to be configured.", style="dim")
            self._console.print("  Add to ~/.config/package-alert/config.toml:", style="dim")
            self._console.print("    [sandbox]", style="dim", markup=False)
            self._console.print(f'    editable_roots = ["{p.parent}"]', style="dim", markup=False)
        else:
            roots = ", ".join(f'"{r}"' for r in editable_roots)
            self._console.print(f"  Path is outside configured editable_roots: [{roots}]", style="dim", markup=False)
            self._console.print(f'  Add "{p.parent}" to sandbox.editable_roots to permit this install.', style="dim", markup=False)

    def _working_repository(self, cwd: Path) -> cwd_repository.WorkingRepository | None:
        """What git follows to find and configure the working directory's repository, or None
        (reported) when the working directory cannot be protected: it is, or lies inside, a git
        directory, one above it or a config file git reads cannot be checked, or a place git reads
        is the working directory itself or lies above it."""
        try:
            gitdir = cwd_repository.enclosing_git_directory(cwd)
            if gitdir is not None:
                self._console.print(f"✗ {_inside_git_directory_message(cwd, gitdir)}", style="bold red", markup=False)
                return None
            working = cwd_repository.snapshot(cwd)
        except cwd_repository.UncheckableError as exc:
            self._console.print(f"✗ {exc}; refusing to run.", style="bold red", markup=False)
            return None
        if working.whole is not None:
            self._console.print(
                f"✗ The repository's config makes git read {working.whole}, which is the working directory or "
                "lies above it, so it cannot be kept read-only; refusing to run.", style="bold red", markup=False)
            return None
        return working

    def _report_working_repository(self, moved: list[tuple[Path, Path | None, str | None]]) -> None:
        """Report what cwd_repository.quarantine() did with each place the command changed."""
        for p, dest, why in moved:
            if dest is not None:
                text = (f"The command created or changed {p}, which git reads to find or configure the working "
                        f"directory's repository (its hooks or config would run outside the sandbox); it was moved "
                        f"to {dest} so git does not use it. Inspect it before putting anything back; do not commit it.")
            else:
                text = (f"The command created, changed or removed {p}, which git reads to find or configure the "
                        f"working directory's repository, and it was not moved aside ({why}). Do not run git, or "
                        "open an editor, in the working directory until you have inspected it.")
            self._console.print(f"✗ {text}", style="bold red", markup=False)

    def _report_planted_repositories(self, moved: list[tuple[Path, Path | None, str | None]],
                                     before: Mapping[Path, RepositoryEntries]) -> str:
        """Report what quarantine_repositories() did with each repository the command planted or
        changed (one that was in *before*, the snapshot taken before the run, existed already);
        returns the first report, for an error message."""
        reports: list[str] = []
        for p, dest, why in moved:
            existed = any(p in entries for entries in before.values())
            # A link out of the source leads git to whatever repository lies where it points.
            link = dest is not None and p.name != ".git" and os.path.islink(dest)
            thing = "link out of the source" if link else "git repository"
            if dest is not None and existed:
                text = (f"The command changed the {thing} at {p}, in a source it could write; it was moved "
                        f"to {dest} so git does not use it (its hooks or config would run outside the sandbox). "
                        f"Inspect it before putting it back (mv {dest} {p}); do not commit it.")
            elif dest is not None:
                text = (f"The command created a {thing} at {p}, in a source it could write; it was moved "
                        f"to {dest} so git does not use it (its hooks or config would run outside the sandbox). "
                        "Inspect it, then delete it; do not commit it.")
            else:
                text = (f"The command may have created or changed a git repository at {p}, in a source it could "
                        f"write, and it could not be moved aside ({why}). Do not run git, or open an editor, in that "
                        "directory until it is removed.")
            self._console.print(f"✗ {text}", style="bold red", markup=False)
            reports.append(text)
        return reports[0] if reports else ""

    def _collect_and_print_writable_binds(
        self,
        flags_by_lang: dict[str, frozenset[str]],
        cwd: Path,
        targets: SandboxTargets,
        parsed_by_lang: Mapping[str, ParsedInstall | None],
    ) -> list[tuple[Path, Path]]:
        """Collect writable-bind pairs and print any security warnings via the runner console.

        Thin wrapper around :func:`_collect_writable_binds` that handles the
        warning-printing step so callers don't duplicate it. Each distinct
        warning is printed once per runner.
        """
        pairs, warnings = _collect_writable_binds(
            lang_registry, flags_by_lang, cwd, targets, parsed_by_lang,
        )
        try:
            for msg in warnings:
                if msg in self._shown_warnings:
                    continue
                self._shown_warnings.add(msg)
                self._console.print(msg)
        except BaseException:
            # The caller's try/finally has not been entered yet; without this
            # an interrupt or broken pipe here would leak the snapshots.
            _cleanup_writable_binds(pairs)
            raise
        return pairs

    def _refuse_unhidden(self, exc: HiddenPathsError) -> None:
        self._console.print(f"✗ {exc}", style="bold red", markup=False)
        self._console.print("Refusing to run rather than risk exposing credentials.", style="dim")

    def _check_extra_tmpfs(self, paths: list[Path]) -> bool:
        """Return False (and print an error) if any configured extra_tmpfs path does not exist.

        bwrap cannot create a missing mount point under the read-only root bind,
        so a non-existent path causes the entire sandbox to abort silently.
        """
        ok = True
        for p in paths:
            if not p.exists():
                self._console.print(f"[bold red]✗ sandbox.extra_tmpfs path does not exist: {p}[/bold red]")
                self._console.print("[dim]Remove or correct the path in your config file (sandbox.extra_tmpfs).[/dim]")
                ok = False
        return ok

    def _gate_resources_needed(
        self, ctx: _Context, *, allow_external_lockfiles: bool = False
    ) -> bool:
        """True when either pre-flight gate will actually inspect a package.

        Both gates need a non-empty package set, and the risk gate additionally
        needs to be enabled. Checking this *before* _open_gate_resources() keeps a
        disabled or inapplicable run free of a DB connection and an httpx client:
        wasted work at best, and an installation that risk scoring does not even
        apply to must never fail during resource initialisation.

        The package set comes from `_resolve_query_packages`, not bare
        `ctx.parsed.packages`: `pip install -r requirements.txt` and a bare
        `npm install` both have `packages == []` but do have packages to
        gate. `npm uninstall` has the identical empty shape but correctly
        resolves to no packages — see `_resolve_query_packages`'s and
        `ParsedInstall.is_lockfile_install`'s docstrings.

        Note the cooldown gate has no `enabled` flag of its own, so resources are
        still required when only risk scoring is disabled.
        """
        # The cooldown gate has no enable flag, so a non-empty package set is
        # currently both necessary and sufficient. Should cooldown gain one, this
        # becomes `risk_enabled or cooldown_enabled`.
        if ctx.parsed is None:
            return False
        queries, _blocked_reason, _source = self._resolve_query_packages(
            ctx, allow_external_lockfiles=allow_external_lockfiles
        )
        return bool(queries)

    async def _open_gate_resources(self) -> _GateResources | _GateResourcesUnavailable:
        """Open the DB, engine, detector and typosquat cache shared by both gates.

        The risk gate and the cooldown gate run back-to-back over the same package
        list and need overlapping state: one DB connection, one TopPackagesCache
        (and therefore one top-packages fetch), one RiskEngine, and one
        TyposquatDetector. Constructing them once here — rather than per gate —
        also means the O(corpus) typosquat scan runs once per package instead of
        three times, since the detector memoises across both gates and the engine.

        Scaled to what is actually needed. The cooldown gate requires only the DB
        (for publication dates and clearances) plus a TyposquatDetector for its
        risk_score fallback — never the RiskEngine or its httpx PopularityClient.
        Disabling `sandbox.preflight_risk.enabled` (the pre-flight *gate*) must not
        also disable that fallback: it previously routed through the same flag as
        engine construction, so turning off pre-flight scoring alone forced
        `_typo_for` to return None, which zeroed cooldown's risk_score and could
        silently downgrade `on_new_medium_risk` ("prompt") to `on_new_low_risk`
        ("warn") for a real typosquat — weakening a gate the user never touched.
        `heuristics.enabled` is still the one flag that disables everything,
        including this fallback, since it is the global kill switch for
        heuristic-derived signals.

        Risk construction failures degrade rather than propagate: building the
        engine touches third-party plugin entry points (the popularity ecosystem
        map) and opens an httpx client, none of which should be able to abort an
        install. On failure the returned resources carry the DB alone, so the
        cooldown gate still runs and the risk gate reports no scores. Any client
        created before the failure is carried out for _close_gate_resources() to
        release, so a partial build cannot leak a socket.

        Returns GATE_RESOURCES_UNAVAILABLE when even the DB cannot be opened
        (read-only filesystem, SQLite lock timeout). Neither gate is load-bearing
        for the install itself, so both are skipped in that case rather than
        aborting the run — and the sentinel, rather than None, is what makes
        "skipped" stick: None on a gate's `res` parameter means "not supplied",
        which would have each gate retry the failing open in turn.

        The caller owns the lifecycle and must call _close_gate_resources().
        """
        try:
            db = await open_db(enabled_plugins=set(self._cfg.plugins.enabled))
        except Exception:
            log.warning(
                "Could not open the database — skipping risk and cooldown checks "
                "for this run", exc_info=True,
            )
            return GATE_RESOURCES_UNAVAILABLE
        if not self._cfg.heuristics.enabled:
            return _GateResources(db=db, engine=None, detector=None, pop_client=None)
        if not self._cfg.sandbox.preflight_risk.enabled:
            # The pre-flight gate is off, but cooldown's risk_score fallback still
            # needs a detector. Built directly rather than via _build_risk_engine, so
            # disabling the gate does not also construct the RiskEngine or its httpx
            # PopularityClient that only the gate needed.
            detector = await self._build_typosquat_detector(db)
            return _GateResources(db=db, engine=None, detector=detector, pop_client=None)
        try:
            engine, detector, pop_client = await self._build_risk_engine(db)
        except Exception:
            log.warning(
                "Could not construct the risk engine — continuing without risk "
                "scoring (cooldown checks still apply)", exc_info=True,
            )
            # _build_risk_engine closes its own PopularityClient before re-raising,
            # so nothing is left to release here beyond the DB the caller owns. Still
            # try for a bare detector so cooldown's fallback survives this failure too.
            detector = await self._build_typosquat_detector(db)
            return _GateResources(db=db, engine=None, detector=detector, pop_client=None)
        return _GateResources(db=db, engine=engine, detector=detector, pop_client=pop_client)

    async def _build_typosquat_detector(self, db: Any) -> Any | None:
        """Build a bare TyposquatDetector, with no RiskEngine or httpx client.

        Used when the pre-flight risk gate is off (or failed to construct) but
        cooldown still needs its risk_score fallback. Returns None on failure —
        cooldown's own fail-open in `_typo_for` already tolerates that.
        """
        try:
            from packagealert.heuristics.top_packages import TopPackagesCache
            from packagealert.heuristics.typosquat import TyposquatDetector

            top_cache = TopPackagesCache(db=db, cfg=self._cfg.heuristics)
            return TyposquatDetector(top_cache)
        except Exception:
            log.warning(
                "Could not construct a typosquat detector for cooldown's fallback "
                "score — cooldown will classify on age alone", exc_info=True,
            )
            return None

    async def _close_gate_resources(
        self, res: _GateResources | _GateResourcesUnavailable | None
    ) -> None:
        """Release shared gate resources. Safe to call once, in a finally block.

        Tolerates None and GATE_RESOURCES_UNAVAILABLE (nothing was opened in
        either case) and never raises: a teardown fault must not fail an install
        that has otherwise succeeded.
        """
        if res is None or res is GATE_RESOURCES_UNAVAILABLE:
            return
        try:
            if res.pop_client is not None:
                await res.pop_client.aclose()
        except Exception:
            log.warning("Closing the popularity client failed", exc_info=True)
        finally:
            with contextlib.suppress(Exception):
                await res.db.close()

    async def _typo_for(self, res: _GateResources, name: str, ecosystem: str) -> Any | None:
        """Typosquat-analyse *name* via the shared detector.

        The detector memoises internally, so repeat calls across the risk gate,
        the cooldown gate and RiskEngine.analyze() cost nothing. Returns None if
        the analysis failed, or if risk scoring is disabled and no detector was
        built — callers fail open rather than blocking an install because the
        corpus was unavailable.
        """
        if res.detector is None:
            return None
        try:
            return await res.detector.analyze(name, ecosystem)
        except Exception:
            log.warning("Typosquat check failed for %s — skipping", name, exc_info=True)
            return None

    async def _build_risk_engine(self, db: Any) -> tuple[Any, Any, Any]:
        """Construct a fully-wired RiskEngine sharing *db*.

        Mirrors the daemon's construction (daemon.py) so scores produced here are
        comparable with daemon scores. Returns (engine, detector, pop_client);
        the caller owns closing pop_client.

        If construction fails after the httpx PopularityClient exists, that client
        is closed here before re-raising — this function owns the ordering, so it
        owns the cleanup rather than leaving callers to guess what was built.
        """
        from packagealert.analyzers.risk import RiskEngine
        from packagealert.heuristics.top_packages import TopPackagesCache
        from packagealert.heuristics.typosquat import TyposquatDetector
        from packagealert.osv.popularity import PopularityCache, PopularityClient

        pop_client = PopularityClient(lang_registry.popularity_ecosystem_map())
        try:
            top_cache = TopPackagesCache(db=db, cfg=self._cfg.heuristics)
            engine = RiskEngine(
                self._cfg.heuristics,
                pop_client=pop_client,
                pop_cache=PopularityCache(db),
                top_packages_cache=top_cache,
                db=db,
                cooldown_period_days=self._cfg.sandbox.cooldown.period_days,
            )
        except Exception:
            with contextlib.suppress(Exception):
                await pop_client.aclose()
            raise
        # Reuse the engine's own detector rather than building a second one.
        # RiskEngine constructs a TyposquatDetector internally and calls it during
        # analyze(); a separate runner-level instance would run the O(corpus) scan
        # a second time for every package, which no amount of caching here can
        # deduplicate. getattr keeps this tolerant of the attribute being renamed.
        detector = getattr(engine, "_typosquat", None) or TyposquatDetector(top_cache)
        return engine, detector, pop_client

    async def _risk_check(
        self,
        ctx: _Context,
        *,
        res: _GateResources | _GateResourcesUnavailable | None = None,
        allow_external_lockfiles: bool = False,
    ) -> dict[tuple[str, str], int] | bool:
        """Evaluate typosquat + composite risk score for the packages about to be
        installed. Return False to block, else a (ecosystem, name) -> score map
        for _cooldown_check to reuse.

        Deliberately independent of _cooldown_check's skip conditions: a typosquat
        match is a function of the package name alone, so it must still be reported
        when the ecosystem has no publication-date endpoint or when an unpinned
        version cannot be resolved.

        The package set comes from `_resolve_query_packages`, matching the OSV
        pre-flight check's coverage: explicit CLI packages, `-r`/`--requirement`
        files, and bare package-manager lock-file installs (e.g. `npm install`
        with no explicit names) all contribute — not just `ctx.parsed.packages`,
        which is empty for the latter two and previously skipped this gate
        entirely despite the OSV pre-flight already covering the same install.

        *res* carries state shared with the cooldown gate. When omitted the method
        opens and closes its own, so it remains independently callable.
        """
        from packagealert.sandbox.preflight_risk import decide_risk
        from packagealert.scoring import score_packages

        cfg = self._cfg.sandbox.preflight_risk
        if not cfg.enabled or not self._cfg.heuristics.enabled:
            return {}
        if ctx.parsed is None:
            return {}
        queries, blocked_reason, _source = self._resolve_query_packages(
            ctx, allow_external_lockfiles=allow_external_lockfiles
        )
        if blocked_reason is not None:
            self.last_refusal = "lock-file containment gate"
            self._console.print(
                f"✗ Lock file {blocked_reason} resolves outside the project directory "
                f"— refusing risk scan. Pass --allow-external-lockfiles to override.",
                style="bold red",
                markup=False,
            )
            return False
        if not queries:
            return {}

        is_tty = sys.stdin.isatty()
        if res is GATE_RESOURCES_UNAVAILABLE:
            # Already known unavailable — do not retry the failing open.
            return {}
        owned = res is None
        if res is None:
            res = await self._open_gate_resources()
        if res is GATE_RESOURCES_UNAVAILABLE:
            # No DB: risk scoring is unavailable. Fail open.
            return {}
        engine = res.engine
        if engine is None:
            # Engine construction failed earlier; cooldown still runs, we do not.
            # Release anything this call opened before bailing.
            if owned:
                await self._close_gate_resources(res)
            return {}

        scores: dict[tuple[str, str], int] = {}
        blocked: list = []
        warned: list = []
        # Once any package is blocked, the whole check returns False regardless
        # of a later "prompt" decision's answer — skip the pointless Confirm.ask
        # once that outcome is already fixed, matching _cooldown_check.
        already_blocked = False

        source_note = f" ({_source})" if _source else ""
        status = self._console.status(
            f"[dim]Risk gate: checking {len(queries)} packages{source_note}...[/dim]"
        )
        status.start()
        try:
            # Scored concurrently (bounded by score_packages' own semaphore) rather
            # than one engine.analyze() await per package in sequence: each call can
            # hit deps.dev on a popularity-cache miss and read publication-date rows,
            # entirely independent work across packages that a sequential loop would
            # otherwise serialise. _risk_check_lockfiles already scores this way for
            # the same reason; this mirrors it rather than looping _score_one.
            keys = [(raw_ecosystem.lower(), name, version) for raw_ecosystem, name, version in queries]
            outcome = await score_packages(engine, keys)

            # Iterate in first-seen query order, not outcome.reports' dict
            # order: score_packages scores concurrently and inserts each
            # report as its own task completes (see scoring.py's `one()`),
            # so dict order is task-completion order — unrelated to, and
            # nondeterministic relative to, the order packages were listed
            # in. The already_blocked short-circuit below depends on a
            # stable, meaningful order: iterating completion order could see
            # a "prompt" decision before an earlier-listed package's "block"
            # simply because its network call happened to finish first,
            # making the short-circuit's effect a timing accident rather
            # than a property of the package list.
            #
            # dict.fromkeys(keys), not the raw keys list: score_packages
            # dedupes internally (its own _dedupe_keys), so a package repeated
            # on the CLI or across requirement files has exactly one entry in
            # outcome.reports. Iterating the raw (non-deduped) keys list would
            # process — and for a "prompt" decision, interactively re-ask
            # about — the same package once per repetition.
            for ecosystem, name, version in dict.fromkeys(keys):
                report = outcome.reports.get((ecosystem, name, version))
                if report is None:
                    continue
                pkg = PackageSpec(name=name, version=version, ecosystem=ecosystem)

                # Fail open on any scoring failure: a risk check must never block
                # an install because the network or the corpus was unavailable.
                typo = await self._typo_for(res, name, ecosystem)
                if typo is None:
                    continue

                scores[(ecosystem, name.lower())] = report.score

                decision = decide_risk(
                    pkg, report=report, typo=_reconcile_typo(typo, report), cfg=cfg, is_tty=is_tty
                )

                if decision.action == "block":
                    blocked.append(decision)
                    already_blocked = True
                elif decision.action == "warn":
                    warned.append(decision)
                elif decision.action == "prompt":
                    if already_blocked:
                        # Nothing this prompt could answer would change the
                        # outcome — an earlier package already forces a block.
                        blocked.append(decision)
                        continue
                    from rich.prompt import Confirm
                    self._console.print(
                        f"  {_spec_label(pkg)}: {decision.reason}", style="yellow", markup=False
                    )
                    if not Confirm.ask("Install anyway?", default=False):
                        blocked.append(decision)
                        already_blocked = True
        finally:
            status.stop()
            if owned:
                await self._close_gate_resources(res)

        for d in warned:
            self._console.print(
                f"  ⚠ {_spec_label(d.package)}: {d.reason}", style="yellow", markup=False
            )

        if blocked:
            self.last_refusal = "risk gate"
            for d in blocked:
                self._console.print(
                    f"✗ {_spec_label(d.package)}: {d.reason}", style="red", markup=False
                )
            # markup=False: the config path contains brackets Rich would eat.
            self._console.print(
                "  Risk gating is configured in [sandbox.preflight_risk].",
                style="dim",
                markup=False,
            )
            return False

        return scores

    async def _risk_check_lockfiles(
        self, cwd: Path, *, allow_external_lockfiles: bool = False
    ) -> bool:
        """Risk-gate a project's lock-file package set. Return False to block.

        Used by the shell path, which has no explicit package list. The gate
        decision is the highest-ranked action across all scored packages, so a
        sandboxed interactive shell gets the same protection as a direct install.

        Lock file containment is enforced before anything is read. scan_project()
        follows symlinks unconditionally, and this path additionally sends every
        package name to deps.dev, so an unchecked external symlink would both read
        and exfiltrate a file outside the project.

        Reporting suppresses low-signal rows the same way scan-project does;
        suppression never affects enforcement, because a suppressed row cannot
        have reached risk_threshold in the first place.

        False positives here are handled by scoring, not by declining to enforce:
        RiskEngine reduces the typosquat score for packages with established
        adoption of their own, so an ordinary lock file of legitimate libraries
        resolves to warn (httpx2 scores 3, respx 14 — both below
        typosquat_min_score) and the shell starts.
        """
        from packagealert.parsers import lockfiles
        from packagealert.sandbox.preflight_risk import ACTION_RANK, decide_risk, worst
        from packagealert.scoring import score_packages

        cfg = self._cfg.sandbox.preflight_risk
        if not cfg.enabled or not self._cfg.heuristics.enabled:
            return True

        # Containment first: scan_project() below follows symlinks unconditionally,
        # and the scoring pass sends package names to deps.dev. Both must be gated
        # on the lock files actually belonging to this project.
        if not allow_external_lockfiles:
            offender = _assert_scannable_lock_files_contained(cwd)
            if offender is not None:
                self._console.print(
                    f"✗ Lock file {offender} resolves outside the project directory "
                    f"— refusing risk scan. Pass --allow-external-lockfiles to override.",
                    style="bold red",
                    markup=False,
                )
                self.last_refusal = "lock-file containment gate"
                log.warning(
                    "Lock file resolves outside project root, refusing risk scan: %s",
                    cwd / offender,
                )
                return False

        try:
            result = lockfiles.scan_project(cwd)
        except Exception:
            log.warning("Lock-file scan failed for risk check — skipping", exc_info=True)
            return True
        # Only packages locked from the public registry are scored, as for a direct command:
        # a private package is not the public one of that name, and nothing is installed yet
        # for a source-only score.
        pinned = [p for p in result.pinned if getattr(p, "from_public_registry", True) is not False]
        if not pinned:
            return True

        is_tty = sys.stdin.isatty()
        res = await self._open_gate_resources()
        if res is GATE_RESOURCES_UNAVAILABLE or res.engine is None:
            # No DB or no engine: nothing to score. Let the shell start.
            await self._close_gate_resources(res)
            return True

        decisions: list = []
        status = self._console.status(
            f"[dim]Risk gate: checking {len(pinned)} packages...[/dim]"
        )
        status.start()
        try:
            keys = [(p.ecosystem.lower(), p.name, p.version) for p in pinned]
            outcome = await score_packages(res.engine, keys)

            for (ecosystem, name, version), report in outcome.reports.items():
                typo = await self._typo_for(res, name, ecosystem)
                if typo is None:
                    continue
                decisions.append(
                    decide_risk(
                        PackageSpec(name=name, version=version, ecosystem=ecosystem),
                        report=report,
                        # Judge the engine-reduced score, as _risk_check does —
                        # the detector's raw score ignores adoption evidence.
                        typo=_reconcile_typo(typo, report),
                        cfg=cfg,
                        is_tty=is_tty,
                    )
                )
        finally:
            status.stop()
            await self._close_gate_resources(res)

        flagged = [d for d in decisions if d.action != "allow"]
        if not flagged:
            return True

        # Highest-severity findings first, and the worst of them governs the gate.
        flagged.sort(key=lambda d: -ACTION_RANK[d.action])
        top = worst(flagged)
        assert top is not None  # flagged is non-empty

        blocking = top.action == "block"
        header_style = "bold red" if blocking else "yellow"
        marker = "✗" if blocking else "⚠"
        self._console.print(
            f"{marker} Risk signals in {len(flagged)} lock file dependenc"
            f"{'y' if len(flagged) == 1 else 'ies'}:",
            style=header_style,
            markup=False,
        )
        for d in flagged:
            self._console.print(
                f"  {_spec_label(d.package)}: {d.reason}",
                style="red" if d.action == "block" else "yellow",
                markup=False,
            )
        self._console.print(
            "  Run 'package-alert scan-project' for the full breakdown.",
            style="dim",
            markup=False,
        )

        if blocking:
            self.last_refusal = "risk gate"
            # markup=False: the config path contains brackets Rich would eat.
            self._console.print(
                "  Risk gating is configured in [sandbox.preflight_risk].",
                style="dim",
                markup=False,
            )
            return False
        if top.action == "prompt":
            from rich.prompt import Confirm
            return bool(Confirm.ask("Enter sandbox anyway?", default=False))
        return True

    async def _latest_version(self, ecosystem: str, name: str) -> str | None:
        """The latest version of *name* its registry publishes, or None when it cannot be found
        (the plugin has no lookup, or the fetch failed). Looked up once per runner."""
        from packagealert.sandbox.cooldown import fetch_latest_version

        key = (ecosystem.lower(), name)
        if key in self._latest_versions:
            return self._latest_versions[key]
        version: str | None = None
        lang = lang_registry.for_ecosystem(key[0])
        if lang is not None:
            try:
                url_fn = getattr(lang, "latest_version_url", None)
                raw_url = url_fn(name) if callable(url_fn) else None
                url = raw_url if isinstance(raw_url, str) else None
            except Exception:
                log.warning("latest_version_url raised for lang=%s pkg=%s — skipping",
                            getattr(lang, "name", "?"), name, exc_info=True)
                url = None
            if url is not None:
                version = await fetch_latest_version(url, lang, name)
            if version:
                try:
                    shown = lang.serialise_package_spec(name, version)
                except Exception:
                    log.warning("serialise_package_spec raised for lang=%s pkg=%s",
                                getattr(lang, "name", "?"), name, exc_info=True)
                    shown = f"{name} {version}"
                self._console.print(f"Resolving latest version: {shown}", style="dim", markup=False)
        self._latest_versions[key] = version
        return version

    @staticmethod
    async def _osv_results(
        queries: list[tuple[str, str, str | None]], client: Any, cache: Any, *, read_cache: bool = True,
    ) -> list[Any]:
        """OSV's answer for each of *queries*, in order (None where none came back).

        Cached answers are used when *read_cache*; fresh ones are cached, except a degraded
        one (OsvResult.degraded), which would record an OSV outage as a clean verdict for the
        whole osv_cache TTL."""
        results: list[Any] = []
        for i in range(0, len(queries), 50):
            batch = queries[i : i + 50]
            found: dict[tuple[str, str, str | None], Any] = {}
            if read_cache:
                for q in batch:
                    r = await cache.get(*q)
                    if r is not None:
                        found[q] = r
            # Each query once: a later answer to a repeated one (degraded, say) would replace
            # the first, a malicious one included.
            uncached = list(dict.fromkeys(q for q in batch if q not in found))
            if uncached:
                fresh = await client.batch_query(uncached)
                for q, r in zip(uncached, fresh):
                    if r and not r.degraded:
                        await cache.set(*q, r)
                    found[q] = r
            results.extend(found.get(q) for q in batch)
        return results

    async def _osv_check(
        self, queries: list[tuple[str, str, str | None]], client: Any, cache: Any, *,
        read_cache: bool = True, bare: Collection[tuple[str, str]] = frozenset(),
        requested: Collection[tuple[str, str]] = frozenset(),
        copies: Sequence[tuple[tuple[str, str, str | None], tuple[str, str]]] = (),
    ) -> _OsvVerdicts:
        """Look up (ecosystem, name, version) *queries* in OSV and sort what it says.

        Malicious first: a degraded result's advisory list is incomplete, but a MAL- advisory
        that did parse is still an authoritative positive. Otherwise a degraded or missing
        answer is unchecked, so no gate claims "no known advisories" for a package OSV could
        not fully answer (see OsvResult.degraded).

        A package queried without a version is judged as it is for malicious advisories: a
        MAL- advisory concerns the package, and OSV returns every advisory of a package
        queried without a version. Its other advisories may concern only older versions, so
        they are judged at the version to be installed. For a requirement in *bare*
        (by _bare_key() of the name it is installed under, with no version constraint) that
        is the latest version,
        itself looked up in OSV. The installer can still pick an older one (a constraints
        file, a cooldown option, the target's Python), so the report names the version
        judged. Otherwise the version is not known, and the package is reported as such,
        never as vulnerable or clean, even when the command also pins it: which of several
        requirements of one name is installed depends on the installer (pip skips one whose
        marker is false, composer takes the last, pipx the first, an override wins). For the
        same reason a pin of a name in *requested* (a name the command also requires without a
        version) is not known either. Each of *queries* is installed under its own name; each
        of *copies*, a (query, _bare_key()) pair, under the name of that key (an npm alias), so
        only requirements installed under the same name compete. Installed copies and lock
        entries do not compete, so a version queried for one of them is the version installed."""
        verdicts = _OsvVerdicts()
        at_latest: list[tuple[str, str, str | None]] = []
        items = [(q, _bare_key(q[0], q[1])) for q in queries] + list(copies)
        results = await self._osv_results([q for q, _key in items], client, cache, read_cache=read_cache)
        for ((ecosystem, name, version), key), r in zip(items, results):
            if not self._sort_osv_result(verdicts, name, r):
                continue
            if version is not None and key in requested:
                verdicts.unversioned.append(name)
            elif version is not None:
                verdicts.vulnerable.append((name, version))
            elif key in bare and (latest := await self._latest_version(ecosystem, name)):
                at_latest.append((ecosystem, name, latest))
            else:
                verdicts.unversioned.append(name)
        if at_latest:
            results = await self._osv_results(at_latest, client, cache, read_cache=read_cache)
            for (_ecosystem, name, latest), r in zip(at_latest, results):
                assert latest is not None
                if self._sort_osv_result(verdicts, name, r):
                    verdicts.vulnerable.append((name, latest))
                elif r is not None and not r.degraded and not r.has_malicious:
                    verdicts.older_only.append((name, latest))
        return verdicts

    @staticmethod
    def _sort_osv_result(verdicts: _OsvVerdicts, name: str, r: Any) -> bool:
        """Record *r* as malicious or unchecked; True when it carries ordinary advisories
        left for the caller to place."""
        if r is None:
            verdicts.unchecked.append(name)
            return False
        if r.has_malicious:
            adv_id = next((a.id for a in r.advisories if a.is_malicious), "?")
            verdicts.malicious.append((name, adv_id))
            return False
        if r.degraded:
            verdicts.unchecked.append(name)
        return bool(r.advisories)

    async def _cooldown_check(
        self,
        ctx: _Context,
        *,
        risk_scores: dict[tuple[str, str], int] | None = None,
        res: _GateResources | _GateResourcesUnavailable | None = None,
        allow_external_lockfiles: bool = False,
    ) -> list[tuple[str, str, str]] | bool:
        """Check cooldown policy. Returns False if blocked, or a list of
        (ecosystem, name, version) tuples for packages the user confirmed at the
        prompt — to be written to cooldown_cleared after a successful install.
        An empty list means allowed with no prompts.

        *risk_scores* maps (ecosystem, lowercased name) to the composite
        RiskEngine score computed by _risk_check. When absent, the typosquat
        score is used instead, preserving the pre-risk-gate behaviour.

        The package set comes from `_resolve_query_packages`, the same as
        `_risk_check` — see that method's docstring for why bare
        `ctx.parsed.packages` under-covers `-r`/lock-file installs.

        *res* carries state shared with the risk gate — including memoised
        typosquat results, so the corpus scan is not repeated. When omitted the
        method opens and closes its own, so it remains independently callable."""
        if ctx.parsed is None:
            return []
        queries, blocked_reason, _source = self._resolve_query_packages(
            ctx, allow_external_lockfiles=allow_external_lockfiles
        )
        if blocked_reason is not None:
            self._console.print(
                f"✗ Lock file {blocked_reason} resolves outside the project directory "
                f"— refusing cooldown scan. Pass --allow-external-lockfiles to override.",
                style="bold red",
                markup=False,
            )
            return False
        if not queries:
            return []
        return await self._cooldown_decide(queries, risk_scores=risk_scores, res=res)

    async def _cooldown_decide(
        self,
        queries: list[tuple[str, str, str | None]],
        *,
        risk_scores: dict[tuple[str, str], int] | None = None,
        res: _GateResources | _GateResourcesUnavailable | None = None,
    ) -> list[tuple[str, str, str]] | bool:
        """Apply the cooldown policy to (ecosystem, name, version) *queries*; see ``_cooldown_check``.

        Returns False if blocked, else the packages the user confirmed at the
        prompt (for cooldown_cleared). *res* as in ``_cooldown_check``.
        """
        import time as _time

        from packagealert.sandbox.cooldown import (
            decide_with_cleared,
            fetch_publication_date,
        )

        cfg = self._cfg.sandbox.cooldown
        is_tty = sys.stdin.isatty()
        if res is GATE_RESOURCES_UNAVAILABLE:
            # Already known unavailable — do not retry the failing open.
            return []
        owned = res is None
        if res is None:
            res = await self._open_gate_resources()
        if res is GATE_RESOURCES_UNAVAILABLE:
            # No DB means no publication dates and no clearances to consult.
            # Fail open rather than blocking on missing information.
            log.warning("Cooldown checks skipped: no database available")
            return []
        db = res.db

        from packagealert.languages.base import PackageSpec

        blocked: list = []
        pending_clears: list[tuple[str, str, str]] = []
        warned: list = []
        prompted: list = []
        # Once any package is blocked, the whole check returns False regardless
        # of what happens to any later "prompt" decision — its answer can never
        # change the outcome. Publication-date/typosquat lookups still run for
        # every remaining package, so the user sees every blocking reason in one
        # pass, but the interactive Confirm.ask is skipped as pointless.
        already_blocked = False

        try:
            for raw_ecosystem, name, version in queries:
                ecosystem = raw_ecosystem.lower()
                if not version:
                    version = await self._latest_version(ecosystem, name)
                    if not version:
                        self._console.print(
                            f"[dim]Cooldown skipped for {name} (unpinned — version unknown until install)[/dim]"
                        )
                        continue

                pkg = PackageSpec(name=name, version=version, ecosystem=ecosystem)

                lang = lang_registry.for_ecosystem(ecosystem)
                if lang is None:
                    continue
                url = lang.publication_date_url(pkg.name, version)
                if url is None:
                    # Ecosystem has not opted into cooldown — skip entirely.
                    # The typosquat check is also skipped: without a publication
                    # date there is no age to enforce a cooldown period against,
                    # so a decision cannot be made.
                    continue

                cached = await get_publication_date(db, ecosystem=ecosystem, package=name, version=version)
                # A cached fetch failure (risk scoring's short-lived marker) is
                # fetched again: an age gate must not inherit another lookup's
                # transient failure and fail open on it.
                if cached in ("miss", "fetch_failed"):
                    fetched = await fetch_publication_date(url, ecosystem=ecosystem, version=version)
                    if isinstance(fetched, float):
                        await store_publication_date(db, ecosystem=ecosystem, package=name, version=version, published_at=fetched)
                    elif fetched == "not_found":
                        await store_publication_date(db, ecosystem=ecosystem, package=name, version=version, published_at=None)
                    pub_ts = fetched if isinstance(fetched, float) else None
                elif cached == "not_found":
                    pub_ts = None
                else:
                    pub_ts = cached  # float

                age_days = (_time.time() - pub_ts) / 86400 if isinstance(pub_ts, float) else None
                cleared_at = await get_cooldown_cleared_at(db, ecosystem=ecosystem, package=name, version=version)

                # Reuses the risk gate's memoised result when the caller shared
                # resources, so the O(corpus) scan runs once per package. None when
                # risk scoring is disabled or the corpus was unavailable — cooldown
                # is an age policy and must still run without it, so this only
                # costs the typosquat detail in the reason string.
                typo = await self._typo_for(res, name, ecosystem)
                # Prefer the composite RiskEngine score computed by _risk_check;
                # fall back to the typosquat score, or 0 when neither is available.
                fallback = typo.score if typo is not None else 0
                risk_score = fallback
                if risk_scores is not None:
                    risk_score = risk_scores.get((ecosystem, name.lower()), fallback)

                decision = decide_with_cleared(
                    pkg,
                    age_days=age_days,
                    risk_score=risk_score,
                    cfg=cfg,
                    is_tty=is_tty,
                    cleared_at=cleared_at,
                )

                if typo is not None and typo.is_typosquat and typo.closest_match:
                    # Omit the distance when unknown rather than showing "None".
                    _dist = (
                        f" (distance {typo.distance})" if typo.distance is not None else ""
                    )
                    decision = dataclass_replace(
                        decision,
                        reason=(
                            f"{decision.reason}; possible typosquat of "
                            f"'{typo.closest_match}'{_dist}"
                        ),
                    )

                if decision.action == "block":
                    blocked.append(decision)
                    already_blocked = True
                elif decision.action == "warn":
                    warned.append(decision)
                elif decision.action == "prompt":
                    # Asked about together, once every version has been looked up.
                    prompted.append((decision, (ecosystem, name, version)))
        finally:
            if owned:
                await self._close_gate_resources(res)

        if prompted:
            if already_blocked:
                # Nothing an answer could change: another package already forces a block.
                blocked.extend(d for d, _clear in prompted)
            else:
                from rich.prompt import Confirm
                for d, _clear in prompted:
                    self._console.print(f"  {d.package.name}=={d.package.version}: {d.reason}",
                                        style="yellow", markup=False)
                question = "Install anyway?" if len(prompted) == 1 else f"Install these {len(prompted)} anyway?"
                if Confirm.ask(question, default=False):
                    pending_clears.extend(clear for _d, clear in prompted)
                else:
                    blocked.extend(d for d, _clear in prompted)

        for d in warned:
            self._console.print(f"[yellow]  {d.package.name}=={d.package.version}: {d.reason}[/yellow]")

        if blocked:
            for d in blocked:
                self._console.print(f"[red]✗ {d.package.name}=={d.package.version}: {d.reason}[/red]")
                eco_flag = f" --ecosystem {d.package.ecosystem}" if d.package.ecosystem.lower() != "pypi" else ""
                self._console.print(f"[dim]  To pre-clear: package-alert cooldown allow {d.package.name} {d.package.version}{eco_flag}[/dim]")
            return False

        return pending_clears

    async def _run_shell(
        self,
        argv: list[str],
        *,
        cwd: Path,
        allow_network: bool,
        extra_env: list[str] | None,
        flags: dict[str, frozenset[str]] | None = None,
        allow_external_lockfiles: bool = False,
        no_change: bool = False,
    ) -> int:
        """Run an interactive shell inside the sandbox with the project environment set up.

        Performs a pre-flight check against all project lock files before opening
        the shell, and a post-exit scan to catch any packages installed during
        the session.
        """
        shell_name = Path(argv[0]).name
        self._console.print(f"\n[bold]Sandbox shell:[/bold] {' '.join(argv)}")

        combined_extra = list(self._cfg.sandbox.extra_env)
        if extra_env:
            combined_extra.extend(extra_env)
        sandbox_env = _settled_sandbox_env(combined_extra)

        # Propagate active flags into PA_RUN_OPTS so shim-invoked package managers
        # inside the shell inherit them (e.g. pipenv lock picking up python:ssh-keys).
        shell_flags = flags or {}
        if shell_flags:
            flags_str = ",".join(
                f"{ns}:{cap}"
                for ns, caps in sorted(shell_flags.items())
                for cap in sorted(caps)
            )
            existing_opts = sandbox_env.get("PA_RUN_OPTS", "").strip()
            sandbox_env["PA_RUN_OPTS"] = f"{existing_opts} --flags {shlex.quote(flags_str)}".strip()

        if "ssh-keys" in shell_flags.get("python", frozenset()):
            _ssh_dir = Path.home() / ".ssh"
            if _ssh_dir.exists():
                make_console(stderr=True).print(
                    "⚠  SSH keys (python:ssh-keys): ~/.ssh mounted read-only inside the sandbox.",
                    style="yellow",
                    markup=False,
                )
            else:
                make_console(stderr=True).print(
                    "⚠  SSH keys (python:ssh-keys): ~/.ssh not found — flag has no effect.",
                    style="yellow",
                    markup=False,
                )

        write_dirs: list[Path] = [cwd]
        scan_targets: list[Path] = []
        notes: list[str] = []

        for lang in lang_registry.all_languages():
            try:
                shell_env_fn = getattr(lang, "shell_environment", None)
                if not callable(shell_env_fn):
                    continue
                raw_lang_shell = shell_env_fn(cwd)
                if not isinstance(raw_lang_shell, ShellEnvironment):
                    continue
                lang_shell = raw_lang_shell
            except Exception:
                log.warning("shell_environment raised for lang=%s — skipping",
                            getattr(lang, "name", "?"), exc_info=True)
                continue
            write_dirs.extend(lang_shell.write_dirs)
            scan_targets.extend(lang_shell.scan_targets)
            for k, v in lang_shell.env_updates.items():
                sandbox_env[k] = v
            for p in lang_shell.path_prepends:
                sandbox_env["PATH"] = f"{p}:{sandbox_env.get('PATH', '')}"
            notes.extend(lang_shell.notes)
            for w in lang_shell.warnings:
                self._console.print(w, style="bold yellow", markup=False)

        if notes:
            self._console.print(f"[dim]Environment: {', '.join(notes)}[/dim]")

        # Pre-flight: scan all project lock files for known-malicious packages
        if not await self._risk_check_lockfiles(
            cwd, allow_external_lockfiles=allow_external_lockfiles
        ):
            return 1
        if not await self._preflight_shell(cwd, allow_external_lockfiles=allow_external_lockfiles):
            return 1

        # Snapshot install targets and lock files before the shell session opens.
        # Abort if any snapshot fails — rollback guarantees depend on having one.
        # Also snapshot write dirs that are within the project so rollback covers
        # mutations outside the scan targets (e.g. new console scripts in venv/bin/).
        # Exclude cwd (covered by lock file restore) and paths outside the project
        # (e.g. package-manager caches) which are too large to snapshot usefully.
        targets_to_snapshot: list[Path] = list(scan_targets)
        for p in write_dirs:
            if p == cwd or p in targets_to_snapshot:
                continue
            if p.is_relative_to(cwd):
                targets_to_snapshot.append(p)

        snapshots: dict[Path, InstallSnapshot] = {}
        guard = _AncestryGuard()
        for _t in targets_to_snapshot:
            try:
                snapshots[_t] = self._backend.snapshot_install_target(_t, self._console, cwd)
            except Exception as exc:  # noqa: BLE001 — filesystem snapshot failure, abort with clear message
                self._console.print(f"✗ Cannot snapshot install target {_t}: {exc}", style="bold red", markup=False)
                self._console.print("Aborting — rollback cannot be guaranteed without a snapshot.", style="dim")
                return 1
        lock_snapshots = _snapshot_lock_files(cwd, allow_external_lockfiles=allow_external_lockfiles)
        lock_root = _lock_root(cwd)
        npmrc_snapshot = _snapshot_npmrc(cwd)

        network_label = "allowed" if allow_network else "blocked"
        if no_change:
            self._console.print("[dim]Mode: dry run (--no-change) — lock files and install targets will be restored after the session[/dim]")
        self._console.print(f"[dim]Running sandboxed shell (network: {network_label})...[/dim]")
        self._console.print("[dim]Type 'exit' or press Ctrl-D to leave the sandbox.[/dim]\n")

        # RC files so the shell initialises properly (aliases, prompt, etc.)
        home = Path.home()
        rc_paths = [
            home / rc
            for rc in _SHELL_RC_FILES.get(shell_name, [])
            if (home / rc).exists()
        ]
        git_cfg = home / ".gitconfig"
        if git_cfg.exists():
            rc_paths.append(git_cfg)

        home_ro = [
            p for p in _home_ro_dirs() + rc_paths
            if not p.is_relative_to(cwd)
        ]
        shell_flags = flags or {}
        for lang in lang_registry.all_languages():
            lang_name_sh = getattr(lang, "name", "?")
            lang_flags_sh = shell_flags.get(lang_name_sh, frozenset())
            if not lang_flags_sh:
                continue
            try:
                configure_fn = getattr(lang, "configure_sandbox", None)
                if callable(configure_fn):
                    _sh_targets = SandboxTargets(
                        scan_targets=list(scan_targets),
                        write_dirs=list(write_dirs),
                    )
                    configure_fn(None, cwd, lang_flags_sh, _sh_targets, home_ro, sandbox_env)
            except Exception:
                log.warning("configure_sandbox raised for lang=%s in shell mode — skipping",
                            lang_name_sh, exc_info=True)

        # Collect writable bind pairs from configure_sandbox_writable (shell mode).
        _wb_sh_targets = SandboxTargets(
            scan_targets=list(scan_targets),
            write_dirs=list(write_dirs),
        )
        _writable_binds = self._collect_and_print_writable_binds(
            shell_flags, cwd, _wb_sh_targets, {},
        )

        try:
            extra_tmpfs = list(self._cfg.sandbox.extra_tmpfs)
            if not self._check_extra_tmpfs(extra_tmpfs):
                return 1
            try:
                hidden = hidden_home_paths()
            except HiddenPathsError as exc:
                self._refuse_unhidden(exc)
                return 1

            home_ro.extend(self._cfg.sandbox.extra_ro_paths)

            working = self._working_repository(cwd)
            if working is None:
                return 1
            # What a rollback may write below, as it is now: the session runs arbitrary code.
            guard.record(*_rollback_roots(snapshots), cwd, *write_dirs)
            guard.pin(cwd)

            def roll_back_planted(working: cwd_repository.WorkingRepository) -> bool:
                """Move aside what the session planted in the repository, and roll its installs
                back; whether there was anything."""
                if not (working_changed := cwd_repository.changes(working)):
                    return False
                self._report_working_repository(cwd_repository.quarantine(working, working_changed))
                self._console.print("Rolling back the session's installs.", style="bold red", markup=False)
                _restore_lock_files(lock_snapshots, cwd, self._console, root_before=lock_root)
                _restore_install_targets(self._backend, snapshots, self._console, guard=guard)
                return True

            try:
                result = subprocess.run(build_cmd(  # noqa: ASYNC221 — single-shot CLI command, this blocking call is the program's main work
                    argv, write_dirs,
                    allow_network=allow_network,
                    env=sandbox_env,
                    home_ro_dirs=home_ro,
                    extra_tmpfs=extra_tmpfs,
                    post_ro_tmpfs=_post_ro_tmpfs_dirs(home_ro),
                    writable_binds=_writable_binds,
                    hidden_paths=hidden,
                    # The working directory is writable, its repository is not (see _assemble_sandbox()).
                    ro_over_write=working.ends,
                ), check=False)
            except BaseException:
                # Interrupted while the session ran (see _run()): what it planted is still moved
                # aside before the interruption goes on.
                roll_back_planted(working)
                raise
        finally:
            _cleanup_writable_binds(_writable_binds)
        print()

        if roll_back_planted(working):
            return 1

        # Post-exit: scan changed lock files, then any newly installed packages.
        # In --no-change mode, defer restore until after post-shell scanning so
        # new-package detection sees the actual installed state.
        scan_ok = await self._scan_updated_lock_files(cwd, lock_snapshots, allow_external_lockfiles=allow_external_lockfiles)
        shell_clears: list[tuple[str, str, str]] = []
        scan_ok = scan_ok and await self._post_run_cooldown(
            cwd, lock_snapshots, shell_clears, npmrc_snapshot=npmrc_snapshot,
            allow_external_lockfiles=allow_external_lockfiles)
        if not no_change and not scan_ok:
            _restore_lock_files(lock_snapshots, cwd, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, guard=guard)
            return 1
        if not scan_ok:
            # no_change=True and lock file scan failed — restore and exit.
            _restore_lock_files(lock_snapshots, cwd, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, guard=guard)
            return 1

        non_public: set[tuple[str, str, str | None, Path]] = set()
        scored_locally: set[tuple[str, str, str | None, Path]] = set()
        try:
            new_pkgs = _collect_new_packages(
                scan_targets,
                snapshots,
                None,
                non_public=non_public,
                scored_locally=scored_locally,
            )
        except SandboxScanError as exc:
            self._console.print(str(exc), style="bold red", markup=False)
            _restore_lock_files(lock_snapshots, cwd, self._console, root_before=lock_root)
            _restore_install_targets(self._backend, snapshots, self._console, guard=guard)
            return 1

        if new_pkgs:
            self._console.print(f"[dim]Post-shell scan: {len(new_pkgs)} new package(s)...[/dim]")
            post_ok = await self._post_scan(new_pkgs, non_public, scored_locally)
            if not post_ok:
                _restore_lock_files(lock_snapshots, cwd, self._console, root_before=lock_root)
                _restore_install_targets(self._backend, snapshots, self._console, guard=guard)
                return 1
        else:
            self._console.print("[dim]Post-shell scan: no new packages detected[/dim]")

        # --no-change: restore lock files and install targets after all checks pass.
        if no_change:
            _restore_lock_files(lock_snapshots, cwd, self._console, root_before=lock_root)
            restore_ok = _restore_install_targets(self._backend, snapshots, self._console, guard=guard)
            if not restore_ok:
                return 1

        if result.returncode == 0:
            await self._store_cooldown_clears(shell_clears)
        return result.returncode

    async def _preflight_shell(self, cwd: Path, *, allow_external_lockfiles: bool = False) -> bool:
        """Pre-flight OSV check for shell sessions: scans all project lock files."""
        from packagealert.osv.cache import OsvCache
        from packagealert.osv.client import OsvClient
        from packagealert.parsers.lockfiles import scan_project
        from packagealert.storage.db import open_db

        if not allow_external_lockfiles:
            offender = _assert_scannable_lock_files_contained(cwd)
            if offender is not None:
                self._console.print(
                    f"[bold red]✗ Lock file {offender} resolves outside the project directory "
                    f"— refusing pre-flight scan. Pass --allow-external-lockfiles to override.[/bold red]"
                )
                log.warning(
                    "Lock file resolves outside project root, refusing pre-flight scan: %s",
                    cwd / offender,
                )
                return False

        scan = scan_project(cwd)
        # Only packages locked from the public registry are looked up there.
        queries = [(p.ecosystem, p.name, p.version) for p in scan.pinned if p.from_public_registry]

        if not queries:
            self._console.print("[dim]Pre-flight: no lock files found[/dim]")
            return True

        sources = ", ".join(scan.sources) if scan.sources else "no lock file"
        db = await open_db(enabled_plugins=set(self._cfg.plugins.enabled))
        client = OsvClient(self._cfg.osv)
        cache = OsvCache(db, self._cfg.osv)

        status = self._console.status(f"[dim]Pre-flight: {len(queries)} packages ({sources})...[/dim]")
        status.start()
        try:
            verdicts = await self._osv_check(queries, client, cache)
        finally:
            status.stop()
            await client.aclose()
            await db.close()

        if verdicts.malicious:
            self._console.print(f"[bold red]✗ Blocked — {len(verdicts.malicious)} malicious package(s) in lock files:[/bold red]")
            for name, adv_id in verdicts.malicious:
                self._console.print(f"  [red]• {name}  ({adv_id})[/red]")
            return False

        self._report_unblocked("Pre-flight", "Pre-flight: no known advisories", verdicts)
        return True

    def _resolve_query_packages(
        self, ctx: _Context, *, allow_external_lockfiles: bool = False,
        bare: set[tuple[str, str]] | None = None, requested: set[tuple[str, str]] | None = None,
        copies: list[tuple[tuple[str, str, str | None], tuple[str, str]]] | None = None,
    ) -> tuple[list[tuple[str, str, str | None]], str | None, str]:
        """Build the (ecosystem, name, version) package set for *ctx*'s install.

        Shared by the OSV pre-flight check and the risk/cooldown gates so all
        three see the same install surface. Explicit CLI packages alone
        under-covers real `pa run` usage — `pip install -r requirements.txt`
        and a bare `npm install` (installing everything from an existing
        lock file) both have `parsed.packages == []`, and previously the risk
        and cooldown gates returned early there, running no typosquat or
        high-risk scoring at all for either surface despite the OSV
        pre-flight already expanding them.

        Returns `(queries, blocked_reason, source)`. *blocked_reason*, when not
        None, means an external (symlinked-outside-the-project) lock file was
        found and the caller must block the run rather than use *queries* —
        mirrors `_preflight`'s own containment check, required because
        `scan_project` follows symlinks unconditionally. *source* is a
        human-readable description of where *queries* came from, for status
        messages; it is `""` when *queries* is empty or the run was blocked.

        *bare*, when given, receives the _bare_key() of each unpinned package that every
        requirement naming it leaves unconstrained, unless a requirements file's options can
        hold the command back (see _osv_check()). *requested*, when given, receives the
        _bare_key() of each package the command's requirements name without a version. Both
        go by the name a package is installed under. *copies*, when given, receives in place
        of *queries* the (query, _bare_key() of that name) of each package installed under a
        name other than its own (an npm alias).
        """
        from packagealert.parsers.lockfiles import scan_project

        unconstrained: set[tuple[str, str]] = set()
        constrained: set[tuple[str, str]] = set()
        unversioned: set[tuple[str, str]] = set()
        # An option line of any requirements file the command reads (a constraints file, a
        # binary preference) applies to every package the command installs.
        holds: list[bool] = []

        def note(ecosystem: str, name: str, is_bare: bool) -> None:
            # A pinned requirement (never bare) constrains its name too (`requests requests==2.29.0`).
            (unconstrained if is_bare else constrained).add(_bare_key(ecosystem, name))

        parsed = ctx.parsed
        if parsed is None:
            return [], None, ""

        if not parsed.should_gate:
            # A report-only/check-only invocation (`npm install lodash
            # --dry-run`, `uv sync --check`, ...) installs nothing no matter
            # what packages/req_files/is_lockfile_install say — see
            # ParsedInstall.should_gate's own docstring. Must be checked
            # before packages/req_files below: an explicit-package dry-run
            # still has a non-empty `packages`, which would otherwise be
            # queried and could block a command that changes nothing.
            return [], None, ""

        queries: list[tuple[str, str, str | None]] = []
        source_parts: list[str] = []

        if parsed.packages:
            # Explicit packages on the command line — normalise specs first. One
            # fetched from elsewhere than the public registry (a private registry,
            # git, a local path) is not looked up there, as for lock-file entries.
            bare_flags = parsed.packages_bare if len(parsed.packages_bare) == len(parsed.packages) else []
            installed_as = (parsed.packages_installed_as
                            if len(parsed.packages_installed_as) == len(parsed.packages) else [])
            explicit = 0
            for i, raw in enumerate(parsed.packages):
                name, version = parse_package_spec(raw, parsed.ecosystem)
                if not name or not _explicit_package_public(parsed, raw, ctx.project_dir):
                    continue
                explicit += 1
                # An npm alias is installed under its own name, competing only with the
                # requirements installed under that name.
                under = (installed_as[i] if installed_as else None) or name
                if under != name and copies is not None:
                    copies.append(((parsed.ecosystem, name, version), _bare_key(parsed.ecosystem, under)))
                else:
                    queries.append((parsed.ecosystem, name, version))
                note(parsed.ecosystem, under, bool(bare_flags) and bare_flags[i])
                if version is None:
                    unversioned.add(_bare_key(parsed.ecosystem, under))
            source_parts.append(f"{explicit} explicit package(s)")

        if parsed.req_files:
            # -r / --requirement files — parse each one recursively (follows includes)
            from packagealert.parsers.lockfiles import (
                ReadName,
                collect_requirements_packages,
            )
            file_sources: list[str] = []
            before = len(queries)
            # Each alternative reading (pipx runpip's working directory depends on its
            # version) is traversed with its own visited set, so one reading's include
            # chain, under its own index options, cannot mark a file the other reading
            # installs from as already seen.
            for reading in parsed.req_file_readings or [parsed.req_files]:
                visited: set[ReadName] = set()
                # Relative to where the command effectively runs, which uv's
                # `--directory` can move away from cwd — resolving against cwd
                # scanned a different file from the one actually installed.
                for rf in reading:
                    # pipx 1.18.16 and later name the file by Path.resolve(), which drops a
                    # missing directory before `..` (missing/../reqs.txt) where the kernel
                    # fails; whenever the kernel opens the file, the resolved path is it.
                    req_path = Path(os.path.realpath(ctx.work_dir / rf))
                    if not req_path.exists():
                        holds.append(True)  # a URL or a missing file: its options are not known
                    else:
                        direct: list[str] = []
                        file_pinned, unpinned = collect_requirements_packages(
                            req_path, visited, ctx.work_dir,
                            is_system_python_target=parsed.is_system_python_target, holds=holds,
                            direct=direct, as_given=ctx.work_dir / rf,
                            # uv (pipx's uv backend too) names a URL only by `name @ url`.
                            egg_names=parsed.manager not in ("uv", "uv-project", "pipx"),
                        )
                        # A private index, VCS or local path is not the public package of
                        # that name: it is not looked up publicly (it would leak the
                        # name, and judge it by an unrelated package).
                        queries.extend(
                            (p.ecosystem, p.name, p.version) for p in file_pinned if p.from_public_registry)
                        queries.extend((p.ecosystem, p.name, None) for p in unpinned if p.from_public_registry)
                        for p in file_pinned:
                            note(p.ecosystem, p.name, False)
                        for p in unpinned:
                            note(p.ecosystem, p.name, parsed.installs_newest and p.bare)
                            unversioned.add(_bare_key(p.ecosystem, p.name))
                        for name in direct:
                            note("pypi", name, False)
                        if rf not in file_sources:
                            file_sources.append(rf)
            # A file both readings name (an absolute -r) is queried once.
            queries[before:] = list(dict.fromkeys(queries[before:]))
            added = len(queries) - before
            source_parts.append(
                f"{added} packages ({', '.join(file_sources) or 'no packages found'})"
            )

        if not parsed.req_files and parsed.is_lockfile_install:
            # Lock-file install — read the lock file for exact versions. Its
            # packages, if any, are checked as well (above): a token pnpm 8-11
            # read as a Boolean option's value but pnpm 12 installs.
            # `is_lockfile_install` is required here, not inferred from empty
            # packages/req_files: a removal (`npm uninstall`, `yarn/pnpm
            # remove`) or an unrelated non-install subcommand (`pipenv
            # shell`/`check`, `uv run`/`cache`) produces the identical empty
            # ParsedInstall shape but must NOT trigger a scan of the current
            # lock file — that would gate packages the command is not
            # installing at all, and could block a legitimate removal over a
            # risk signal on the very dependency being removed. See
            # ParsedInstall.is_lockfile_install's own docstring.
            #
            # The lock file is the PROJECT's, which uv's `--directory` or
            # `--project` can move away from cwd — or its own, when pnpm's
            # `--lockfile-dir` moves it alone (see _Context.lockfile_root).
            #
            # Enforce containment before scan_project() follows any symlinks.
            if not allow_external_lockfiles:
                bad = _assert_scannable_lock_files_contained(ctx.lockfile_root)
                if bad is not None:
                    return [], bad, ""
            if parsed.lockfile_hint:
                # Use the hinted lockfile directly so we scan the right file in
                # repos with multiple lockfiles for the same ecosystem (e.g. a
                # repo with both package-lock.json and yarn.lock).
                from packagealert.parsers.lockfiles import scan_lockfiles
                hint_path = ctx.lockfile_root / parsed.lockfile_hint
                if hint_path.exists():
                    scan = scan_lockfiles([hint_path])
                    # If the hint file exists but parsed to nothing, fall back so
                    # we don't silently skip the pre-flight check.
                    if not scan.pinned and not scan.unpinned:
                        scan = scan_project(ctx.lockfile_root)
                else:
                    # Hint file absent — fall back to full project scan so we
                    # don't miss an existing lockfile for the same ecosystem.
                    scan = scan_project(ctx.lockfile_root)
            else:
                scan = scan_project(ctx.lockfile_root)
            # Only packages locked from the public registry are looked up there.
            locked = (
                [(p.ecosystem, p.name, p.version) for p in scan.pinned
                 if p.ecosystem == parsed.ecosystem and p.from_public_registry]
                + [(p.ecosystem, p.name, None) for p in scan.unpinned
                   if p.ecosystem == parsed.ecosystem and p.from_public_registry]
            )
            queries.extend(locked)
            for ecosystem, name, _version in locked:
                note(ecosystem, name, False)
            lock_sources = ", ".join(scan.sources) if scan.sources else "no lock file found"
            source_parts.append(f"{len(locked)} packages ({lock_sources})")

        if requested is not None:
            requested |= unversioned
        if bare is not None and not holds:
            # A name the command also installs from elsewhere may be that copy, wherever the
            # bare requirement of it is.
            bare |= unconstrained - constrained - set(parsed.installed_elsewhere)
        return queries, None, "; ".join(source_parts)

    async def _preflight(self, ctx: _Context, *, allow_external_lockfiles: bool = False) -> bool:
        """Query OSV for what's about to be installed. Return False to block."""
        from packagealert.osv.cache import OsvCache
        from packagealert.osv.client import OsvClient
        from packagealert.storage.db import open_db

        parsed = ctx.parsed

        if parsed is None:
            self._console.print("[dim]Pre-flight: unrecognised command, skipping OSV check[/dim]")
            return True

        if not parsed.should_gate:
            # A report-only/check-only invocation (`npm install lodash
            # --dry-run`, `uv sync --check`, ...) installs nothing no matter
            # what packages/req_files/is_lockfile_install say — see
            # ParsedInstall.should_gate's own docstring. Must be checked
            # before packages/req_files below: an explicit-package dry-run
            # still has a non-empty `packages`, which would otherwise be
            # queried and could block a command that changes nothing.
            self._console.print("[dim]Pre-flight: no-op/report-only command, skipping OSV check[/dim]")
            return True

        bare: set[tuple[str, str]] = set()
        requested: set[tuple[str, str]] = set()
        copies: list[tuple[tuple[str, str, str | None], tuple[str, str]]] = []
        queries, blocked_reason, source = self._resolve_query_packages(
            ctx, allow_external_lockfiles=allow_external_lockfiles, bare=bare, requested=requested,
            copies=copies,
        )
        if blocked_reason is not None:
            self._console.print(
                f"[bold red]✗ Blocked — lock file '{blocked_reason}' resolves outside the project "
                f"directory. Use --allow-external-lockfiles to override.[/bold red]"
            )
            return False

        if not queries and not copies:
            self._console.print("[dim]Pre-flight: nothing to check[/dim]")
            return True

        db = await open_db(enabled_plugins=set(self._cfg.plugins.enabled))
        client = OsvClient(self._cfg.osv)
        cache = OsvCache(db, self._cfg.osv)

        status = self._console.status(f"[dim]Pre-flight: {source}...[/dim]")
        status.start()
        try:
            verdicts = await self._osv_check(queries, client, cache, bare=bare, requested=requested,
                                             copies=copies)
        finally:
            status.stop()
            await client.aclose()
            await db.close()

        if verdicts.malicious:
            self._console.print(f"[bold red]✗ Blocked — {len(verdicts.malicious)} malicious package(s):[/bold red]")
            for name, adv_id in verdicts.malicious:
                self._console.print(f"  [red]• {name}  ({adv_id})[/red]")
            return False

        self._report_unblocked("Pre-flight", "Pre-flight: no known advisories", verdicts)
        return True

    def _report_unblocked(self, label: str, clean: str, verdicts: _OsvVerdicts) -> None:
        """Print what an OSV gate found that does not block the install.

        The gates block only malicious packages, so the green line claims only what was
        established: *clean* when every package was checked at its version and none has an
        advisory, "no malicious packages" when some have ordinary advisories, were not
        checked against a version, or were judged only at their latest version (the
        installer may still pick an older one), and nothing when a lookup failed (fail open,
        but never report an unobtained answer as clean).
        """
        vulnerable, unchecked, unversioned = verdicts.vulnerable, verdicts.unchecked, verdicts.unversioned
        for name, latest in sorted(set(verdicts.older_only)):
            self._console.print(
                f"  {name}: no known advisories for the latest version, {latest} (older versions have some)",
                style="dim", markup=False,
            )
        if vulnerable:
            found = sorted(set(vulnerable), key=lambda nv: (nv[0], nv[1] or ""))
            self._console.print(
                f"! {len(found)} package(s) have known vulnerabilities "
                "(not blocked: pa run blocks only malicious packages):",
                style="bold yellow", markup=False,
            )
            for name, version in found[:_VULNERABLE_SHOWN]:
                self._console.print(f"  • {name} {version}" if version else f"  • {name}",
                                    style="yellow", markup=False)
            if len(found) > _VULNERABLE_SHOWN:
                self._console.print(f"  … and {len(found) - _VULNERABLE_SHOWN} more", style="yellow", markup=False)
            self._console.print("  Run pa scan-project for details, or pa fix to plan upgrades.", style="dim",
                                markup=False)
        if unversioned:
            names = sorted(set(unversioned))
            self._console.print(
                f"! {len(names)} package(s) have advisories for some versions, but the version is not "
                "known, so it was not checked:",
                style="bold yellow", markup=False,
            )
            for name in names[:_VULNERABLE_SHOWN]:
                self._console.print(f"  • {name}", style="yellow", markup=False)
            if len(names) > _VULNERABLE_SHOWN:
                self._console.print(f"  … and {len(names) - _VULNERABLE_SHOWN} more", style="yellow", markup=False)
        if unchecked:
            names = sorted(set(unchecked))
            self._console.print(
                f"[bold yellow]! {len(names)} package(s) could not be checked "
                f"against OSV (lookup unavailable) — not a clean result:[/bold yellow]"
            )
            for name in names:
                self._console.print(f"  • {name}", style="yellow", markup=False)
        elif vulnerable or unversioned or verdicts.older_only:
            self._console.print(f"✓ {label}: no malicious packages", style="green", markup=False)
        else:
            self._console.print(f"✓ {clean}", style="green", markup=False)

    async def _post_run_cooldown(
        self,
        cwd: Path,
        lock_snapshots: dict[Path, bytes | None | _LockUnreadable],
        pending_clears: list[tuple[str, str, str]],
        *,
        npmrc_snapshot: bytes | None,
        allow_external_lockfiles: bool = False,
    ) -> bool:
        """Apply the cooldown policy to the versions the command itself wrote to its lock files.

        The pre-run check covers what the command names and what was locked
        before it ran; a command that re-resolves (``npm update``, an install of
        an out-of-date lock, ``uv lock --upgrade``) chooses further versions
        while it runs. Those are the pinned (ecosystem, name, version) entries of
        each changed lock file that its pre-run copy did not have. Returns False
        when one is refused (the caller restores); a version the user confirms
        at the prompt is appended to *pending_clears*, which the caller records
        only once the whole run has succeeded. *npmrc_snapshot* is the
        project's .npmrc taken with the lock files before the run (None when
        there was none): the pre-run lock is read with the registry it named,
        which the command may since have changed. Call after
        ``_scan_updated_lock_files`` has accepted the changed files.
        """
        import tempfile

        from packagealert.parsers.lockfiles import scan_lockfiles

        changed = _changed_lock_files(cwd, lock_snapshots, allow_external_lockfiles=allow_external_lockfiles)
        chosen: list[tuple[str, str, str | None]] = []
        for path in changed:
            # Only versions from the public registry: a private package of the same
            # name must not be looked up there (or judged by the public one's age).
            after = {(p.ecosystem, p.name, p.version) for p in scan_lockfiles([path]).pinned
                     if p.from_public_registry}
            before_bytes = lock_snapshots.get(path)
            before: set[tuple[str, str, str | None]] = set()
            if isinstance(before_bytes, bytes):
                with tempfile.TemporaryDirectory() as tmp:
                    copy = Path(tmp) / path.name
                    copy.write_bytes(before_bytes)
                    # Provenance of an entry without a resolved URL comes from the project's .npmrc,
                    # so the snapshot is read beside the .npmrc as it was before the run.
                    if npmrc_snapshot is not None:
                        (Path(tmp) / ".npmrc").write_bytes(npmrc_snapshot)
                    before = {(p.ecosystem, p.name, p.version) for p in scan_lockfiles([copy]).pinned
                              if p.from_public_registry}
            # An unreadable or absent pre-run lock: everything in it is the run's choice.
            chosen += sorted(after - before, key=lambda q: (q[0], q[1], q[2] or ""))
        chosen = list(dict.fromkeys(chosen))
        if not chosen:
            return True
        self._console.print(
            f"[dim]Cooldown check: {len(chosen)} version(s) the command chose while it ran...[/dim]")
        result = await self._cooldown_decide(chosen)
        if result is False:
            return False
        if isinstance(result, list):
            pending_clears.extend(result)
        return True

    async def _store_cooldown_clears(self, clears: list[tuple[str, str, str]]) -> None:
        """Record versions the user cleared at a cooldown prompt (only after a successful run)."""
        if not clears:
            return
        db = await open_db(enabled_plugins=set(self._cfg.plugins.enabled))
        try:
            for eco, pkg_name, ver in clears:
                await store_cooldown_cleared(db, ecosystem=eco, package=pkg_name, version=ver)
        finally:
            await db.close()

    async def _scan_updated_lock_files(
        self,
        cwd: Path,
        lock_snapshots: dict[Path, bytes | None | _LockUnreadable],
        *,
        allow_external_lockfiles: bool = False,
    ) -> bool:
        """Scan any lock files that changed during the sandbox run for malicious packages.

        Uses the OSV cache for packages that haven't changed (fast) and queries
        fresh for anything new, so this is cheap when only a few packages were added.
        Returns False if a malicious package is found.
        """
        changed = _changed_lock_files(cwd, lock_snapshots, allow_external_lockfiles=allow_external_lockfiles)
        if not changed:
            return True

        from packagealert.osv.cache import OsvCache
        from packagealert.osv.client import OsvClient
        from packagealert.parsers.lockfiles import scan_lockfiles
        from packagealert.storage.db import open_db

        # Enforce symlink containment before reading any changed lock file.
        if not allow_external_lockfiles:
            offender = _assert_scannable_lock_files_contained(cwd)
            if offender is not None:
                self._console.print(
                    f"[bold red]✗ Lock file {offender} resolves outside the project directory "
                    f"— refusing to scan. Pass --allow-external-lockfiles to override.[/bold red]"
                )
                log.warning(
                    "Lock file resolves outside project root, refusing scan: %s",
                    cwd / offender,
                )
                return False

        # Parse exactly the files that changed rather than calling scan_project(),
        # which applies first-match-per-language logic and would skip a changed
        # yarn.lock if package-lock.json also exists in the same project.
        scan = scan_lockfiles(changed)
        if not scan.pinned and not scan.unpinned:
            changed_names = ", ".join(p.name for p in changed)
            self._console.print(
                f"[bold red]✗ Lock file(s) changed ({changed_names}) but no packages could be parsed "
                f"— file may be corrupt or empty. Blocking as a precaution.[/bold red]"
            )
            log.warning(
                "Changed lock file(s) yielded no parseable packages; failing safe: %s",
                changed_names,
            )
            return False
        # Only packages locked from the public registry are looked up there: a private
        # package must not be judged by OSV's verdict on a public one of the same name.
        queries = (
            [(p.ecosystem, p.name, p.version) for p in scan.pinned if p.from_public_registry]
            + [(p.ecosystem, p.name, None) for p in scan.unpinned if p.from_public_registry]
        )

        changed_names = ", ".join(p.name for p in changed)
        self._console.print(
            f"[dim]Lock file scan: {len(queries)} packages ({changed_names} updated)...[/dim]"
        )

        db = await open_db(enabled_plugins=set(self._cfg.plugins.enabled))
        client = OsvClient(self._cfg.osv)
        cache = OsvCache(db, self._cfg.osv)

        try:
            verdicts = await self._osv_check(queries, client, cache)
        finally:
            await client.aclose()
            await db.close()

        if verdicts.malicious:
            self._console.print(
                "[bold red]✗ Malicious package(s) found in updated lock file(s):[/bold red]"
            )
            for name, adv_id in verdicts.malicious:
                self._console.print(f"  [red]• {name}  ({adv_id})[/red]")
            return False

        self._report_unblocked("Lock file scan", "Lock file scan: clean", verdicts)
        return True

    async def _post_scan(
        self, packages: list[tuple[str, str, str | None, Path]],
        non_public: Collection[tuple[str, str, str | None, Path]] = frozenset(),
        scored_locally: Collection[tuple[str, str, str | None, Path]] | None = None,
    ) -> bool:
        """OSV-check newly installed packages, then risk-score them.

        *packages* carries a fourth element — the scan root the package was
        detected under — which OSV does not need but the risk pass does.
        Entries in *non_public* (from a private registry, git or a local path)
        are not sent to OSV; those in *scored_locally* (any copy non-public or of
        unknown source; defaults to *non_public*) are risk-scored on their source alone.
        """
        from packagealert.osv.cache import OsvCache
        from packagealert.osv.client import OsvClient
        from packagealert.storage.db import open_db

        db = await open_db(enabled_plugins=set(self._cfg.plugins.enabled))
        client = OsvClient(self._cfg.osv)
        cache = OsvCache(db, self._cfg.osv)

        # OSV queries are (ecosystem, name, version) only.
        osv_queries = list(dict.fromkeys((eco, name, ver) for eco, name, ver, root in packages
                                         if (eco, name, ver, root) not in non_public))

        try:
            verdicts = await self._osv_check(osv_queries, client, cache, read_cache=False)
        finally:
            await client.aclose()
            await db.close()

        if verdicts.malicious:
            self._console.print(f"[bold red]✗ Post-install: {len(verdicts.malicious)} malicious package(s) detected:[/bold red]")
            for name, adv_id in verdicts.malicious:
                self._console.print(f"  [red]• {name}  ({adv_id})[/red]")
            return False

        self._report_unblocked("Post-install", "Post-install: no known advisories", verdicts)
        return await self._post_scan_risk(packages, non_public if scored_locally is None else scored_locally)

    async def _post_scan_risk(
        self, packages: list[tuple[str, str, str | None, Path]],
        non_public: Collection[tuple[str, str, str | None, Path]] = frozenset(),
    ) -> bool:
        """Score newly installed packages with full source-code signals.

        This is the only point in the run flow where an extracted package tree
        exists, so install-script / eval / embedded-binary signals can fire here
        but not at pre-flight. Returning False triggers the caller's rollback.
        """
        from packagealert.analyzers.risk import UNVERIFIABLE_MANIFEST_SIGNAL
        from packagealert.models.events import normalise_ecosystem
        from packagealert.sandbox.escalation import escalate_if_prompt
        from packagealert.scoring import score_packages

        cfg = self._cfg.sandbox.preflight_risk
        if not cfg.enabled or not self._cfg.heuristics.enabled:
            return True

        # Own resources: this runs after the install, long after the pre-flight
        # gates have released theirs.
        res = await self._open_gate_resources()
        if res is GATE_RESOURCES_UNAVAILABLE or res.engine is None:
            # Risk scoring is unavailable. The OSV post-install check has already
            # passed, so keep the install rather than rolling back a good one over
            # a scoring-setup failure.
            log.warning("Post-install risk scoring skipped: risk engine unavailable")
            await self._close_gate_resources(res)
            return True
        engine = res.engine

        flagged: list[tuple[str, str | None, int, list[str]]] = []
        try:
            # Scored concurrently via score_packages (bounded by its own semaphore)
            # rather than one engine.analyze() await per package in sequence — each
            # call can hit deps.dev on a popularity-cache miss and read
            # publication-date rows, entirely independent work across packages that
            # a sequential loop would otherwise serialise. Mirrors _risk_check and
            # _risk_check_lockfiles, which already score this way for the same
            # reason.
            #
            # *packages* can carry the same (ecosystem, name, version) more than
            # once with different scan_roots — a monorepo install can place the
            # same dependency under more than one node_modules/site-packages tree
            # in a single run — so score_packages' plain (ecosystem, name,
            # version) dedup cannot see the distinct copies on its own. The
            # resolver below groups every scan_root for a given key into its own
            # candidate group, exactly like _installed_dir_resolver in cli/app.py,
            # so score_packages scores each copy independently and keeps the
            # highest-scoring report — a compromised copy under a second scan_root
            # cannot hide behind a clean copy under the first.
            #
            # Keyed by the *canonical* ecosystem, not the raw string _try_parse
            # produced (which always lowercases — see _try_parse's own comment):
            # score_packages.one() normalises each key's ecosystem before calling
            # resolve_dirs/resolve_manifest_warning, so a plugin declaring
            # "NuGet" would otherwise be looked up here as "NuGet" against a
            # dict built with "nuget". That mismatch does not raise all the way
            # out — score_packages' own resolver wrapper catches it and quietly
            # degrades to metadata-only scoring — so every source-code signal
            # (install-script, eval, embedded-binary, unverifiable-manifest) for
            # a mixed-case plugin ecosystem went silently missing. Normalising
            # here, once, keeps this dict's keys identical to what score_packages
            # will actually look up with.
            # Provenance is per installed copy: a private copy and a public copy of
            # the same name and version are scored in separate passes, the private
            # one on its source alone, and the higher report for each key is kept.
            roots_by_kind: dict[bool, dict[tuple[str, str, str | None], list[Path]]] = {True: {}, False: {}}
            for raw_ecosystem, name, version, scan_root in packages:
                try:
                    ecosystem = normalise_ecosystem(raw_ecosystem)
                except ValueError:
                    ecosystem = raw_ecosystem.lower()
                local = (raw_ecosystem, name, version, scan_root) in non_public
                roots_by_kind[local].setdefault((ecosystem, name, version), []).append(scan_root)

            async def score_copies(roots_by_key: dict[tuple[str, str, str | None], list[Path]],
                                   local: bool) -> dict[tuple[str, str, str | None], Any]:
                manifest_warnings: dict[tuple[str, str, str | None], str | None] = {}

                def resolve_dirs(
                    ecosystem: str, name: str, version: str | None
                ) -> list[list[Path]]:
                    groups: list[list[Path]] = []
                    warning: str | None = None
                    for scan_root in roots_by_key[(ecosystem, name, version)]:
                        # project_path is deliberately left to the scan_root.parent
                        # fallback: a post-install scan target may be a venv elsewhere
                        # or a monorepo subdirectory, so there is no single project
                        # root to pass. The fallback is correct for the Node targets
                        # that need it.
                        resolved, env_warning = _resolve_installed_dir(
                            ecosystem, name, Path.cwd(), scan_root, version=version
                        )
                        if not resolved:
                            log.debug(
                                "No package directory resolved for %s/%s under %s — "
                                "source-code signals unavailable",
                                ecosystem, name, scan_root,
                            )
                        if resolved:
                            if _resolves_copies(ecosystem):
                                groups.extend([d] for d in resolved)  # each copy scored alone
                            else:
                                groups.append(resolved)
                        # First non-None warning across scan_roots wins — a corrupt
                        # manifest anywhere is worth surfacing, and nothing
                        # distinguishes which scan_root's warning matters more.
                        if warning is None and env_warning:
                            warning = env_warning
                    manifest_warnings[(ecosystem, name, version)] = warning
                    return groups

                def resolve_manifest_warning(
                    ecosystem: str, name: str, version: str | None
                ) -> str | None:
                    return manifest_warnings.get((ecosystem, name, version))

                keys = list(roots_by_key.keys())
                if not keys:
                    return {}
                outcome = await score_packages(
                    engine, keys,
                    package_dir_resolver=resolve_dirs,
                    manifest_warning_resolver=resolve_manifest_warning,
                    local_only=frozenset(keys) if local else frozenset(),
                )
                return outcome.reports

            # Each pass's report is judged on its own before anything is combined:
            # a copy's independent signal must not be lost to another copy that
            # merely scores higher.
            by_key: dict[tuple[str, str, str | None], tuple[int, list[str]]] = {}
            for local in (False, True):
                for key, report in (await score_copies(roots_by_kind[local], local=local)).items():
                    # unverifiable_manifest fires independently of the aggregate
                    # threshold: it typically arrives alone at score 20 (a corrupt
                    # manifest means no directories were resolved, so no other
                    # source-code heuristic ran), which never reaches
                    # post_install_threshold's default of 30 on its own — silently
                    # keeping an install whose own manifest could not be verified,
                    # despite it being exactly the kind of signal that should never
                    # go unreported. Mirrors preflight_risk.decide_risk's
                    # independent typosquat/high-risk gating rather than folding
                    # every signal into one combined score.
                    has_manifest_warning = any(
                        s.name == UNVERIFIABLE_MANIFEST_SIGNAL for s in report.signals
                    )
                    if report.score >= cfg.post_install_threshold or has_manifest_warning:
                        score, names = by_key.get(key, (0, []))
                        by_key[key] = (max(score, report.score),
                                       list(dict.fromkeys([*names, *(s.name for s in report.signals)])))
            for (_ecosystem, name, version), (score, names) in by_key.items():
                flagged.append((name, version, score, names))
        finally:
            await self._close_gate_resources(res)

        if not flagged:
            return True

        # Resolve the configured action. on_post_install_risk accepts the full
        # CooldownAction literal, so all four values must be honoured — treating
        # anything that is not "block" as "warn" would silently downgrade a
        # configured "prompt" and never escalate it in CI.
        action = cfg.on_post_install_risk
        if action == "allow":
            # A genuine no-op: report nothing and keep the install.
            return True
        # Nobody can answer in CI or under a coding agent, so fall back to the
        # configured escalation rather than hanging or silently keeping a
        # package that tripped the threshold — shared with the pre-flight
        # gate and cooldown, which apply the identical substep.
        action = escalate_if_prompt(
            action, is_tty=sys.stdin.isatty(), non_interactive_escalation=cfg.non_interactive_escalation
        )
        if action == "allow":
            return True

        blocking = action == "block"
        style = "bold red" if blocking else "bold yellow"
        marker = "✗" if blocking else "⚠"
        self._console.print(
            f"{marker} Post-install: {len(flagged)} package(s) flagged "
            f"(risk threshold {cfg.post_install_threshold}, or an unverifiable manifest):",
            style=style,
            markup=False,
        )
        for name, version, score, signals in flagged:
            label = f"{name}=={version}" if version else name
            self._console.print(
                f"  • {label}  score {score}  [{', '.join(signals)}]",
                style="red" if blocking else "yellow",
                markup=False,
            )

        if blocking:
            return False
        if action == "prompt":
            from rich.prompt import Confirm
            # The packages are already extracted; declining rolls the install back
            # through the caller's snapshot restore.
            return bool(Confirm.ask("Keep these packages installed?", default=False))
        return True


# ---------------------------------------------------------------------------
# Module-level helpers (kept outside the class for testability)
# ---------------------------------------------------------------------------


def _reconcile_typo(typo: Any, report: Any) -> Any:
    """Return *typo* with its score replaced by the engine's reduced value.

    TyposquatDetector reports the raw name-similarity score. RiskEngine then
    reduces it for packages with established adoption of their own and for
    version-suffix variants, and that reduced value is what the gate must judge —
    otherwise the reductions never reach the decision. Reading it back off the
    report keeps the reduction logic in one place (the engine) rather than
    duplicating it here.
    """
    if not getattr(typo, "is_typosquat", False):
        return typo
    signal = next((s for s in getattr(report, "signals", []) if s.name == "typosquat"), None)
    if signal is None or signal.score == typo.score:
        return typo
    return dataclass_replace(typo, score=signal.score)


def _version_passing_style(method: Any) -> str:
    """How to pass `version` to *method*: "keyword", "positional", or "none".

    resolve_package_dir gained `version` in contract v5; plugins written against an
    earlier version take three arguments. Inspecting the signature keeps a genuine
    TypeError from inside a plugin distinguishable from an arity mismatch.

    The distinction between "keyword" and "positional" matters: a hook declared
    `(..., *, version=None)` or `(..., **kwargs)` accepts the argument only by
    name, and passing it positionally raises TypeError — which the caller's broad
    except would swallow, silently disabling every source-code heuristic for a
    perfectly valid plugin. Only positional-only parameters and bare `*args`
    require positional passing.
    """
    import inspect

    try:
        sig = inspect.signature(method)
    except (TypeError, ValueError):
        return "none"

    accepts_var_positional = False
    for param in sig.parameters.values():
        if param.kind is param.VAR_KEYWORD:
            # **kwargs — name it explicitly.
            return "keyword"
        if param.kind is param.VAR_POSITIONAL:
            # *args cannot be addressed by name; remember and keep looking, in case
            # a keyword-only `version` follows (def f(*args, version=None)).
            accepts_var_positional = True
            continue
        if param.name != "version":
            continue
        if param.kind is param.POSITIONAL_ONLY:
            return "positional"
        # POSITIONAL_OR_KEYWORD and KEYWORD_ONLY both accept the name.
        return "keyword"
    return "positional" if accepts_var_positional else "none"


def call_resolve_package_dir(
    method: Any,
    name: str,
    project_path: Path | None,
    site_packages_dir: Path | None,
    *,
    version: str | None = None,
) -> list[Path]:
    """Invoke a language module's resolve_package_dir, adapting to its signature.

    Shared by the sandbox runner and the daemon so the argument-passing rules are
    defined once. Exceptions propagate — each caller logs and degrades in its own
    way. See _version_passing_style for why the style must be inspected.

    Returns every directory the distribution owns (see LanguageBase.resolve_package_dir
    for why this is a list rather than a single Path — a namespace-package
    distribution can own more than one non-adjacent subdirectory of a shared root).
    The registry's contract-v5 adapter guarantees *method* itself already returns
    list[Path] regardless of the plugin's declared contract version, so no
    adaptation happens here.
    """
    args: tuple = (name, project_path, site_packages_dir)
    kwargs: dict[str, Any] = {}
    if version is not None:
        style = _version_passing_style(method)
        if style == "keyword":
            kwargs["version"] = version
        elif style == "positional":
            args = (name, project_path, site_packages_dir, version)
    return method(*args, **kwargs)


def _resolves_copies(ecosystem: str) -> bool:
    """Whether the language's resolve_package_dir() returns independent copies of a
    package (NodeLanguage.resolve_package_dir_returns_copies) rather than the
    directories of one distribution, which are scored together."""
    try:
        lang = lang_registry.for_ecosystem(ecosystem)
        return getattr(lang, "resolve_package_dir_returns_copies", False) is True
    except Exception:
        # A plugin attribute can be a descriptor that raises; keep the default grouping
        # rather than losing the resolved directories.
        log.warning("resolve_package_dir_returns_copies failed for %s — scoring its directories together",
                    ecosystem, exc_info=True)
        return False


def _resolve_installed_dir(
    ecosystem: str,
    name: str,
    cwd: Path,
    scan_root: Path | None = None,
    *,
    project_path: Path | None = None,
    version: str | None = None,
) -> tuple[list[Path], str | None]:
    """Resolve an installed package's directories via its language module,
    alongside any manifest-integrity warning for it (see
    LanguageBase.resolve_package_dir_manifest_warning).

    Mirrors daemon._resolve_package_dir, including the defensive hook guard: a
    third-party plugin raising here must not fail the post-install scan.

    Both location hints are passed because ecosystems need different ones and the
    runner should not encode that mapping: PythonLanguage requires
    site_packages_dir (and returns [] without it, which previously disabled all
    Python source heuristics post-install), while NodeLanguage requires
    project_path and ignores site_packages_dir.

    *scan_root* is the directory whose walk detected the package — site-packages
    for Python, node_modules for Node — and is forwarded as site_packages_dir.

    *project_path* should be passed explicitly whenever the caller knows it. When
    omitted it falls back to `scan_root.parent`, then to *cwd*. That inference is
    only correct when the scan root IS node_modules (parent = project root), which
    holds for the post-install scan's Node targets but **not** for a venv
    site-packages, whose parent is `lib/pythonX.Y`. The fallback is retained
    because it is right for that original caller and harmless elsewhere —
    PythonLanguage.resolve_package_dir ignores project_path entirely — but callers
    that know the real project root should say so rather than rely on the shape of
    the scan root matching their ecosystem.

    Returns every directory this one environment's resolution owns — e.g. both
    `google/auth` and `google/oauth2` for a namespace-package distribution — never
    the shared namespace root, which sibling distributions also install into.
    """
    if project_path is None:
        project_path = scan_root.parent if scan_root is not None else cwd
    # for_ecosystem() returns None on an unloaded registry, which would silently
    # disable every source-code signal. SandboxRunner.__init__ already loads it,
    # but this is a module-level helper and must not depend on that. Idempotent.
    lang_registry.load()
    lang = lang_registry.for_ecosystem(ecosystem)
    if lang is None:
        return [], None
    dirs: list[Path] = []
    # Pass the version so a caller searching several environments cannot be handed
    # a different version's source tree. Older plugins predate the parameter, so
    # check the signature rather than catching TypeError — that would also swallow
    # a genuine TypeError raised from inside the plugin's own body. Pass by keyword
    # unless the signature can only take it positionally: `(..., *, version=None)`
    # and `(..., **kwargs)` both reject a 4th positional argument.
    try:
        method = getattr(lang, "resolve_package_dir", None)
        if callable(method):
            dirs = call_resolve_package_dir(
                method, name, project_path, scan_root, version=version
            )
    except Exception:
        log.warning(
            "resolve_package_dir raised for lang=%s pkg=%s — skipping",
            getattr(lang, "name", "?"), name, exc_info=True,
        )

    warning: str | None = None
    try:
        warning_fn = getattr(lang, "resolve_package_dir_manifest_warning", None)
        if callable(warning_fn):
            raw_warning = warning_fn(name, project_path, scan_root, version=version)
            warning = raw_warning if isinstance(raw_warning, str) else None
    except Exception:
        log.warning(
            "resolve_package_dir_manifest_warning raised for lang=%s pkg=%s — skipping",
            getattr(lang, "name", "?"), name, exc_info=True,
        )

    return dirs, warning


def _spec_label(pkg: object) -> str:
    """Render a PackageSpec as name==version for display.

    Markup-unsafe by design: package names are registry-supplied and may contain
    brackets, so callers must pass this to Console.print with markup=False.
    """
    version = getattr(pkg, "version", None)
    name = getattr(pkg, "name", "?")
    return f"{name}=={version}" if version else f"{name} (unpinned)"


def _home_ro_dirs() -> list[Path]:
    """Return home-directory paths that package managers need read-only access to.

    The home directory is hidden with a tmpfs; only these paths are re-exposed
    so that SSH keys, cloud credentials, and secrets in other directories are
    not readable by install-time scripts.

    Runtime tool paths (pyenv, nvm, uv, pipx, local bin) come from
    _runtime_home_dirs(). Package-manager config paths (pip, npmrc, etc.) are
    contributed by each language module via the home_ro_paths() hook.
    """
    result = _runtime_home_dirs()
    # Merge language-module config paths
    for lang in lang_registry.all_languages():
        try:
            home_ro_fn = getattr(lang, "home_ro_paths", None)
            if callable(home_ro_fn):
                lang_home_ro = home_ro_fn()
                if isinstance(lang_home_ro, list):
                    result.extend(
                        p for p in lang_home_ro
                        if isinstance(p, Path) and p.exists() and p not in result
                    )
        except Exception:
            log.warning("home_ro_paths raised for lang=%s — skipping",
                        getattr(lang, "name", "?"), exc_info=True)
    # bwrap binds each entry's resolved target at its name: one that is, lies in or holds a
    # credential directory (a default such as ~/.local/share/uv/tools linking to ~/.ssh) would
    # expose it, so it is left out, as is one that cannot be resolved. Opt-in grants
    # (python:ssh-keys) are added by the plugin's configure_sandbox(), not here.
    return [p for p in result if not _exposes_credentials(p)]


def _exposes_credentials(path: Path) -> bool:
    """Whether binding *path* (as its resolved target) would show a credential directory:
    the target is, lies in or contains one, compared resolved. True when it cannot be resolved."""
    try:
        real = path.resolve(strict=False)
        credentials = [c.resolve(strict=False) for c in credential_dirs()]
    except (OSError, RuntimeError):
        return True
    return any(real == c or real.is_relative_to(c) or c.is_relative_to(real) for c in credentials)


def _runtime_home_dirs() -> list[Path]:
    """The runtime installations under $HOME the sandbox exposes whole (pyenv, nvm, uv,
    pipx, local bin): fixed by this process's environment, unlike the config files the
    language modules add, which depend on the sandbox environment being settled."""
    home = Path.home()
    candidates: list[Path] = [
        # pyenv-managed Python installations (respects PYENV_ROOT override)
        Path(os.environ.get("PYENV_ROOT", home / ".pyenv")),
        # nvm-managed Node installations (respects NVM_DIR override)
        Path(os.environ.get("NVM_DIR", home / ".nvm")),
        # uv-managed Python installations and tool environments
        home / ".local" / "share" / "uv",
        # User-local binaries: uv, pip-installed scripts, etc.
        home / ".local" / "bin",
        # pipx-managed tool environments — shebangs in ~/.local/bin/* may point here
        # PIPX_HOME defaults differ by install method: ~/.local/pipx or ~/.local/share/pipx
        Path(os.environ.get("PIPX_HOME", home / ".local" / "pipx")).expanduser(),
        home / ".local" / "share" / "pipx",
    ]
    # Wherever uv and pipx actually keep tools, their executables and the Pythons they run on
    # (a uv-installed pipx under a custom UV_TOOL_DIR or XDG_DATA_HOME, say), within what
    # the sandbox may bind. uv's credential store inside its state directory stays hidden
    # (the Python plugin's sandbox_hidden_home_paths()).
    from packagealert.parsers.process_args import (
        _pipx_bin_dir,
        _pipx_home,
        _uv_python_dir,
        _uv_state_dir,
        _uv_tool_bin_dir,
        _uv_tool_dir,
    )

    uv_python = _uv_python_dir()
    candidates += [_uv_state_dir(), *([uv_python] if uv_python else []), _uv_tool_dir(), _uv_tool_bin_dir(),
                   _pipx_home(), _pipx_bin_dir()]
    # Each at its canonical path too: a venv's bin/python may name the target of a linked
    # directory (UV_PYTHON_INSTALL_DIR=~/python-alias -> ~/real-pythons), and the home
    # tmpfs hides it there. A target outside $HOME is visible already.
    found = [p for p in candidates if p.exists()]
    canonical = []
    for p in found:
        with contextlib.suppress(OSError, RuntimeError):
            real = p.resolve()
            if real != p and real.is_relative_to(home.resolve()):
                canonical.append(real)
    # Never one the runner refuses to mount (_home_ro_dirs()): _sandbox_visibility() reports
    # these as visible, so they must be exactly what is mounted.
    return [p for p in dict.fromkeys([*found, *canonical]) if not _exposes_credentials(p)]


CONTAINER_IN_PLACE_REFUSAL = ("could not verify: the pipx trial needs bubblewrap's read-only mounts, which "
                              "container isolation does not provide")


def _scratch_write_paths(argv: list[str], cwd: Path) -> list[Path]:
    """The files the owning plugin says a scratch command run in *cwd* writes in place outside
    its copy (its optional scratch_write_files(argv, cwd) hook: a pipx app's trial opens that
    app's lock read-write). Nothing is read or written here. CapturedRunError when the hook
    raises (it refuses the command) or returns anything but a list of paths."""
    lang_registry.load()
    lang = lang_registry.for_process(re.split(r"[/\\]", argv[0])[-1]) if argv else None
    fn = getattr(lang, "scratch_write_files", None) if lang is not None else None
    if not callable(fn):
        return []
    try:
        raw = fn(list(argv), cwd)
    except Exception as exc:
        raise CapturedRunError(f"scratch_write_files() refused the command: {exc}") from exc
    if not isinstance(raw, list) or not all(isinstance(p, Path) for p in raw):
        raise CapturedRunError("scratch_write_files() did not return a list of paths")
    return raw


def _scratch_transient_paths(argv: list[str], cwd: Path) -> list[Path]:
    """The directories the owning plugin says a scratch command run in *cwd* keeps records of
    its own in while it runs (its optional scratch_transient_dirs(argv, cwd) hook: pipx 1.19.3's
    runpip writes one in its venvs directory, even for a dry run). The command writes a private
    copy of each, discarded afterwards. CapturedRunError when the hook raises or returns
    anything but a list of paths."""
    lang_registry.load()
    lang = lang_registry.for_process(re.split(r"[/\\]", argv[0])[-1]) if argv else None
    fn = getattr(lang, "scratch_transient_dirs", None) if lang is not None else None
    if not callable(fn):
        return []
    try:
        raw = fn(list(argv), cwd)
    except Exception as exc:
        raise CapturedRunError(f"scratch_transient_dirs() refused the command: {exc}") from exc
    if not isinstance(raw, list) or not all(isinstance(p, Path) for p in raw):
        raise CapturedRunError("scratch_transient_dirs() did not return a list of paths")
    return raw


@contextlib.contextmanager
def _sandbox_identity(ctx: _Context, asm: _Assembly) -> Iterator[OverflowIdentity | None]:
    """Who the sandboxed command runs as: the overflow uid (bwrap.overflow_identity(), its files
    in a temporary directory removed afterwards) when a path the command may check the owners of
    (_owner_check_paths(): SandboxTargets.owner_checked, and what its arguments and the
    installers' variables name) leads through a location the sandbox shows as another
    account's, and on the host no location on the way to any of them, or to one it checks only
    in some runs (SandboxTargets.owner_checked_fallbacks), is owned by an account
    other than root and the user, whose ownership
    running as that uid would hide (ownership.concealed_owner()); otherwise None, the user, so
    the command itself refuses what it does not trust. Never the overflow uid when the plugin
    could not list every path the command may check (SandboxTargets.owner_checks_incomplete)."""
    if not ctx.owner_checked:
        yield None
        return
    if ctx.owner_checks_incomplete:
        log.info("not mapping the sandbox user to the overflow uid: the paths the command checks are not all known")
        yield None
        return
    if (paths := _owner_check_paths(ctx, asm)) is None:
        log.info("not mapping the sandbox user to the overflow uid: a value names a path that cannot be parsed")
        yield None
        return
    layout = root_layout(Path.home())
    own = layout.own if layout is not None else frozenset[Path]()
    if not ownership.needs_overflow_identity(paths, own):
        yield None
        return
    if (location := ownership.concealed_owner([*paths, *ctx.owner_checked_fallbacks])) is not None:
        log.info("not mapping the sandbox user to the overflow uid: another account owns %s", location)
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="pa-identity-") as directory:
        yield overflow_identity(Path(directory))


# The environment variables whose values name what pip, uv and pipx read.
_OWNER_CHECKED_ENV_PREFIXES = ("PIP_", "PIPX_", "UV_")


def _owner_check_paths(ctx: _Context, asm: _Assembly) -> list[Path] | None:
    """Every path a command whose plugin lists SandboxTargets.owner_checked may check the owners
    of, generously: those, the local paths its arguments and the installers' environment
    variables may name (ownership.named_paths(), relative ones in its working directory), the pip
    wheels in each directory among them (ownership.pip_wheels()), and the configuration files
    found walking up from each (ownership.discovered_configs()). None
    when a value names a path that cannot be parsed (a malformed ``file:`` URL)."""
    values = [*asm.argv[1:], *(v for k, v in asm.env.items() if k.startswith(_OWNER_CHECKED_ENV_PREFIXES))]
    try:
        paths = [*ctx.owner_checked, *ownership.named_paths(values, ctx.cwd)]
    except ValueError:
        return None
    return [*paths, *ownership.pip_wheels(paths), *ownership.discovered_configs(paths)]


def _concealed_by_sandbox(ctx: _Context, asm: _Assembly, write_files: Sequence[Path]) -> str | None:
    """Why the command is refused, or None: a command whose plugin lists paths it checks the
    owners of (SandboxTargets.owner_checked) is refused when the way to one leads through a
    directory the sandbox creates itself (a tmpfs: $HOME's, /tmp's, one mounted over a path; a
    directory between one and a path mounted there, bwrap.created_dirs()) that another account
    owns on the host; or through a link another account owns that is mounted over inside one of
    those tmpfs, where bwrap makes the link a directory showing its target's owner. Inside the
    sandbox it is the user's, so the command would trust what it refuses on the host."""
    if not ctx.owner_checked:
        return None
    home = Path.home()
    destinations = [*asm.home_ro, *asm.write_dirs, *asm.transient_dirs, *write_files,
                    *(dest for _src, dest in asm.writable_binds)]
    by_tmpfs = created_dirs(home, [*asm.extra_tmpfs, *_post_ro_tmpfs_dirs(asm.home_ro)], destinations)
    created = {d for dirs in by_tmpfs.values() for d in dirs}
    tmpfs = {*by_tmpfs, *(_resolved_or_self(t) for t in by_tmpfs)}
    created |= {d for d in destinations if d.is_symlink() and any(d.is_relative_to(t) for t in tmpfs)}
    created |= set(asm.transient_dirs)
    created |= {_resolved_or_self(p) for p in created}
    name = Path(asm.argv[0]).name if asm.argv else "the command"
    if (paths := _owner_check_paths(ctx, asm)) is None:
        return (f"A value given to {name} names a path pa run cannot parse, so it cannot tell whether "
                "the sandbox would hide who owns it. Refusing.")
    location = ownership.concealed_by_sandbox([*paths, *ctx.owner_checked_fallbacks], created.__contains__)
    if location is None:
        return None
    return (f"Another account owns {location} on this host, but inside the sandbox it would be yours, "
            f"so {name} could trust what it refuses outside pa run. Refusing.")


def _resolved_or_self(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path


# A record's state: its content and mode, or None when there is none.
_RecordState = tuple[bytes, int] | None


@dataclass(frozen=True)
class _TransientDir:
    """A directory of SandboxTargets.transient_dirs (*real*, resolved) and the private directory
    the command writes in its place (*private*): the names of the host directory's entries
    before the run, and the state of each of its records (SandboxTargets.transient_keep) then,
    copied into the private directory. *fd* is the host directory, opened before the run: its
    records are read and written through it, so a path the command changes on the way to it
    (with the working directory writable, a parent replaced by a link) leads nowhere else."""

    real: Path
    private: Path
    names: frozenset[str]
    records: Mapping[str, _RecordState]
    fd: int


def _record_state(path: Path | str, dir_fd: int | None = None) -> _RecordState:
    """The state of the record at *path* (in the directory *dir_fd* when given): None when there
    is none. OSError when it cannot be read; NotARegularFile when it is not a regular file."""
    try:
        with safe_read.open_regular(path, follow_symlinks=False, dir_fd=dir_fd) as fh:
            return fh.read(), stat.S_IMODE(os.fstat(fh.fileno()).st_mode)
    except FileNotFoundError:
        return None


def _kept_record_state(name: str, dir_fd: int) -> _RecordState:
    """_record_state() of the record *name* in the directory *dir_fd*, which must be, as opened, a
    plain file of the user's with no other hard link (as _transient_entries() requires of one listed
    earlier: one made since is checked here). CapturedRunError when it is not."""
    try:
        with safe_read.open_regular(name, follow_symlinks=False, dir_fd=dir_fd) as fh:
            st = os.fstat(fh.fileno())
            if not (st.st_nlink == 1 and st.st_uid == os.geteuid()):
                raise CapturedRunError(
                    f"{name} is not a plain file of yours with no other link; pa run lets the command "
                    "replace it, and cannot let it so. Remove it if no pipx command is running.")
            return fh.read(), stat.S_IMODE(st.st_mode)
    except FileNotFoundError:
        return None


def _transient_entries(dirs: Sequence[Path], keep: Sequence[Path],
                       writable: Sequence[Path]) -> tuple[dict[Path, frozenset[str]], list[Path]]:
    """Each directory in *dirs* (SandboxTargets.transient_dirs), resolved, with the names of its
    entries before the run; and the entries to bind read-only over the private directory the
    command writes in its place (_stage_transient()): every one except its records (*keep*) and
    those already writable (*writable*). A bound entry is a mount point, which the command can
    neither rename nor remove. CapturedRunError when a directory is not one or cannot be read,
    holds a link or other special file, which a read-only bind could not keep in place, or holds
    a record that is not a plain file of the user's with no other hard link."""
    out: dict[Path, frozenset[str]] = {}
    ro: list[Path] = []
    kept = {_entry_name(p) for p in keep}
    spared = kept | {_entry_name(p) for p in writable}
    for d in dirs:
        if d.is_symlink() or not d.is_dir():
            raise CapturedRunError(f"{d} is not a directory; refusing to make it writable")
        real = d.resolve()
        try:
            names = frozenset(os.listdir(real))
            statuses = {name: (real / name).lstat() for name in names}
        except OSError as exc:
            raise CapturedRunError(f"cannot read {real}: {exc}") from exc
        for name in sorted(names):
            entry, st = real / name, statuses[name]
            if entry in kept:
                if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()):
                    raise CapturedRunError(
                        f"{entry} is not a plain file of yours with no other link; pa run lets the command "
                        "replace it, and cannot let it so. Remove it if no pipx command is running.")
                continue
            if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise CapturedRunError(
                    f"{entry} is neither a directory nor a regular file; pa run keeps every entry of {real} "
                    "read-only while the command writes there, and cannot keep this one so")
            if entry not in spared and entry not in ro:
                ro.append(entry)
        out[real] = names
    return out, ro


def _stage_transient(dirs: Mapping[Path, frozenset[str]], keep: Sequence[Path],
                     writable: Sequence[Path], locks: Sequence[Path] = ()) -> list[_TransientDir]:
    """For each directory of *dirs* (_transient_entries()), a fresh private directory with the
    host directory's mode, inside one of the temporary directory's that only the user can open
    (as the host directory may be only through its parents), that the command writes in its place,
    holding a copy of each of its records (*keep*) as it is now. Its names count every entry of
    *writable* (the paths bound writable, a lock file created since the directory was listed
    among them) as one the host directory holds: bwrap leaves a mount point for each in the
    private directory. Each of *locks* there (held by pa for the run) gets an empty file of its
    own there in its place, with its mode. CapturedRunError when one cannot be made, or lies in a
    path the command can write (*writable*); those made by then are removed."""
    out: list[_TransientDir] = []
    kept = {_entry_name(p) for p in keep}
    try:
        for real, names in dirs.items():
            records: dict[str, _RecordState] = {}
            try:
                outer = Path(tempfile.mkdtemp(prefix="pa-transient-", dir=tempfile.gettempdir()))
            except OSError as exc:
                raise CapturedRunError(f"cannot make a private directory for {real}: {exc}") from exc
            private = outer / "dir"
            mounts = {e.name for e in map(_entry_name, writable) if e.parent == real}
            try:
                fd = os.open(real, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as exc:
                _remove_private(outer)
                raise CapturedRunError(f"cannot open {real}: {exc}") from exc
            out.append(_TransientDir(real, private, names | mounts, records, fd))
            if (w := dir_backup.overlap(private, list(writable))) is not None:
                raise CapturedRunError(f"the temporary directory {private.parent} lies in {w}, which the sandbox "
                                       "makes writable; set TMPDIR to a directory outside it")
            try:
                private.mkdir(mode=0o700)
                os.chmod(private, stat.S_IMODE(real.lstat().st_mode))
                for record in sorted(r for r in kept if r.parent == real):
                    records[record.name] = state = _kept_record_state(record.name, fd)
                    if state is not None:
                        _write_record(private / record.name, state)
                for lock in (w for w in locks if _entry_name(w).parent == real):
                    _write_record(private / lock.name, (b"", stat.S_IMODE(os.stat(lock).st_mode)))
            except OSError as exc:
                raise CapturedRunError(f"cannot copy the records of {real}: {exc}") from exc
    except BaseException:
        for t in out:
            os.close(t.fd)
            _remove_private(t.private.parent)
        raise
    return out


def _write_record(path: Path | str, state: tuple[bytes, int], dir_fd: int | None = None) -> None:
    """Write a record with *state* (its content and mode) at *path* (in the directory *dir_fd*
    when given), which must not exist; removed again when it cannot be written."""
    content, mode = state
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(fd, mode)
        view = memoryview(content)
        while view:
            view = view[os.write(fd, view):]
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path, dir_fd=dir_fd)
        raise
    finally:
        os.close(fd)


def _restore_file(path: Path, before: _RecordState) -> None:
    """Put the file at *path* back to *before* (_record_state()), through its directory opened
    without following a link: written beside it and renamed into place, or removed when there was
    none. Nothing is written when it is already so. OSError when it cannot be."""
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            now = _record_state(path.name, fd)
        except OSError as exc:
            if not isinstance(exc, safe_read.NotARegularFile) and exc.errno != errno.ELOOP:
                raise
            now = (b"", -1)  # A link or other file is there now: replaced (a directory makes this fail).
        if now == before:
            return
        if before is None:
            os.unlink(path.name, dir_fd=fd)
            return
        staged = f".{path.name}.{secrets.token_hex(8)}.pa"
        _write_record(staged, before, fd)
        try:
            os.replace(staged, path.name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(staged, dir_fd=fd)
            raise
    finally:
        os.close(fd)


def _remove_private(private: Path) -> bool:
    """Remove *private*, holding a private directory (_stage_transient()), whatever the command
    made of what is in it; whether it could be."""
    for root, subdirs, _files in os.walk(private):
        for name in subdirs:
            # A link to a directory is listed too; rmtree() removes the link, whatever its mode.
            if not (Path(root) / name).is_symlink():
                with contextlib.suppress(OSError):
                    os.chmod(Path(root) / name, 0o700)
    with contextlib.suppress(OSError):
        os.chmod(private, 0o700)
    try:
        shutil.rmtree(private)
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return True


def _record_locks(write_files: Sequence[Path], transient_dirs: Sequence[Path]) -> list[Path]:
    """The lock files of *write_files* (SandboxTargets.write_files) in a directory of
    *transient_dirs* (SandboxTargets.transient_dirs): pipx's lock for the app beside its record,
    which pa holds for the run (_locked())."""
    dirs: set[Path] = set()
    for d in transient_dirs:
        with contextlib.suppress(OSError, RuntimeError):
            dirs.add(d.resolve())
    return [w for w in write_files if _entry_name(w).parent in dirs]


@contextlib.contextmanager
def _locked(locks: Sequence[Path], console: Console) -> Iterator[None]:
    """Hold an exclusive lock on each of *locks* (the lock files pa bound for the command,
    pipx's lock for the app), as the command's tool takes them. OSError when one cannot be
    opened."""
    import fcntl

    with contextlib.ExitStack() as stack:
        for lock in locks:
            fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                console.print(f"Waiting for {lock}…", style="dim", markup=False)
                fcntl.flock(fd, fcntl.LOCK_EX)
        yield


@dataclass(frozen=True)
class _LeftRecord:
    """A record the command left at *private*, in a private directory, as *after*, while the
    host's (*host*) was *before*: carried over if the run keeps what it did."""

    host: Path
    private: Path
    before: _RecordState
    after: _RecordState
    dir_fd: int


def _inspect_transient(dirs: Sequence[_TransientDir], console: Console) -> tuple[list[Path], list[_LeftRecord]]:
    """After the run, what the command left in each private directory of *dirs*: the paths it
    changed beyond its records (each entry it made, and a record it left as anything but a plain
    file with no other link), and each record it changed. _settle_transient() carries those over; nothing else the command wrote there reaches the
    host."""
    changed: list[Path] = []
    left: list[_LeftRecord] = []
    for t in dirs:
        try:
            now = os.listdir(t.private)
        except OSError as exc:
            console.print(f"⚠ Cannot check what the command left in {t.real}: {exc}", style="bold yellow",
                          markup=False)
            changed.append(t.real)
            continue
        # A name the host directory held, or a path bound writable there, is a mount point bwrap made.
        changed += [t.real / n for n in sorted(now) if n not in t.records and n not in t.names]
        for name, before in t.records.items():
            after = _left_record(t.private / name)
            if after is False:
                changed.append(t.real / name)
            elif after != before:
                left.append(_LeftRecord(t.real / name, t.private / name, before, after, t.fd))
    return changed, left


def _settle_transient(dirs: Sequence[_TransientDir], left: Sequence[_LeftRecord], keep: bool,
                      console: Console) -> None:
    """At the end of the run: carry each record in *left* over to the host when the run keeps
    what the command did (*keep*), only while the host's record is as it was before the run (pa
    holds pipx's lock for the app throughout, _RunState.locks); then remove the private directories of *dirs*, except one holding a
    record that could not be carried over (a full disk), which is kept and named. A run rolled
    back or run with --no-change leaves the host's records as they were."""
    kept: set[Path] = set()
    try:
        if keep:
            for r in left:
                if not _carry_record(r.host, r.before, r.after, console, r.dir_fd):
                    console.print(f"⚠ What the command left of {r.host} is kept at {r.private}",
                                  style="bold yellow", markup=False)
                    kept.add(r.private.parent)
    finally:
        for t in dirs:
            os.close(t.fd)
    for t in dirs:
        if t.private not in kept and not _remove_private(t.private.parent):
            console.print(f"⚠ Cannot remove {t.private.parent}", style="bold yellow", markup=False)


def _left_record(path: Path) -> _RecordState | Literal[False]:
    """The state of the record the command left at *path* in a private directory; False when
    it is not a plain file with no other link."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        return False
    if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
        return False
    try:
        return _record_state(path)
    except OSError:
        return False


def _carry_record(host: Path, before: _RecordState, after: _RecordState, console: Console,
                  dir_fd: int) -> bool:
    """Make the host's record *host*, in the directory *dir_fd* (_TransientDir.fd), *after*
    (None: remove it) when it is still *before*; otherwise leave it and say so. False when it
    could not be changed."""
    name = host.name
    try:
        if _record_state(name, dir_fd) != before:
            console.print(f"⚠ {host} changed while the command ran; left as it is", style="bold yellow",
                          markup=False)
            return True
        if after is None:
            os.unlink(name, dir_fd=dir_fd)
            return True
        staged = f"{name}.{secrets.token_hex(8)}.pa"
        _write_record(staged, after, dir_fd)
        try:
            os.replace(staged, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(staged, dir_fd=dir_fd)
            raise
    except OSError as exc:
        console.print(f"⚠ Cannot update {host}: {exc}", style="bold yellow", markup=False)
        return False
    return True


def _entry_name(path: Path) -> Path:
    """*path* with its directory resolved: the name it has in that directory."""
    return path.parent.resolve() / path.name


def _create_write_files(raw: list[Path]) -> list[Path]:
    """*raw* (``_scratch_write_paths()``), each checked and created empty if missing, as the tool
    itself would.

    Each must be an absolute path whose directory exists, outside every credential directory,
    and, once opened without following a symlink, a regular file of this user's with no other
    hard link: a link would make what it names writable too. CapturedRunError otherwise.

    The check and the bind are not atomic: between them a process of this same user could
    replace the file (with a link to another file of theirs). That needs a live attacker
    already running as the user, who can write those files directly anyway, so it is accepted.
    """
    out: list[Path] = []
    for path in raw:
        try:
            parent = path.parent.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise CapturedRunError(f"cannot bind the lock file {path}: {exc}") from exc
        target = parent / path.name
        if not path.is_absolute() or path.name in ("", ".", "..") or _exposes_credentials(target):
            raise CapturedRunError(f"refusing to bind the lock file {path}")
        try:
            # O_NONBLOCK: a FIFO left there (by build code in an earlier run) fails at once with
            # ENXIO rather than blocking until something reads it.
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o644)
        except OSError as exc:
            raise CapturedRunError(f"cannot bind the lock file {target}: {exc} (if it is not a plain file, remove "
                                   "it; the tool creates it again)") from exc
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            raise CapturedRunError(f"refusing to bind the lock file {target}: not a plain file of this user's "
                                   "with no other hard link (remove it; the tool creates it again)")
        out.append(target)
    return out


def _post_ro_tmpfs_dirs(home_ro: list[Path]) -> list[Path]:
    """Return log subdirectories of ro-bound tool dirs that need a writable tmpfs overlay.

    Tools like pipx unconditionally try to delete old log files during startup,
    before executing any user command.  When their home directory is re-exposed
    read-only inside the sandbox, that cleanup fails with EROFS.  Overlaying the
    logs directory with a fresh tmpfs (after the ro-bind) makes it writable again
    without exposing it to the host.

    Only dirs that exist are returned — bwrap cannot create a missing mount point
    under the read-only root bind.

    Deduplication uses ``os.path.realpath`` (resolves symlinks in all components)
    so two ro_path entries that refer to the same filesystem location via different
    spellings or symlinked parents yield a single logs entry.
    """
    result: list[Path] = []
    seen: set[Path] = set()
    for ro_path in home_ro:
        logs = ro_path / "logs"
        if not logs.is_symlink() and logs.is_dir():
            key = Path(os.path.realpath(logs))
            if key not in seen:
                seen.add(key)
                result.append(logs)
    return result


@contextlib.contextmanager
def sandbox_config_context(extra_env: list[str], extra_tmpfs: Sequence[Path],
                           project: Path | None = None, extra_ro: Sequence[Path] = ()) -> Iterator[None]:
    """Judge config files (npm's) as a sandboxed command reads them for the duration: its
    environment (SANDBOX_ENV, _settled_sandbox_env()) and what it hides and exposes
    (_sandbox_visibility()). The command runs in a scratch copy (pa fix's trials), so this
    working directory is not among what it exposes, though relative paths in its
    configuration still mean this directory's (COMMAND_CWD_KNOWN). *project* is the
    project acted on (COMMAND_PROJECT), whose repository's tools are not trusted, and
    *extra_ro* the configured read-only binds (``sandbox.extra_ro_paths``)."""
    tmpfs, hidden, visible = _sandbox_visibility(extra_tmpfs, extra_ro)
    # Visibility first: it decides what the environment is settled with.
    cwd_token = COMMAND_CWD_KNOWN.set(True)
    project_token = COMMAND_PROJECT.set(project)
    tmpfs_token = SANDBOX_TMPFS.set(tmpfs)
    hidden_token = SANDBOX_HIDDEN.set(hidden)
    visible_token = SANDBOX_HOME_VISIBLE.set(visible)
    post_ro_token = SANDBOX_POST_RO_TMPFS.set(tuple(_post_ro_tmpfs_dirs(list(visible))))
    try:
        env_token = SANDBOX_ENV.set(_settled_sandbox_env(extra_env))
        try:
            yield
        finally:
            SANDBOX_ENV.reset(env_token)
    finally:
        SANDBOX_POST_RO_TMPFS.reset(post_ro_token)
        SANDBOX_HOME_VISIBLE.reset(visible_token)
        SANDBOX_HIDDEN.reset(hidden_token)
        SANDBOX_TMPFS.reset(tmpfs_token)
        COMMAND_PROJECT.reset(project_token)
        COMMAND_CWD_KNOWN.reset(cwd_token)


def _sandbox_visibility(extra_tmpfs: Sequence[Path], extra_ro: Sequence[Path] = (),
                        ) -> tuple[tuple[Path, ...], tuple[Path, ...], tuple[Path, ...]]:
    """(the ``sandbox.extra_tmpfs`` directories, laid over before the binds; the language
    plugins' hidden home paths, laid over after them; the runtime installations under
    $HOME bound whole, _runtime_home_dirs(), and the configured read-only binds,
    ``sandbox.extra_ro_paths``, *extra_ro*, that exist), the first two each as written and resolved,
    as the sandbox hides them at both. The config files bound beside the runtime
    installations depend on the environment being settled, so they are not here: npm's
    are judged where they are bound (packagealert.languages.node._npm_home_bind()). A
    plugin that cannot say what it hides adds nothing here: the command is then refused
    when the sandbox is built."""
    try:
        plugin_hidden = hidden_home_paths()
    except HiddenPathsError:
        plugin_hidden = []

    def with_resolved(paths: Sequence[Path]) -> tuple[Path, ...]:
        out = list(paths)
        for path in paths:
            with contextlib.suppress(OSError, RuntimeError):
                real = path.resolve()
                if real != path and real not in out:
                    out.append(real)
        return tuple(out)

    # bwrap lays a tmpfs only over an extra_tmpfs entry that is a directory and not a symlink.
    mounted = [p for p in extra_tmpfs if not p.is_symlink() and p.is_dir()]
    read_only = [*_runtime_home_dirs(), *(p for p in extra_ro if p.exists())]
    return with_resolved(mounted), with_resolved(plugin_hidden), tuple(dict.fromkeys(read_only))


def _command_project(cwd: Path, parsed: ParsedInstall | None) -> Path | None:
    """The project a parsed command acts on when it is not *cwd*: its moved working or
    project directory, or its lock-file directory (resolve_invocation_dirs(),
    resolve_lockfile_dir()). None when it acts on *cwd*, or its directories cannot be
    resolved (the command is refused later)."""
    if parsed is None:
        return None
    try:
        work_dir, project_dir = resolve_invocation_dirs(cwd, parsed.working_dir, parsed.project_dir)
        lockfile_dir = resolve_lockfile_dir(cwd, getattr(parsed, "lockfile_dir", None), project_dir)
    except (InvalidInvocationDirectory, OSError, RuntimeError):
        return None
    for directory in (project_dir, work_dir, lockfile_dir):
        if directory is not None and directory != cwd:
            return directory
    return None


def _settled_sandbox_env(extra: list[str]) -> dict[str, str]:
    """_build_sandbox_env(*extra*), rebuilt until it no longer changes.

    Which variables a language passes can depend on the environment the tool reads its
    config with (npm's global npmrc moves with $PREFIX, and the variables it refers to
    are passed), so the sandbox's own environment decides them, and the provenance
    checks and the command see the same one.
    """
    env = _build_sandbox_env(extra)
    for _ in range(4):
        token = SANDBOX_ENV.set(env)
        try:
            again = _build_sandbox_env(extra)
        finally:
            SANDBOX_ENV.reset(token)
        if again == env:
            break
        env = again
    return env


def _build_sandbox_env(extra: list[str]) -> dict[str, str]:
    """Return a filtered copy of os.environ containing only the sandbox allowlist plus *extra*.

    The allowlist is the union of the common names, names contributed by every
    loaded language module via ``sandbox_env()``, and any caller-supplied *extra*
    names (from config or CLI flags).
    """
    lang_env: set[str] = set()
    for lang in lang_registry.all_languages():
        try:
            lang_env.update(lang.sandbox_env())
        except Exception:
            log.warning(
                "sandbox_env() raised unexpectedly for lang=%s — skipping its env contributions",
                getattr(lang, "name", "?"), exc_info=True,
            )
    allowed = _SANDBOX_ENV_COMMON | lang_env | set(extra)
    return {k: v for k, v in os.environ.items() if k in allowed}


_FLAG_TOKEN_RE = re.compile(r'^[a-z0-9_-]+$')


def _parse_flags(flags_str: str) -> dict[str, frozenset[str]]:
    """Parse a comma-separated flags string into a per-namespace dict.

    "python:ssh-keys,ruby:gem-credentials" ->
        {"python": frozenset({"ssh-keys"}), "ruby": frozenset({"gem-credentials"})}

    Entries without a colon are silently ignored. Namespace and capability tokens
    must match ``[a-z0-9_-]+``; invalid tokens (including uppercase) are silently
    dropped. Callers are responsible for producing user-facing diagnostics before
    calling this function.
    """
    result: dict[str, list[str]] = {}
    for token in flags_str.split(","):
        token = token.strip()
        if ":" not in token:
            continue
        namespace, _, capability = token.partition(":")
        namespace = namespace.strip()
        capability = capability.strip()
        if not namespace or not capability:
            continue
        if not _FLAG_TOKEN_RE.match(namespace) or not _FLAG_TOKEN_RE.match(capability):
            continue
        result.setdefault(namespace, []).append(capability)
    return {k: frozenset(v) for k, v in result.items()}


def _bare_key(ecosystem: str, name: str) -> tuple[str, str]:
    """The key under which a bare package is recorded: one per package, however a command
    line or a requirements file spells its name (``Requests``, ``zope_interface``)."""
    from packagealert.models.events import normalise_package_name_for

    return ecosystem.lower(), normalise_package_name_for(ecosystem, name)


def _serialise_package_spec(p: PackageSpec) -> str:
    """Serialise a PackageSpec back to the string format its language module expects.

    Delegates to the language module's serialise_package_spec() so the result
    round-trips correctly through parse_package_spec() for every ecosystem,
    including external plugins.  Falls back to ``name==version`` when no module
    is registered for the ecosystem — the name is always preserved, but the
    version may not survive the round-trip through parse_package_spec() if the
    calling code later re-parses the string.  OSV queries will still run against
    the name but without a pinned version.
    """
    lang = lang_registry.for_ecosystem(p.ecosystem)
    if lang is not None:
        try:
            return lang.serialise_package_spec(p.name, p.version)
        except Exception:
            log.warning(
                "serialise_package_spec raised unexpectedly for lang=%s spec=%r — falling back",
                getattr(lang, "name", "?"), p, exc_info=True,
            )
    return f"{p.name}=={p.version}" if p.version else p.name



def _holds_script_block(text: str) -> bool:
    """Whether uv finds a PEP 723 block in *text* (uv-scripts' ScriptTag::parse()): only the
    first `# /// script` counts, and only when it starts a line that is exactly that."""
    index = text.find("# /// script")
    if index < 0 or (index > 0 and text[index - 1] not in "\r\n"):
        return False
    line = text[index:].split("\n", 1)[0]
    return line.removesuffix("\r") == "# /// script"


def _requirement_file_format_refusal(ctx: _Context) -> str | None:
    """Why the command is refused, when a requirements file it names is one uv reads as
    something pre-flight, reading it as requirements, never sees.

    uv picks the format from the name it is given (uv-requirements'
    from_local_requirements_file()): a uv command line gives it the name as written; pipx
    1.18.4 does too, but 1.18.16 and later give it the resolved path, so for pipx both count. An extensionless or
    `.py`/`.pyw` file holding a `# /// script` block is a PEP 723 script (an extensionless one
    when Pep723Metadata::parse() finds the block), whose declared dependencies uv installs. For
    pipx, whose --pip-args the parser already refuses for these names as written, a file that
    resolves to a pyproject.toml, setup.py, setup.cfg, environment.yml or script is refused too.
    So is a link whose name and target disagree on being a PEP 751 lock file (`pylock.toml` ->
    `payload.txt`): uv reads it by the name it is given, pre-flight by the target's. A file pip
    reads from pipx's --pip-args that resolves to a lock file is refused as well: pip reads it as
    requirements before 26.3 and as a lock file from 26.3 (the parser refuses such a name as
    written), and pre-flight reads it as a lock file.
    A report-only command (`--dry-run`) installs nothing, so it is never refused.
    The file is not named, as a command line can carry credentials."""
    from packagealert.parsers.lockfiles import _is_pylock_filename
    from packagealert.parsers.process_args import _uv_reads_as_other_than_requirements

    parsed = ctx.parsed
    if parsed is None or not parsed.should_gate:
        return None
    # Only a file uv may read: a uv command's own, or what pipx's --pip-args name (pip, pipx
    # runpip and pipx's own files read requirements, and pip drops the block as a comment).
    pipx = parsed.manager not in ("uv", "uv-project")
    if pipx:
        files = parsed.uv_req_files
    else:
        files = list(dict.fromkeys(rf for r in parsed.req_file_readings or [parsed.req_files] for rf in r))
    for rf in parsed.pip_req_files if parsed.manager == "pipx" else []:
        if _is_pylock_filename(os.path.basename(os.path.realpath(ctx.work_dir / rf))):
            return ("a requirements file in its --pip-args resolves to a lock file, which pip reads as "
                    "requirements before 26.3 and as a lock file from 26.3, so what it installs cannot "
                    "be checked")
    script_suffixes = ("", ".py", ".pyw")
    for rf in files:
        path = Path(os.path.realpath(ctx.work_dir / rf))
        if not path.is_file():
            continue
        if _is_pylock_filename(Path(rf).name) != _is_pylock_filename(path.name):
            return ("a requirements file it names is a link whose name and target disagree on being a "
                    "lock file, which uv reads by its name, so what it installs cannot be checked")
        if parsed.manager == "pipx" and _uv_reads_as_other_than_requirements(path.name):
            return ("a requirements file in its --pip-args resolves to one uv reads as a project "
                    "file or script, which pre-flight cannot read, so what it installs cannot be checked")
        names = {Path(rf).suffix.lower(), path.suffix.lower()} if pipx else {Path(rf).suffix.lower()}
        if not names & set(script_suffixes):
            continue
        try:
            # Undecoded newlines: uv splits lines at LF alone, dropping a CR before it.
            text = safe_read.read_bytes(path).decode("utf-8", errors="replace")
        except OSError:
            continue
        if _holds_script_block(text):
            return ("a requirements file it names holds inline script metadata, which uv installs "
                    "from and pre-flight cannot read, so what it installs cannot be checked")
    return None


def _explicit_package_public(parsed: ParsedInstall, raw: str, project_dir: Path) -> bool:
    """Whether the package *raw*, named on the command line, comes from the public registry.

    The owning language's optional ``explicit_package_public()`` hook decides;
    without one, or when it fails, the package is looked up (the checked side).
    """
    lang = lang_registry.for_ecosystem(parsed.ecosystem)
    try:
        hook = getattr(lang, "explicit_package_public", None) if lang is not None else None
        return not callable(hook) or hook(raw, parsed, project_dir) is not False
    except Exception:
        log.warning("explicit_package_public raised for %r — looking it up", raw, exc_info=True)
        return True


def _try_parse(argv: list[str]) -> ParsedInstall | None:
    """Return a ParsedInstall for *argv*, or None if the command is unrecognised.

    Delegates to the language module's parse_process_install() and adapts the
    result to ParsedInstall so the sandbox runner can work with a single type.
    """
    if not argv:
        return None
    # Unpack a packed argv[0] (Node.js packs "npm install react" into a single
    # string with empty trailing slots).  Only trigger when all remaining slots
    # are empty so we don't corrupt legitimate paths that contain spaces.
    if " " in argv[0] and not any(argv[1:]):
        import shlex
        try:
            argv = shlex.split(argv[0])
        except ValueError:
            argv = argv[0].split()
    cmd = re.split(r"[/\\]", argv[0])[-1]
    lang = lang_registry.for_process(cmd)
    if lang is None:
        return None
    try:
        pi = lang.parse_process_install(argv)
    except Exception:
        log.warning(
            "parse_process_install raised unexpectedly for lang=%s argv=%r",
            getattr(lang, "name", "?"), argv, exc_info=True,
        )
        return None
    if pi is None:
        return None
    # A package the plugin marks as not from the public registry (an npm git or
    # local-path spec) is not looked up there, so it is not among the packages checked.
    public = [p for p in pi.packages if getattr(p, "from_public_registry", True) is not False]
    # Such a copy constrains its name: `npm install -g lodash lodash@github:lodash/lodash` installs it.
    elsewhere = {_bare_key(p.ecosystem, p.name) for p in pi.packages if p not in public}
    # Derive a single ecosystem string from the first package, or from the
    # language's primary ecosystem.
    ecosystem = (
        pi.packages[0].ecosystem.lower()
        if pi.packages
        else (lang.ecosystems[0].lower() if lang.ecosystems else "unknown")
    )
    installed_elsewhere = getattr(pi, "installed_elsewhere", [])
    if isinstance(installed_elsewhere, list):
        elsewhere |= {_bare_key(ecosystem, n) for n in installed_elsewhere if isinstance(n, str)}
    return ParsedInstall(
        manager=pi.manager,
        packages=[_serialise_package_spec(p) for p in public],
        packages_bare=[getattr(p, "bare", False) is True for p in public],
        packages_installed_as=[a if isinstance(a := getattr(p, "installed_as", None), str) else None
                               for p in public],
        installed_elsewhere=sorted(elsewhere),
        installs_newest=getattr(pi, "installs_newest", False) is True,
        ecosystem=ecosystem,
        venv_exe=pi.venv_exe,
        req_files=pi.req_files,
        req_file_readings=list(getattr(pi, "req_file_readings", [])),
        uv_req_files=list(getattr(pi, "uv_req_files", [])),
        pip_req_files=list(getattr(pi, "pip_req_files", [])),
        lockfile_hint=pi.lockfile_hint,
        global_install=pi.global_install,
        suggested_env=pi.suggested_env,
        extra_write_home_dirs=list(getattr(pi, "extra_write_home_dirs", [])),
        target_env_name=getattr(pi, "target_env_name", None),
        # getattr default False (not True): a third-party plugin predating
        # this field must not have every empty-packages command
        # (uninstalls included) silently start scanning its lock file just
        # because the attribute happens to be absent.
        is_lockfile_install=getattr(pi, "is_lockfile_install", False),
        # getattr default True (gate normally): a third-party plugin
        # predating this field has no way to signal "report-only, nothing
        # to gate" and should keep today's behaviour of being gated as usual.
        should_gate=getattr(pi, "should_gate", True),
        # getattr default False: a third-party plugin predating this field
        # has no way to signal system-Python targeting, so assume the
        # ordinary venv-discovery path still applies.
        is_system_python_target=getattr(pi, "is_system_python_target", False),
        # getattr default None: a plugin predating these fields never moves
        # the working or project directory away from the cwd.
        working_dir=getattr(pi, "working_dir", None),
        project_dir=getattr(pi, "project_dir", None),
        lockfile_dir=getattr(pi, "lockfile_dir", None),
        # getattr default {}: a plugin predating this field sets no registry on the command line.
        registries=dict(getattr(pi, "registries", None) or {}),
        # getattr default []: a plugin predating this field installs only into the project.
        install_dirs=list(getattr(pi, "install_dirs", None) or []),
        # getattr default False: a plugin predating this field reads one directory.
        ambiguous_dirs=getattr(pi, "ambiguous_dirs", False) is True,
        # getattr default None: a plugin predating this field can always tell what a command installs.
        refusal=refusal if isinstance(refusal := getattr(pi, "refusal", None), str) else None,
        # getattr defaults: a plugin predating these fields binds no tool home whole and
        # rebuilds nothing from recorded specs.
        writable_tool_home=_path_or_none(getattr(pi, "writable_tool_home", None)),
        rebuilds_recorded_envs=getattr(pi, "rebuilds_recorded_envs", False) is True,
        # getattr default []: a plugin predating this field names no pipx venv. A malformed value
        # is None, so every venv counts.
        pipx_venvs=_str_list_or_none(getattr(pi, "pipx_venvs", [])),
        # Narrows what is writable, so only an explicit True counts.
        writes_only_named_envs=getattr(pi, "writes_only_named_envs", False) is True,
        # getattr default []: a plugin predating this field writes none of pipx's read-only
        # directories. Only the names the Python plugin knows take effect (_pipx_writes()).
        pipx_writes=_str_list_or_none(getattr(pi, "pipx_writes", [])) or [],
        pipx_prune_manifest=m if isinstance(m := getattr(pi, "pipx_prune_manifest", None), str) else None,
        pipx_spec_file=f if isinstance(f := getattr(pi, "pipx_spec_file", None), str) else None,
        pipx_creates_envs=getattr(pi, "pipx_creates_envs", False) is True,
        # getattr default []: a plugin predating this field names no interpreter.
        pipx_pythons=_str_list_or_none(getattr(pi, "pipx_pythons", [])) or [],
        pipx_fetch_python=v if isinstance(v := getattr(pi, "pipx_fetch_python", None), str) else None,
    )


def _str_list_or_none(value: object) -> list[str] | None:
    """*value* when it is a list of strings, else None."""
    if not isinstance(value, list):
        return None
    names = [v for v in value if isinstance(v, str)]
    return names if len(names) == len(value) else None


_Ident = tuple[int, int, bool, str]


def _ident(p: Path) -> _Ident | None:
    """(device, inode, is a link, link target) of the entry *p* names, not following it."""
    try:
        st = os.lstat(p)
    except OSError:
        return None
    link = stat.S_ISLNK(st.st_mode)
    try:
        target = os.readlink(p) if link else ""
    except OSError:
        target = ""
    return (st.st_dev, st.st_ino, link, target)


class _AncestryGuard:
    """The directories above the paths a rollback writes, as they were before the run, so it
    never deletes or writes through a link the run put in place of one.

    A path is written through whatever its directories resolve to, so for each directory above
    a recorded path the guard also keeps where it resolved (``os.path.realpath``) and the
    directories on that resolved chain: a link that was already there before the run is allowed,
    but not the run replacing a directory beyond it."""

    def __init__(self) -> None:
        self._before: dict[Path, _Ident | None] = {}
        self._real: dict[Path, Path] = {}
        self._pinned: dict[Path, _LockRoot] = {}

    def pin(self, *dirs: Path) -> None:
        """Record directories that must stay the directory they are (where they resolve, and its
        device and inode): the project root, which no install recreates. Nothing at or below one
        is written once another directory has been moved into its place."""
        for d in dirs:
            self._pinned.setdefault(Path(os.path.abspath(d)), _lock_root(d))

    def record(self, *paths: Path) -> None:
        for p in paths:
            for a in Path(os.path.abspath(p)).parents:
                if a in self._real:
                    continue
                self._before.setdefault(a, _ident(a))
                real = Path(os.path.realpath(a))
                self._real[a] = real
                for r in (real, *real.parents):
                    self._before.setdefault(r, _ident(r))

    def _link_problem(self, a: Path) -> str | None:
        now = _ident(a)
        if now is None or not now[2]:
            return None
        before = self._before.get(a)
        if before == now:
            return None
        if before is None:
            return f"{a} is now a link"
        if before[2]:
            return f"{a} now links somewhere else"
        return f"{a} was replaced by a link during the run"

    def problem(self, p: Path) -> str | None:
        """Why a rollback must not write at *p*: a directory above it that is a link it was not
        before the run (a new link, or one now naming somewhere else), one that now resolves
        somewhere else, or a directory on where it resolved that is now such a link; else None.
        A directory the run recreated, or removed, at the same path is no escape (a reinstall
        recreates its venv), so only links count, except at a pinned directory: one at or above
        *p* that no longer resolves to the same directory is a problem too."""
        p = Path(os.path.abspath(p))
        for d, before in self._pinned.items():
            if (p == d or p.is_relative_to(d)) and before[1] is not None and _lock_root(d) != before:
                return f"{d} is no longer the directory {before[0]} was"
        for a in reversed(p.parents):
            if (why := self._link_problem(a)) is not None:
                return why
            real = self._real.get(a)
            if real is None:
                continue
            if (now := Path(os.path.realpath(a))) != real:
                return f"{a} now leads to {now}, not {real}"
            for r in reversed((real, *real.parents)):
                if (why := self._link_problem(r)) is not None:
                    return why
        return None


def _rollback_roots(snapshots: dict[Path, InstallSnapshot]) -> list[Path]:
    """Every path a rollback of *snapshots* writes at: each snapshot root and, for a root that was
    a link, the directory it resolved to (restored through that recorded path, not the link)."""
    roots: list[Path] = []
    for path, snap in snapshots.items():
        roots.append(path)
        resolved = getattr(snap, "root_symlink_resolved", None)
        if isinstance(resolved, Path):
            roots.append(resolved)
    return roots


def _snapshot_guard_problem(guard: _AncestryGuard, path: Path, snap: InstallSnapshot) -> str | None:
    """Why *guard* stops the rollback of the snapshot *snap* of *path*, at any path it writes."""
    for root in _rollback_roots({path: snap}):
        if (why := guard.problem(root)) is not None:
            return why
    return None


@dataclass
class _RunState:
    """What run() must clean up after _run(): its backups, whether the command started, and the
    private directories of its transient ones (_stage_transient()) and the locks pa holds beside
    them (pipx's for the app) until the run ends, with the records the command
    left there (_inspect_transient()), carried over only when the run keeps what the command did
    (*keep_records*: not rolled back, not --no-change), and whether the run was undone, by a
    rollback or --no-change (*rolled_back*), set before anything is put back, so an exception
    during or after it cannot carry the undone command's records over."""

    backups: list[dir_backup.DirBackup] = field(default_factory=list)
    started: bool = False
    guard: _AncestryGuard = field(default_factory=_AncestryGuard)
    transient: list[_TransientDir] = field(default_factory=list)
    locks: contextlib.ExitStack = field(default_factory=contextlib.ExitStack)
    left_records: list[_LeftRecord] = field(default_factory=list)
    keep_records: bool = False
    rolled_back: bool = False
    files: dict[Path, _RecordState] = field(default_factory=dict)


def _still_same_dir(p: Path, before: tuple[str, int, int] | None) -> bool:
    """Whether *p* is still the directory it was (*before*, its dir_identity()); one that did not
    exist may now exist only as a real directory at its own place, not a link."""
    if before is not None:
        return not p.is_symlink() and dir_identity(p) == before
    if not os.path.lexists(p):
        return True
    return not p.is_symlink() and p.is_dir() and os.path.realpath(p) == os.path.join(os.path.realpath(p.parent), p.name)


def _path_or_none(value: object) -> Path | None:
    return value if isinstance(value, Path) else None


def git_dirs(path: Path) -> list[Path]:
    """The repository paths of a checkout at *path* that must stay read-only while the checkout
    is writable: ``path/.git`` when it is a directory; when it is a file (a worktree or a
    submodule), the file, the git directory it names and, for a worktree, the common directory
    that one names (where hooks and config live), each resolved. [] when there is no ``.git``.

    build_cmd() binds each one read-only only where the sandbox already shows it writable."""
    dot_git = path / ".git"
    if dot_git.is_dir():
        return [dot_git]
    if not dot_git.is_file():
        return []
    out = [dot_git]
    try:
        text = safe_read.read_text(dot_git, errors="replace")
    except OSError:
        return out
    first = text.splitlines()[0] if text else ""
    if not first.startswith("gitdir:"):
        return out
    try:
        gitdir = (path / first.removeprefix("gitdir:").strip()).resolve(strict=True)
    except (OSError, RuntimeError):
        return out
    out.append(gitdir)
    try:
        common = (gitdir / safe_read.read_text(gitdir / "commondir", errors="replace").strip()).resolve(strict=True)
    except (OSError, RuntimeError):
        return out
    if common not in out:
        out.append(common)
    return out



def _bare_repository(names: set[str]) -> bool:
    """Whether a directory holding *names* is one git would take for a bare repository: a
    ``HEAD`` with ``objects`` and ``refs``, or with a ``commondir`` that names where they are
    (git's ``is_git_directory()``)."""
    return "HEAD" in names and ("commondir" in names or ("objects" in names and "refs" in names))


def checkout_git_dirs(path: Path) -> list[Path]:
    """The repository paths of the checkout at *path* that must stay read-only while it is
    writable, at any depth, links not followed: git_dirs() of each directory holding a ``.git``
    (the checkout's own, a nested repository or submodule's), and each directory that looks like
    a bare repository (git would read its config in place)."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(path):
        here = Path(dirpath)
        if ".git" in dirnames or ".git" in filenames:
            out += [p for p in git_dirs(here) if p not in out]
        if _bare_repository({*dirnames, *filenames}) and here not in out:
            out.append(here)
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d != ".git"]
    return out


RepositoryEntries = dict[Path, tuple[object, ...]]


def repository_entries(path: Path) -> RepositoryEntries:
    """Where in the checkout at *path* git would find a repository, each with its identity: every
    ``.git`` entry (a link with its target), every directory that looks like a bare repository,
    and every link leading outside the checkout, or nowhere yet (with its target), except a link
    to a file no run can turn into a directory (_fixed_file()); links not followed. OSError when
    part of the tree cannot be read, since a repository there could not be seen."""

    def fail(exc: OSError) -> None:
        raise exc

    out: RepositoryEntries = {}
    root = os.path.realpath(path)
    containers, bases = ([os.path.realpath(d) for d in group] for group in interpreter_prefixes())
    for dirpath, dirnames, filenames in os.walk(path, onerror=fail):
        here = Path(dirpath)
        for name in (*dirnames, *filenames):
            # git resolves the working directory physically, so `cd` through a link out of the
            # source reaches whatever repository lies, or later appears, where it points: a file
            # there can become a directory holding one in any later run that may write its
            # directory, which pa need not be checking this source in. A link to an interpreter
            # (a venv's bin/python) is left out, since a rebuild may legitimately change it.
            link = here / name
            if name != ".git" and os.path.islink(link):
                real = os.path.realpath(link)
                inside = real == root or real.startswith(root + os.sep)
                if not os.path.exists(link) or not (inside or _fixed_file(real, containers, bases)):
                    out[link] = ("link", os.readlink(link))
        if ".git" in dirnames or ".git" in filenames:
            st = os.lstat(here / ".git")
            target = os.readlink(here / ".git") if stat.S_ISLNK(st.st_mode) else None
            out[here / ".git"] = (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode), target)
        if _bare_repository({*dirnames, *filenames}):
            st = os.lstat(here)
            out[here] = ("bare", st.st_dev, st.st_ino)
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d != ".git"]
    return out


def interpreter_prefixes() -> tuple[list[Path], list[Path]]:
    """Where Python interpreters are installed under $HOME, as (directories holding one
    installation prefix per child, installation prefixes): pyenv's versions, uv's managed Pythons
    and conda's envs hold prefixes; conda's base installations are prefixes. A link from a source
    to the interpreter in such a prefix's ``bin`` (a venv's bin/python) is not tracked."""
    home = Path.home()
    env = os.environ
    pyenv = Path(env["PYENV_ROOT"]) if os.path.isabs(env.get("PYENV_ROOT", "")) else home / ".pyenv"
    data = Path(env["XDG_DATA_HOME"]) if os.path.isabs(env.get("XDG_DATA_HOME", "")) else home / ".local" / "share"
    containers = [pyenv / "versions", data / "uv" / "python"]
    if os.path.isabs(uv := env.get("UV_PYTHON_INSTALL_DIR", "")):
        containers.append(Path(uv))
    bases = [home / conda for conda in ("miniconda3", "anaconda3", "miniforge3", "mambaforge", ".conda")]
    containers += [base / "envs" for base in bases]
    return containers, bases


_INTERPRETER_RE = re.compile(r"(python|pypy)[0-9.]*\Z")


def _fixed_file(real: str, containers: Sequence[str], bases: Sequence[str]) -> bool:
    """Whether *real* (a resolved path) is a file no sandboxed run is expected to turn into a
    directory: one whose directory and every ancestor belong to another user and are not
    writable by this one (``/usr/bin/python3.12``), or an interpreter in the ``bin`` of an
    installation prefix under $HOME (interpreter_prefixes()). Anything else this user owns could
    be made writable again, and anything else in an installation (its site-packages) is written
    by sandboxed installs."""
    if not os.path.isfile(real):
        return False
    bindir = os.path.dirname(real)
    prefix = os.path.dirname(bindir)
    if (_INTERPRETER_RE.match(os.path.basename(real)) and os.path.basename(bindir) == "bin"
            and (prefix in bases or os.path.dirname(prefix) in containers)):
        return True
    directory = bindir
    while True:
        try:
            owner = os.stat(directory).st_uid
        except OSError:
            return False
        if owner == os.geteuid() or os.access(directory, os.W_OK):
            return False
        parent = os.path.dirname(directory)
        if parent == directory:
            return True
        directory = parent


def repository_changes(before: Mapping[Path, RepositoryEntries]) -> list[Path]:
    """The repositories that appeared or changed in each writable checkout since *before*
    (``repository_entries()`` of each, taken before the run); a checkout that cannot be read
    any more is one. Build code that plants one makes git run its config or hooks later, outside
    the sandbox, wherever the user next runs git there."""
    changed: list[Path] = []
    for checkout, entries in before.items():
        try:
            now = repository_entries(checkout)
        except OSError:
            changed.append(checkout)
            continue
        changed += [p for p, identity in now.items() if entries.get(p) != identity]
    return changed


def _inside_git_directory_message(cwd: Path, gitdir: Path) -> str:
    where = "is" if Path(os.path.realpath(cwd)) == gitdir else "is inside"
    return (f"The working directory {where} a git directory ({gitdir}); its hooks and config would be "
            "writable inside the sandbox and run outside it. Run the command from a checkout instead.")


def quarantine_repositories(planted: list[Path]) -> list[tuple[Path, Path | None, str | None]]:
    """Make git stop taking each of *planted* (repository_changes()) for a repository, at once,
    before anything is printed (a prompt or editor running git in that directory would run its
    config): a ``.git``, or a link out of the source, is renamed to ``<name>.pa-quarantine-<time>``
    (the link itself, never what it names); a bare-looking directory keeps its contents and its
    ``HEAD`` is renamed instead. Nothing else is moved: a checkout
    that could not be read is only reported. (path, where it went or None, why not or None)
    for each; the sandboxed command has exited, so nothing else is writing there."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out: list[tuple[Path, Path | None, str | None]] = []
    for p in planted:
        if p.name == ".git" or os.path.islink(p):
            src, dest = p, p.with_name(f"{p.name}.pa-quarantine-{stamp}")
        elif os.path.lexists(p / "HEAD") and not os.path.islink(p):
            src, dest = p / "HEAD", p / f"HEAD.pa-quarantine-{stamp}"
        else:
            out.append((p, None, "it could not be read"))
            continue
        try:
            if os.path.lexists(dest):
                raise FileExistsError(f"{dest} exists")
            os.rename(src, dest)
        except OSError as exc:
            out.append((p, None, str(exc)))
        else:
            out.append((p, dest, None))
    return out


_UNSAFE_PREFIXES: tuple[Path, ...] = (
    Path("/etc"),
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/lib"),
    Path("/lib64"),
    Path("/boot"),
    Path("/sys"),
    Path("/proc"),
    Path("/dev"),
)

# Credential and secret directories inside $HOME that the sandbox deliberately
# hides. Plugin-supplied extra paths must not re-expose these.
def credential_dirs() -> tuple[Path, ...]:
    home = Path.home()
    return (
        home / ".ssh",
        home / ".aws",
        home / ".gnupg",
        home / ".config" / "gcloud",
        home / ".netrc",
        home / ".git-credentials",
        home / ".azure",
        home / ".kube",
        home / ".docker",
    )


def sandbox_unavailable_reason() -> str | None:
    """Why no sandboxed command can run here under the selected isolation, or None.

    bwrap keeps its own check, by its module-level name so tests that patch it still apply.
    """
    try:
        mode = isolation.selected()
    except isolation.IsolationError as exc:
        return str(exc)
    if mode == isolation.BWRAP:
        return None if bwrap_available() else "bwrap (bubblewrap) is not installed"
    return isolation.unavailable_reason()


class WritableBinds(list[tuple[Path, Path]]):
    """The accepted (src, dest) writable-bind pairs, which are mounted, plus *deferred*.

    *deferred* holds rejected snapshots that could not be deleted at collection because they
    contain an accepted src (deleting them would delete it). They are never mounted: only the
    list's own items are. _cleanup_writable_binds() removes them after the pairs, so passing this
    object (not a copy of its items) to the final cleanup is what deletes them.
    """

    def __init__(self, pairs: Iterable[tuple[Path, Path]] = (), deferred: Iterable[tuple[Path, Path]] = ()) -> None:
        super().__init__(pairs)
        self.deferred: list[tuple[Path, Path]] = list(deferred)


def _collect_writable_binds(
    lang_registry: Any,
    flags_by_lang: dict[str, frozenset[str]],
    cwd: Path,
    targets: SandboxTargets,
    parsed_by_lang: Mapping[str, ParsedInstall | None],
) -> tuple[WritableBinds, list[str]]:
    """Collect (src, dest) writable-bind pairs and security warnings from all language modules.

    Returns ``(pairs, warnings)`` where *warnings* is a list of Rich markup
    strings to be printed by the caller via its console.  *parsed_by_lang* maps
    language name to the parsed command object for that language.  Languages
    absent from the mapping receive ``None`` (the correct value in shell mode
    and for cross-namespace calls).
    """
    result: list[tuple[Path, Path]] = []
    seen: set[tuple[Path, Path]] = set()
    warnings: list[str] = []
    rejected: list[tuple[Path, Path]] = []
    # Every snapshot the plugin being validated returned, until each is in result or rejected:
    # an interruption mid-list must remove those already accepted (still in valid_pairs) and those
    # not yet looked at, as well as everything before.
    pending: list[tuple[Path, Path]] = []
    try:
        for lang in lang_registry.all_languages():
            name = getattr(lang, "name", "?")
            lang_flags = flags_by_lang.get(name, frozenset())
            parsed = parsed_by_lang.get(name)
            _not_called = object()
            pairs: object = _not_called
            try:
                fn = getattr(lang, "configure_sandbox_writable", None)
                if callable(fn):
                    pairs = fn(parsed, cwd, lang_flags, targets)
            except Exception:
                log.warning(
                    "configure_sandbox_writable raised for lang=%s — skipping",
                    name,
                    exc_info=True,
                )
                pairs = _not_called
            if pairs is not _not_called:
                if not isinstance(pairs, list):
                    # Best effort: a tuple/set return may still carry snapshots.
                    # Arbitrary iterables (generators) are deliberately not
                    # consumed here; a plugin returning those is buggy.
                    if isinstance(pairs, (tuple, set, frozenset)):
                        _note_unrecognised(pairs, rejected)
                        for item in pairs:
                            _note_unrecognised(item, rejected)
                    log.warning(
                        "configure_sandbox_writable lang=%s returned %s, expected list — skipping",
                        name, type(pairs).__name__,
                    )
                    continue
                for item in pairs:
                    _note_unrecognised(item, pending)
                valid_pairs: list[tuple[Path, Path]] = []
                for entry in pairs:
                    if (
                        isinstance(entry, tuple)
                        and len(entry) == 2
                        and isinstance(entry[0], Path)
                        and isinstance(entry[1], Path)
                    ):
                        if not entry[0].is_absolute():
                            rejected.append(entry)
                            log.warning(
                                "configure_sandbox_writable lang=%s: src is not absolute, skipping: %s",
                                name, entry[0],
                            )
                        elif not entry[1].is_absolute():
                            rejected.append(entry)
                            log.warning(
                                "configure_sandbox_writable lang=%s: dest is not absolute, skipping: %s",
                                name, entry[1],
                            )
                        elif not _is_safe_writable_bind_src(entry[0]):
                            rejected.append(entry)
                            log.warning(
                                "configure_sandbox_writable lang=%s: src failed safety checks "
                                "(must be a pa- prefixed directory under tempdir), skipping: %s",
                                name, entry[0],
                            )
                        elif not _is_safe_writable_bind_dest(entry[1], cwd):
                            rejected.append(entry)
                            log.warning(
                                "configure_sandbox_writable lang=%s: dest failed safety checks "
                                "(must be strictly under $HOME, not a credential dir, and not overlapping the project dir): %s",
                                name, entry[1],
                            )
                        else:
                            try:
                                norm_key = (entry[0].resolve(strict=False), entry[1].resolve(strict=False))
                            except (OSError, RuntimeError):
                                norm_key = entry
                            if norm_key in seen:
                                rejected.append(entry)
                                log.warning(
                                    "configure_sandbox_writable lang=%s returned duplicate entry %r — skipping",
                                    name, entry,
                                )
                            else:
                                seen.add(norm_key)
                                valid_pairs.append(entry)
                    else:
                        _note_unrecognised(entry, rejected)
                        log.warning(
                            "configure_sandbox_writable lang=%s returned invalid entry %r "
                            "(expected (Path, Path) tuple) — skipping entry",
                            name, entry,
                        )
                result.extend(valid_pairs)
                pending.clear()  # each entry is now in result or rejected
                if valid_pairs:
                    try:
                        warn_fn = getattr(lang, "configure_sandbox_writable_warning", None)
                        if callable(warn_fn):
                            msg = warn_fn(parsed, cwd, lang_flags, targets)
                            if isinstance(msg, str) and msg:
                                warnings.append(msg)
                    except Exception:
                        log.warning(
                            "configure_sandbox_writable_warning raised for lang=%s — skipping",
                            name,
                            exc_info=True,
                        )
        # A rejected pair's src is a throwaway snapshot the plugin created and
        # the sandbox will never mount; delete it rather than leak credentials.
        # One that overlaps an accepted src cannot go yet (deleting an ancestor
        # would delete the accepted snapshot): it is removed with the accepted
        # pairs, by the caller's final _cleanup_writable_binds().
        now = _unshared_rejected(rejected, result)
        _cleanup_writable_binds(now)
        deferred = [p for p in _unshared_rejected(rejected, []) if p not in now]
    except BaseException:
        # Interrupted part-way: nothing will reach the caller's cleanup, so
        # delete the snapshots made so far (accepted, rejected and pending alike).
        # The accepted ones are going too, so an overlap protects nothing: only
        # the source safety checks apply (no accepted list to compare with).
        _cleanup_writable_binds(result + _unshared_rejected(rejected + pending, []))
        raise
    return WritableBinds(result, deferred), warnings


def _note_unrecognised(entry: object, rejected: list[tuple[Path, Path]]) -> None:
    """Record the leading Path of a malformed entry so its snapshot can be removed.

    Still subject to ``_unshared_rejected`` / ``_is_safe_writable_bind_src``.
    """
    if isinstance(entry, (tuple, list)) and entry and isinstance(entry[0], Path):
        rejected.append((entry[0], entry[0]))


def _unshared_rejected(
    rejected: list[tuple[Path, Path]], accepted: list[tuple[Path, Path]]
) -> list[tuple[Path, Path]]:
    """Rejected pairs whose src is safe to delete and overlaps no accepted src.

    Only a ``pa-`` prefixed directory under the temp dir qualifies
    (``_is_safe_writable_bind_src``); a buggy plugin cannot get an arbitrary
    path deleted by returning it in a rejected entry.
    """
    live: set[Path] = set()
    for src, _ in accepted:
        try:
            live.add(src.resolve(strict=False))
        except (OSError, RuntimeError):
            live.add(src)
    out: list[tuple[Path, Path]] = []
    for pair in rejected:
        src = pair[0]
        if not src.is_absolute() or not _is_safe_writable_bind_src(src):
            continue
        try:
            resolved = src.resolve(strict=False)
        except (OSError, RuntimeError):
            continue
        # Overlap either way protects an accepted src: deleting a rejected ancestor would delete it,
        # and deleting a rejected src inside it would truncate the snapshot before it is used.
        if any(a.is_relative_to(resolved) or resolved.is_relative_to(a) for a in live):
            continue
        out.append(pair)
    return out


def _cleanup_writable_binds(writable_binds: list[tuple[Path, Path]]) -> None:
    """Delete temp directories created by configure_sandbox_writable.

    Called in finally blocks to ensure cleanup regardless of how the run exits.
    Always resolves *src* before deletion so that a symlink returned by a plugin
    does not cause a silent leak (shutil.rmtree on a symlink removes the link
    but leaves the underlying directory intact).
    """
    pairs = list(writable_binds)
    if isinstance(writable_binds, WritableBinds):
        # After the accepted pairs: a deferred src contains one of them.
        pairs += writable_binds.deferred
    for _wb_src, _ in pairs:
        try:
            if not os.path.lexists(_wb_src):
                continue
            if _wb_src.is_symlink() and not _wb_src.exists():
                # Dangling symlink — target was removed; unlink the stale entry.
                try:
                    _wb_src.unlink()
                except OSError:
                    pass
                continue
            try:
                resolved = _wb_src.resolve(strict=False)
            except (OSError, RuntimeError):
                log.warning(
                    "configure_sandbox_writable: could not resolve src %s, skipping cleanup",
                    _wb_src,
                )
                continue
            if _is_safe_writable_bind_src(resolved):
                shutil.rmtree(resolved, ignore_errors=True)
                if _wb_src.is_symlink() and _wb_src != resolved:
                    try:
                        _wb_src.unlink()
                    except OSError:
                        pass
            else:
                log.warning(
                    "configure_sandbox_writable: refusing to delete src %s — "
                    "failed safety checks (must be a pa- prefixed directory under tempdir)",
                    _wb_src,
                )
        except OSError:
            log.warning(
                "configure_sandbox_writable: unexpected OSError during cleanup of %s, skipping",
                _wb_src,
                exc_info=True,
            )


_PA_WRITABLE_BIND_PREFIX = "pa-"


def _is_safe_writable_bind_src(src: Path) -> bool:
    """Return True if *src* resolves to a directory that is safe to delete.

    Three guards must all pass:
    1. *src* resolves to a path strictly under the system temp directory.
    2. The resolved path's final component starts with ``pa-`` — the prefix
       used by all package-alert mkdtemp calls — so that arbitrary paths under
       /tmp created by other processes are never eligible for deletion.
    3. The resolved path is a directory (``resolved.is_dir()``).

    Note: *src* itself may be a symlink.  ``_cleanup_writable_binds`` always
    resolves *src* before calling ``shutil.rmtree`` so that the underlying
    directory is deleted rather than just the symlink.
    """
    try:
        resolved = src.resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    try:
        tmp_root = Path(tempfile.gettempdir()).resolve()
    except (OSError, RuntimeError):
        return False
    if resolved == tmp_root or not resolved.is_relative_to(tmp_root):
        return False
    if not resolved.name.startswith(_PA_WRITABLE_BIND_PREFIX):
        return False
    return resolved.is_dir()


def _is_safe_writable_bind_dest(dest: Path, cwd: Path | None = None) -> bool:
    """Return True if *dest* is an acceptable writable-bind mount point.

    Writable binds overlay the sandbox's home tmpfs with credential or config
    directories.  To prevent plugins from punching writable holes into the
    read-only system filesystem or into arbitrary project paths, *dest* must:

    1. Be an absolute path.
    2. Resolve to a path strictly under the user's home directory — the only
       area where writable overlays are meaningful given the sandbox layout.
    3. Not be, be under, or be an ancestor of any entry in ``credential_dirs()``
       — overlaying a credential directory writably would re-expose secrets the
       sandbox deliberately hides.  Ancestor rejection (e.g. ``~/.config``)
       prevents writable overlays that would include a credential dir as a
       subdirectory.
    4. Not be, be under, or be an ancestor of *cwd* (the project directory) —
       writable_binds are applied after write_dirs in the bwrap command, so a
       plugin that targets the project tree could shadow it with a temp-dir
       overlay, bypassing lockfile scanning or restore on the host.

    Paths pointing to ``/``, ``/etc``, ``/usr``, the project directory,
    anywhere outside ``$HOME``, or any known credential directory are rejected.
    """
    if not dest.is_absolute():
        return False
    try:
        resolved = dest.resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    home = Path.home().resolve()
    if resolved == home or not resolved.is_relative_to(home):
        return False
    # The mount goes at *dest* as written (the backends do not resolve it), so that must be under
    # $HOME too: /tmp/link -> ~/x resolves under $HOME but would be mounted at /tmp/link.
    if isolation.home_relative(dest, home) is None:
        return False
    for cred in credential_dirs():
        try:
            cred_resolved = cred.resolve(strict=False)
        except (OSError, RuntimeError):
            continue
        if (
            resolved == cred_resolved
            or resolved.is_relative_to(cred_resolved)
            or cred_resolved.is_relative_to(resolved)
        ):
            return False
    if cwd is not None:
        try:
            cwd_resolved = cwd.resolve(strict=False)
        except (OSError, RuntimeError):
            cwd_resolved = None
        if cwd_resolved is not None and (
            resolved == cwd_resolved
            or resolved.is_relative_to(cwd_resolved)
            or cwd_resolved.is_relative_to(resolved)
        ):
            return False
    return True


def _is_safe_sandbox_path(p: Path, editable_roots: list[Path] | None = None) -> bool:
    """Return True if p is safe to bind into the sandbox as a writable or ro mount.

    Rejects the filesystem root, system directories, and credential directories
    inside $HOME that the sandbox deliberately hides. Callers log a warning and
    skip the path when this returns False.

    editable_roots is required: an empty list blocks all paths (fail closed).
    When non-empty, the path must be under one of those roots.
    """
    try:
        # strict=False so non-existent paths (e.g. pre-registered absent rollback
        # targets for fresh installs) are normalised rather than raising OSError.
        resolved = p.resolve(strict=False)
    except OSError:
        return False
    if resolved == Path("/"):
        return False
    for prefix in _UNSAFE_PREFIXES:
        if resolved == prefix or resolved.is_relative_to(prefix):
            return False
    for cred in credential_dirs():
        # Reject both the credential dir itself and any ancestor of it — mounting
        # a parent (e.g. $HOME or ~/.config) would re-expose the credential dir
        # as a subdirectory, defeating the sandbox's home tmpfs isolation.
        if resolved == cred or resolved.is_relative_to(cred) or cred.is_relative_to(resolved):
            return False
    # editable_roots must be explicitly configured — no roots means no editable installs allowed.
    # Treat individual root resolution failures as non-matches (fail closed).
    if not editable_roots:
        return False
    for root in editable_roots:
        try:
            if resolved.is_relative_to(root.resolve()):
                return True
        except OSError:
            pass
    return False


def _resolve_real_binary(argv: list[str]) -> list[str]:
    """Replace argv[0] with its .__pa_real original if a shim is installed."""
    if not argv:
        return argv
    # If argv[0] is a full path (from a shim passing $0), use it directly.
    # Otherwise fall back to shutil.which for bare tool names.
    p = Path(argv[0])
    tool_path = str(p) if p.is_absolute() else shutil.which(argv[0])
    if tool_path is None:
        return argv
    # Resolve symlinks before constructing the .__pa_real sibling — a layout
    # like python3 -> python (shim) has python.__pa_real, not python3.__pa_real.
    # Fall back to the unresolved path if resolve() raises (broken symlink, etc.)
    try:
        tool_resolved = Path(tool_path).resolve()
    except OSError:
        tool_resolved = Path(tool_path)
    real = tool_resolved.parent / f"{tool_resolved.name}{_PA_REAL_SUFFIX}"
    if real.exists():
        return [str(real)] + argv[1:]
    return argv


def _introduced_by_move(ctx: _Context, p: Path) -> bool:
    """True if `p` is a path a hook found only because the command's own
    options moved its project outside cwd — one that must NOT become writable.

    Compared on REAL paths: a lexical `cwd/../elsewhere` passes
    `is_relative_to(cwd)`, and a symlink inside the moved project can point
    anywhere. So `p` counts as introduced by the move when it does not really
    lie under cwd but does lie under the moved project, either as written or
    once resolved.
    """
    if ctx.project_dir == ctx.cwd:
        return False
    try:
        real = p.resolve()
        real_cwd = ctx.cwd.resolve()
    except (OSError, RuntimeError):
        return True
    if real.is_relative_to(real_cwd):
        return False
    project = ctx.project_dir
    return Path(os.path.normpath(p)).is_relative_to(project) or real.is_relative_to(project)


def _resolve_targets(ctx: _Context, console: Console | None = None) -> None:
    """Populate ctx.write_dirs and ctx.scan_targets from the parsed command."""
    ctx.write_dirs.append(ctx.cwd)
    if ctx.parsed is None:
        return
    lang = lang_registry.for_ecosystem(ctx.parsed.ecosystem)
    if lang is None:
        return
    try:
        resolve_fn = getattr(lang, "resolve_sandbox_targets", None)
        if callable(resolve_fn):
            # The environment the command installs into belongs to its
            # project (e.g. `<project>/.venv`), which uv's `--directory` or
            # `--project` can move away from cwd. This does not widen what is
            # writable: a site-packages directory found INSIDE the directory
            # passed here is left to that directory's own bind rather than
            # added to write_dirs, and only cwd is bound, so an install whose
            # project lies outside cwd still cannot write there.
            raw_result = resolve_fn(ctx.parsed, ctx.project_dir)
            if not isinstance(raw_result, SandboxTargets):
                return
            result = raw_result
            # Validate ALL paths returned by the language plugin before accepting
            # them — a malicious or buggy plugin could otherwise cause the runner
            # to expose credential dirs, snapshot sensitive data, or bind-mount
            # locations outside the legitimate editable roots.
            _safe_roots = [ctx.cwd, Path.home()]
            _lang_name = getattr(lang, "name", "?")
            for p in result.scan_targets:
                if _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.scan_targets.append(p)
                else:
                    log.warning(
                        "_resolve_targets: dropping unsafe scan_target %r from lang=%s",
                        str(p), _lang_name,
                    )
                    if console is not None:
                        console.print(
                            f"⚠ Unsafe scan path blocked: {p}",
                            style="bold yellow", markup=False,
                        )
            for p in result.write_dirs:
                if _introduced_by_move(ctx, p):
                    # The hook was pointed at a project the command's own
                    # options moved outside cwd; a path found there must not
                    # become writable, or the move would widen the sandbox
                    # (prepare_sandbox_env's paths get the same filter).
                    log.warning(
                        "_resolve_targets: not making %r writable — it lies in a "
                        "project outside the working directory", str(p),
                    )
                    continue
                if _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.write_dirs.append(p)
                else:
                    log.warning(
                        "_resolve_targets: dropping unsafe write_dir %r from lang=%s",
                        str(p), _lang_name,
                    )
                    if console is not None:
                        console.print(
                            f"⚠ Unsafe write path blocked: {p}",
                            style="bold yellow", markup=False,
                        )
            # Read-only overlays only narrow what is writable, so any absolute path is accepted.
            ctx.read_only_over_write += [
                p for p in getattr(result, "read_only_over_write", None) or []
                if isinstance(p, Path) and p.is_absolute()]
            for p in getattr(result, "backup_dirs", None) or []:
                if isinstance(p, Path) and _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.backup_dirs.append(p)
                else:
                    log.warning("_resolve_targets: dropping unsafe backup_dir %r from lang=%s", str(p), _lang_name)
                    ctx.unsafe_backup_dirs.append(p if isinstance(p, Path) else Path(str(p)))
                    if console is not None:
                        console.print(f"⚠ Unsafe backup path blocked: {p}", style="bold yellow", markup=False)
            ctx.stable_dirs += [p for p in getattr(result, "stable_dirs", None) or [] if isinstance(p, Path)]
            ctx.unscanned += [p for p in getattr(result, "unscanned", None) or [] if isinstance(p, Path)]
            ctx.write_files += [p for p in getattr(result, "write_files", None) or [] if isinstance(p, Path)]
            for p in getattr(result, "rollback_files", None) or []:
                if isinstance(p, Path) and _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.rollback_files.append(p)
                elif isinstance(p, Path):
                    log.warning("_resolve_targets: dropping unsafe rollback_file %r from lang=%s", str(p), _lang_name)
                    if console is not None:
                        console.print(f"⚠ Unsafe snapshot path blocked: {p}", style="bold yellow", markup=False)
            ctx.owner_checked += [p for p in getattr(result, "owner_checked", None) or [] if isinstance(p, Path)]
            ctx.owner_checks_incomplete |= getattr(result, "owner_checks_incomplete", False) is True
            ctx.owner_checked_fallbacks += [p for p in getattr(result, "owner_checked_fallbacks", None) or []
                                            if isinstance(p, Path)]
            for p in getattr(result, "transient_dirs", None) or []:
                if isinstance(p, Path) and _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.transient_dirs.append(p)
                elif isinstance(p, Path):
                    log.warning("_resolve_targets: dropping unsafe transient_dir %r from lang=%s", str(p), _lang_name)
                    if console is not None:
                        console.print(f"⚠ Unsafe writable path blocked: {p}", style="bold yellow", markup=False)
            ctx.transient_keep += [p for p in getattr(result, "transient_keep", None) or [] if isinstance(p, Path)]
            ctx.removable_envs += [p for p in getattr(result, "removable_envs", None) or [] if isinstance(p, Path)]
            for p in getattr(result, "env_parents", None) or []:
                if isinstance(p, Path) and _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.env_parents.append(p)
                else:
                    log.warning("_resolve_targets: dropping unsafe env_parent %r from lang=%s", str(p), _lang_name)
            for p in getattr(result, "snapshot_only_dirs", []):
                if _is_safe_sandbox_path(p, editable_roots=_safe_roots):
                    ctx.snapshot_only_dirs.append(p)
                else:
                    log.warning(
                        "_resolve_targets: dropping unsafe snapshot_only_dir %r from lang=%s",
                        str(p), _lang_name,
                    )
                    if console is not None:
                        console.print(
                            f"⚠ Unsafe snapshot path blocked: {p}",
                            style="bold yellow", markup=False,
                        )
            if console is not None:
                for w in result.warnings:
                    console.print(w, style="bold yellow", markup=False)
    except Exception:
        log.warning("resolve_sandbox_targets raised for lang=%s — skipping",
                    getattr(lang, "name", "?"), exc_info=True)


class _LockUnreadable:
    """Sentinel: lock file existed at snapshot time but its content could not be read
    (e.g. permission denied, symlink outside project root).  On restore this entry is
    skipped — we neither overwrite nor delete — to avoid data loss."""
    __slots__ = ()
    def __repr__(self) -> str:
        return "<LockUnreadable>"

_LOCK_UNREADABLE = _LockUnreadable()

def _restorable_lock_files() -> list[str]:
    """All lock/manifest file patterns to snapshot, restore, and check for containment.

    Includes every pattern advertised by language modules via lockfile_patterns(),
    including subdirectory variants (e.g. requirements/base.txt), so that
    _assert_scannable_lock_files_contained() covers exactly the same set that
    scan_project() will try to read.
    """
    lang_registry.load()
    seen: set[str] = set()
    result: list[str] = []
    for lang in lang_registry.all_languages():
        try:
            patterns = lang.lockfile_patterns()
        except Exception:
            log.warning(
                "lockfile_patterns raised unexpectedly for lang=%s — skipping language",
                getattr(lang, "name", "?"), exc_info=True,
            )
            continue
        for name in patterns:
            if name not in seen:
                seen.add(name)
                result.append(name)
    return result


def _scannable_lock_files() -> list[str]:
    """Lock file patterns that scan_project() may read — identical to restorable set."""
    return _restorable_lock_files()


def _assert_scannable_lock_files_contained(cwd: Path) -> str | None:
    """Check every existing scannable lock file in *cwd* resolves within the project.

    Returns the name of the first offending file, or ``None`` if all are safe.
    Used by both pre-flight and post-run scans before calling ``scan_project()``,
    which follows symlinks unconditionally via ``read_text()``.
    """
    project_root = cwd.resolve()
    for name in _scannable_lock_files():
        p = cwd / name
        if not p.exists() and not p.is_symlink():
            continue
        try:
            resolved = p.resolve()
        except OSError:
            return name
        if not resolved.is_relative_to(project_root):
            return name
    return None


def _snapshot_npmrc(root: Path) -> bytes | None:
    """The project's .npmrc as it is now (None when absent or unreadable), for reading pre-run lock snapshots."""
    try:
        return safe_read.read_bytes(root / ".npmrc")
    except OSError:
        return None


def _snapshot_lock_files(
    cwd: Path, *, allow_external_lockfiles: bool = False
) -> dict[Path, bytes | None | _LockUnreadable]:
    """Snapshot all known restorable lock files under *cwd*.

    Return values per entry:
    - ``bytes``            — file existed and was readable; content stored.
    - ``None``             — file was genuinely absent (no directory entry at all);
                             restore should delete it if created during the run.
    - ``_LOCK_UNREADABLE`` — file had a directory entry (regular file, symlink, etc.)
                             but content could not be read (broken symlink, permission
                             error, or target outside project root); restore skips it
                             to avoid data loss.

    Symlinks whose resolved target lies outside *cwd* are recorded as
    ``_LOCK_UNREADABLE`` unless *allow_external_lockfiles* is True, which relaxes
    the check for monorepo / editable-install setups where lock files may
    legitimately live elsewhere.
    """
    project_root = cwd.resolve()
    result: dict[Path, bytes | None | _LockUnreadable] = {}
    for name in _restorable_lock_files():
        p = cwd / name
        # Use lstat() rather than exists() so that a broken symlink (inode present
        # but target missing) is treated as _LOCK_UNREADABLE rather than None.
        # FileNotFoundError from lstat() means the path truly does not exist.
        try:
            p.lstat()
        except FileNotFoundError:
            result[p] = None
            continue
        except OSError:
            # Other lstat failures (e.g. permission on parent dir) — treat as
            # unreadable rather than absent to avoid accidental deletion on restore.
            log.warning("Cannot stat lock file, skipping snapshot: %s", p)
            result[p] = _LOCK_UNREADABLE
            continue
        # Path has a directory entry (file, symlink, etc.).  Apply the containment
        # check before reading so we never follow external symlinks.
        if not allow_external_lockfiles:
            try:
                resolved = p.resolve()
            except OSError:
                log.warning("Cannot resolve lock file path, skipping snapshot: %s", p)
                result[p] = _LOCK_UNREADABLE
                continue
            if not resolved.is_relative_to(project_root):
                log.warning(
                    "Lock file resolves outside project directory, skipping snapshot: %s -> %s",
                    p,
                    resolved,
                )
                result[p] = _LOCK_UNREADABLE
                continue
        try:
            result[p] = safe_read.read_bytes(p)
        except OSError:
            result[p] = _LOCK_UNREADABLE
    return result


def _resolves_within(path: Path, root: Path) -> bool:
    """Whether *path*, its links followed, lies inside *root* (its links followed too)."""
    try:
        return path.resolve(strict=True).is_relative_to(root.resolve(strict=True))
    except (OSError, RuntimeError):
        return False


def _drop_removed_envs(ctx: _Context, console: Console, before: dict[Path, list[str] | None]) -> None:
    """Leave out of the post-run scan each target the run removed together with its whole
    environment, one of ctx.removable_envs (``pipx manifest sync --prune`` uninstalling a tool its
    manifest, read before the run, does not declare): nothing was installed there. Only while
    every directory the run added to that environment's parent (*before* lists its entries
    before the run) is scanned too. Any other vanished target keeps failing the run: an
    environment the command installs into cannot be moved out of the scan's sight."""
    for target in list(ctx.scan_targets):
        if os.path.lexists(target):
            continue
        for parent in ctx.env_parents:
            if target == parent or not target.is_relative_to(parent):
                continue
            env = parent / target.relative_to(parent).parts[0]
            names_before, names_now = before.get(parent), entry_names(parent)
            if (env not in ctx.removable_envs or os.path.lexists(env)
                    or names_before is None or names_now is None):
                break
            added = [parent / n for n in set(names_now) - set(names_before)
                     if (parent / n).is_symlink() or (parent / n).is_dir()]
            if all(any(t.is_relative_to(d) for t in ctx.scan_targets) for d in added):
                ctx.scan_targets.remove(target)
                console.print(f"[dim]{env} was removed by the command: nothing to scan there[/dim]")
            break


def _restore_install_targets(
    backend: SandboxBackend,
    snapshots: dict[Path, InstallSnapshot],
    console: Console,
    backups: list[dir_backup.DirBackup] | None = None,
    guard: _AncestryGuard | None = None,
    files: Mapping[Path, _RecordState] | None = None,
) -> bool:
    """Restore all install targets. Returns True if all succeeded, False if any failed.

    A snapshot inside a directory backed up whole (*backups*) is not restored itself: the backup,
    put back last, replaces that whole directory. Each of *files* (SandboxTargets.rollback_files)
    gets its saved state back (_restore_file()), unless a backup or snapshot covers it. With *guard*, a snapshot or backup below a
    directory the run replaced is not restored (nothing is deleted or written through it) and is
    reported. A backup that cannot be put back is kept, and its location printed."""
    ok = True
    covered = [b.target for b in backups or []]
    for path, snap in snapshots.items():
        if any(path == t or path.is_relative_to(t) for t in covered):
            continue
        if guard is not None and (why := _snapshot_guard_problem(guard, path, snap)) is not None:
            console.print(f"✗ {path} not restored: {why}.", style="bold red", markup=False)
            ok = False
            continue
        try:
            target_ok = backend.restore_install_target(path, snap, console)
            if not target_ok:
                ok = False
        except Exception:
            log.warning("Failed to restore install target: %s", path, exc_info=True)
            console.print(f"✗ Failed to restore install target: {path}", style="bold red", markup=False)
            console.print("  The install target may be partially modified — inspect and clean up manually.", style="yellow")
            ok = False
    for path, before in (files or {}).items():
        if any(path.is_relative_to(t) for t in [*covered, *snapshots]):
            continue
        if guard is not None and (why := guard.problem(path)) is not None:
            console.print(f"✗ {path} not restored: {why}.", style="bold red", markup=False)
            ok = False
            continue
        try:
            _restore_file(path, before)
        except OSError as exc:
            console.print(f"✗ Failed to restore {path}: {exc}", style="bold red", markup=False)
            ok = False
    # Every backup goes back before any link is checked: a link in one may lead into another
    # (a pipx venv's python into its standalone Python), which must hold what it did first.
    put_back: list[dir_backup.DirBackup] = []
    for b in backups or []:
        if guard is not None and (why := guard.problem(b.target)) is not None:
            b.keep = True
            console.print(f"✗ {b.target} not restored: {why}.", style="bold red", markup=False)
            console.print(f"  Its backup is kept in {b.copy / 'tree'}.", style="yellow", markup=False)
            ok = False
            continue
        try:
            dir_backup.put_back(b)
        except OSError as exc:
            b.keep = True
            console.print(f"✗ Failed to restore {b.target}: {exc}", style="bold red", markup=False)
            console.print(f"  Its backup is kept, for inspection, in {b.copy / 'tree'}.", style="yellow", markup=False)
            ok = False
        else:
            put_back.append(b)
    for b in put_back:
        try:
            dir_backup.check_links(b)
        except OSError as exc:
            b.keep = True
            console.print(f"✗ Failed to restore {b.target}: {exc}", style="bold red", markup=False)
            console.print(f"  Its backup is kept, for inspection, in {b.copy / 'tree'}.", style="yellow", markup=False)
            ok = False
        else:
            console.print(f"✓ Restored {b.target.name} from its backup", style="dim", markup=False)
    return ok


def _changed_lock_files(
    cwd: Path, lock_snapshots: dict[Path, bytes | None | _LockUnreadable], *, allow_external_lockfiles: bool = False,
) -> list[Path]:
    """The scannable lock files a sandbox run changed (or may have: unreadable states count as changed)."""
    scannable = {cwd / name for name in _scannable_lock_files()}
    changed = []
    for p, before in lock_snapshots.items():
        if p not in scannable:
            continue
        if isinstance(before, _LockUnreadable):
            # Pre-run state was unknown; treat as changed — err on the side of caution.
            changed.append(p)
        elif before is None:
            # File was absent before the run; if any directory entry exists now
            # (including broken symlinks) it was created during the run.
            if p.exists() or p.is_symlink():
                changed.append(p)
        else:
            # Before reading, verify the path hasn't been replaced by an
            # external symlink during the sandbox run.  p.read_bytes() follows
            # symlinks, so an attacker-placed symlink would otherwise let the
            # sandbox read arbitrary files outside the project.
            if not allow_external_lockfiles and p.is_symlink():
                try:
                    resolved = p.resolve()
                except OSError:
                    resolved = None
                if resolved is None or not resolved.is_relative_to(cwd.resolve()):
                    log.warning(
                        "Lock file replaced by external symlink during sandbox run, "
                        "treating as changed without reading: %s",
                        p,
                    )
                    changed.append(p)
                    continue
            try:
                if safe_read.read_bytes(p) != before:
                    changed.append(p)
            except OSError:
                log.warning("Could not read lock file after sandbox run: %s", p)
                changed.append(p)  # treat as changed — err on the side of caution
    return changed


_LockRoot = tuple[str, tuple[int, int] | None]


def _lock_root(path: Path) -> _LockRoot:
    """Where *path* resolves, and the directory there (device and inode; None if it is missing,
    as a lock-file directory the command creates is)."""
    real = os.path.realpath(path)
    try:
        st = os.stat(real)
    except OSError:
        return real, None
    return real, (st.st_dev, st.st_ino)


def _restore_lock_files(
    snapshots: dict[Path, bytes | None | _LockUnreadable],
    cwd: Path,
    console: Console,
    *,
    root_before: _LockRoot | None = None,
) -> None:
    # The project root as it was when the snapshots were taken (_lock_root()): if the command
    # replaced it, or a directory above it, with a link, or put another directory in its place,
    # the snapshots would be written over another directory's lock files.
    if root_before is not None:
        real, identity = _lock_root(cwd)
        if real != root_before[0] or (root_before[1] is not None and identity != root_before[1]):
            console.print(f"✗ {cwd} is no longer the directory {root_before[0]} was; its lock files "
                          "were not restored.", style="bold red", markup=False)
            return
    # Check the *parent directory* (not the resolved symlink target) to decide
    # whether it is safe to operate on this path.  unlink() and rename() act on
    # the directory entry itself without following symlinks, so a containment
    # check on the parent is both necessary and sufficient.  This check is
    # unconditional because it guards the host filesystem, not the sandboxed
    # package manager — allow_external_lockfiles does not apply.
    project_root = cwd.resolve()
    restored = []
    for path, content in snapshots.items():
        if isinstance(content, _LockUnreadable):
            # Pre-run state was unknown; skip to avoid accidental data loss.
            continue
        try:
            parent_resolved = path.parent.resolve()
        except OSError:
            log.warning("Cannot resolve parent directory during lock file restore, skipping: %s", path)
            continue
        if not parent_resolved.is_relative_to(project_root):
            log.warning(
                "Lock file parent directory resolves outside project, skipping restore: %s",
                path,
            )
            continue
        try:
            if content is None:
                # Was absent pre-run; remove whatever appeared, including symlinks
                # and directories.  lstat() detects broken symlinks that exists()
                # would miss.  If the sandbox created a directory at this path
                # (e.g. an attacker replacing a lock file with a directory to
                # frustrate restore), unlink() would raise IsADirectoryError so we
                # fall back to rmtree().  These are known lock-file paths that must
                # be regular files, so removing any unexpected directory is correct.
                try:
                    path.lstat()
                    try:
                        path.unlink()
                    except IsADirectoryError:
                        shutil.rmtree(path)
                    restored.append(path.name)
                except FileNotFoundError:
                    pass
            else:
                # Write to a securely-created temp file in the same directory,
                # then atomically rename into place.  mkstemp() uses O_CREAT|O_EXCL
                # so it never follows an existing symlink.  rename() replaces the
                # destination directory entry without following symlinks, so an
                # attacker-placed symlink at `path` is overwritten by a regular file
                # rather than the content going to the symlink's target.
                fd, tmp_str = tempfile.mkstemp(dir=path.parent, prefix=".pa-restore-")
                tmp = Path(tmp_str)
                try:
                    # os.fdopen takes ownership of fd; the context manager flushes
                    # and closes it, guaranteeing all bytes are written (no partial
                    # write) before we rename into place.
                    with os.fdopen(fd, "wb") as fobj:
                        fd = -1  # fdopen takes ownership; don't close twice
                        fobj.write(content)
                    tmp.rename(path)
                    restored.append(path.name)
                except Exception:
                    if fd != -1:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    raise
                finally:
                    tmp.unlink(missing_ok=True)
        except OSError:
            log.warning("Failed to restore lock file: %s", path)
    if restored:
        console.print(f"[yellow]Restored lock file(s) to pre-install state: {', '.join(restored)}[/yellow]")






def _collect_new_packages(
    scan_targets: list[Path],
    snapshots: dict[Path, InstallSnapshot],
    ecosystem: str | None,
    *,
    non_public: set[tuple[str, str, str | None, Path]] | None = None,
    scored_locally: set[tuple[str, str, str | None, Path]] | None = None,
) -> list[tuple[str, str, str | None, Path]]:
    """Return (ecosystem, name, version, scan_root) for packages that appeared
    since the snapshot.

    Those the language marks as not from the public registry
    (``PackageSpec.from_public_registry``) are also added to *non_public*:
    their source is still scanned, but nothing is looked up by their name.
    Copies of one (ecosystem, name, version) collapse into one entry, so it is kept
    out of lookups only when every copy is non-public. Risk scoring is decided
    separately: an entry is added to *scored_locally* when any copy is non-public or
    of unknown source (``PackageSpec.source_unknown``), and is then scored on its
    source alone, since public popularity and age may not be that copy's.

    *scan_root* is the directory whose walk detected the package — site-packages
    for Python, node_modules for Node. It is retained because post-install source
    heuristics need it to locate the extracted package on disk
    (_resolve_installed_dir); without it, PythonLanguage.resolve_package_dir
    returns None and every source-code signal is unreachable.
    """
    new: list[tuple[str, str, str | None, Path]] = []
    seen_public: set[tuple[str, str, str | None, Path]] = set()
    for target in scan_targets:
        snap = snapshots.get(target)
        before: set[Path] = snap.path_set() if snap is not None else set()
        # For symlink-root targets the snapshot walked the real directory, so
        # the before set uses real-dir paths. Walk the same real directory for
        # the after set so both sets are in the same namespace.
        walk_root = snap.scan_root(target) if snap is not None else target
        if not walk_root.exists():
            if snap is not None and snap.existed:
                # Exception: a broken symlink pre-run (root_symlink set, target absent)
                # legitimately produces a missing walk_root. If the install didn't create
                # the target either, this is a no-op — nothing was installed.
                was_broken_symlink = (
                    getattr(snap, "root_symlink", None) is not None
                    and not getattr(snap, "root_symlink_target_existed", True)
                )
                if not was_broken_symlink:
                    raise SandboxScanError(
                        f"Post-run scan target is missing after the install: {walk_root}\n"
                        "Cannot safely scan for new packages — treating as scan failure."
                    )
            continue
        # Guard: os.walk follows a symlink at the root even with followlinks=False.
        # If a sandboxed install replaced walk_root with a symlink, we would
        # traverse an attacker-controlled location. Refuse to walk symlink roots.
        if walk_root.is_symlink():
            raise SandboxScanError(
                f"Post-run scan target was replaced by a symlink during the install: {walk_root}\n"
                f"Cannot safely scan for new packages — treating as scan failure."
            )
        if not walk_root.is_dir():
            # A non-directory entry (file, FIFO, socket, etc.) at the scan root
            # causes os.walk() to yield nothing, silently bypassing detection.
            raise SandboxScanError(
                f"Post-run scan target is not a directory: {walk_root}\n"
                "Cannot safely scan for new packages — treating as scan failure."
            )
        # Use os.walk(followlinks=False) to match the snapshot's behaviour —
        # rglob() follows symlinks, which would cause false-positive new-package
        # detections for paths under symlinked subdirectories that the snapshot
        # intentionally skipped.
        after: set[Path] = set()

        def _scan_onerror(err: OSError, walk_root: Path = walk_root) -> None:
            raise SandboxScanError(
                f"Post-run scan of {walk_root} failed: {err}\n"
                "Cannot safely detect new packages — treating as scan failure."
            )

        for dirpath, dirnames, filenames in os.walk(walk_root, followlinks=False, onerror=_scan_onerror):
            dp = Path(dirpath)
            for name in dirnames:
                after.add(dp / name)
            for name in filenames:
                after.add(dp / name)
        new_paths = after - before
        langs = (
            [lang_registry.for_ecosystem(ecosystem)]
            if ecosystem is not None
            else list(lang_registry.all_languages())
        )
        for lang in langs:
            if lang is None:
                continue
            try:
                detect_fn = getattr(lang, "detect_new_packages", None)
                if callable(detect_fn):
                    pkg_specs = detect_fn(new_paths, walk_root)
                    for ps in (
                        [s for s in pkg_specs if isinstance(s, PackageSpec)]
                        if isinstance(pkg_specs, list)
                        else []
                    ):
                        entry = (ps.ecosystem, ps.name, ps.version, walk_root)
                        # One from a private registry, git or a local path is not the public
                        # package of that name: its source is scanned, its name not looked up.
                        if scored_locally is not None and (
                                getattr(ps, "from_public_registry", True) is False
                                or getattr(ps, "source_unknown", False) is True):
                            scored_locally.add(entry)
                        if getattr(ps, "from_public_registry", True) is False:
                            if non_public is not None and entry not in seen_public:
                                non_public.add(entry)
                        else:
                            seen_public.add(entry)
                            if non_public is not None:
                                non_public.discard(entry)
                        new.append(entry)
            except Exception:
                log.warning("detect_new_packages raised for lang=%s — skipping",
                            getattr(lang, "name", "?"), exc_info=True)
    # Deduplicate preserving order, keyed on the full tuple including scan_root.
    # The same (ecosystem, name, version) installed under two distinct scan
    # roots is two separate on-disk copies — e.g. a project venv and a nested
    # tool's own venv both pulling in the same version — and each is scored
    # independently by _post_scan_risk via _resolve_installed_dir(..., scan_root,
    # ...). Keying on identity alone (dropping scan_root) collapsed those into
    # one entry, silently skipping every copy after the first: a compromised
    # second copy would never be inspected. Keying on the full tuple still
    # collapses true duplicates — the same package detected twice under the
    # same scan_root, e.g. by more than one language plugin's detect_new_packages.
    seen: set[tuple[str, str, str | None, Path]] = set()
    result = []
    for pkg in new:
        if pkg not in seen:
            seen.add(pkg)
            result.append(pkg)
    return result


