from __future__ import annotations

import asyncio
import atexit
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Collection
from dataclasses import dataclass
from importlib.metadata import version as _pkg_version
from pathlib import Path
from typing import cast

import typer
from rich.console import Console
from rich.table import Table

from packagealert.config import load_config
from packagealert.daemon_pid import (
    PID_FILE,
    check_already_running,
    is_started_by_systemd,
)
from packagealert.logging_setup import configure_logging
from packagealert.osv.remediation import fixed_versions_of
from packagealert.plugins.registry import plugin_registry
from packagealert.safe_output import make_console, strip_control

log = logging.getLogger(__name__)

# Sentinel for "attribute absent entirely", so a getattr() shape check can tell
# a missing field apart from one legitimately set to None.
_MISSING = object()

app = typer.Typer(
    name="package-alert",
    help="package-alert: Real-time developer security monitor for Python, Node.js, and PHP packages.",
)
console = make_console()

_update_thread: threading.Thread | None = None
_atexit_registered = False


def _pipx_venvs_candidates() -> list[Path]:
    """pipx's venvs directory, wherever pipx itself puts it (_pipx_home_exact())."""
    from packagealert.parsers.process_args import _pipx_home_exact

    return [_pipx_home_exact() / "venvs"]


def _uv_tool_dirs_candidates() -> list[Path]:
    """uv's tool directory, wherever uv itself puts it (_uv_tool_dir_exact())."""
    from packagealert.parsers.process_args import _uv_tool_dir_exact

    return [_uv_tool_dir_exact()]


def _exe_is_under(candidates: list[Path]) -> bool:
    # Do NOT resolve symlinks — venv Pythons are symlinks to the system Python,
    # so resolve() would return /usr/bin/pythonX.Y and break the path check.
    # Normalise both exe and candidates with absolute() so relative paths (e.g.
    # from PIPX_HOME or UV_TOOL_DIR) match correctly regardless of call site.
    exe = Path(sys.executable).absolute()
    abs_candidates = [c.absolute() for c in candidates]
    for candidate in abs_candidates:
        try:
            exe.relative_to(candidate)
            return True
        except ValueError:
            continue
    return False


def _is_pipx_install() -> bool:
    return _exe_is_under(_pipx_venvs_candidates())


def _is_uv_tool_install() -> bool:
    return _exe_is_under(_uv_tool_dirs_candidates())


def _is_interactive() -> bool:
    return sys.stderr.isatty()


def _daemon_cmdline(pid: int) -> list[str] | None:
    """Return the original command line of *pid* by reading /proc/<pid>/cmdline, or None on error."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        return [arg.decode(errors="replace") for arg in raw.rstrip(b"\x00").split(b"\x00")]
    except OSError:
        return None


schedule_app = typer.Typer(help="Manage projects registered for scheduled scans.")
app.add_typer(schedule_app, name="schedule")

scans_app = typer.Typer(help="List and display completed scheduled scan results.")
app.add_typer(scans_app, name="scans")

from packagealert.cli.languages_cmd import languages_app

app.add_typer(languages_app, name="languages")

from packagealert.cli.setup_cmd import cooldown_app, setup_app

app.add_typer(setup_app, name="setup")
app.add_typer(cooldown_app, name="cooldown")

from datetime import UTC

from packagealert.cli.plugins import central_app

app.add_typer(central_app, name="central")

from packagealert.cli.fix_cmd import fix as _fix_command

app.command("fix")(_fix_command)

_cfg_option = typer.Option(None, "--config", "-c", help="Path to config TOML file.")

_verbose: bool = False
_plugin_commands_registered: bool = False


def _config_path_from_argv() -> Path | None:
    """Extract --config / -c <path> from sys.argv without a full parse.

    Used during early plugin registration so that plugins enabled via
    ``pa --config <path> <cmd>`` have their CLI sub-apps registered.
    Handles all three forms: ``--config PATH``, ``--config=PATH``, ``-c PATH``,
    and ``-cPATH``.
    """
    import sys
    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg in ("--config", "-c"):
            if i + 1 < len(args):
                return Path(args[i + 1])
        elif arg.startswith("--config="):
            value = arg[len("--config="):]
            if value:
                return Path(value)
        elif arg.startswith("-c") and len(arg) > 2:
            return Path(arg[2:])
    return None


def _register_plugin_commands() -> None:
    """Load enabled plugin entry points and register their CLI sub-apps.

    Called once from the Typer callback so that config I/O and plugin imports
    happen at command invocation time, not at module import time.  Reads
    --config / -c from sys.argv so that plugins enabled via a non-default
    config file also get their commands registered.
    """
    global _plugin_commands_registered
    if _plugin_commands_registered:
        return
    _plugin_commands_registered = True
    import logging as _logging

    from packagealert.config import read_enabled_plugins as _read_enabled_plugins
    from packagealert.plugins.registry import _load_entry_points as _lep
    argv_config = _config_path_from_argv()
    if argv_config is not None:
        argv_config = _apply_config_veto(argv_config, _read_enabled_plugins, _lep, warn=False)
    _enabled_plugin_names = set(_read_enabled_plugins(argv_config))
    for _name, _cls in plugin_registry.load_classes(only=_enabled_plugin_names).items():
        try:
            for _plugin_app in _cls.get_cli_commands():
                app.add_typer(_plugin_app)
        except Exception:
            _logging.getLogger(__name__).warning(
                "Failed to register CLI commands for plugin %r", _name, exc_info=True
            )


@app.callback()
def _main(verbose: bool = typer.Option(False, "--verbose", "-v", help="Show log output on the console.")):
    global _verbose, _update_thread, _atexit_registered
    _verbose = verbose
    _register_plugin_commands()

    if not _is_interactive():
        return

    from packagealert.update_check import check_and_cache, is_cache_stale, read_notice

    notice = read_notice()
    if notice:
        make_console(stderr=True).print(f"[dim yellow]{notice}[/dim yellow]")

    stale = is_cache_stale()

    if stale and _update_thread is None:
        def _bg():
            asyncio.run(check_and_cache())

        _update_thread = threading.Thread(target=_bg, daemon=True)
        _update_thread.start()

        if not _atexit_registered:
            def _join():
                if _update_thread is not None:
                    _update_thread.join(timeout=2.0)
            atexit.register(_join)
            _atexit_registered = True


def _apply_config_veto(
    config: Path,
    read_enabled_plugins,
    load_entry_points,
    *,
    warn: bool = True,
) -> Path | None:
    """Return config if no enabled plugin vetoes it, None if vetoed.

    Two-pass strategy to ensure default-config veto plugins are checked before
    any candidate-config-only plugin code is imported:
    1. Resolve default-config enabled plugins; if any veto, return None immediately
       without importing anything from the candidate config.
    2. Only if pass 1 is clear: resolve plugins newly introduced by the candidate
       and check those for vetoes too.
    """
    default_enabled = set(read_enabled_plugins(None))
    default_classes = load_entry_points(only=default_enabled)
    for name, cls in default_classes.items():
        try:
            vetoes = cls.refuses_config_override()
        except Exception:
            log.warning("Plugin %r raised in refuses_config_override — treating as veto", name, exc_info=True)
            vetoes = True
        if vetoes:
            if warn:
                make_console(stderr=True).print(
                    f"Warning: --config ignored because plugin '{name}' "
                    "enforces central policy.",
                    style="yellow",
                )
            return None

    candidate_only = set(read_enabled_plugins(config)) - default_enabled
    candidate_classes = load_entry_points(only=candidate_only)
    for name, cls in candidate_classes.items():
        try:
            vetoes = cls.refuses_config_override()
        except Exception:
            log.warning("Plugin %r raised in refuses_config_override — treating as veto", name, exc_info=True)
            vetoes = True
        if vetoes:
            if warn:
                make_console(stderr=True).print(
                    f"Warning: --config ignored because plugin '{name}' "
                    "enforces central policy.",
                    style="yellow",
                )
            return None

    return config


def _load(config: Path | None, *, daemon: bool = False):
    if config is not None:
        from packagealert.config import read_enabled_plugins as _rep
        from packagealert.plugins.registry import _load_entry_points as _lep
        config = _apply_config_veto(config, _rep, _lep)
    cfg = load_config(config)
    configure_logging(cfg.log if daemon else cfg.cli_log, verbose=_verbose)
    if not daemon:
        plugin_registry.load(cfg, config_path=config)
    return cfg, config


@app.command()
def daemon(
    config: Path | None = _cfg_option,
    background: bool = typer.Option(False, "--background", "-b", help="Daemonise: fork into the background and return immediately."),
):
    """Start the package-alert monitoring daemon."""
    from packagealert.daemon import Daemon, check_already_running
    existing_pid = check_already_running()
    if existing_pid:
        console.print(f"[red]Daemon is already running (pid {existing_pid}). Exiting.[/red]")
        raise typer.Exit(1)

    if background:
        # Double-fork so the daemon is fully detached from the terminal.
        pid = os.fork()
        if pid > 0:
            console.print(f"[dim]Daemon started in background (pid {pid}).[/dim]")
            raise typer.Exit(0)
        os.setsid()
        pid2 = os.fork()
        if pid2 > 0:
            os._exit(0)
        # Redirect stdio so the detached process has no terminal handles.
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
        os.close(devnull)

    cfg, effective_config_path = _load(config, daemon=True)
    d = Daemon(cfg, config_path=effective_config_path)
    asyncio.run(d.run())


@app.command()
def status(
    config: Path | None = _cfg_option,
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
):
    """Show daemon running state, recent alerts, and configuration summary."""
    # Skips configure_logging intentionally — status is a read-only diagnostic check
    from packagealert.cli.status import gather_status, render_status
    data = asyncio.run(gather_status(config))
    render_status(data, as_json=json_output)


@app.command("scan-cache")
def scan_cache(config: Path | None = _cfg_option):
    """Scan package manager caches for malicious packages."""
    cfg, _ = _load(config)
    asyncio.run(_run_scan_cache(cfg))


async def _run_scan_cache(cfg):
    from datetime import datetime

    from packagealert.alerts.terminal import alert_malicious
    from packagealert.languages import registry as lang_registry
    from packagealert.models.events import (
        PackageEvent,
        normalise_ecosystem,
        normalise_package_name_for,
    )
    from packagealert.osv.cache import OsvCache
    from packagealert.osv.client import OsvClient
    from packagealert.storage.db import open_db

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    osv_client = OsvClient(cfg.osv)
    osv_cache = OsvCache(db, cfg.osv)
    found = 0
    # Packages whose OSV lookup could not be completed. A degraded result
    # may be missing advisories, so without counting it the final "N malicious
    # package(s) found" line reads as a clean result for packages that were
    # never actually checked — see OsvResult.degraded.
    osv_failures = 0
    # Command-level dedup by (canonical ecosystem, name, version) — NOT just
    # by glob-matched path, which the per-cache_dir `seen` set below already
    # covers. classify_cache_file() deliberately classifies a source-build
    # wheel as its own event even when its sdists-v*/pypi/<name>/<version>
    # ancestor directory also independently classifies (see that method's
    # own dual-classification comment) — both are real, DIFFERENT paths, so
    # the path-only `seen` set never catches this. Without this, a single
    # malicious sdist build was queried and alerted on TWICE (once for the
    # version-dir path, once for the completed .whl path) — alert_malicious()
    # called twice, `found` incremented twice, and the printed count
    # overstated how many distinct malicious packages were actually found —
    # confirmed empirically. Scoped across the WHOLE scan (every language,
    # every cache_dir), not reset per language/dir, since two different
    # roots or plugins could in principle glob-match paths that classify to
    # the same package/version too.
    seen_packages: set[tuple[str, str, str]] = set()

    lang_registry.load()
    for lang in lang_registry.all_languages():
        try:
            globs = lang.cache_file_globs()
            cache_dirs = lang.cache_paths()
            # Both are duck-typed, third-party-implementable hooks, so a
            # plugin can return a malformed shape instead of raising — and
            # neither is validated by the type checker at runtime. Validated
            # HERE, inside this same try, so a malformed return is isolated to
            # this one plugin exactly like a raised exception already is.
            # Without it the failure escaped this guard and aborted the WHOLE
            # scan-cache command, leaving every other language unscanned:
            # cache_paths() -> None failed at `cache_dirs + poll_only_dirs`
            # (TypeError), a non-Path element at `cache_dir.exists()`
            # (AttributeError), and a non-str glob inside cache_dir.glob()
            # (TypeError) — all confirmed empirically. Mirrors
            # CacheMonitor._discover_dirs_by()'s identical validation.
            if not isinstance(globs, list) or not all(isinstance(g, str) for g in globs):
                raise TypeError(
                    f"cache_file_globs() must return list[str], got {globs!r}"
                )
            if not isinstance(cache_dirs, list) or not all(
                isinstance(d, Path) for d in cache_dirs
            ):
                raise TypeError(
                    f"cache_paths() must return list[Path], got {cache_dirs!r}"
                )
        except Exception:
            log.warning(
                "cache_file_globs/cache_paths raised unexpectedly, or returned a "
                "malformed result, for lang=%s — skipping",
                getattr(lang, "name", "?"), exc_info=True,
            )
            continue
        if not globs:
            continue
        # scan-cache is a one-shot glob-and-classify pass, not a recursive
        # inotify watch — poll_only_cache_paths() roots exist only to avoid
        # the COST of a permanent recursive watch (see
        # CacheMonitor._poll_cache_dirs()), which doesn't apply here, so
        # they're included in the same one-shot scan as cache_paths(). This
        # is a SEPARATE try/except from cache_file_globs()/cache_paths()
        # above — an optional plugin hook must degrade to "unavailable"
        # (an empty list here) on failure without discarding the required
        # cache_paths() roots already retrieved successfully for this same
        # language (see CacheMonitor._discover_poll_only_cache_dirs() and
        # sandbox/cooldown.py's publication_date_parse() for the same
        # isolation pattern applied to other optional hooks) — confirmed
        # empirically that lumping both into one try/except skipped this
        # language's scan entirely, discarding real, already-resolved
        # cache_paths() artifacts, whenever only the optional hook raised.
        try:
            poll_only_fn = getattr(lang, "poll_only_cache_paths", None)
            # poll_only_cache_paths() is duck-typed, not a LanguageBase
            # Protocol member (see its comment in languages/base.py), so its
            # return type is unknown to the type checker — cast() is only a
            # type-checker hint here, not a runtime check, so a malformed
            # return (None, or a list with non-Path elements) is validated
            # explicitly below, inside this same try, rather than trusted.
            # Without it, None survived straight past this try/except (it's
            # not an exception) and only failed later at `cache_dirs +
            # poll_only_dirs` (TypeError, list + None) or a non-Path
            # element only failed later at `cache_dir.exists()`
            # (AttributeError, str has no such method) — both unguarded,
            # aborting the entire scan-cache command instead of degrading
            # this one language's optional hook to "unavailable" the way a
            # raised exception already does — confirmed empirically.
            poll_only_dirs = cast("list[Path]", poll_only_fn()) if callable(poll_only_fn) else []
            if not isinstance(poll_only_dirs, list) or not all(
                isinstance(p, Path) for p in poll_only_dirs
            ):
                raise TypeError(
                    f"poll_only_cache_paths() must return list[Path], got {poll_only_dirs!r}"
                )
        except Exception:
            log.warning(
                "poll_only_cache_paths raised unexpectedly, or returned a malformed result, "
                "for lang=%s — treating as unavailable",
                getattr(lang, "name", "?"), exc_info=True,
            )
            poll_only_dirs = []
        cache_dirs = cache_dirs + poll_only_dirs
        for cache_dir in cache_dirs:
            if not cache_dir.exists():
                continue
            seen: set[Path] = set()
            for glob in globs:
                for entry in cache_dir.glob(glob):
                    if entry in seen:
                        continue
                    seen.add(entry)
                    try:
                        metadata = lang.classify_cache_file(entry)
                    except Exception:
                        log.warning(
                            "classify_cache_file raised unexpectedly for lang=%s path=%s — skipping",
                            getattr(lang, "name", "?"), entry, exc_info=True,
                        )
                        continue
                    if not metadata:
                        continue
                    # PackageMetadata is a plain dataclass with no
                    # validation, and classify_cache_file() is a
                    # duck-typed, third-party-implementable hook — so a
                    # plugin can hand back an object that is not
                    # metadata-shaped at all (missing name/ecosystem/
                    # version outright), or one whose fields are not
                    # strings. Both must be checked HERE, before ANY
                    # field is dereferenced: reading metadata.version
                    # first to skip unversioned entries raised
                    # AttributeError for an attribute-less object, which
                    # escaped the per-entry try/except around
                    # classify_cache_file() above (that guards the CALL,
                    # not the returned value) and aborted the WHOLE
                    # command, leaving every remaining language and cache
                    # dir unscanned — confirmed empirically.
                    #
                    # The string check matters for the same reason:
                    # normalise_package_name_for() documents itself as
                    # never raising, but that holds only for a string —
                    # with a non-string the plugin hook raises (caught and
                    # logged, as designed) and then the FALLBACK raises on
                    # the same value and escapes. metadata.ecosystem is
                    # equally exposed via the .lower() fallback below.
                    # Skip just this entry instead.
                    # version is legitimately `str | None` on
                    # PackageMetadata, so None is a well-formed "no version
                    # resolved" answer, not a malformed one — it is allowed
                    # through this shape check and skipped quietly below.
                    if not (
                        isinstance(getattr(metadata, "name", None), str)
                        and isinstance(getattr(metadata, "ecosystem", None), str)
                        and isinstance(getattr(metadata, "version", _MISSING), str | None)
                    ):
                        log.warning(
                            "classify_cache_file returned malformed metadata for "
                            "lang=%s path=%s (name=%r ecosystem=%r version=%r) — skipping",
                            getattr(lang, "name", "?"), entry,
                            getattr(metadata, "name", None),
                            getattr(metadata, "ecosystem", None),
                            getattr(metadata, "version", None),
                        )
                        continue
                    # An entry with no resolvable version is a normal,
                    # well-formed outcome (not malformed), so it is skipped
                    # quietly rather than warned about.
                    if not metadata.version:
                        continue
                    # Canonicalise exactly as the daemon does. Lowercasing here wrote
                    # rows keyed "nuget" while the daemon wrote "NuGet" for the same
                    # package, so the two paths could not read each other's cache
                    # entries and clear-cache could only ever find one of them.
                    try:
                        cache_eco = normalise_ecosystem(metadata.ecosystem)
                    except ValueError:
                        cache_eco = metadata.ecosystem.lower()
                    # Normalise the NAME too, not just the ecosystem, and use
                    # that one canonical value for the dedup key, both OSV
                    # lookups and the event below. PackageMetadata is a plain
                    # dataclass with no validation, so a plugin may return a
                    # name in any spelling — PythonLanguage normalises its
                    # own, but NodeLanguage's cacache index-key branch returns
                    # whatever the key held, unlowercased. PackageEvent
                    # normalises `package_name` via this same helper, so a raw
                    # key here meant two spellings of ONE package (npm
                    # "Express"/"express", or PyPI "foo_bar"/"foo-bar") missed
                    # each other in seen_packages and were queried and alerted
                    # twice — both alerts displaying the SAME normalised name,
                    # since the event normalised what the key had not.
                    # Confirmed empirically. normalise_package_name_for() is
                    # the shared, ecosystem-specific entry point (PEP 503
                    # separator collapsing for PyPI, lowercase-only for npm so
                    # "socket.io" is not rewritten) and never raises.
                    cache_name = normalise_package_name_for(cache_eco, metadata.name)
                    package_key = (cache_eco, cache_name, metadata.version)
                    if package_key in seen_packages:
                        continue
                    seen_packages.add(package_key)
                    result = await osv_cache.get(cache_eco, cache_name, metadata.version)
                    if result is None:
                        results = await osv_client.batch_query([(cache_eco, cache_name, metadata.version)])
                        if results:
                            result = results[0]
                            # Never cache a degraded (failed-lookup) result — see
                            # OsvResult.degraded.
                            if not result.degraded:
                                await osv_cache.set(
                                    cache_eco, cache_name, metadata.version, result
                                )
                    if result is not None and result.degraded:
                        osv_failures += 1
                        # A partial result can still carry a MAL- advisory
                        # that parsed — an authoritative positive, so it must
                        # still alert rather than be skipped as unchecked.
                        if not result.has_malicious:
                            continue
                    if result and result.has_malicious:
                        # Reuses the SAME canonical value the dedup key and
                        # both OSV lookups used, rather than calling
                        # normalise_ecosystem() a second time — that second
                        # call could only ever disagree with the first, and
                        # it ran AFTER seen_packages.add() had claimed the
                        # key, so on ValueError it `continue`d and a later,
                        # differently spelled ecosystem for the same package
                        # that WOULD canonicalise was skipped as a duplicate
                        # and never alerted.
                        #
                        # Still guarded: cache_eco falls back to a plain
                        # .lower() for an unregistered ecosystem (so the OSV
                        # cache key matches the daemon's), which
                        # PackageEvent's own validator then rejects. Let
                        # that escape and one misbehaving plugin would abort
                        # the WHOLE scan, losing every remaining language's
                        # results — log and skip just this entry instead.
                        try:
                            ev = PackageEvent(
                                ecosystem=cache_eco,
                                # Already canonical (see above); PackageEvent's
                                # own validator would apply the identical rule,
                                # so this just keeps the alerted name consistent
                                # with the key and the OSV lookups.
                                package_name=cache_name,
                                version=metadata.version,
                                source="cache",
                                manager="unknown",
                                project_path=None,
                                timestamp=datetime.now(UTC),
                            )
                        except Exception:
                            log.warning(
                                "Could not build a PackageEvent for %s/%s@%s "
                                "(from lang=%s) — skipping this entry",
                                cache_eco, cache_name, metadata.version,
                                getattr(lang, "name", "?"), exc_info=True,
                            )
                            continue
                        alert_malicious(ev, result)
                        found += 1

    if osv_failures:
        console.print(
            f"[yellow]⚠ OSV lookup unavailable for {osv_failures} package(s) — "
            f"these were NOT checked for advisories[/yellow]"
        )
    console.print(f"Scan complete. [bold red]{found}[/bold red] malicious package(s) found.")
    await osv_client.aclose()
    await db.close()


@app.command()
def query(
    package: str = typer.Argument(..., help="Package name"),
    version: str | None = typer.Argument(None, help="Package version"),
    ecosystem: str = typer.Option("pypi", "--ecosystem", "-e", help="OSV ecosystem identifier, e.g. pypi, npm, packagist, maven, crates.io, rubygems, nuget, go."),
    config: Path | None = _cfg_option,
):
    """Query OSV for a specific package."""
    cfg, _ = _load(config)
    asyncio.run(_run_query(cfg, ecosystem, package, version))


async def _run_query(cfg, ecosystem: str, package: str, version: str | None):
    from packagealert.osv.cache import OsvCache
    from packagealert.osv.client import OsvClient
    from packagealert.storage.db import open_db

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    client = OsvClient(cfg.osv)
    cache = OsvCache(db, cfg.osv)

    result = await cache.get(ecosystem, package, version)
    if result is None:
        results = await client.batch_query([(ecosystem, package, version)])
        result = results[0] if results else None
        # Never cache a degraded (failed-lookup) result — see OsvResult.degraded.
        if result and not result.degraded:
            await cache.set(ecosystem, package, version, result)

    if result is not None and result.degraded and not result.advisories:
        # A degraded result's advisory list is incomplete, so an empty one is
        # "unknown", not "clean" — reporting it green would tell the user the
        # package is safe when OSV never gave a usable answer. See
        # OsvResult.degraded.
        console.print(
            f"[bold yellow]OSV lookup unavailable for {ecosystem}/{package}"
            f"{' ' + version if version else ''}[/bold yellow]"
        )
        console.print(
            "  The query could not be completed: OSV was unreachable, stayed "
            "rate-limited after retries, returned an error, or sent a response "
            "that could not be parsed. This is NOT a clean result."
        )
    elif result and result.advisories:
        if result.degraded:
            # Partial: the advisories below parsed and are real, but OSV's
            # response also held entries that could not be read.
            console.print(
                "[bold yellow]OSV returned a partially malformed response — "
                "the advisories below are real, but others may be missing."
                "[/bold yellow]"
            )
        for adv in result.advisories:
            colour = "red" if adv.is_malicious else "yellow"
            label = "[MALICIOUS]" if adv.is_malicious else "[VULN]"
            console.print(f"[bold {colour}]{label} {adv.id}[/bold {colour}] https://osv.dev/vulnerability/{adv.id}")
            if adv.summary:
                console.print(f"  Summary:  {adv.summary}")
            if adv.details:
                console.print(f"  Details:  {adv.details.strip()}")
            if adv.severity:
                console.print(f"  Severity: {adv.severity}")
            if adv.aliases:
                console.print(f"  Aliases:  {', '.join(adv.aliases)}")
    else:
        console.print(
            f"[green]No advisories found for {ecosystem}/{package}"
            f"{' ' + version if version else ''}[/green]"
        )

    await client.aclose()
    await db.close()


@app.command()
def alerts(
    limit: int = typer.Option(50, "--limit", "-n", help="Number of recent alerts to show"),
    config: Path | None = _cfg_option,
):
    """Show recent alerts from the database."""
    cfg, _ = _load(config)
    asyncio.run(_run_alerts(cfg, limit))


async def _run_alerts(cfg, limit: int):
    import datetime as dt

    from packagealert.storage.db import open_db

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    table = Table(title="Recent Alerts")
    table.add_column("Package", style="bold")
    table.add_column("Ecosystem")
    table.add_column("Version")
    table.add_column("Advisory / Score")
    table.add_column("Project Path")
    table.add_column("Time")

    async with db.execute(
        "SELECT * FROM alerts ORDER BY alerted_at DESC LIMIT ?", (limit,)
    ) as cur:
        rows = await cur.fetchall()

    for row in rows:
        ts = dt.datetime.fromtimestamp(row["alerted_at"]).isoformat(timespec="seconds")  # local time for display
        advisory_or_score = row["advisory_id"] or (
            f"risk:{row['risk_score']}" if row["risk_score"] else ""
        )
        table.add_row(
            row["package_name"],
            row["ecosystem"],
            row["version"] or "",
            advisory_or_score,
            row["project_path"] or "",
            ts,
        )

    console.print(table)
    await db.close()


_SEVERITY_COLOUR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
}


def _severity_colour(adv) -> str:
    if adv.severity:
        return _SEVERITY_COLOUR.get(adv.severity.upper(), "yellow")
    return "red" if adv.is_malicious else "yellow"


_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


# At most this many recommended-version age lookups at once: each cache miss
# opens its own registry connection, so a scan with many vulnerable packages
# must not open them all together. The same bound the risk pass uses.
_RECOMMENDATION_AGE_CONCURRENCY = 10


async def _publication_age(db, ecosystem: str, name: str, version: str) -> float | None:
    """Age in days of one package version, or None when its publication date is unknown.

    Reads and fills the same publication cache the `pa run` cooldown gate uses.
    """
    import time as _time

    from packagealert.languages import registry as lang_registry
    from packagealert.sandbox.cooldown import fetch_publication_date
    from packagealert.storage.db import get_publication_date, store_publication_date

    lang_registry.load()
    lang = lang_registry.for_ecosystem(ecosystem)
    if lang is None:
        return None
    try:
        url = lang.publication_date_url(name, version)
    except Exception:
        log.warning("publication_date_url raised for lang=%s pkg=%s", getattr(lang, "name", "?"), name, exc_info=True)
        return None
    if not isinstance(url, str):
        return None
    cached = await get_publication_date(db, ecosystem=ecosystem, package=name, version=version)
    if cached == "miss":
        fetched = await fetch_publication_date(url, ecosystem=ecosystem, version=version)
        if isinstance(fetched, float):
            await store_publication_date(db, ecosystem=ecosystem, package=name, version=version, published_at=fetched)
        elif fetched == "not_found":
            await store_publication_date(db, ecosystem=ecosystem, package=name, version=version, published_at=None)
        cached = fetched
    if not isinstance(cached, float):
        return None
    return (_time.time() - cached) / 86400


async def _recommendation_ages(db, groups) -> dict[tuple[str, str, str], float]:
    """Age in days of each package's recommended version, keyed (ecosystem, package, version).

    Best effort: a version whose publication date cannot be found is simply
    absent, so it is shown without a cooldown mark rather than failing the scan.
    Lookups run at most _RECOMMENDATION_AGE_CONCURRENCY at a time, cache reads
    and writes included.
    """
    wanted = [
        (g.ecosystem, g.package, g.recommendation.version)
        for g in groups
        if g.recommendation is not None and g.recommendation.version
    ]
    sem = asyncio.Semaphore(_RECOMMENDATION_AGE_CONCURRENCY)

    async def _bounded(ecosystem: str, name: str, version: str) -> float | None:
        async with sem:
            return await _publication_age(db, ecosystem, name, version)

    ages = await asyncio.gather(*(_bounded(*w) for w in wanted), return_exceptions=True)
    return {w: a for w, a in zip(wanted, ages) if isinstance(a, float)}


def _cooldown_note(group, ages: dict | None, cooldown_days: int | None) -> str:
    """'' or a note that the recommended version is still inside the cooldown period."""
    rec = group.recommendation
    if not ages or cooldown_days is None or rec is None or not rec.version:
        return ""
    age = ages.get((group.ecosystem, group.package, rec.version))
    if age is None or age >= cooldown_days:
        return ""
    return f"in cooldown: published {age:.1f} days ago (cooldown {cooldown_days}d)"


def _recommendation_text(group) -> tuple[str, str]:
    """(text, style) for a package's upgrade advice line."""
    rec = group.recommendation
    if rec is None:
        # Installed version unknown or unorderable: list every fix OSV gave.
        fixes = sorted({v for f in group.findings for v in fixed_versions_of(f)})
        return (f"fixed in: {', '.join(fixes)}", "green") if fixes else ("no fixed version known", "yellow")
    if rec.version is None:
        return "no fixed version known", "yellow"
    total = len(group.advisories)
    open_count = len(group.unfixed_advisories())
    scope = f"fixes all {total}" if not open_count else f"fixes {total - open_count} of {total}"
    text = f"upgrade to {rec.version} ({scope})"
    if rec.major_upgrade:
        text += " — major version upgrade"
    return text, "green" if not open_count else "yellow"


def _open_advisory_ids(group) -> set[str]:
    """Ids of the merged advisories to mark as left open by the recommendation.

    Empty when there is no recommended version: the advice line already says
    no fix is known, so marking each row "not fixed by the recommended
    version" would describe a version that does not exist.
    """
    rec = group.recommendation
    if rec is None or not rec.version:
        return set()
    return {a.id for a in group.unfixed_advisories()}


def _advisory_colour(adv) -> str:
    """_severity_colour() for a merged remediation.Advisory."""
    if adv.severity:
        return _SEVERITY_COLOUR.get(adv.severity, "yellow")
    return "red" if adv.is_malicious else "yellow"


def _count_advisories(findings: list[dict]) -> tuple[int, int, int]:
    """(malicious, vulnerable, packages), counting aliases of one flaw once."""
    from packagealert.osv.remediation import group_findings

    groups = group_findings(findings)
    advisories = [a for g in groups for a in g.advisories]
    malicious = sum(1 for a in advisories if a.is_malicious)
    return malicious, len(advisories) - malicious, len(groups)


def _print_findings_by_package(
    out: Console,
    findings: list[dict],
    *,
    show_details: bool,
    ages: dict | None = None,
    cooldown_days: int | None = None,
) -> None:
    """Print findings grouped by package, each with one recommended upgrade.

    Findings that are aliases of one another (a GHSA and its PYSEC twin) are
    printed as one advisory, its other ids listed after it.

    Every value from an advisory is printed with markup=False: summaries and
    ids come from OSV and may contain square brackets.
    """
    from packagealert.osv.remediation import group_findings

    for i, group in enumerate(group_findings(findings)):
        if i:
            out.print()
        advisories = group.advisories
        malicious = any(a.is_malicious for a in advisories)
        worst = max(advisories, key=lambda a: (a.is_malicious, _SEVERITY_RANK.get(a.severity, 0)))
        n = len(advisories)
        out.print(
            f"{'[MALICIOUS]' if malicious else '[VULN]'} {group.package}@{group.version or 'unpinned'} — "
            f"{n} advisor{'y' if n == 1 else 'ies'}",
            style=f"bold {'red' if malicious else _advisory_colour(worst)}", markup=False, highlight=False,
        )
        text, style = _recommendation_text(group)
        out.print(f"  → {text}", style=style, markup=False, highlight=False, end="")
        note = _cooldown_note(group, ages, cooldown_days)
        out.print(f"  ⏳ {note}" if note else "", style="bold yellow", markup=False, highlight=False)

        unfixed = _open_advisory_ids(group)
        for adv in advisories:
            severity_tag = f" [{adv.severity}]" if adv.severity else ""
            summary_tag = f" — {adv.summary}" if adv.summary else ""
            also_tag = f" (also {', '.join(adv.other_ids)})" if adv.other_ids else ""
            out.print(
                f"    {'MALICIOUS ' if adv.is_malicious else ''}{adv.id}{severity_tag}{summary_tag}",
                style=_advisory_colour(adv), markup=False, highlight=False, end="",
            )
            out.print(also_tag, style="dim", markup=False, highlight=False, end="")
            out.print(
                " (no fix in the recommended version)" if adv.id in unfixed else "",
                style="yellow", markup=False, highlight=False,
            )
            if show_details:
                fixes = list(dict.fromkeys(
                    v for f in adv.findings for v in fixed_versions_of(f)
                ))
                if fixes:
                    out.print(f"      fixed in: {', '.join(fixes)}", style="dim", markup=False, highlight=False)
                details = adv.primary.get("details")
                if details:
                    out.print(f"      {str(details).strip()}", markup=False, highlight=False)
                for f in adv.findings:
                    if f.get("url"):
                        out.print(f"      {f['url']}", markup=False, highlight=False)


def _remediations_json(findings: list[dict], ages: dict | None, cooldown_days: int | None) -> list[dict]:
    """Per-package upgrade advice for the JSON output (see ``remediations_json``)."""
    from packagealert.osv.remediation import remediations_json

    return remediations_json(findings, ages, cooldown_days)


_RISK_LEVEL_COLOUR = {"critical": "red", "warning": "yellow", "info": "cyan"}


def _preflight_level(score: int, cfg, *, installed: bool = False) -> str:
    """Classify a scan risk score for display.

    Deliberately not `RiskReport.level`. That property's 40/70 boundaries are
    calibrated for the daemon, which scores with source-code signals available.
    Lock-file scanning is metadata-only (typosquat + low_popularity, ceiling ~40),
    so copying it labelled everything below 40 as "info" — including scores of
    25-39 that DO gate `pa run` via `sandbox.preflight_risk.risk_threshold`.
    Showing "info" beside a package that would be blocked misleads the reader.

    The `warning` boundary is mode-dependent. `--scan-installed` (*installed*)
    reads real extracted packages, so source-code heuristics contribute and the
    score range matches the post-install scan — `post_install_threshold` is the
    calibrated boundary there, not `risk_threshold`. `critical` stays at the
    daemon's boundary in both modes so the surfaces agree at the high end.
    """
    if score >= cfg.heuristics.critical_threshold:
        return "critical"
    pr = cfg.sandbox.preflight_risk
    warn_at = pr.post_install_threshold if installed else pr.risk_threshold
    if score >= warn_at:
        return "warning"
    return "info"


def _is_low_signal_risk(row: dict) -> bool:
    """True for rows whose only signal is a minimal low_popularity hit.

    On a large lock file most small legitimate libraries trip low_popularity at
    score 5. Such rows are hidden unless --details is passed. They can never have
    reached the pre-flight risk threshold, so suppression is display-only.
    """
    signals = row.get("signals") or []
    return (
        len(signals) == 1
        and signals[0]["name"] == "low_popularity"
        and signals[0]["score"] <= 5
    )


def _print_risk_rows(console, risks: list[dict], *, show_details: bool, indent: str = "") -> None:
    """Print risk rows as scan-project's text output does: one line per package carrying the
    highest-scoring signal's reason, the full breakdown with --details, low-signal rows
    hidden (and counted) without it."""
    if not risks:
        return
    shown = _visible_risks(risks, show_details=show_details)
    suppressed = len(risks) - len(shown)
    if shown:
        console.print(f"\n{indent}[bold]Risk signals ({len(shown)}):[/bold]")
        for r in shown:
            colour = _RISK_LEVEL_COLOUR.get(r["level"], "cyan")
            version = r["version"] or "unpinned"
            console.print(
                f"{indent}[RISK {r['score']}] {r['level']:<8} {r['package']}@{version}"
                f"{_primary_reason(r)}",
                style=colour,
                markup=False,
                highlight=False,
            )
            # The breakdown adds each signal's name and score — the attribution behind the
            # composite total — which the one-clause summary does not carry.
            if show_details:
                for s in r["signals"]:
                    console.print(
                        f"{indent}    - {s['name']} ({s['score']}): {s['reason']}",
                        style="dim",
                        markup=False,
                        highlight=False,
                    )
    if suppressed:
        console.print(
            f"[dim]{indent}  ({suppressed} low-signal row(s) hidden — use --details to show)[/dim]"
        )


def _visible_risks(risks: list[dict], *, show_details: bool) -> list[dict]:
    """Filter risk rows for display. Shared by the text and HTML renderers.

    Low-signal rows are hidden unless --details is passed. JSON deliberately does
    not use this — it is a machine contract and always carries every row.
    """
    if show_details:
        return list(risks)
    return [r for r in risks if not _is_low_signal_risk(r)]


# Display priority for the one-line summary reason. Score alone is the wrong
# ordering: low_popularity ("not found on deps.dev", 20) outscores a distance-2
# typosquat ("resembles 'requests'", 15), so picking by score hides *which*
# package is being impersonated — the single most actionable fact in the row, and
# the normal shape for distance-2 squats. Naming the target always wins.
_REASON_PRIORITY = {"typosquat": 2, "low_popularity": 1}


def _primary_reason(row: dict) -> str:
    """Return the most actionable signal reason as an inline suffix.

    One clause, not all of them: concatenating every reason pushed the line past
    140 characters, and the two signals largely restate each other. Selection is
    by display priority first (see _REASON_PRIORITY) and score second, so the
    impersonated package name survives the truncation. `--details` adds the full
    per-signal breakdown with names and individual scores.
    """
    signals = row.get("signals") or []
    candidates = [s for s in signals if (s.get("reason") or "").strip()]
    if not candidates:
        return ""
    best = max(
        candidates,
        key=lambda s: (_REASON_PRIORITY.get(s.get("name", ""), 0), s.get("score", 0)),
    )
    return f" — {best['reason'].strip()}"


def _installed_dir_resolver(root: Path, site_packages: list[Path] | None = None):
    """Build (path_resolver, manifest_warning_resolver) for score_packages, for a scan root.

    *path_resolver* is a (ecosystem, name, version) -> list[list[Path]] resolver.
    Returns a list of candidate groups, not a flat list of paths: the same name
    and version can be installed in more than one environment, and
    `score_packages` scores every group independently and keeps the
    highest-scoring report so a compromised copy cannot hide behind a clean
    sibling. Within one environment, a distribution can own more than one
    directory (e.g. `google/auth` and `google/oauth2` for a namespace-package
    distribution) — those belong in the *same* group, scored together as one
    candidate, rather than competing with each other for the max. An empty list
    degrades that package to metadata-only scoring.

    *manifest_warning_resolver* is a (ecosystem, name, version) -> str | None
    resolver carrying each package's manifest-integrity warning (see
    LanguageBase.resolve_package_dir_manifest_warning) — an aggregate across
    every environment checked, not tied to whichever candidate group wins the
    score competition, since a corrupt manifest in one environment must not be
    concealed by a healthy copy scoring higher in another. Populated as a side
    effect of *path_resolver* resolving the same package's environments, cached
    per (ecosystem, name, version) so the manifest lookup is not repeated.

    Both are built together, and only used by `--scan-installed`, where
    packages are enumerated from a real venv/site-packages or node_modules and
    the extracted source is readable. Delegate to the runner's
    `_resolve_installed_dir`, which handles both ecosystems and enforces that
    the resolved paths stay within the scanned tree.

    The site-packages lookup is done once here rather than per package.
    """
    from packagealert.languages.python import all_installed_site_packages
    from packagealert.sandbox.runner import _resolve_installed_dir, _resolves_copies

    # Uses the language module's own discovery so the resolver searches exactly the
    # environments detect_installed_packages found the packages in — a divergent
    # list here silently dropped source-code signals for env/.env. All candidates
    # are kept: detection aggregates across multiple venvs, so stopping at the
    # first would miss a package shadowed by an earlier empty environment.
    # A caller that already knows the environment (a pipx app or uv tool, `pa scan-tools`)
    # names its site-packages; otherwise the project's own are discovered.
    site_packages_dirs = all_installed_site_packages(root) if site_packages is None else site_packages

    # `[None]` when no venv exists, so the loop still runs once for ecosystems that
    # ignore site_packages_dir (Node derives node_modules from project_path).
    candidates = site_packages_dirs or [None]

    # Populated by resolve() and read back by resolve_manifest_warning() for the
    # same (ecosystem, name, version) key — score_packages always resolves paths
    # before the manifest warning for a given package (see its `one()`), so the
    # entry is guaranteed present by the time it is read.
    manifest_warnings: dict[tuple[str, str, str | None], str | None] = {}

    def resolve(ecosystem: str, name: str, version: str | None) -> list[list[Path]]:
        # Both hints are stated explicitly: *root* is the project root (Node reads
        # project_path/node_modules) and each site-packages dir is where Python
        # packages may live. Passing project_path avoids relying on
        # scan_root.parent, which is only the project root for node_modules.
        # No ecosystem branch is needed: each language module takes the hint it
        # uses and ignores the other, so one loop serves both.
        #
        # Every environment's group is returned, not the first: the same name and
        # version can be installed in several environments, and nothing in
        # (ecosystem, name, version) distinguishes those copies. Returning only
        # one would let a compromised copy in another environment be scored as
        # clean. Each environment's own directories stay together as one group,
        # since they are one distribution's own files, not competing candidates.
        groups: list[list[Path]] = []
        warning: str | None = None
        for env_site_packages in candidates:
            resolved, env_warning = _resolve_installed_dir(
                ecosystem, name, root, env_site_packages,
                project_path=root, version=version,
            )
            if resolved and _resolves_copies(ecosystem):
                # Independent copies (pnpm's store): each is its own candidate.
                groups.extend([d] for d in resolved if [d] not in groups)
            elif resolved and resolved not in groups:
                groups.append(resolved)
            # First non-None warning across environments wins — a corrupt
            # manifest anywhere is worth surfacing, and nothing distinguishes
            # which environment's warning is "more important" than another's.
            if warning is None and env_warning:
                warning = env_warning
        manifest_warnings[(ecosystem, name, version)] = warning
        return groups

    def resolve_manifest_warning(ecosystem: str, name: str, version: str | None) -> str | None:
        return manifest_warnings.get((ecosystem, name, version))

    return resolve, resolve_manifest_warning


async def _risk_pass(
    cfg,
    db,
    to_query: list,
    *,
    skip: bool = False,
    root: Path | None = None,
    installed: bool = False,
    local_only: Collection[tuple[str, str, str | None]] = (),
    site_packages: list[Path] | None = None,
) -> tuple[list[dict], int]:
    """Score *to_query* with the heuristic risk engine. Packages whose
    (ecosystem, name, version) is in *local_only* are scored on their source alone,
    with nothing looked up by their name.

    Returns (risk rows sorted by descending score, failure count).

    Never raises, and the guarantee covers the *whole* pass — imports, registry
    loading (which executes third-party plugin entry points), client and engine
    construction, scoring, teardown, and row building. Risk scoring is additive
    information layered on top of the OSV results; a failure anywhere in it
    degrades to "no scores" and must never prevent the findings from rendering.
    On failure the affected packages are counted as unscored so the omission is
    reported rather than silently swallowed.
    """
    if skip or not cfg.heuristics.enabled or not to_query:
        return [], 0

    # Every stage below — imports, registry loading (which runs third-party plugin
    # entry points), client and engine construction, scoring, and teardown — is
    # inside the boundary. The contract above is unconditional: a failure anywhere
    # in the risk pass degrades to "no scores" and must never stop the OSV
    # findings from rendering.
    pop_client = None
    try:
        from rich.progress import BarColumn, Progress, TextColumn

        from packagealert.analyzers.risk import RiskEngine
        from packagealert.heuristics.top_packages import TopPackagesCache
        from packagealert.languages import registry as lang_registry
        from packagealert.osv.popularity import PopularityCache, PopularityClient
        from packagealert.scoring import score_packages

        lang_registry.load()
        pop_client = PopularityClient(lang_registry.popularity_ecosystem_map())
        engine = RiskEngine(
            cfg.heuristics,
            pop_client=pop_client,
            pop_cache=PopularityCache(db),
            top_packages_cache=TopPackagesCache(db=db, cfg=cfg.heuristics),
            db=db,
            cooldown_period_days=cfg.sandbox.cooldown.period_days,
        )

        keys = [(p.ecosystem.lower(), p.name, p.version) for p in to_query]
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            transient=True,
            console=console,
        ) as progress:
            task = progress.add_task("Scoring packages", total=len(keys))
            # --scan-installed reads real extracted packages, so supply a
            # resolver and let the source-code heuristics contribute. Lock-file
            # mode has nothing on disk, so both resolvers stay None.
            resolver, manifest_warning_resolver = (
                _installed_dir_resolver(root, site_packages)
                if installed and root is not None
                else (None, None)
            )
            outcome = await score_packages(
                engine,
                keys,
                progress_cb=lambda: progress.advance(task),
                package_dir_resolver=resolver,
                manifest_warning_resolver=manifest_warning_resolver,
                local_only=frozenset(local_only),
            )
    except Exception:
        log.warning("Risk scoring pass failed — continuing without scores", exc_info=True)
        return [], len(to_query)
    finally:
        # Teardown is inside the boundary too: a close failure previously
        # propagated from this finally block even when scoring had succeeded.
        if pop_client is not None:
            try:
                await pop_client.aclose()
            except Exception:
                log.warning("Closing the popularity client failed", exc_info=True)

    # Row building is fail-open *per report*, matching score_packages' own per-package
    # guarantee. Wrapping the whole loop meant one malformed report — scoring.py stores
    # whatever engine.analyze returned without validating its type, so a plugin-supplied
    # engine can put an arbitrary object here — discarded every valid row already built
    # and reported every package as unscored, including genuinely high-scoring ones.
    rows: list[dict] = []
    row_failures = 0
    for (ecosystem, name, version), report in outcome.reports.items():
        try:
            if report.score <= 0:
                continue
            rows.append({
                "package": name,
                "ecosystem": ecosystem,
                "version": version,
                "score": report.score,
                "level": _preflight_level(report.score, cfg, installed=installed),
                "signals": [
                    {"name": s.name, "score": s.score, "reason": s.reason}
                    for s in report.signals
                ],
            })
        except Exception:
            log.warning(
                "Building the risk row for %s/%s failed — skipping that package",
                ecosystem, name, exc_info=True,
            )
            row_failures += 1

    try:
        rows.sort(key=lambda r: -r["score"])
    except Exception:
        # Only reachable if a row carries a non-comparable score, which the per-row
        # handler above would not have caught. Report unsorted rather than losing them.
        log.warning("Sorting risk rows failed — reporting them unsorted", exc_info=True)
    return rows, outcome.failures + row_failures


@app.command("scan-project")
def scan_project(
    path: Path = typer.Argument(Path("."), help="Project directory to scan."),
    scan_unpinned: bool = typer.Option(False, "--scan-unpinned", help="Query OSV for unpinned dependencies too."),
    scan_installed: bool = typer.Option(False, "--scan-installed", help="Scan venv/.venv or node_modules instead of lock files."),
    prod_only: bool = typer.Option(False, "--prod-only", help="Exclude dev dependencies from the scan. Mutually exclusive with --scan-installed. With --requirements, dev/prod is undetectable so all packages are included with a warning."),
    requirements: Path | None = typer.Option(None, "--requirements", "-r", help="Explicit requirements file to scan (overrides auto-detection)."),
    details: bool = typer.Option(False, "--details", "-d", help="Show full advisory details."),
    no_risk: bool = typer.Option(False, "--no-risk", help="Skip heuristic risk scoring (typosquat, popularity). Scoring is on by default."),
    no_yank: bool = typer.Option(False, "--no-yank", help="Skip checking locked versions for yanks (releases withdrawn by their maintainer). Not checked with --scan-installed."),
    fmt: str = typer.Option("text", "--format", "-f", help="Output format: text, json, html."),
    config: Path | None = _cfg_option,
):
    """Scan a project's lock files for malicious or vulnerable packages."""
    if fmt not in ("text", "json", "html", "browser"):
        console.print("[red]--format must be one of: text, json, html, browser[/red]")
        raise typer.Exit(1)
    if requirements is not None and scan_installed:
        console.print("[red]--requirements and --scan-installed are mutually exclusive[/red]")
        raise typer.Exit(1)
    if prod_only and scan_installed:
        console.print("[red]--prod-only and --scan-installed are mutually exclusive (installed environments have no dev/prod distinction)[/red]")
        raise typer.Exit(1)
    root = path.resolve()
    if requirements is not None:
        # Relative to the project root so that `-r requirements-lock.txt` works correctly
        # when PATH is not the current working directory. Links are left as named: pip
        # reads an include beside the file as it is named.
        requirements = root / requirements
        if not requirements.exists():
            console.print(f"[red]Requirements file not found: {requirements}[/red]")
            raise typer.Exit(1)
        if not requirements.is_file():
            console.print(f"[red]--requirements must be a file, not a directory: {requirements}[/red]")
            raise typer.Exit(1)
    cfg, _ = _load(config)
    asyncio.run(_run_scan_project(cfg, root, scan_unpinned, scan_installed, details, fmt, requirements=requirements, prod_only=prod_only, no_risk=no_risk, no_yank=no_yank))


@app.command("scan-tools")
def scan_tools(
    pipx: bool = typer.Option(False, "--pipx", help="Scan pipx apps."),
    uv: bool = typer.Option(False, "--uv", help="Scan uv tool environments."),
    details: bool = typer.Option(False, "--details", "-d", help="Show full advisory details."),
    no_risk: bool = typer.Option(False, "--no-risk", help="Skip heuristic risk scoring (typosquat, popularity). Scoring is on by default."),
    fmt: str = typer.Option("text", "--format", "-f", help="Output format: text, json, html, browser."),
    config: Path | None = _cfg_option,
):
    """Scan pipx apps and uv tool environments for malicious or vulnerable packages (both, unless --pipx or --uv)."""
    if fmt not in ("text", "json", "html", "browser"):
        console.print("[red]--format must be one of: text, json, html, browser[/red]")
        raise typer.Exit(1)
    from packagealert.cli.scan_tools import run_scan_tools

    managers = tuple(m for m, on in (("pipx", pipx), ("uv", uv)) if on) or ("pipx", "uv")
    cfg, _ = _load(config)
    asyncio.run(run_scan_tools(cfg, managers, fmt, details, no_risk))


async def _query_osv_findings(cfg, db, packages: list) -> tuple[list[dict], int]:
    """Look *packages* up in OSV and return (findings, osv_failures).

    One finding dict per advisory. A degraded (failed or partial) lookup is
    counted in osv_failures but NOT skipped: a partial result's advisories
    that did parse are real findings. Degraded results are never cached — see
    OsvResult.degraded: that would record an OSV outage as a clean verdict for
    the whole osv_cache TTL.
    """
    from packagealert.osv.cache import OsvCache
    from packagealert.osv.client import OsvClient

    osv_client = OsvClient(cfg.osv)
    osv_cache = OsvCache(db, cfg.osv)
    findings: list[dict] = []
    osv_failures = 0
    try:
        batch_size = 50
        for i in range(0, len(packages), batch_size):
            batch = packages[i:i + batch_size]
            queries = [(p.ecosystem, p.name, p.version) for p in batch]

            cached = []
            uncached_queries = []
            for q in queries:
                osv_result = await osv_cache.get(*q)
                if osv_result is not None:
                    cached.append(osv_result)
                else:
                    uncached_queries.append(q)

            fresh = []
            if uncached_queries:
                fresh = await osv_client.batch_query(uncached_queries)
                for q, r in zip(uncached_queries, fresh):
                    if r and not r.degraded:
                        ecosystem, name, version = q
                        await osv_cache.set(ecosystem, name, version, r)

            for osv_result in cached + fresh:
                if osv_result is not None and osv_result.degraded:
                    osv_failures += 1
                if not osv_result or not osv_result.advisories:
                    continue
                for adv in osv_result.advisories:
                    findings.append({
                        "package": osv_result.package_name,
                        "ecosystem": osv_result.ecosystem,
                        "version": osv_result.version,
                        "advisory_id": adv.id,
                        "is_malicious": adv.is_malicious,
                        "severity": adv.severity,
                        "summary": adv.summary,
                        "details": adv.details,
                        "fixed_versions": adv.fixed_versions,
                        "affected_ranges": adv.affected_ranges,
                        "affected_versions": adv.affected_versions,
                        "aliases": adv.aliases,
                        "url": f"https://osv.dev/vulnerability/{adv.id}",
                    })
    finally:
        await osv_client.aclose()
    return findings, osv_failures


@dataclass
class _Assessment:
    """What looking packages up found: advisories (OSV), risk scores, and the upgrade advice."""

    findings: list[dict]
    osv_failures: int
    risks: list[dict]
    risk_failures: int
    ages: dict
    remediations: list[dict]


async def _assess_packages(
    cfg, db, to_query: list, *, no_risk: bool, root: Path | None, installed: bool,
    site_packages: list[Path] | None = None,
) -> _Assessment:
    """Look *to_query* up as every scan does (scan-project, scan-tools).

    A package from a private registry, git or a local path is not the public one of that name:
    its name is not sent to OSV or the risk lookups, nor judged by the public package's
    advisories. An installed package's source is on disk, so a non-public one is still scored
    on that source alone (*installed*, with *root* and *site_packages* locating it); a locked
    one has nothing to score without its name.
    """
    public = [p for p in to_query if getattr(p, "from_public_registry", True) is not False]
    findings, osv_failures = await _query_osv_findings(cfg, db, public)
    risks, risk_failures = await _risk_pass(
        cfg, db, to_query if installed else public, skip=no_risk, root=root, installed=installed,
        local_only=[(p.ecosystem.lower(), p.name, p.version) for p in to_query
                    if installed and getattr(p, "from_public_registry", True) is False],
        site_packages=site_packages,
    )
    from packagealert.osv.remediation import group_findings
    # Decoration only: a failed lookup must not cost the scan its results, and must not skip
    # the caller's db.close(), whose worker thread otherwise keeps the process alive.
    try:
        ages = await _recommendation_ages(db, group_findings(findings)) if findings else {}
    except Exception:
        log.warning("Could not check recommended versions against the cooldown period", exc_info=True)
        ages = {}
    remediations = _remediations_json(findings, ages, cfg.sandbox.cooldown.period_days)
    return _Assessment(findings, osv_failures, risks, risk_failures, ages, remediations)


async def _run_scan_project(
    cfg, root: Path, scan_unpinned: bool, installed: bool, show_details: bool, fmt: str,
    requirements: Path | None = None,
    prod_only: bool = False,
    no_risk: bool = False,
    no_yank: bool = False,
):
    import json as jsonlib

    from packagealert.parsers.lockfiles import (
        ProjectScan,
        collect_requirements_packages,
    )
    from packagealert.parsers.lockfiles import (
        scan_installed as detect_installed,
    )
    from packagealert.parsers.lockfiles import (
        scan_project as detect_project,
    )
    from packagealert.storage.db import open_db

    if requirements is not None:
        # Whoever installs from it may be uv, which decodes it otherwise.
        pinned, unpinned = collect_requirements_packages(requirements, utf8=True)
        result = ProjectScan(
            sources=[f"pypi ({requirements.name})"],
            pinned=pinned,
            unpinned=unpinned,
            dev_undetectable=[requirements.name] if prod_only else [],
        )
    elif installed:
        result = detect_installed(root)
    else:
        result = detect_project(root, prod_only=prod_only)

    if prod_only and result.dev_undetectable:
        warn_console = make_console(stderr=True)
        for src in result.dev_undetectable:
            warn_console.print(
                f"Warning: {src} — some packages could not be classified as dev or prod and were included in the scan.",
                style="yellow",
                markup=False,
            )

    if not result.sources:
        console.print(f"[yellow]No supported lock files found in {root}[/yellow]")
        return

    to_query = list(result.pinned)
    if scan_unpinned:
        to_query.extend(result.unpinned)
    # A package from a private registry, git or a local path is not the public one of
    # that name: its name is not sent to OSV or the risk lookups, nor judged by the
    # public package's advisories. (The yank check makes the same distinction itself.)
    public = [p for p in to_query if getattr(p, "from_public_registry", True) is not False]
    not_public = len(to_query) - len(public)

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    assessment = await _assess_packages(cfg, db, to_query, no_risk=no_risk, root=root, installed=installed)
    findings, osv_failures = assessment.findings, assessment.osv_failures
    risks, risk_failures = assessment.risks, assessment.risk_failures

    yanked: list = []
    yank_failures = 0
    # Locked versions only: an installed package records no index, so a private
    # one could be matched to an unrelated public project of the same name.
    yank_checked = not no_yank and not installed
    if yank_checked:
        from packagealert.yanks import check_yanks
        try:
            found, yank_failures = await check_yanks(db, to_query)
            yanked = [y.as_dict() for y in found]
        except Exception:
            log.warning("Yank check failed", exc_info=True)
            yank_failures = len(to_query)

    cooldown_days = cfg.sandbox.cooldown.period_days
    ages, remediations = assessment.ages, assessment.remediations

    await db.close()

    from datetime import datetime

    from packagealert.models.scans import ScanResult
    scan = ScanResult(
        project_path=str(root),
        scan_type="installed" if installed else "project",
        finding_count=len(findings),
        findings=findings,
        sources=result.sources,
        scanned_at=datetime.now(UTC),
        risks=risks,
        risk_failures=risk_failures,
        osv_failures=osv_failures,
        yanked=yanked,
        yank_failures=yank_failures,
        yank_checked=yank_checked,
        not_public=not_public,
        remediations=remediations,
    )
    await plugin_registry.fire_on_scan_complete(scan)

    unpinned_list = [{"name": p.name, "ecosystem": p.ecosystem} for p in result.unpinned]

    if fmt == "json":
        print(jsonlib.dumps({
            "root": str(root),
            "sources": result.sources,
            "unpinned": unpinned_list,
            "findings": findings,
            # One recommended upgrade per vulnerable package; see
            # packagealert.osv.remediation.
            "remediations": remediations,
            "risks": risks,
            # How many packages could not be scored. Without it a fully failed risk
            # pass emitted "risks": [] — indistinguishable from a clean scan, so a
            # machine consumer read "scoring broke" as "nothing is risky". The text
            # output has always warned about this; JSON callers could not see it.
            "risk_failures": risk_failures,
            # Same reasoning, for the OSV pass: a degraded lookup contributes no
            # advisories, so "findings": [] alone cannot be told apart from a
            # genuinely clean project. See OsvResult.degraded.
            "osv_failures": osv_failures,
            # Locked versions their registry has yanked (a warning, not a finding),
            # and how many could not be checked. See packagealert.yanks. null for both
            # when the check did not run (--no-yank, --scan-installed): "nothing yanked"
            # would claim a check that never ran. The plugin payload follows the same rule.
            "yank_checked": yank_checked,
            "yanked": yanked if yank_checked else None,
            "yank_failures": yank_failures if yank_checked else None,
            # Locked packages from a private registry, git or a local path, not looked up publicly.
            "not_public": not_public,
        }, indent=2))
        return

    if fmt in ("html", "browser"):
        html = _render_html(
            root,
            result.sources,
            unpinned_list,
            findings,
            risks=_visible_risks(risks, show_details=show_details),
            risk_total=len(risks),
            risk_failures=risk_failures,
            osv_failures=osv_failures,
            ages=ages,
            cooldown_days=cooldown_days,
            yanked=yanked,
            yank_failures=yank_failures,
            not_public=not_public,
        )
        if fmt == "browser":
            open_html_in_browser(html)
        else:
            print(html)
        return

    # text output
    console.print(f"\nScanning [bold]{root}[/bold]")
    console.print(f"Detected: {', '.join(result.sources)}\n")

    if result.unpinned:
        console.print(f"[yellow]⚠ {len(result.unpinned)} unpinned dependenc{'y' if len(result.unpinned) == 1 else 'ies'} found:[/yellow]")
        for pkg in result.unpinned:
            console.print(f"  [yellow]- {pkg.name}[/yellow]")
        if not scan_unpinned:
            console.print("[dim]  (use --scan-unpinned to query OSV for these)[/dim]\n")
        else:
            console.print()

    if not to_query:
        console.print("[green]Nothing to scan.[/green]")
        return

    _print_findings_by_package(
        console, findings, show_details=show_details, ages=ages, cooldown_days=cooldown_days,
    )
    malicious, vulnerable, vulnerable_packages = _count_advisories(findings)

    _print_risk_rows(console, risks, show_details=show_details)

    if risk_failures:
        console.print(
            f"[yellow]⚠ Risk scoring unavailable for {risk_failures} package(s)[/yellow]"
        )

    _print_yank_notes(console, yanked, yank_failures)

    if osv_failures:
        console.print(
            f"[yellow]⚠ OSV lookup unavailable for {osv_failures} package(s) — "
            f"these were NOT checked for advisories[/yellow]"
        )

    # "checked" must exclude the lookups that failed, or the summary contradicts
    # the warning directly above it — a fully degraded scan reported "67 NOT
    # checked" and "(67 packages checked)" on adjacent lines. The unchecked
    # count is stated alongside rather than silently dropped, so the two numbers
    # still add up to everything that was attempted.
    checked = len(public) - osv_failures
    unchecked_note = f", {osv_failures} unchecked" if osv_failures else ""
    in_packages = f" in {vulnerable_packages} package{'' if vulnerable_packages == 1 else 's'}" if findings else ""
    console.print(f"\nScan complete: [bold red]{malicious} malicious[/bold red], [bold yellow]{vulnerable} vulnerable[/bold yellow]{in_packages}, "
                  f"[yellow]{len(result.unpinned)} unpinned[/yellow], [cyan]{len(risks)} at risk[/cyan] "
                  f"({checked} packages checked{unchecked_note})")
    _print_not_public_note(console, not_public)


def _print_not_public_note(console, not_public: int) -> None:
    """The note that *not_public* packages were deliberately not looked up publicly."""
    if not_public:
        console.print(f"[dim]{not_public} locked package(s) come from a private registry, git or a local path and "
                      f"were not looked up in public advisory databases.[/dim]")


def _print_yank_notes(console, yanked: list, yank_failures: int) -> None:
    """Locked versions their registry has yanked, and how many could not be checked."""
    if yanked:
        console.print(f"\n[bold]Yanked versions ({len(yanked)}):[/bold]")
        for y in yanked:
            if isinstance(y, dict):  # read back from a server too
                reason = f" — {y['reason']}" if y.get("reason") else ""
                console.print(f"  {y.get('package', '?')} {y.get('version', '?')}{reason}", style="yellow",
                              markup=False, highlight=False)
    if yank_failures:
        console.print(f"[yellow]⚠ Yank status unavailable for {yank_failures} package(s)[/yellow]")


def open_html_in_browser(html: str) -> None:
    """Write *html* to a temp file and open it in the default browser."""
    import tempfile
    import webbrowser

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".html", prefix="package-alert-", dir="/tmp", delete=False
    ) as f:
        f.write(html)
        tmp_path = f.name
    webbrowser.open(f"file://{tmp_path}")
    make_console().print(f"[dim]Report opened in browser: {tmp_path}[/dim]")


def _render_html(root: Path, sources: list, unpinned: list, findings: list, *, risks: list | None = None, risk_total: int | None = None, risk_failures: int = 0, osv_failures: int = 0, scanned_at: str = "", ages: dict | None = None, cooldown_days: int | None = None, yanked: list | None = None, yank_failures: int = 0, not_public: int = 0, unchecked: list[str] | None = None) -> str:
    """Render a self-contained HTML report.

    *yanked* lists locked versions their registry has yanked (a warning, not a
    finding), and *yank_failures* how many could not be checked.

    *risks* is the already-filtered set of rows to table (low-signal rows are
    suppressed unless --details). *risk_total* is the unfiltered count for the
    summary line, so the header agrees with the text footer even when rows are
    hidden; it defaults to len(risks) when not supplied.

    *risk_failures* is surfaced so an empty risk table cannot be misread as a clean
    result when scoring actually failed — the same distinction the text output makes.

    *osv_failures* is surfaced for the identical reason on the OSV side: a degraded
    lookup may be missing advisories (see OsvResult.degraded), so without it a
    "0 malicious, 0 vulnerable" summary reads as a clean report for packages that
    were never actually checked. The text and JSON outputs both report it, so an
    HTML report that omitted it was the one format that still looked clean.
    """
    from html import escape as _html_escape

    def escape(text: str) -> str:
        # Printed to stdout by --format html, so registry text must not carry control sequences.
        return _html_escape(strip_control(text))
    malicious, vulnerable, _ = _count_advisories(findings)

    _SEVERITY_BG = {"CRITICAL": "#7f1d1d", "HIGH": "#dc2626", "MEDIUM": "#d97706", "LOW": "#16a34a"}

    def badge(adv) -> str:
        label = "MALICIOUS" if adv.is_malicious else adv.severity or "VULN"
        bg = "#7f1d1d" if adv.is_malicious else _SEVERITY_BG.get(adv.severity, "#d97706")
        return f'<span style="background:{bg};color:#fff;padding:2px 6px;border-radius:3px;font-size:0.8em;font-weight:bold">{escape(label)}</span>'

    from packagealert.osv.remediation import group_findings

    rows = ""
    # Findings that name their source (a scan-tools tool) are grouped within it, so two tools
    # sharing a vulnerable dependency stay two rows, each saying which tool to fix.
    by_source: dict[str, list[dict]] = {}
    for f in findings:
        by_source.setdefault(str(f.get("source") or ""), []).append(f)
    source_groups = [(source, group) for source, items in by_source.items() for group in group_findings(items)]
    for source, group in source_groups:
        advice, _ = _recommendation_text(group)
        note = _cooldown_note(group, ages, cooldown_days)
        note_html = f' <span class="cooldown">&#9203; {escape(note)}</span>' if note else ""
        where = f"{escape(source)}: " if source else ""
        rows += f"""
        <tr class="pkg">
          <td colspan="7">{where}<strong>{escape(group.package)}@{escape(group.version or 'unpinned')}</strong>
            &mdash; {escape(advice)}{note_html}</td>
        </tr>"""
        unfixed = _open_advisory_ids(group)
        for adv in group.advisories:
            fixes = dict.fromkeys(v for f in adv.findings for v in fixed_versions_of(f))
            fix_cell = escape(", ".join(fixes)) or "—"
            if adv.id in unfixed:
                fix_cell += ' <span class="open">not fixed by the recommended version</span>'
            id_links = "<br>".join(
                f'<a href="{escape(str(f.get("url") or ""))}">{escape(str(f.get("advisory_id") or ""))}</a>'
                for f in sorted(adv.findings, key=lambda f: f is not adv.primary)
            )
            rows += f"""
        <tr>
          <td>{badge(adv)}</td>
          <td><strong>{escape(group.package)}</strong></td>
          <td>{escape(group.ecosystem)}</td>
          <td>{escape(group.version or 'unpinned')}</td>
          <td>{id_links}</td>
          <td>{escape(adv.summary)}</td>
          <td>{fix_cell}</td>
        </tr>"""

    unpinned_rows = "".join(f"<li>{escape(p['name'])} ({escape(p['ecosystem'])})</li>" for p in unpinned)

    _LEVEL_BG = {"critical": "#7f1d1d", "warning": "#d97706", "info": "#0891b2"}
    risk_rows = ""
    for r in (risks or []):
        bg = _LEVEL_BG.get(r["level"], "#0891b2")
        sig = escape("; ".join(f"{s['name']} ({s['score']})" for s in r["signals"]))
        risk_rows += f"""
        <tr>
          <td><span style="background:{bg};color:#fff;padding:2px 6px;border-radius:3px;font-size:0.8em;font-weight:bold">{escape(str(r['score']))}</span></td>
          <td>{escape(r['source'] + ': ') if r.get('source') else ''}<strong>{escape(r['package'])}</strong></td>
          <td>{escape(r['ecosystem'])}</td>
          <td>{escape(r['version'] or 'unpinned')}</td>
          <td>{escape(r['level'])}</td>
          <td>{sig}</td>
        </tr>"""

    risk_section = ""
    if risk_rows:
        risk_section = f"""
<h2>Risk signals</h2>
<table>
  <thead><tr><th>Score</th><th>Package</th><th>Ecosystem</th><th>Version</th><th>Level</th><th>Signals</th></tr></thead>
  <tbody>{risk_rows}</tbody>
</table>"""

    yank_rows = "".join(
        f"<tr><td><strong>{escape(y['package'])}</strong></td><td>{escape(y['ecosystem'])}</td>"
        f"<td>{escape(y['version'])}</td><td>{escape(y['reason'] or '')}</td></tr>"
        for y in yanked or []
    )
    yank_section = f"""
<h2>Yanked versions</h2>
<table>
  <thead><tr><th>Package</th><th>Ecosystem</th><th>Version</th><th>Reason</th></tr></thead>
  <tbody>{yank_rows}</tbody>
</table>""" if yank_rows else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>package-alert scan: {escape(str(root))}</title>
<style>
  body {{ font-family: sans-serif; margin: 2em; color: #1f2937; }}
  h1 {{ font-size: 1.4em; }}
  .meta {{ color: #6b7280; margin-bottom: 1.5em; }}
  .summary span {{ margin-right: 1.5em; font-weight: bold; }}
  .malicious {{ color: #dc2626; }}
  .vulnerable {{ color: #d97706; }}
  .warn {{ color: #92400e; background: #fef3c7; border: 1px solid #f59e0b;
           padding: 0.6em 0.9em; margin: 0.5em 0 1em; border-radius: 4px; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1.5em; }}
  th {{ background: #f3f4f6; text-align: left; padding: 8px 12px; border-bottom: 2px solid #e5e7eb; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
  tr:hover td {{ background: #f9fafb; }}
  tr.pkg td {{ background: #f3f4f6; border-top: 2px solid #e5e7eb; }}
  .cooldown {{ color: #92400e; font-weight: bold; }}
  .open {{ display: block; color: #92400e; font-weight: bold; font-size: 0.9em; }}
  ul {{ margin: 0.5em 0; padding-left: 1.5em; }}
  a {{ color: #2563eb; }}
</style>
</head>
<body>
<h1>package-alert scan report</h1>
<div class="meta">
  <div>Project: <strong>{escape(str(root))}</strong></div>
  <div>Sources: {escape(', '.join(sources))}</div>
  {"<div>Scanned: " + escape(scanned_at) + "</div>" if scanned_at else ""}
</div>
<div class="summary">
  <span class="malicious">{malicious} malicious</span>
  <span class="vulnerable">{vulnerable} vulnerable</span>
  <span>{len(unpinned)} unpinned</span>
  <span>{risk_total if risk_total is not None else len(risks or [])} at risk</span>
  {f'<span class="malicious">{risk_failures} unscored</span>' if risk_failures else ""}
  {f'<span class="malicious">{osv_failures} unchecked</span>' if osv_failures else ""}
  {f'<span class="malicious">{yank_failures} yank-unchecked</span>' if yank_failures else ""}
</div>
{f'<div class="warn">&#9888; OSV lookup unavailable for {osv_failures} package(s) &mdash; these were NOT checked for advisories, so this report is not a clean result.</div>' if osv_failures else ""}
{f'<div class="warn">&#9888; Not checked, so this report is not a clean result: {escape(", ".join(unchecked))}</div>' if unchecked else ""}
{f'<p>{not_public} locked package(s) come from a private registry, git or a local path and were not looked up in public advisory databases.</p>' if not_public else ""}
{"<h2>Unpinned dependencies</h2><ul>" + unpinned_rows + "</ul>" if unpinned else ""}
<table>
  <thead><tr><th></th><th>Package</th><th>Ecosystem</th><th>Version</th><th>Advisory</th><th>Summary</th><th>Fix</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
{risk_section}
{yank_section}
</body>
</html>"""


@app.command("clear-cache")
def clear_cache(
    ecosystem: str | None = typer.Option(None, "--ecosystem", "-e", help="Ecosystem to clear, e.g. pypi (any registered ecosystem, including those from language plugins; case-insensitive). Clears all if omitted."),
    config: Path | None = _cfg_option,
):
    """Clear the OSV query cache, optionally filtered by ecosystem."""
    cfg, _ = _load(config)
    asyncio.run(_run_clear_cache(cfg, ecosystem))


async def _run_clear_cache(cfg, ecosystem: str | None):
    from packagealert.storage.db import open_db

    # Validate against the registry so plugin ecosystems are accepted, and report
    # what is actually registered rather than three hardcoded names.
    cache_key = None
    if ecosystem:
        from packagealert.languages import registry as lang_registry

        lang_registry.load()
        if lang_registry.for_ecosystem(ecosystem) is None:
            # Read each plugin's declared spelling defensively, matching what
            # for_ecosystem() and known_ecosystems() do: a plugin whose `ecosystems`
            # attribute raises must be skipped, not allowed to replace this validation
            # message with a traceback.
            #
            # Declared spellings rather than known_ecosystems()'s canonical forms,
            # because this list tells the user what to type and should match what
            # `package-alert languages list` shows — the built-ins declare "PyPI" and
            # "Packagist" while their canonical form is lowercase.
            known_set: set[str] = set()
            for lang in lang_registry.all_languages():
                try:
                    declared = getattr(lang, "ecosystems", None) or []
                    known_set.update(e for e in declared if isinstance(e, str) and e)
                except Exception:  # one bad plugin must not hide the rest
                    log.warning(
                        "Language module %r has an unusable `ecosystems` attribute — "
                        "omitting it from the known list",
                        getattr(lang, "name", "?"), exc_info=True,
                    )
            known = sorted(known_set)
            console.print(
                f"Unknown ecosystem '{ecosystem}'. Known: {', '.join(known) or 'none'}.",
                style="red",
                markup=False,
            )
            raise typer.Exit(1)
        # Match OsvCache._cache_key_ecosystem exactly: the lowercased canonical form.
        # osv_cache rows are keyed by canonicalising and then lowercasing, so a plugin
        # declaring "NuGet" writes rows keyed "nuget" — the same key its rows always
        # had, since every pre-canonicalisation writer lowercased.
        from packagealert.models.events import cache_key_ecosystem

        cache_key = cache_key_ecosystem(ecosystem)

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    if cache_key:
        await db.execute("DELETE FROM osv_cache WHERE ecosystem=?", (cache_key,))
    else:
        await db.execute("DELETE FROM osv_cache")
    await db.commit()
    changes = db.total_changes
    await db.close()

    label = ecosystem or "all"
    console.print(f"Cleared [bold]{changes}[/bold] {label} cache entr{'y' if changes == 1 else 'ies'}.")


@app.command("config-show")
def config_show(config: Path | None = _cfg_option):
    """Show current configuration as JSON."""
    cfg = load_config(config)
    console.print_json(cfg.model_dump_json(indent=2))


@app.command("version")
def version_cmd():
    """Show the installed package-alert version."""
    console.print(_pkg_version("package-alert"))


_SYSTEMD_USER_DIR = Path.home() / ".config" / "systemd" / "user"
_SERVICE_NAME = "package-alert.service"


def _systemd_is_running() -> bool:
    return Path("/run/systemd/private").exists()


def _systemctl(*args: str) -> subprocess.CompletedProcess:
    """Run systemctl --user <args>, raising typer.Exit on FileNotFoundError."""
    try:
        return subprocess.run(["systemctl", "--user", *args], capture_output=True, check=False)
    except FileNotFoundError:
        console.print("[red]systemctl not found on PATH.[/red]")
        raise typer.Exit(1)


_CONFIG_DIR = Path.home() / ".config" / "package-alert"
_DEFAULT_CONFIG_FILE = _CONFIG_DIR / "config.toml"

_DEFAULT_CONFIG_CONTENT = """\
[osv]
cache_ttl_hours = 24
base_url = "https://api.osv.dev/v1"
timeout_seconds = 10.0
max_retries = 3

[watch]
enable_cache_monitoring = true
enable_process_monitoring = true
process_poll_interval_seconds = 1.0

[alerts]
desktop_notifications = true
terminal_notifications = true
min_severity_for_desktop = "MEDIUM"

# Logging for the long-running daemon process.
[log]
# level = "INFO"              # DEBUG, INFO, WARNING, ERROR, CRITICAL
# file = "~/.local/share/package-alert/daemon.log"
# max_bytes = 10485760        # 10 MB per file before rotation
# backup_count = 3            # number of rotated files to keep

# Logging for short-lived CLI commands (scan-project, query, alerts, etc.).
[cli_log]
# level = "INFO"
# file = "~/.local/share/package-alert/cli.log"
# max_bytes = 10485760
# backup_count = 3

[heuristics]
enabled = true
warning_threshold = 40
critical_threshold = 70
# top_packages_refresh_days = 7

# Risk score dampening — reduces false positives for well-established packages.
# high_dependent_count = 1000     # dependents at which popularity factor reaches its floor
# high_version_count = 50         # version count proxy when dependent_count is unavailable
# popularity_floor = 0.25         # minimum popularity multiplier (0.0–1.0)
# popularity_failure_ttl_minutes = 60
# max_damping_age_days = 90       # age in days at which age factor reaches its floor
# age_floor = 0.25                # minimum age multiplier (0.0–1.0)
# age_failure_ttl_minutes = 60
# combined_damping_floor = 0.1    # floor for popularity_factor × age_factor

[sandbox]
# extra_env = []
# extra_tmpfs = []
# extra_ro_paths = []   # paths inside $HOME to re-expose read-only (e.g. editable installs)
# editable_roots = []   # permit pip install -e from external source dirs (e.g. ["~/dev"]); in-project installs always allowed
# project_env_allowlist = []  # exact env var names that untrusted .pa-run.toml files may forward into the sandbox

[sandbox.cooldown]
# period_days = 7
# on_new_medium_risk = "prompt"   # prompt | warn | block | allow (typosquat match detected)
# on_new_low_risk = "warn"
# non_interactive_escalation = "block"

[scheduler]
enabled = true
daily_hour = 2
weekly_day = 6
weekly_hour = 2
max_scan_history = 5
"""

_SERVICE_UNIT = """\
[Unit]
Description=package-alert developer security monitor
After=network.target

[Service]
Type=simple
ExecStart=%h/.local/bin/package-alert daemon --config %h/.config/package-alert/config.toml
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=package-alert

[Install]
WantedBy=default.target
"""


@app.command("daemon-install")
def daemon_install_cmd():
    """Install and enable the package-alert systemd user service."""
    if not _systemd_is_running():
        console.print("[red]systemd is not running on this system.[/red]")
        raise typer.Exit(1)

    unit_path = _SYSTEMD_USER_DIR / _SERVICE_NAME
    if unit_path.exists():
        console.print(f"[yellow]Service file already exists at {unit_path}.[/yellow]")
        console.print("Run [bold]package-alert daemon-remove[/bold] first if you want to reinstall.")
        raise typer.Exit(1)

    if not _DEFAULT_CONFIG_FILE.exists():
        import os
        import stat
        import tempfile
        _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=_CONFIG_DIR, suffix=".tmp")
        try:
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "w") as f:
                fd = -1  # fdopen takes ownership; don't close twice
                f.write(_DEFAULT_CONFIG_CONTENT)
            os.replace(tmp, _DEFAULT_CONFIG_FILE)
        except Exception:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # os.replace preserves the temp file's mode on Linux but not on all platforms;
        # chmod the destination explicitly so the config is always 0600.
        try:
            os.chmod(_DEFAULT_CONFIG_FILE, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        console.print(f"[dim]Wrote default config to {_DEFAULT_CONFIG_FILE}[/dim]")
    else:
        console.print(f"[dim]Config already exists at {_DEFAULT_CONFIG_FILE} — leaving it unchanged.[/dim]")

    _SYSTEMD_USER_DIR.mkdir(parents=True, exist_ok=True)
    unit_path.write_text(_SERVICE_UNIT)
    console.print(f"[dim]Wrote {unit_path}[/dim]")

    r = _systemctl("enable", "--now", _SERVICE_NAME)
    if r.returncode != 0:
        stderr = r.stderr.decode(errors="replace").strip()
        console.print(f"[red]systemctl enable --now failed:[/red] {stderr}")
        console.print(f"[dim]Unit file left at {unit_path} — fix the error and run:[/dim]")
        console.print(f"  systemctl --user enable --now {_SERVICE_NAME}")
        raise typer.Exit(r.returncode)

    console.print("[green]package-alert daemon installed and started.[/green]")
    console.print(f"[dim]Edit {_DEFAULT_CONFIG_FILE} to customise, then restart with:[/dim]")
    console.print(f"  systemctl --user restart {_SERVICE_NAME}")


@app.command("daemon-remove")
def daemon_remove_cmd():
    """Disable and remove the package-alert systemd user service."""
    if not _systemd_is_running():
        console.print("[red]systemd is not running on this system.[/red]")
        raise typer.Exit(1)

    unit_path = _SYSTEMD_USER_DIR / _SERVICE_NAME
    if not unit_path.exists():
        console.print("[yellow]No service file found — nothing to remove.[/yellow]")
        raise typer.Exit(0)

    _systemctl("disable", "--now", _SERVICE_NAME)

    unit_path.unlink()
    console.print(f"[dim]Removed {unit_path}[/dim]")

    _systemctl("daemon-reload")
    console.print("[green]package-alert daemon removed.[/green]")


@app.command("update")
def update_cmd(
    force: bool = typer.Option(False, "--force", help="Force reinstall even if already at the latest version."),
):
    """Upgrade package-alert to the latest version using pipx or uv."""
    # Mutually exclusive: a venv lives under exactly one tool's directory.
    is_uv = _is_uv_tool_install()
    is_pipx = _is_pipx_install()
    if not is_uv and not is_pipx:
        console.print("[red]package-alert is not installed via pipx or uv tool. Cannot self-update.[/red]")
        raise typer.Exit(1)

    version_before = _pkg_version("package-alert")

    if is_uv:
        cmd = ["uv", "tool", "install", "--reinstall", "package-alert"] if force else ["uv", "tool", "upgrade", "package-alert"]
        tool_name = "uv"
    else:
        cmd = ["pipx", "reinstall", "package-alert"] if force else ["pipx", "upgrade", "package-alert"]
        tool_name = "pipx"
    try:
        result = subprocess.run(cmd, check=False)
    except FileNotFoundError:
        console.print(f"[red]{tool_name} not found on PATH. Cannot self-update.[/red]")
        raise typer.Exit(1)

    if result.returncode != 0:
        raise typer.Exit(result.returncode)

    if force:
        console.print(f"[green]Reinstalled package-alert {version_before}.[/green]")
        raise typer.Exit(0)

    version_after = _pkg_version("package-alert")

    if version_before == version_after:
        console.print("[dim]Already up to date.[/dim]")
        raise typer.Exit(0)

    console.print(f"Upgraded package-alert [dim]{version_before}[/dim] → [green]{version_after}[/green].")

    pid = check_already_running()
    if pid is None:
        raise typer.Exit(0)

    try:
        if is_started_by_systemd(pid):
            r = _systemctl("restart", "package-alert")
            if r.returncode == 0:
                console.print("[green]Daemon restarted via systemd.[/green]")
            else:
                console.print(f"[yellow]systemctl restart failed (exit {r.returncode}); run [bold]journalctl --user -u package-alert -n 20[/bold] to see why.[/yellow]")
        else:
            cmd = _daemon_cmdline(pid) or ["package-alert", "daemon"]
            os.kill(pid, signal.SIGTERM)
            console.print(f"[dim]Stopping daemon (pid {pid})...[/dim]")
            deadline = time.time() + 10.0
            while PID_FILE.exists() and time.time() < deadline:
                time.sleep(0.5)
            if PID_FILE.exists():
                console.print("[yellow]Timed out waiting for daemon to stop; spawning new instance anyway.[/yellow]")
            proc = subprocess.Popen(cmd, start_new_session=True)
            # Confirm the new daemon started by waiting for a *new* PID (different from the old
            # one) to appear in the PID file and the process to be alive. This guards against the
            # case where the old daemon exited without removing the PID file, which would make a
            # simple exists() check report a false success.
            deadline = time.time() + 5.0
            new_pid = None
            while time.time() < deadline:
                if proc.poll() is not None:
                    console.print(f"[yellow]Daemon process exited early (code {proc.returncode}); it may already be running.[/yellow]")
                    break
                new_pid = check_already_running()
                if new_pid is not None and new_pid != pid:
                    console.print("[green]Daemon restarted.[/green]")
                    break
                time.sleep(0.2)
            else:
                console.print("[yellow]Daemon spawned but could not confirm it is running; it may still be starting.[/yellow]")
    except OSError as exc:
        console.print(f"[yellow]Could not restart daemon: {exc}[/yellow]")

    raise typer.Exit(0)


@app.command("run", context_settings={"allow_extra_args": True, "ignore_unknown_options": True, "allow_interspersed_args": False})
def run_cmd(
    ctx: typer.Context,
    no_network: bool = typer.Option(
        False, "--no-network",
        help="Block all outbound network access inside the sandbox. "
             "Only use this when all packages are already cached locally.",
    ),
    env: list[str] = typer.Option(
        [], "--env",
        help="Extra environment variable names to pass through into the sandbox. "
             "Repeatable: --env MY_TOKEN --env CUSTOM_REGISTRY_URL",
    ),
    flags: str = typer.Option(
        "", "--flags",
        help=(
            "Grant named capabilities to language modules. Comma-separated list of "
            "'namespace:capability' tokens, e.g. --flags python:ssh-keys. "
            "Modules ignore capabilities they don't recognise."
        ),
    ),
    expose_ssh_keys: bool = typer.Option(
        False, "--expose-ssh-keys",
        help="Deprecated: use --flags python:ssh-keys instead.",
        hidden=True,
    ),
    allow_external_lockfiles: bool = typer.Option(
        False, "--allow-external-lockfiles",
        help="Disable symlink containment checks on lock files. "
             "Without this flag, lock files that are symlinks resolving outside the project root are "
             "rejected at every stage: pre-flight scan, post-run lock-file scan, snapshot, and restore. "
             "Use this flag when lock files legitimately point outside the project (e.g. monorepo or editable-install setups).",
    ),
    no_change: bool = typer.Option(
        False, "--no-change", "-n",
        help="Dry-run mode: run the command in the sandbox and perform all pre- and post-checks, "
             "but always restore lock files to their pre-run state on exit regardless of outcome. "
             "Useful for auditing what a command would install without committing changes to the project.",
    ),
    allow_project_env: bool = typer.Option(
        False, "--allow-project-env",
        help="Bypass the sandbox.project_env_allowlist check for env vars from .pa-run.toml. "
             "Use when you trust the repository's .pa-run.toml env entries for this run only.",
    ),
    config: Path | None = _cfg_option,
):
    """Run a package manager command inside a bubblewrap sandbox.

    Pre-checks all packages against OSV before execution, then runs the command
    with the filesystem mounted read-only except for the target install directories.
    A post-install scan catches anything that slipped through the pre-flight check.

    The sandbox runs with a minimal environment. A safe set of variables (PATH,
    HOME, proxy settings, registry URLs, etc.) is always forwarded. Use --env to
    pass through additional variables, or set sandbox.extra_env in the config file.

    Network access is allowed by default so package managers can reach their
    registries. Use --no-network only when everything is already cached.

    Examples:

      package-alert run uv sync

      package-alert run npm install

      package-alert run pip install requests flask

      package-alert run --no-network uv sync   # fully offline, cache must be warm

      package-alert run --env MY_TOKEN uv sync

      package-alert run -n pipenv lock          # audit without keeping the new lock file

    When using shell hooks (package-alert setup shell), set PA_RUN_OPTS to pass
    options without modifying the hook:

      PA_RUN_OPTS="--no-change" pipenv install
      export PA_RUN_OPTS="--no-network"   # applies to all subsequent hook invocations

    Per-project defaults can be set in a .pa-run.toml file. package-alert searches
    for this file starting in the current directory and walking up to $HOME
    (inclusive). For projects under $HOME, VCS roots (.git, .hg) are not stopping
    points — they only determine whether the file is trusted (see --allow-project-env).
    For projects outside $HOME (e.g. /srv/myrepo), the walk stops at the first VCS
    root. Example:

      # .pa-run.toml
      flags = "python:ssh-keys"
      env   = ["MY_TOKEN"]
      no_network = false
      allow_external_lockfiles = false

    Merge rules: --flags is unioned across all three sources — it adds to,
    rather than replaces, project defaults. --env is unioned between
    .pa-run.toml and CLI only (PA_RUN_OPTS does not support --env). Boolean
    options (no_network, allow_external_lockfiles) are OR-ed — once set to
    true in any source they cannot be unset by another. When a .pa-run.toml
    is used for a sandboxed command, its path is printed to the console.
    """
    command = list(ctx.args)
    if not command:
        console.print("[red]No command specified.[/red]")
        console.print("[dim]Usage: package-alert run [OPTIONS] <command> [args...][/dim]")
        raise typer.Exit(1)

    cfg, _ = _load(config)
    from packagealert.cli.run_settings import (
        RunSettingsError,
        resolve_project_run_settings,
        warn_invalid_flag_tokens,
    )
    from packagealert.languages import registry as lang_registry
    from packagealert.sandbox.runner import _SHELL_NAMES, _parse_flags, _try_parse

    # A command the runner does not recognise (npm pkg set, npm --version) is run
    # as it is, without the sandbox, so the run config does not apply to it.
    lang_registry.load()
    sandboxed = Path(command[0]).name in _SHELL_NAMES or _try_parse(command) is not None
    try:
        _settings = resolve_project_run_settings(
            Path.cwd(), cfg, allow_project_env=allow_project_env, out=console, announce=sandboxed,
        )
    except RunSettingsError:
        raise typer.Exit(1) from None
    no_network = no_network or _settings.no_network
    allow_external_lockfiles = allow_external_lockfiles or _settings.allow_external_lockfiles
    no_change = no_change or _settings.no_change
    expose_ssh_keys = expose_ssh_keys or _settings.expose_ssh_keys
    _project_env_list = list(_settings.env)
    parsed_flags: dict[str, frozenset[str]] = dict(_settings.flags)
    if flags:
        warn_invalid_flag_tokens(flags, "--flags", console)
    for ns, caps in _parse_flags(flags).items():
        parsed_flags[ns] = parsed_flags.get(ns, frozenset()) | caps

    # Merge env from .pa-run.toml and CLI, deduplicating while preserving order
    # (.pa-run.toml entries first, then CLI; duplicates dropped on second occurrence).
    _seen_env: set[str] = set()
    _merged_env: list[str] = []
    for _v in list(_project_env_list) + list(env):
        if _v not in _seen_env:
            _seen_env.add(_v)
            _merged_env.append(_v)
    env = _merged_env

    if expose_ssh_keys:
        console.print(
            "[yellow]⚠ --expose-ssh-keys is deprecated. Use --flags python:ssh-keys instead.[/yellow]"
        )
        parsed_flags = {
            **parsed_flags,
            "python": parsed_flags.get("python", frozenset()) | {"ssh-keys"},
        }

    from packagealert.sandbox.runner import SandboxRunner
    runner = SandboxRunner(cfg)
    code = asyncio.run(runner.run(command, allow_network=not no_network, extra_env=env, flags=parsed_flags, allow_external_lockfiles=allow_external_lockfiles, no_change=no_change))
    raise typer.Exit(code)


@schedule_app.command("add")
def schedule_add(
    path: Path | None = typer.Argument(None, help="Project directory (default: current directory)."),
    daily: bool = typer.Option(False, "--daily", help="Scan daily."),
    weekly: bool = typer.Option(False, "--weekly", help="Scan weekly."),
    installed: bool = typer.Option(False, "--installed", help="Scan actually-installed packages (default: lock files)."),
    config: Path | None = _cfg_option,
):
    """Add the project to the scheduled scan list."""
    cfg, _ = _load(config)
    root = (path or Path.cwd()).resolve()
    if not root.is_dir():
        console.print(f"[red]Not a directory: {root}[/red]")
        raise typer.Exit(1)
    if daily and weekly:
        console.print("[red]Specify --daily or --weekly, not both.[/red]")
        raise typer.Exit(1)
    schedule = "daily" if daily else "weekly"
    scan_type = "installed" if installed else "project"
    asyncio.run(_schedule_add(cfg, str(root), schedule, scan_type))


async def _schedule_add(cfg, path: str, schedule: str, scan_type: str) -> None:
    from packagealert.scheduler.db import add_project
    from packagealert.storage.db import open_db
    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    try:
        await add_project(db, path=path, schedule=schedule, scan_type=scan_type)
    finally:
        await db.close()
    console.print(f"[green]✓[/green] Added [bold]{path}[/bold] to {schedule} scans ({scan_type}).")


@schedule_app.command("remove")
def schedule_remove(
    path: Path | None = typer.Argument(None, help="Project directory (default: current directory)."),
    installed: bool = typer.Option(False, "--installed", help="Remove only the installed-packages scan entry."),
    project: bool = typer.Option(False, "--project", help="Remove only the lock-file scan entry."),
    config: Path | None = _cfg_option,
):
    """Remove the project from the scheduled scan list.

    Without --installed or --project, removes all scan entries for the project."""
    cfg, _ = _load(config)
    root = (path or Path.cwd()).resolve()
    if installed and project:
        console.print("[red]Specify --installed or --project, not both.[/red]")
        raise typer.Exit(1)
    scan_type: str | None = "installed" if installed else ("project" if project else None)
    removed = asyncio.run(_schedule_remove(cfg, str(root), scan_type))
    label = f" ({scan_type})" if scan_type else ""
    if removed:
        console.print(f"[green]✓[/green] Removed [bold]{root}[/bold]{label} from scheduled scans.")
    else:
        console.print(f"[yellow]{root}[/yellow]{label} was not in the scheduled scan list.")


async def _schedule_remove(cfg, path: str, scan_type: str | None) -> bool:
    from packagealert.scheduler.db import remove_project
    from packagealert.storage.db import open_db
    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    try:
        return await remove_project(db, path, scan_type=scan_type)
    finally:
        await db.close()


@schedule_app.command("list")
def schedule_list(config: Path | None = _cfg_option):
    """List all projects registered for scheduled scans."""
    cfg, _ = _load(config)
    asyncio.run(_schedule_list(cfg))


async def _schedule_list(cfg) -> None:
    import datetime

    from packagealert.scheduler.db import list_projects
    from packagealert.storage.db import open_db

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    try:
        projects = await list_projects(db)
    finally:
        await db.close()

    if not projects:
        console.print("[dim]No projects registered for scheduled scans.[/dim]")
        return

    table = Table(title="Scheduled Projects")
    table.add_column("Path", style="bold")
    table.add_column("Schedule")
    table.add_column("Scan Type")
    table.add_column("Last Scanned")

    for p in projects:
        last = (
            datetime.datetime.fromtimestamp(p.last_scanned_at).strftime("%Y-%m-%d %H:%M")  # local time for display
            if p.last_scanned_at
            else "never"
        )
        table.add_row(p.path, p.schedule, p.scan_type, last)

    console.print(table)


@scans_app.command("list")
def scans_list(
    path: Path | None = typer.Argument(None, help="Project directory (default: current directory)."),
    limit: int = typer.Option(20, "--limit", "-n", help="Maximum number of scans to show."),
    config: Path | None = _cfg_option,
):
    """List completed scheduled scans for a project."""
    cfg, _ = _load(config)
    root = (path or Path.cwd()).resolve()
    asyncio.run(_scans_list(cfg, str(root), limit))


async def _scans_list(cfg, project_path: str, limit: int) -> None:
    import datetime
    import socket

    from packagealert.plugins.registry import plugin_registry
    from packagealert.scheduler.db import list_scan_results
    from packagealert.storage.db import open_db

    hostname = socket.gethostname()
    if await plugin_registry.try_scans_list(project_path, hostname, limit):
        return

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    try:
        records = await list_scan_results(db, project_path, limit=limit)
    finally:
        await db.close()

    if not records:
        console.print(f"[dim]No scan results found for {project_path}[/dim]")
        return

    _SEV_COLOUR = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "bright_yellow", "LOW": "green"}

    table = Table(title=f"Scan results: {project_path}")
    table.add_column("ID", style="dim")
    table.add_column("Date")
    table.add_column("Schedule")
    table.add_column("Type")
    table.add_column("Findings", justify="right")
    table.add_column("Highest Severity")

    for r in records:
        date_str = datetime.datetime.fromtimestamp(r.scanned_at).strftime("%Y-%m-%d %H:%M")  # local time for display
        sev = r.max_severity or "—"
        colour = _SEV_COLOUR.get(r.max_severity or "", "dim")
        table.add_row(
            str(r.id),
            date_str,
            r.schedule,
            r.scan_type,
            _findings_cell(r),
            f"[{colour}]{sev}[/{colour}]",
        )

    console.print(table)


def _findings_cell(record) -> str:
    """Findings count for a scan-history table, flagging unchecked packages.

    Counted per vulnerability, as the detail view counts them: aliases of one
    flaw (a GHSA and its PYSEC twin) are one. The stored finding_count stays
    the number of finding rows — that is its meaning for plugins and
    pa-central — so the count is derived from the stored findings here.

    A degraded OSV lookup may be missing advisories (see OsvResult.degraded),
    so a bare count reads as a clean scan for packages that were never
    actually checked. Records written before osv_failures existed report 0 and
    render exactly as they did before.
    """
    findings = [f for f in (getattr(record, "findings", None) or []) if isinstance(f, dict)]
    if findings:
        malicious, vulnerable, _ = _count_advisories(findings)
        count = malicious + vulnerable
    else:
        count = record.finding_count
    unchecked = getattr(record, "osv_failures", 0) or 0
    private = getattr(record, "not_public", 0) or 0
    cell = f"{count} [yellow](+{unchecked} unchecked)[/yellow]" if unchecked else str(count)
    return f"{cell} [dim](+{private} not public)[/dim]" if private else cell


@scans_app.command("listall")
def scans_listall(
    limit: int = typer.Option(50, "--limit", "-n", help="Maximum number of scans to show."),
    config: Path | None = _cfg_option,
):
    """List completed scheduled scans across all projects."""
    cfg, _ = _load(config)
    asyncio.run(_scans_listall(cfg, limit))


async def _scans_listall(cfg, limit: int) -> None:
    import datetime
    import socket

    from packagealert.plugins.registry import plugin_registry
    from packagealert.scheduler.db import list_all_scan_results
    from packagealert.storage.db import open_db

    hostname = socket.gethostname()
    if await plugin_registry.try_scans_listall(hostname, limit):
        return

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    try:
        records = await list_all_scan_results(db, limit=limit)
    finally:
        await db.close()

    if not records:
        console.print("[dim]No scan results found.[/dim]")
        return

    _SEV_COLOUR = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "bright_yellow", "LOW": "green"}

    table = Table(title="All scan results")
    table.add_column("ID", style="dim")
    table.add_column("Project", style="bold")
    table.add_column("Date")
    table.add_column("Schedule")
    table.add_column("Type")
    table.add_column("Findings", justify="right")
    table.add_column("Highest Severity")

    for r in records:
        date_str = datetime.datetime.fromtimestamp(r.scanned_at).strftime("%Y-%m-%d %H:%M")  # local time for display
        sev = r.max_severity or "—"
        colour = _SEV_COLOUR.get(r.max_severity or "", "dim")
        table.add_row(
            str(r.id),
            r.project_path,
            date_str,
            r.schedule,
            r.scan_type,
            _findings_cell(r),
            f"[{colour}]{sev}[/{colour}]",
        )

    console.print(table)


@scans_app.command("show")
def scans_show(
    scan_id: int = typer.Argument(..., help="Scan ID from 'scans list'."),
    fmt: str = typer.Option("text", "--format", "-f", help="Output format: text, json, html, browser."),
    details: bool = typer.Option(False, "--details", "-d", help="Show full advisory details."),
    config: Path | None = _cfg_option,
):
    """Show findings from a completed scheduled scan."""
    cfg, _ = _load(config)
    asyncio.run(_scans_show(cfg, scan_id, fmt, details))


async def _scans_show(cfg, scan_id: int, fmt: str, show_details: bool) -> None:
    import datetime
    import json as jsonlib

    from packagealert.plugins.registry import plugin_registry
    from packagealert.scheduler.db import get_scan_result
    from packagealert.storage.db import open_db

    if await plugin_registry.try_scans_show(scan_id, fmt, show_details):
        return

    db = await open_db(enabled_plugins=set(cfg.plugins.enabled))
    try:
        record = await get_scan_result(db, scan_id)
    finally:
        await db.close()

    if record is None:
        console.print(f"[red]No scan result found with ID {scan_id}[/red]")
        raise typer.Exit(1)

    findings = record.findings
    # Records written before osv_failures existed report 0, so they render
    # exactly as they did before — see OsvResult.degraded.
    osv_failures = getattr(record, "osv_failures", 0) or 0
    not_public = getattr(record, "not_public", 0) or 0
    root_str = record.project_path
    sources = record.sources
    date_str = datetime.datetime.fromtimestamp(record.scanned_at).strftime("%Y-%m-%d %H:%M:%S")  # local time for display

    if fmt == "json":
        print(jsonlib.dumps({
            "id": record.id,
            "project_path": root_str,
            "scanned_at": date_str,
            "schedule": record.schedule,
            "scan_type": record.scan_type,
            "sources": sources,
            "findings": findings,
            # Recomputed from the stored findings, as the live scan computes
            # them. The age/cooldown fields are null: those need a registry
            # lookup that only the live scan makes.
            "remediations": _remediations_json(findings, None, None),
            # A degraded lookup may be missing advisories, so "findings": []
            # alone cannot be told apart from a genuinely clean scan.
            "osv_failures": osv_failures,
            "not_public": not_public,
        }, indent=2))
        return

    if fmt in ("html", "browser"):
        html = _render_html(
            Path(root_str), sources, [], findings,
            osv_failures=osv_failures, scanned_at=date_str, not_public=not_public,
        )
        if fmt == "browser":
            open_html_in_browser(html)
        else:
            print(html)
        return

    # text output
    console.print(f"\nScan [bold]#{record.id}[/bold] — {root_str}")
    console.print(
        f"Run at: {date_str}  |  Schedule: {record.schedule}  |  "
        f"Type: {record.scan_type}  |  Sources: {', '.join(sources)}\n"
    )

    if osv_failures:
        console.print(
            f"[yellow]⚠ OSV lookup unavailable for {osv_failures} package(s) — "
            f"these were NOT checked for advisories[/yellow]"
        )
    _print_not_public_note(console, not_public)

    if not findings:
        if not osv_failures:
            console.print("[green]No findings — all clear.[/green]")
        return

    _print_findings_by_package(console, findings, show_details=show_details)
    malicious, vulnerable, packages = _count_advisories(findings)

    console.print(
        f"\nScan complete: [bold red]{malicious} malicious[/bold red], "
        f"[bold yellow]{vulnerable} vulnerable[/bold yellow] "
        f"in {packages} package{'' if packages == 1 else 's'}"
    )


def main():
    import os
    import sys
    app(prog_name=os.path.basename(sys.argv[0]))
