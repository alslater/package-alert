from __future__ import annotations

import os
import posixpath
import re
import shlex
import urllib.parse
from collections.abc import Callable, Collection, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import MappingProxyType

from packagealert.managers import manager_registry_name
from packagealert.parsers.lockfiles import (
    _is_pylock_filename,
    _pip_url,
    editable_name,
    exact_pin,
)

# Matches the leading PEP 508 distribution name (letters, digits, hyphens, underscores, dots).
_PIP_NAME_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)")
# pip's options, GENERATED from pip's own parser objects (`takes_value()` on
# every option of `create_main_parser()` and `create_command("install")`) for
# each supported pip version, merged — no option takes a value in one version
# and not another. Hand-maintained sets missed global options (`--log-file`,
# `--keyring-provider`, `--use-feature`) and hidden aliases (`--source`,
# `--pypi-url`), which a differential test against pip's parser found; see
# CLAUDE.md for regenerating. Generated against: pip 24.0, 25.3, 26.1.2, 26.2.2, 26.3.
_PIP_VALUE_FLAGS = frozenset({
    "--abi", "--all-releases", "--build-constraint", "--cache-dir",
    "--cert", "--client-cert", "--config-settings", "--constraint",
    "--default-timeout", "--editable", "--exists-action",
    "--extra-index-url", "--find-links", "--global-option", "--group",
    "--implementation", "--index-url", "--keyring-provider", "--local-log",
    "--log", "--log-file", "--no-binary", "--only-binary", "--only-final",
    "--platform", "--prefix", "--progress-bar", "--proxy", "--pypi-url",
    "--python", "--python-version", "--refresh-package", "--report",
    "--requirement", "--requirements-from-script", "--resume-retries",
    "--retries", "--root", "--root-user-action", "--source", "--source-dir",
    "--source-directory", "--src", "--target", "--timeout",
    "--trusted-host", "--upgrade-strategy", "--uploaded-prior-to",
    "--use-deprecated", "--use-feature", "-C", "-c", "-e", "-f", "-i", "-r",
    "-t",
})
_PIP_GLOBAL_VALUE_FLAGS = frozenset({
    "--cache-dir", "--cert", "--client-cert", "--default-timeout",
    "--exists-action", "--keyring-provider", "--local-log", "--log",
    "--log-file", "--proxy", "--python", "--resume-retries", "--retries",
    "--timeout", "--trusted-host", "--use-deprecated", "--use-feature",
})
# Every long option per supported version, for abbreviation expansion
# (uniqueness depends on the version: `--requirem` is unique in pip 25.3 and
# ambiguous in 26.1). Same versions as above.
_PIP_GENERAL_LONG_OPTIONS_BY_VERSION: tuple[frozenset[str], ...] = (
    frozenset({
        "--cache-dir", "--cert", "--client-cert", "--debug",
        "--default-timeout", "--disable-pip-version-check",
        "--exists-action", "--help", "--isolated", "--keyring-provider",
        "--local-log", "--log", "--log-file", "--no-cache-dir",
        "--no-color", "--no-input", "--no-python-version-warning",
        "--proxy", "--python", "--quiet", "--require-venv",
        "--require-virtualenv", "--retries", "--timeout", "--trusted-host",
        "--use-deprecated", "--use-feature", "--verbose", "--version",
    }),
    frozenset({
        "--cache-dir", "--cert", "--client-cert", "--debug",
        "--default-timeout", "--disable-pip-version-check",
        "--exists-action", "--help", "--isolated", "--keyring-provider",
        "--local-log", "--log", "--log-file", "--no-cache-dir",
        "--no-color", "--no-input", "--no-python-version-warning",
        "--proxy", "--python", "--quiet", "--require-venv",
        "--require-virtualenv", "--resume-retries", "--retries",
        "--timeout", "--trusted-host", "--use-deprecated", "--use-feature",
        "--verbose", "--version",
    }),
    frozenset({
        "--cache-dir", "--cert", "--client-cert", "--debug",
        "--default-timeout", "--disable-pip-version-check",
        "--exists-action", "--help", "--isolated", "--keyring-provider",
        "--local-log", "--log", "--log-file", "--no-cache-dir",
        "--no-color", "--no-input", "--no-python-version-warning",
        "--proxy", "--python", "--quiet", "--require-venv",
        "--require-virtualenv", "--resume-retries", "--retries",
        "--timeout", "--trusted-host", "--use-deprecated", "--use-feature",
        "--verbose", "--version",
    }),
    frozenset({
        "--cache-dir", "--cert", "--client-cert", "--debug",
        "--default-timeout", "--disable-pip-version-check",
        "--exists-action", "--help", "--isolated", "--keyring-provider",
        "--local-log", "--log", "--log-file", "--no-cache-dir",
        "--no-color", "--no-input", "--no-proxy-env",
        "--no-python-version-warning", "--proxy", "--python", "--quiet",
        "--require-venv", "--require-virtualenv", "--resume-retries",
        "--retries", "--timeout", "--trusted-host", "--use-deprecated",
        "--use-feature", "--verbose", "--version",
    }),
    frozenset({
        "--cache-dir", "--cert", "--client-cert", "--debug",
        "--default-timeout", "--disable-pip-version-check",
        "--exists-action", "--help", "--isolated", "--keyring-provider",
        "--local-log", "--log", "--log-file", "--no-cache-dir",
        "--no-color", "--no-input", "--no-proxy-env",
        "--no-python-version-warning", "--proxy", "--python", "--quiet",
        "--require-venv", "--require-virtualenv", "--resume-retries",
        "--retries", "--timeout", "--trusted-host", "--use-deprecated",
        "--use-feature", "--verbose", "--version",
    }),
)
_PIP_INSTALL_LONG_OPTIONS_BY_VERSION: tuple[frozenset[str], ...] = (
    frozenset({
        "--abi", "--break-system-packages", "--cache-dir", "--cert",
        "--check-build-dependencies", "--client-cert", "--compile",
        "--config-settings", "--constraint", "--debug", "--default-timeout",
        "--disable-pip-version-check", "--dry-run", "--editable",
        "--exists-action", "--extra-index-url", "--find-links",
        "--force-reinstall", "--global-option", "--help",
        "--ignore-installed", "--ignore-requires-python",
        "--implementation", "--index-url", "--isolated",
        "--keyring-provider", "--local-log", "--log", "--log-file",
        "--no-binary", "--no-build-isolation", "--no-cache-dir",
        "--no-clean", "--no-color", "--no-compile", "--no-dependencies",
        "--no-deps", "--no-index", "--no-input",
        "--no-python-version-warning", "--no-use-pep517", "--no-user",
        "--no-warn-conflicts", "--no-warn-script-location", "--only-binary",
        "--platform", "--pre", "--prefer-binary", "--prefix",
        "--progress-bar", "--proxy", "--pypi-url", "--python",
        "--python-version", "--quiet", "--report", "--require-hashes",
        "--require-venv", "--require-virtualenv", "--requirement",
        "--retries", "--root", "--root-user-action", "--source",
        "--source-dir", "--source-directory", "--src", "--target",
        "--timeout", "--trusted-host", "--upgrade", "--upgrade-strategy",
        "--use-deprecated", "--use-feature", "--use-pep517", "--user",
        "--verbose", "--version",
    }),
    frozenset({
        "--abi", "--break-system-packages", "--build-constraint",
        "--cache-dir", "--cert", "--check-build-dependencies",
        "--client-cert", "--compile", "--config-settings", "--constraint",
        "--debug", "--default-timeout", "--disable-pip-version-check",
        "--dry-run", "--editable", "--exists-action", "--extra-index-url",
        "--find-links", "--force-reinstall", "--group", "--help",
        "--ignore-installed", "--ignore-requires-python",
        "--implementation", "--index-url", "--isolated",
        "--keyring-provider", "--local-log", "--log", "--log-file",
        "--no-binary", "--no-build-isolation", "--no-cache-dir",
        "--no-clean", "--no-color", "--no-compile", "--no-dependencies",
        "--no-deps", "--no-index", "--no-input",
        "--no-python-version-warning", "--no-user", "--no-warn-conflicts",
        "--no-warn-script-location", "--only-binary", "--platform", "--pre",
        "--prefer-binary", "--prefix", "--progress-bar", "--proxy",
        "--pypi-url", "--python", "--python-version", "--quiet", "--report",
        "--require-hashes", "--require-venv", "--require-virtualenv",
        "--requirement", "--resume-retries", "--retries", "--root",
        "--root-user-action", "--source", "--source-dir",
        "--source-directory", "--src", "--target", "--timeout",
        "--trusted-host", "--upgrade", "--upgrade-strategy",
        "--use-deprecated", "--use-feature", "--use-pep517", "--user",
        "--verbose", "--version",
    }),
    frozenset({
        "--abi", "--all-releases", "--break-system-packages",
        "--build-constraint", "--cache-dir", "--cert",
        "--check-build-dependencies", "--client-cert", "--compile",
        "--config-settings", "--constraint", "--debug", "--default-timeout",
        "--disable-pip-version-check", "--dry-run", "--editable",
        "--exists-action", "--extra-index-url", "--find-links",
        "--force-reinstall", "--group", "--help", "--ignore-installed",
        "--ignore-requires-python", "--implementation", "--index-url",
        "--isolated", "--keyring-provider", "--local-log", "--log",
        "--log-file", "--no-binary", "--no-build-isolation",
        "--no-cache-dir", "--no-clean", "--no-color", "--no-compile",
        "--no-dependencies", "--no-deps", "--no-index", "--no-input",
        "--no-python-version-warning", "--no-user", "--no-warn-conflicts",
        "--no-warn-script-location", "--only-binary", "--only-final",
        "--platform", "--pre", "--prefer-binary", "--prefix",
        "--progress-bar", "--proxy", "--pypi-url", "--python",
        "--python-version", "--quiet", "--report", "--require-hashes",
        "--require-venv", "--require-virtualenv", "--requirement",
        "--requirements-from-script", "--resume-retries", "--retries",
        "--root", "--root-user-action", "--source", "--source-dir",
        "--source-directory", "--src", "--target", "--timeout",
        "--trusted-host", "--upgrade", "--upgrade-strategy",
        "--uploaded-prior-to", "--use-deprecated", "--use-feature",
        "--use-pep517", "--user", "--verbose", "--version",
    }),
    frozenset({
        "--abi", "--all-releases", "--break-system-packages",
        "--build-constraint", "--cache-dir", "--cert",
        "--check-build-dependencies", "--client-cert", "--compile",
        "--config-settings", "--constraint", "--debug", "--default-timeout",
        "--disable-pip-version-check", "--dry-run", "--editable",
        "--exists-action", "--extra-index-url", "--find-links",
        "--force-reinstall", "--group", "--help", "--ignore-installed",
        "--ignore-requires-python", "--implementation", "--index-url",
        "--isolated", "--keyring-provider", "--local-log", "--log",
        "--log-file", "--no-binary", "--no-build-isolation",
        "--no-cache-dir", "--no-clean", "--no-color", "--no-compile",
        "--no-dependencies", "--no-deps", "--no-index", "--no-input",
        "--no-proxy-env", "--no-python-version-warning",
        "--no-require-hashes", "--no-user", "--no-warn-conflicts",
        "--no-warn-script-location", "--only-binary", "--only-dependencies",
        "--only-deps", "--only-final", "--platform", "--pre",
        "--prefer-binary", "--prefix", "--progress-bar", "--proxy",
        "--pypi-url", "--python", "--python-version", "--quiet",
        "--refresh-package", "--report", "--require-hashes",
        "--require-venv", "--require-virtualenv", "--requirement",
        "--requirements-from-script", "--resume-retries", "--retries",
        "--root", "--root-user-action", "--source", "--source-dir",
        "--source-directory", "--src", "--target", "--timeout",
        "--trusted-host", "--upgrade", "--upgrade-strategy",
        "--uploaded-prior-to", "--use-deprecated", "--use-feature",
        "--use-pep517", "--user", "--verbose", "--version",
    }),
    frozenset({
        "--abi", "--all-releases", "--break-system-packages",
        "--build-constraint", "--cache-dir", "--cert",
        "--check-build-dependencies", "--client-cert", "--compile",
        "--config-settings", "--constraint", "--debug", "--default-timeout",
        "--disable-pip-version-check", "--dry-run", "--editable",
        "--exists-action", "--extra-index-url", "--find-links",
        "--force-reinstall", "--group", "--help", "--ignore-installed",
        "--ignore-requires-python", "--implementation", "--index-url",
        "--isolated", "--keyring-provider", "--local-log", "--log",
        "--log-file", "--no-binary", "--no-build-isolation",
        "--no-cache-dir", "--no-clean", "--no-color", "--no-compile",
        "--no-dependencies", "--no-deps", "--no-index", "--no-input",
        "--no-proxy-env", "--no-python-version-warning",
        "--no-require-hashes", "--no-user", "--no-warn-conflicts",
        "--no-warn-script-location", "--only-binary", "--only-dependencies",
        "--only-deps", "--only-final", "--platform", "--pre",
        "--prefer-binary", "--prefix", "--progress-bar", "--proxy",
        "--pypi-url", "--python", "--python-version", "--quiet",
        "--refresh-package", "--report", "--require-hashes",
        "--require-venv", "--require-virtualenv", "--requirement",
        "--requirements-from-script", "--resume-retries", "--retries",
        "--root", "--root-user-action", "--source", "--source-dir",
        "--source-directory", "--src", "--target", "--timeout",
        "--trusted-host", "--upgrade", "--upgrade-strategy",
        "--uploaded-prior-to", "--use-deprecated", "--use-feature",
        "--use-pep517", "--user", "--verbose",
    }),
)
# Flags that consume the next argument as their value for `uv add` / `uv remove`.
# Audited against: uv 0.13.13 `uv add --help` / `uv remove --help`, plus the
# hidden names probed from uv's CLI source.
_UV_PROJECT_VALUE_FLAGS = frozenset({
    # Python selector
    "-p", "--python",
    # Dependency targeting (add/remove)
    "-r", "--requirements",
    "-m", "--marker",
    "--optional", "--group", "--extra",
    "--script", "--package",
    "--bounds",
    # VCS pinning (add only)
    "--tag", "--rev", "--branch",
    # Index / source resolution
    "--index", "--default-index", "-i", "--index-url", "--extra-index-url",
    "-f", "--find-links",
    "--index-strategy", "--keyring-provider",
    # Solver strategy
    "-c", "--constraints",
    "--resolution", "--prerelease", "--prerelease-package", "--fork-strategy",
    "--exclude-newer", "--exclude-newer-package",
    # Upgrade control
    "-P", "--upgrade-package", "--upgrade-group",
    # Install control
    "--no-install-package",
    "--reinstall-package",
    "--link-mode",
    # Build config
    "-C", "--config-setting", "--config-settings-package",
    "--no-build-isolation-package",
    "--no-build-package",
    "--no-binary-package",
    "--no-sources-package",
    # Cache
    "--cache-dir",
    "--refresh-package",
    # Global flags that take values
    "--allow-insecure-host",
    "--directory",
    "--project",
    "--config-file",
    "--color",
    # Hidden from --help (clap `hide`/`alias`), found by probing every long
    # name in uv's CLI source (crates/uv-cli/src/lib.rs) — see CLAUDE.md.
    "--config-settings", "--constraint", "--no-editable-package", "--only-install-package", "--preview-feature", "--preview-features", "--python-fetch", "--python-preference", "--requirement", "--trusted-host",
})

# Flags that consume the next argument as their value for `uv tool install/upgrade`.
# Audited against: uv 0.13.13 `uv tool install --help` / `uv tool upgrade --help`,
# plus the hidden names probed from uv's CLI source.
_UV_TOOL_VALUE_FLAGS = frozenset({
    # Python selector
    "-p", "--python",
    # Extra dependencies (install only)
    "-w", "--with", "--with-requirements", "--with-editable", "--with-executables-from",
    # Constraints / overrides
    "-c", "--constraints", "--overrides", "--excludes",
    "-b", "--build-constraints",
    # Index / source
    "--index", "--default-index", "-i", "--index-url", "--extra-index-url",
    "-f", "--find-links",
    "--index-strategy", "--keyring-provider",
    # Upgrade control
    "-P", "--upgrade-package", "--upgrade-group",
    # Solver strategy
    "--resolution", "--prerelease", "--prerelease-package", "--fork-strategy",
    "--exclude-newer", "--exclude-newer-package",
    # Platform (install only)
    "--python-platform", "--torch-backend",
    # Install control
    "--reinstall-package",
    "--link-mode",
    # Build config
    "-C", "--config-setting",
    "--config-settings-package",   # install
    "--config-setting-package",    # upgrade (different spelling)
    "--no-build-isolation-package",
    "--no-build-package",
    "--no-binary-package",
    "--no-sources-package",
    # Cache
    "--cache-dir",
    "--refresh-package",
    # Global flags that take values
    "--allow-insecure-host",
    "--directory",
    "--project",
    "--config-file",
    "--color",
    # Hidden from --help (clap `hide`/`alias`), found by probing every long
    # name in uv's CLI source (crates/uv-cli/src/lib.rs) — see CLAUDE.md.
    "--build-constraint", "--config-settings", "--constraint", "--exclude", "--from", "--override", "--preview-feature", "--preview-features", "--python-fetch", "--python-preference", "--trusted-host",
})

# Flags that consume the next argument as their value for `pipx install/inject/etc`.
# Audited against: pipx 1.19.3 (every pipx command the argparse oracle covers).
_PIPX_VALUE_FLAGS = frozenset({
    "--python",
    "--suffix",
    "--preinstall",
    "--index-url", "-i",
    "--pip-args",
    "--backend",
    "--fetch-python",  # install only
    "--app", "--include-resources-from", "--upgrade-strategy",  # install only
    "--lock",  # install only: a pylock.toml, collected as a req_file
    "--cooldown", "--output",
    "--skip",  # upgrade-all / reinstall-all
    # Gone from pipx 1.14's help but still accepted by older pipx; keeping it
    # cannot swallow a real argument on 1.14, which rejects the command.
    "--spec",
    "-r", "--requirement",  # inject only
})

def _positionals(args: list[str], value_flags: frozenset[str]) -> list[str]:
    """Return all positional arguments, skipping flags and their values.

    Recognises ``--`` as the end-of-options marker; all tokens after it are
    treated as positionals regardless of whether they start with ``-``.
    """
    result: list[str] = []
    skip_next = False
    for i, arg in enumerate(args):
        if arg == "--":
            result.extend(args[i + 1:])
            break
        if skip_next:
            skip_next = False
            continue
        if arg in value_flags:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        result.append(arg)
    return result


def _split_short_clusters(
    args: list[str], value_flags: frozenset[str], known_shorts: frozenset[str], *, clap: bool,
    expand_long: Callable[[str], str] | None = None, keep_attached: bool = False,
) -> list[str]:
    """*args* with each group of short options split into one option per token, as pip's
    optparse and uv's clap read them: `-qr reqs.txt` is `-q -r reqs.txt`, and a value-taking
    option ends the group, taking the rest of it (`-qrreqs.txt`) or else the next argument.
    clap drops an `=` before an attached value (`-r=reqs.txt`), optparse keeps it. A group
    holding an option the installer does not have is refused by it, so it is kept as typed,
    as is everything after `--` and the value of a long option. *expand_long* expands a long
    option's unique abbreviation (optparse), only where it is an option, not an option's value.
    *keep_attached* leaves a value attached without `=` in its option's token (`-rreqs.txt`),
    as pipx's normalisation does."""
    out: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            out.extend(args[i - 1:])
            break
        if arg.startswith("--"):
            if expand_long is not None:
                arg = expand_long(arg)
            out.append(arg)
            if "=" not in arg and arg in value_flags and i < len(args):
                out.append(args[i])
                i += 1
            continue
        if not arg.startswith("-") or len(arg) < 2:
            out.append(arg)
            continue
        split: list[str] = []
        for j, letter in enumerate(arg[1:], start=2):
            short = "-" + letter
            if short not in known_shorts:
                split = [arg]
                break
            split.append(short)
            if short in value_flags:
                if rest := arg[j:]:
                    if keep_attached and not rest.startswith("="):
                        split[-1] += rest
                    else:
                        split.append(rest[1:] if clap and rest.startswith("=") else rest)
                elif i < len(args):
                    split.append(args[i])
                    i += 1
                break
        out.extend(split)
    return out


def _value_flag_args(args: list[str], collect_flags: frozenset[str]) -> list[str]:
    """Return the values consumed by flags in *collect_flags*.

    Handles three spelling forms:
    - Space-separated:  ``-r file.txt`` / ``--requirements file.txt``
    - Equals-form:      ``--requirements=file.txt``
    - Concatenated short: ``-rfile.txt``

    For equals-form and concatenated matching, only flags that appear literally
    in *collect_flags* are matched (e.g. ``-r`` matches ``-rfile`` but ``--req``
    does not match ``--requirements=…``).

    Tokens after ``--`` are not inspected (they are positionals, not flag values).
    """
    result: list[str] = []
    collect_next = False
    long_flags = frozenset(f for f in collect_flags if f.startswith("--"))
    short_flags = frozenset(f for f in collect_flags if f.startswith("-") and not f.startswith("--"))
    for arg in args:
        if arg == "--":
            break
        if collect_next:
            result.append(arg)
            collect_next = False
            continue
        if arg in collect_flags:
            collect_next = True
            continue
        # Equals-form: --requirements=file.txt
        for lf in long_flags:
            prefix = lf + "="
            if arg.startswith(prefix):
                result.append(arg[len(prefix):])
                break
        else:
            # Concatenated short: -rfile.txt
            for sf in short_flags:
                if len(sf) == 2 and arg.startswith(sf) and len(arg) > len(sf):
                    result.append(arg[len(sf):])
                    break
    return result


def _first_positional(args: list[str], value_flags: frozenset[str]) -> str | None:
    """Return the first positional argument, skipping flags and their values."""
    positionals = _positionals(args, value_flags)
    return positionals[0] if positionals else None


# Decides whether an option consumes the argument after it: (option, next) ->
# bool, where next is None at the end of the command line. A frozenset of
# value-taking names covers most tools; npm and yarn need `next` too.
_Consumes = Callable[[str, "str | None"], bool]


def _in_set(value_flags: frozenset[str]) -> _Consumes:
    def consumes(flag: str, _next: str | None) -> bool:
        return flag in value_flags
    return consumes


def _skip_options(args: list[str], i: int, consumes: _Consumes) -> int:
    """Index of the first argument at or after `i` that is not an option or an
    option's value. `--` is never skipped."""
    while i < len(args) and args[i].startswith("-") and args[i] != "--":
        nxt = args[i + 1] if i + 1 < len(args) else None
        i += 2 if consumes(args[i], nxt) else 1
    return i


def _positionals_by(args: list[str], consumes: _Consumes) -> list[str]:
    """Like _positionals(), with a consumption rule instead of a fixed set."""
    result: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            result.extend(args[i + 1:])
            break
        if arg.startswith("-"):
            nxt = args[i + 1] if i + 1 < len(args) else None
            i += 2 if consumes(arg, nxt) else 1
            continue
        result.append(arg)
        i += 1
    return result


def _dispatch_subcommand(
    args: list[str],
    consumes: _Consumes,
    parse_sub: Callable[[list[str]], ParsedInstall | None],
) -> tuple[ParsedInstall | None, int]:
    """Find the subcommand behind any leading options and parse from it.

    Returns (result, index of the subcommand). Every package manager accepts
    options BEFORE its subcommand (`npm --silent install x`, `uv -q add x`),
    and an argv that parses to None is exec'd by the sandbox runner with no
    sandbox and no pre-flight at all — so a leading option must never make a
    command unrecognisable.

    `consumes` is exact for the options audited from each tool's help. For
    anything it does not know — a flag a newer release added — it assumes
    boolean, which would read that option's VALUE as the subcommand. So when
    the subcommand is unrecognised and follows an option directly, it is
    retried as that option's value. This errs toward gating: at worst an odd
    command such as `npm --foo run install` is treated as an install.
    """
    i = _skip_options(args, 0, consumes)
    while True:
        result = parse_sub(args[i:])
        if result is not None:
            return result, i
        prev = args[i - 1] if 0 < i <= len(args) else ""
        if not (
            i < len(args)
            and prev.startswith("-")
            and prev != "--"
            and "=" not in prev
        ):
            return None, i
        i = _skip_options(args, i + 1, consumes)


def _last_flag_value(args: list[str], flags: frozenset[str]) -> str | None:
    """The value of the last of `flags` in `args` (any spelling
    _value_flag_args() accepts), or None."""
    values = _value_flag_args(args, flags)
    return values[-1] if values else None

# Matches scp-style VCS refs: git@host:path (colon, not slash, after hostname).
_SCP_VCS_RE = re.compile(r"^git@[^/:]+:[^/]")


def _is_vcs_editable(s: str) -> bool:
    """Return True if an -e/--editable value is a VCS URL, not a local path.

    Only VCS editables are relevant for SSH detection and OSV pre-flight.
    Local paths (., .., /abs, relative/) keep packages[] empty so the
    lock-file fallback in _preflight still runs.
    """
    return (
        "://" in s
        or s.startswith(("git+", "hg+", "svn+", "bzr+"))
        or bool(_SCP_VCS_RE.match(s))
    )



@dataclass
class ParsedInstall:
    manager: str
    packages: list[str] = field(default_factory=list)
    ecosystem: str = "pypi"
    venv_exe: str | None = None  # path used to derive site-packages
    req_files: list[str] = field(default_factory=list)  # -r / --requirement file paths
    # Alternative readings of req_files, when which files the tool reads depends on its version
    # (pipx runpip's working directory): each is pre-flighted on its own and the queries are
    # combined, so one reading's include chain cannot hide a file another reading installs from.
    # Empty: req_files are all read together.
    req_file_readings: list[list[str]] = field(default_factory=list)
    # Options naming a source of packages pre-flight does not read: pip's --group and
    # --requirements-from-script, uv pip install's --group.
    unread_sources: list[str] = field(default_factory=list)
    # The requirement files (as req_file_readings names them) uv may read, which it reads by
    # name or contents as a project file or script where pip reads requirements. Empty for a
    # pip, pipx runpip or pipx-own file; a uv command's req_files count whatever this holds.
    uv_req_files: list[str] = field(default_factory=list)
    # The requirement files (as req_file_readings names them) of pipx --pip-args that pip reads,
    # as requirements text or, from pip 26.3, as a PEP 751 lock file when so named.
    pip_req_files: list[str] = field(default_factory=list)
    lockfile_hint: str | None = None  # preferred lockfile to scan (relative path)
    global_install: bool = False
    suggested_env: dict[str, str] = field(default_factory=dict)
    extra_write_home_dirs: list[Path] = field(default_factory=list)
    # Name of the target environment receiving the packages when it differs from
    # packages[0] (e.g. pipx inject httpie httpx → target_env_name="httpie").
    # None means the environment name is derived from packages[0] as normal.
    target_env_name: str | None = None
    # True only for a command that installs/syncs the *existing* lock file's
    # full contents with no explicit package names of its own (bare `npm
    # install`, `yarn install`, `pnpm dedupe`, `pipenv sync`, `uv sync`/`lock`,
    # `npm audit fix`) — the one case where scanning the current lock file
    # for OSV advisories / typosquat / risk signals is actually checking what
    # is *about to be installed*.
    #
    # `packages == [] and req_files == []` looks identical for that case and
    # for a *removal* (`npm uninstall`, `yarn/pnpm remove`, `uv remove`) or an
    # unrelated non-install subcommand (`pipenv shell`/`check`/`clean`, `uv
    # run`/`cache`/`venv`, `pnpm fetch` is the one exception — see its own
    # comment) — both also produce an empty packages/req_files ParsedInstall,
    # but scanning the lock file there checks packages the command is not
    # installing at all, and could block a legitimate uninstall or read-only
    # command over a risk signal on a dependency the user is trying to remove
    # or never asked to gate in the first place. Must be set explicitly by
    # each parser rather than inferred from packages/req_files being empty.
    is_lockfile_install: bool = False
    # False for a command that is guaranteed to install/change nothing no
    # matter what packages/req_files/is_lockfile_install say — a report-only
    # or check-only invocation (`npm install <pkg> --dry-run`, `npm update
    # --dry-run`, `npm audit fix --dry-run`, `uv sync --check`, `pnpm dedupe
    # --check`, `pipenv update --dry-run`/`--outdated`). These flags don't
    # change the command's *shape* (explicit packages stay in `packages`,
    # `is_lockfile_install` reflects what the equivalent real command would
    # do) — they only mean the pre-flight gates have nothing real to gate,
    # since nothing will actually be installed. Consulting `packages`/
    # `is_lockfile_install` alone is not enough: `npm install lodash
    # --dry-run` still has a non-empty `packages`, which the gates would
    # otherwise query and potentially block, even though the command installs
    # nothing regardless of the answer. Checked before any other field by
    # `_resolve_query_packages`/`_preflight`. Defaults to True (gate
    # normally) so every existing/third-party parser that doesn't know about
    # this field keeps its current behaviour.
    should_gate: bool = True
    # True when the command installs a package named without a version constraint at the
    # newest version its registry publishes (`pip install requests`, `pipx install black`), as
    # opposed to an update within an existing constraint, an install a constraints file or a
    # release cut-off on the command line can hold back, or one whose behaviour is not known.
    installs_newest: bool = False
    # For each entry of `packages`, whether its spec named no version constraint and the
    # command installs it at the newest version (PackageSpec.bare); empty when not known.
    packages_bare: list[bool] = field(default_factory=list)
    # For each entry of `packages`, the name it is installed under when that differs from its
    # own (PackageSpec.installed_as, an npm alias), or None; empty when not known.
    packages_installed_as: list[str | None] = field(default_factory=list)
    # _bare_key() of each name the command also installs from somewhere other than the
    # registry (ProcessInstall.installed_elsewhere, or a spec not from it): none of its
    # requirements is judged at the latest version.
    installed_elsewhere: list[tuple[str, str]] = field(default_factory=list)
    # True when the command targets the system Python rather than an active
    # venv/conda environment — `uv pip sync`/`uv pip install --system`, or
    # the equivalent UV_SYSTEM_PYTHON env var (uv's own docs: `--system`
    # "Install packages into the system Python environment", with
    # `env: UV_SYSTEM_PYTHON`). Verified empirically (`uv pip sync -v`)
    # that `--system` switches uv's interpreter discovery entirely — from
    # "searching in virtual environments" (VIRTUAL_ENV/CONDA_PREFIX/.venv,
    # what `_discover_target_python_version` models) to "searching in
    # search path or managed installations", which explicitly *ignores* an
    # active VIRTUAL_ENV even if one is set. Consumers must not apply
    # VIRTUAL_ENV/CONDA_PREFIX-based version discovery when this is True —
    # see `_collect_pylock_packages`'s use of `_TARGET_VERSION_UNKNOWN`.
    is_system_python_target: bool = False
    # The directory the command effectively runs in, and the one it discovers
    # its project (lock file) from, when the invocation moves either — uv's
    # `--directory` and `--project`. Each unresolved, exactly as given, None
    # when not moved, and each with its OWN base: `working_dir` is relative to
    # the process's cwd, `project_dir` to the effective working directory (as
    # uv resolves `--project`). See resolve_invocation_dirs().
    working_dir: str | None = None
    project_dir: str | None = None
    # Where the lock file lives, when the invocation moves it independently of
    # the project (pnpm's `--lockfile-dir`). Relative to the process cwd — NOT
    # to working_dir: measured, `pnpm -C sub install --lockfile-dir locks`
    # writes ./locks/pnpm-lock.yaml. None means the project directory.
    lockfile_dir: str | None = None
    # Directories other than the project the command installs into (pnpm
    # `deploy <dir>`), each as given: relative to the effective working
    # directory, as pnpm resolves it.
    install_dirs: list[str] = field(default_factory=list)
    # Registry settings given on the command line, keyed as the manager names
    # them (npm: "registry", "@scope:registry"). They take precedence over the
    # environment and config files when deciding which registry a named
    # package comes from.
    registries: dict[str, str] = field(default_factory=dict)
    # The command's directories depend on which version of the manager runs
    # (pnpm 8-9 and 10+ resolve `-C a --prefix b` differently), so no one
    # directory is the one it uses. The sandbox refuses such a command.
    ambiguous_dirs: bool = False
    # Why what the command installs cannot be told from its arguments (a pipx `--pip-args`
    # option left without its value takes whatever pipx appends), or None. The sandbox refuses
    # such a command.
    refusal: str | None = None
    # A tool manager's home the command writes in several places that must share one mount, so
    # it is bound writable whole and not snapshotted (pipx install/reinstall/reinstall-all rename
    # the old venv into PIPX_HOME/.trash, and lock PIPX_HOME/.shared.lock). None otherwise.
    writable_tool_home: Path | None = None
    # The command rebuilds tool environments from the specs their manager recorded (pipx
    # reinstall/upgrade: the environments named in `packages`; their -all forms: every one), so
    # it builds from each one's recorded local source.
    rebuilds_recorded_envs: bool = False
    # The pipx venvs (directory names under PIPX_HOME/venvs) a pipx command names, as pipx names
    # them; None when one is known only after a build (`pipx install <URL or path>`), so every
    # venv counts. Empty for any other command.
    pipx_venvs: list[str] | None = field(default_factory=list)
    # The values of a pipx command's --python options, as given: the interpreter it creates or
    # recreates environments with.
    pipx_pythons: list[str] = field(default_factory=list)
    # When a pipx command fetches a standalone Python, as its own options say (--fetch-python,
    # --fetch-missing-python): "never", "missing" or "always"; None when they do not say.
    pipx_fetch_python: str | None = None
    # The command writes only the environments it names under its manager's root (the first
    # extra_write_home_dirs entry), not the root itself: pipx runpip writes one app's venv and
    # its lock beside it, so neither another app's venv nor the root is made writable.
    writes_only_named_envs: bool = False
    # Directories of pipx's that its other commands only read, which this command writes, by
    # name: "shared", its shared libraries (upgrade-shared), and "py", its standalone Pythons
    # (interpreter upgrade). The sandbox makes each writable and restores it on rollback.
    pipx_writes: list[str] = field(default_factory=list)
    # pipx manifest sync --prune: the manifest (as given, relative to the process's working
    # directory). pipx uninstalls every venv it does not declare, and only those may vanish.
    pipx_prune_manifest: str | None = None
    # pipx install-all: its spec file (as given, relative to the process's working directory).
    # pipx 1.19.3 and later check the owners of the local paths it names before using them.
    pipx_spec_file: str | None = None
    # A pipx command that creates environments without making the whole pipx home writable
    # (install-all, upgrade --install): pipx 1.19.3 and later check the owner of the interpreter it
    # creates them with, as for those that do (writable_tool_home).
    pipx_creates_envs: bool = False

    @property
    def registry_name(self) -> str:
        """Registry lookup key for this manager; see :func:`manager_registry_name`."""
        return manager_registry_name(self.manager)


def derive_site_packages(exe_path: str) -> Path | None:
    """
    Given any executable inside a venv's bin/ (pip, python, uv…),
    return its site-packages directory.

    Works for:  /path/to/venv/bin/pip
                /path/to/venv/bin/python3
    Returns None for system executables or paths that don't resolve to a venv. In a venv (one
    with a pyvenv.cfg) the choice is venv_site_packages()'s, whose ValueError (packages under
    more than one interpreter's directory, or a tampered pyvenv.cfg) propagates: the first match
    could be a decoy an earlier install left.
    """
    p = Path(exe_path)
    if not p.is_absolute():
        return None
    # venv/bin/<exe>  →  venv/lib/pythonX.Y/site-packages
    venv_root = p.parent.parent
    if (venv_root / "pyvenv.cfg").is_file():
        from packagealert.languages.python import venv_site_packages

        return venv_site_packages(venv_root)
    candidates = sorted(venv_root.glob("lib/python*/site-packages"))
    return candidates[0] if candidates else None


# The running command's own registry settings (``ParsedInstall.registries``),
# set by the sandbox runner for the command it runs. Lock-file parsers that
# resolve an entry without a resolved URL from the configured registry give it
# precedence over the environment and config files, as the tool itself does.
# Empty everywhere else (scans, the daemon).
COMMAND_LINE_REGISTRIES: ContextVar[Mapping[str, str]] = ContextVar(
    "COMMAND_LINE_REGISTRIES", default=MappingProxyType({}))

# The running command's argv (set by the sandbox runner, and by the process
# monitor for a command it observed), which says which installation of a tool
# runs it (npm's builtin npmrc is that installation's). None everywhere else
# (scans, the daemon's own lookups) means the one on PATH.
COMMAND_ARGV: ContextVar[tuple[str, ...] | None] = ContextVar("COMMAND_ARGV", default=None)

# COMMAND_ARGV's script after a node runtime when the command line no longer shows it
# (npm rewrites its process title to ``npm install …``).
UNKNOWN_SCRIPT = ""

# The environment the running command's sandbox gets (set by the sandbox
# runner). A project config file's ${VAR} references (npm's .npmrc) are
# expanded from it, as the tool in the sandbox will expand them; None (scans,
# the daemon) means this process's own environment.
SANDBOX_ENV: ContextVar[Mapping[str, str] | None] = ContextVar("SANDBOX_ENV", default=None)

# The directories besides /tmp and $HOME that the running command's sandbox lays an
# empty tmpfs over before its binds (``sandbox.extra_tmpfs``): a config file there is
# read only where a later bind shows it again.
SANDBOX_TMPFS: ContextVar[tuple[Path, ...]] = ContextVar("SANDBOX_TMPFS", default=())

# The language plugins' hidden home paths (sandbox_hidden_home_paths()), which the
# running command's sandbox hides after every bind: nothing there is read in it.
SANDBOX_HIDDEN: ContextVar[tuple[Path, ...]] = ContextVar("SANDBOX_HIDDEN", default=())

# The directories under $HOME the running command's sandbox binds read-only (runtime
# installations such as ~/.nvm): a config file there is read.
SANDBOX_HOME_VISIBLE: ContextVar[tuple[Path, ...]] = ContextVar("SANDBOX_HOME_VISIBLE", default=())

# The log directories inside those that the sandbox then lays an empty tmpfs over.
SANDBOX_POST_RO_TMPFS: ContextVar[tuple[Path, ...]] = ContextVar("SANDBOX_POST_RO_TMPFS", default=())

# The directories the running command's sandbox binds writable, last but for the hidden
# paths (the working directory it runs in).
SANDBOX_WRITABLE: ContextVar[tuple[Path, ...]] = ContextVar("SANDBOX_WRITABLE", default=())

# Whether the running command runs in this process's working directory (pa run, pa fix),
# so a relative path in its configuration means the same here; not for the daemon's
# observed processes, whose working directory it does not see.
COMMAND_CWD_KNOWN: ContextVar[bool] = ContextVar("COMMAND_CWD_KNOWN", default=False)

# The project package-alert acts on when it is not this process's working directory
# (``pa fix /srv/repo``): its repository's tools are not trusted either.
COMMAND_PROJECT: ContextVar[Path | None] = ContextVar("COMMAND_PROJECT", default=None)


def parse_package_spec(spec: str, ecosystem: str) -> tuple[str, str | None]:
    """
    Extract (normalized_name, version_or_None) from a raw package spec token.

    Non-pinned version constraints (>=, ~=, ^, ranges) are dropped and None is
    returned for version so that OSV queries are broadened rather than skipped.

    For built-in ecosystems the appropriate parser is called directly.  For
    unknown ecosystems the language registry is consulted so that external
    plugins can provide their own spec parsing via parse_package_spec().
    """
    if ecosystem == "pypi":
        return _parse_pip_spec(spec)
    if ecosystem == "npm":
        return _parse_npm_spec(spec)
    if ecosystem == "packagist":
        return _parse_composer_spec(spec)
    # Fall back to the language module's own parser for plugin ecosystems.
    from packagealert.languages import registry as lang_registry
    lang_registry.load()
    lang = lang_registry.for_ecosystem(ecosystem)
    if lang is not None:
        return lang.parse_package_spec(spec)
    return spec, None


def _parse_pip_spec(spec: str) -> tuple[str, str | None]:
    # Strip PEP 508 environment markers (everything after the first ';')
    spec = spec.partition(";")[0].strip()
    # Reject local paths, VCS URLs (scheme-based and scp-style), and direct URLs
    if (
        spec.startswith((".", "/", "git+", "hg+", "svn+", "bzr+"))
        or _pip_url(spec)  # `http:fork.tar.gz` and `FILE:fork` too
        or _SCP_VCS_RE.match(spec)
    ):
        return "", None
    m = _PIP_NAME_RE.match(spec)
    if not m:
        return "", None
    # Only an exact pin (`==`, `===`, without a wildcard) gives the version, as in a
    # requirements file.
    pin = exact_pin(spec)
    return (pin[0], pin[1]) if pin else (m.group(1), None)


def _is_valid_npm_bare_name(name: str) -> bool:
    """Return True for a registry package name; False for paths, URLs, or protocols."""
    return bool(name) and name[0] not in "./" and all(c not in name for c in "/:+\\")


def _parse_npm_spec(spec: str) -> tuple[str, str | None]:
    # Scoped packages: @org/pkg or @org/pkg@version
    if spec.startswith("@"):
        slash = spec.find("/")
        if slash == -1:
            return "", None  # malformed scoped name with no slash
        at_idx = spec.find("@", slash)
        name = spec[:at_idx] if at_idx != -1 else spec
        ver = spec[at_idx + 1:] if at_idx != -1 else ""
        # Reject extra path segments: valid form is exactly @scope/package
        if name.count("/") != 1:
            return "", None
    else:
        name, _, ver = spec.partition("@")
        if not _is_valid_npm_bare_name(name.strip()):
            return "", None
    ver = ver.strip()
    # Keep only concrete versions (at least X.Y); bare major tags like "18" are ranges.
    version = ver if ver and re.match(r"^\d+\.\d[\d.]*(-[\w.]+)?(\+[\w.]+)?$", ver) else None
    return name.strip(), version


# Packagist names must be vendor/package — exactly one slash, both parts non-empty.
_COMPOSER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _parse_composer_spec(spec: str) -> tuple[str, str | None]:
    # vendor/package or vendor/package:constraint or "vendor/package ^1.0"
    name, sep, ver = spec.partition(":")
    if not sep:
        name, _, ver = spec.partition(" ")
    name = name.strip()
    if not _COMPOSER_NAME_RE.match(name):
        return "", None
    ver = ver.strip().lstrip("v")
    # Only exact numeric versions; drop ^ ~ >= * etc.
    version = ver if ver and re.match(r"^\d[\d.]*$", ver) else None
    return name, version


_CMD_VERSION_SUFFIX_RE = re.compile(r"[-.](\d[\d.]*)$")


def _basename(path: str) -> str:
    return re.split(r"[/\\]", path)[-1]


def _cmd(path: str) -> str:
    """Return the normalised command basename: strip path, version suffixes,
    Windows .exe extension, and Node *-cli.js wrappers.

    e.g. /usr/bin/python3.11 -> python3
         C:\\Python\\pip.exe  -> pip
         /usr/lib/node/npm-cli.js -> npm
    """
    name = _basename(path).lower()
    name = name.removesuffix(".exe")
    name = name.removesuffix("-cli.js")
    return _CMD_VERSION_SUFFIX_RE.sub("", name)


_PY_FLAGS_WITH_VALUE = frozenset({"-W", "-X", "-w"})
_PY_FLAGS_NO_VALUE = frozenset({
    "-B", "-b", "-d", "-E", "-h", "-i", "-I",
    "-O", "-OO", "-q", "-s", "-S", "-u", "-v", "-V", "-x",
})


def _find_m_pip_args(argv: list[str]) -> list[str] | None:
    """Scan the interpreter flag prefix of argv for -m pip.

    Returns the args after '-m pip' if found, or None if the argv is not a
    'python -m pip ...' invocation. Stops at the first non-flag token (script
    name), -c, or -- to avoid false-positives from script arguments.
    """
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok == "-m":
            if idx + 1 < len(argv) and argv[idx + 1] == "pip":
                return argv[idx + 2:]
            return None
        if tok in ("-c", "--"):
            return None
        if tok in _PY_FLAGS_WITH_VALUE:
            idx += 2  # e.g. -W default
            continue
        if tok in _PY_FLAGS_NO_VALUE:
            idx += 1
            continue
        # Combined short option with inline value: -Wd, -Xfoo, etc.
        if len(tok) > 2 and tok[0] == "-" and tok[1] in "WXw":
            idx += 1
            continue
        # Any other single-char short flag not in our tables
        if tok.startswith("-") and len(tok) == 2:
            idx += 1
            continue
        # Long option: --foo or --foo=bar (consume next token as value if no =)
        if tok.startswith("--"):
            if "=" not in tok and idx + 1 < len(argv) and not argv[idx + 1].startswith("-"):
                idx += 2  # --opt value
            else:
                idx += 1  # --opt=value or boolean --opt
            continue
        return None  # non-flag token — script name
    return None  # exhausted argv without finding -m pip


def _only_neutral_options(
    tokens: list[str], longs: Collection[str], shorts: str, value_shorts: str,
) -> bool:
    """Whether every option in *tokens* is one known not to change which
    version an installer picks for an unconstrained name: a long option (alone or with
    ``=value``) in *longs*, and each letter of a short option group in *shorts*, up to the
    first of *value_shorts*, which takes the rest of the group as its value. Anything else,
    an unknown option or abbreviation included, may pick another version (a constraints
    file, a cut-off, an index, a binary preference, pre-releases, a lowest resolution).
    An option's value, or an operand after ``--``, that looks like an option counts too;
    that only withholds a claim."""
    for token in tokens:
        if not token.startswith("-") or token in ("-", "--"):
            continue
        if token.startswith("--"):
            if token.partition("=")[0] not in longs:
                return False
            continue
        for letter in token[1:]:
            if letter not in shorts:
                return False
            if letter in value_shorts:
                break
    return True


# Options known not to change which version pip, uv or pipx picks for a name given without a
# constraint (output, caches, locations, build settings, upgrade and reinstall switches), beyond
# what any installer does: choosing the interpreter (--python) can rule the newest release out
# by its requires-python, as running the installer under another Python would, which the report
# allows for by naming the version judged. Every other option withholds the claim that the
# newest release is installed, --global-option among them: pip 24.0 then installs no wheel.
_PIP_NEUTRAL_LONG = frozenset({
    "--break-system-packages", "--build-constraint", "--cache-dir", "--cert", "--check-build-dependencies",
    "--client-cert", "--compile", "--config-settings", "--debug", "--default-timeout",
    "--disable-pip-version-check", "--dry-run", "--editable", "--exists-action", "--force-reinstall",
    "--help", "--ignore-installed", "--ignore-requires-python", "--isolated",
    "--keyring-provider", "--local-log", "--log", "--log-file", "--no-build-isolation", "--no-cache-dir",
    "--no-clean", "--no-color", "--no-compile", "--no-dependencies", "--no-deps", "--no-input",
    "--no-python-version-warning", "--no-require-hashes", "--no-use-pep517", "--no-user",
    "--no-warn-conflicts", "--no-warn-script-location", "--only-final", "--prefix", "--progress-bar",
    "--proxy", "--python", "--quiet", "--report", "--require-hashes", "--require-venv",
    "--require-virtualenv", "--requirement", "--resume-retries", "--retries", "--root",
    "--root-user-action", "--source", "--source-dir", "--source-directory", "--src", "--target",
    "--timeout", "--trusted-host", "--upgrade", "--upgrade-strategy", "--use-pep517", "--user",
    "--verbose", "--version",
})
_PIP_NEUTRAL_SHORT = "qvUItreChV"
_PIP_VALUE_SHORT = "treC"
_UV_NEUTRAL_LONG = frozenset({
    "--all-extras", "--allow-insecure-host", "--allow-python-downloads", "--break-system-packages",
    "--build-constraint", "--build-constraints", "--build-isolation", "--cache-dir", "--cert", "--color",
    "--compile", "--compile-bytecode", "--config-setting", "--config-settings", "--config-settings-package",
    "--deps", "--directory", "--disable-pip-version-check", "--dry-run", "--editable", "--exact", "--extra",
    "--force", "--force-reinstall", "--from", "--help", "--inexact", "--isolated", "--keyring-provider",
    "--link-mode", "--managed-python", "--native-tls", "--no-all-extras", "--no-break-system-packages",
    "--no-build-isolation", "--no-build-isolation-package", "--no-cache", "--no-cache-dir", "--no-color",
    "--no-compile", "--no-compile-bytecode", "--no-config", "--no-deps", "--no-editable",
    "--no-editable-package", "--no-exact", "--no-installer-metadata", "--no-managed-python",
    "--no-native-tls", "--no-offline", "--no-progress", "--no-python-downloads", "--no-refresh",
    "--no-reinstall", "--no-require-build-hashes", "--no-require-hashes", "--no-sources",
    "--no-sources-package", "--no-strict", "--no-system", "--no-system-certs", "--no-verify-hashes",
    "--prefix", "--project", "--python", "--python-fetch", "--python-preference", "--quiet", "--refresh",
    "--refresh-package", "--reinstall", "--reinstall-package", "--require-build-hashes", "--require-hashes",
    "--requirement", "--requirements", "--strict", "--system", "--system-certs", "--target",
    "--trusted-host", "--upgrade", "--user", "--verbose",
    "--verify-hashes",
})
_UV_NEUTRAL_SHORT = "qvUenprtCbh"
_UV_VALUE_SHORT = "pPrtCbcfiw"
_PIPX_NEUTRAL_LONG = frozenset({
    "--app", "--backend", "--editable", "--fetch-missing-python", "--fetch-python", "--force", "--global",
    "--help", "--include-apps", "--include-deps", "--include-resources-from", "--output", "--python",
    "--quiet", "--requirement", "--skip-maintenance", "--suffix", "--upgrade", "--upgrade-strategy",
    "--verbose", "--with-suffix",
})
_PIPX_NEUTRAL_SHORT = "qvferh"
_PIPX_VALUE_SHORT = "r"


def parse_pip_args(argv: list[str]) -> ParsedInstall | None:
    if not argv:
        return None
    # Handle: pip install, /path/to/pip install, python -m pip install
    cmd = _cmd(argv[0])
    if cmd in ("pip", "pip3"):
        args = argv[1:]
        venv_exe = argv[0]
    elif cmd in ("python", "python3"):
        if len(argv) >= 2 and _cmd(argv[1]) in ("pip", "pip3"):
            # python /path/to/pip install ...
            args = argv[2:]
        else:
            # python [-flags…] -m pip install …
            m_pip_args = _find_m_pip_args(argv)
            if m_pip_args is None:
                return None
            args = m_pip_args
        venv_exe = argv[0]
    else:
        return None
    args = list(args)
    if not args:
        return None

    # pip accepts global options before the subcommand (e.g. `pip -q install ...`).
    # Skip leading flags to find the subcommand — it is always a bare word.
    # Flags that consume the next token as a separate value must be skipped as a pair
    # so the value is not mistaken for the subcommand (e.g. `--cache-dir /tmp install`).
    # Flags using `--flag=value` form are safe to skip as a single token.
    # Expand abbreviated long options first (`pip install --constr c.txt`).
    args = _canonicalise_long_options(
        args, _pip_expand_general, _PIP_GLOBAL_VALUE_FLAGS, {}
    )
    subcmd_idx = None
    i = 0
    while i < len(args):
        tok = args[i]
        if not tok.startswith("-"):
            subcmd_idx = i
            break
        if tok in _PIP_GLOBAL_VALUE_FLAGS and "=" not in tok:
            i += 2  # skip flag and its value token
        else:
            i += 1
    if subcmd_idx is None:
        return None  # only flags, no subcommand

    subcmd = args[subcmd_idx]
    # Only sandbox subcommands that introduce new code into the environment.
    # `uninstall` is intentionally excluded — removing a package cannot introduce
    # malicious code, so sandboxing it provides no security benefit.
    # Anything else (list, show, freeze, uninstall, unknown future subcommands)
    # passes through directly.
    if subcmd != "install":
        return None
    packages: list[str] = []
    req_files: list[str] = []
    skip_value_for: str | None = None
    # Expanded with the install command's abbreviations as its groups are split, so an option's
    # value (`-r --requirem`, `-qr --requirem`: a file of that name) is never expanded.
    unread_sources: list[str] = []

    def expand(token: str) -> str:
        # A prefix one supported pip resolves to a source pre-flight does not read counts,
        # whatever another resolves it to (`--g`: --global-option in 24.0, --group from 25).
        unread_sources.extend(
            o for o in sorted(_pip_long_resolutions(token.partition("=")[0]))
            if o in ("--group", "--requirements-from-script") and o not in unread_sources)
        return _pip_expand_install(token)

    install_args = _split_short_clusters(
        args[subcmd_idx + 1:], _PIP_VALUE_FLAGS, _PIP_INSTALL_SHORT_OPTIONS, clap=False,
        expand_long=expand)
    dry_run = local_editable = False
    for pos, arg in enumerate(install_args):
        if arg == "--" and skip_value_for is None:
            # End of options: everything after is a positional (a package).
            packages.extend(install_args[pos + 1:])
            break
        if skip_value_for is not None:
            if skip_value_for in ("-r", "--requirement"):
                req_files.append(arg)
            elif skip_value_for in ("-e", "--editable"):
                if _is_vcs_editable(arg):
                    packages.append(arg)
                # Only a VCS one pip names reaches `packages`, whose name is then installed
                # elsewhere; any other (a local directory, a file: URL, a VCS URL without
                # `#egg=`) may be any project.
                local_editable = local_editable or not (_is_vcs_editable(arg) and editable_name(arg))
            skip_value_for = None
            continue
        if arg == "--dry-run":
            dry_run = True
            continue
        if arg in ("-r", "--requirement"):
            skip_value_for = arg
            continue
        if arg.startswith("--requirement="):
            req_files.append(arg[len("--requirement="):])
            continue
        if arg.startswith("-r") and len(arg) > 2:
            req_files.append(arg[2:])
            continue
        if arg in ("-e", "--editable"):
            skip_value_for = arg
            continue
        if arg.startswith("--editable="):
            val = arg[len("--editable="):]
            if _is_vcs_editable(val):
                packages.append(val)
            local_editable = local_editable or not (_is_vcs_editable(val) and editable_name(val))
            continue
        if arg in _PIP_VALUE_FLAGS:
            skip_value_for = arg
            continue
        if arg.startswith("-"):
            continue
        packages.append(arg)
    # `--dry-run` resolves dependencies and reports what would happen without
    # actually installing anything (pip's own docs) — nothing to gate,
    # regardless of explicit packages or -r/--requirement files. Only the
    # option counts, not an option's value (`-f --dry-run`, `-f--dry-run`).
    should_gate = not dry_run
    return ParsedInstall(
        manager="pip", packages=packages, ecosystem="pypi", venv_exe=venv_exe,
        req_files=req_files, should_gate=should_gate, unread_sources=unread_sources,
        # The general options and the install arguments, abbreviations expanded and short
        # clusters split (`-qc c.txt`). A source pre-flight does not read counts whatever
        # the expansion picked (`--g`: --global-option in pip 24.0, --group from 25).
        # A local editable may be any project, a name the command also installs included.
        installs_newest=not unread_sources and not local_editable and _only_neutral_options(
            args[:subcmd_idx] + install_args, _PIP_NEUTRAL_LONG, _PIP_NEUTRAL_SHORT, _PIP_VALUE_SHORT),
    )


# Truthy string forms UV_SYSTEM_PYTHON accepts — verified empirically
# against uv 0.12.2 (`uv pip sync -v` DEBUG output) across uv's complete
# boolean vocabulary: "1"/"true"/"yes"/"on"/"y"/"t" (case-insensitive, e.g.
# "TRUE"/"On"/"Y" all switch uv's interpreter discovery to system mode);
# "0"/"false"/"no"/"off"/"n"/"f" don't. Any other value (e.g. "2", "") is a
# hard error from uv itself, so it never reaches a successful invocation
# for us to observe.
_UV_SYSTEM_PYTHON_TRUTHY = frozenset({"1", "true", "yes", "on", "y", "t"})


def _uv_targets_system_python(rest: list[str]) -> bool:
    """True if this `uv pip sync`/`uv pip install` invocation targets the
    system Python rather than an active venv/conda environment.

    `--system` (uv's own docs: "Install packages into the system Python
    environment") or its env-var equivalent UV_SYSTEM_PYTHON switches uv's
    interpreter discovery entirely — verified empirically (`uv pip sync
    -v`) to go from "searching in virtual environments" to "searching in
    search path or managed installations", explicitly ignoring an active
    VIRTUAL_ENV. See ParsedInstall.is_system_python_target's docstring for
    why this matters to marker evaluation.
    """
    import os

    if "--system" in rest:
        return True
    return os.environ.get("UV_SYSTEM_PYTHON", "").lower() in _UV_SYSTEM_PYTHON_TRUTHY


# Options that consume the next argument for `uv pip install` — uv's own set,
# not pip's: `_PIP_VALUE_FLAGS` lacked 35 of these (`--resolution`,
# `--torch-backend`, the global `--directory`/`--color`, …), so their values
# were read as package names. Audited against: uv 0.13.13
# `uv pip install --help`.
_UV_PIP_INSTALL_VALUE_FLAGS = frozenset({
    "--allow-insecure-host", "--build-constraints", "--cache-dir", "--cert",
    "--color", "--config-file", "--config-setting",
    "--config-settings-package", "--constraints", "--default-index",
    "--directory", "--editable", "--exclude-newer",
    "--exclude-newer-package", "--excludes", "--extra", "--extra-index-url",
    "--find-links", "--fork-strategy", "--group", "--index",
    "--index-strategy", "--index-url", "--keyring-provider", "--link-mode",
    "--no-binary", "--no-build-isolation-package", "--no-editable-package",
    "--no-sources-package", "--only-binary", "--output-format",
    "--overrides", "--prefix", "--prerelease", "--prerelease-package",
    "--project", "--python", "--python-platform", "--python-version",
    "--refresh-package", "--reinstall-package", "--requirements",
    "--resolution", "--target", "--torch-backend", "--upgrade-group",
    "--upgrade-package", "-C", "-P", "-b", "-c", "-e", "-f", "-i", "-p",
    "-r", "-t",
    # Hidden from --help (clap `hide`/`alias`), found by probing every long
    # name in uv's CLI source (crates/uv-cli/src/lib.rs) — see CLAUDE.md.
    "--build-constraint", "--config-settings", "--constraint", "--exclude", "--override", "--preview-feature", "--preview-features", "--python-fetch", "--python-preference", "--requirement", "--trusted-host",
})
# Every long option `uv pip install` accepts, hidden ones included: clap refuses
# any other (`--index-u` is pip's prefix of --index-url, not a uv option). The
# names in its --help, plus every long name in uv's CLI source (crates/uv-cli/src)
# that `uv pip install --<name> --help` does not report as an unexpected
# argument. Audited against: uv 0.13.13.
_UV_PIP_INSTALL_LONG_OPTIONS = frozenset({
    "--all-extras", "--allow-insecure-host", "--allow-python-downloads",
    "--break-system-packages", "--build", "--build-constraint",
    "--build-constraints", "--build-isolation", "--cache-dir", "--cert",
    "--check", "--color", "--compile", "--compile-bytecode", "--config-file",
    "--config-setting", "--config-settings", "--config-settings-package",
    "--constraint", "--constraints", "--default-index", "--deps", "--directory",
    "--disable-pip-version-check", "--dry-run", "--editable", "--exact",
    "--exclude", "--exclude-newer", "--exclude-newer-package", "--excludes",
    "--extra", "--extra-index-url", "--find-links", "--force-reinstall",
    "--fork-strategy", "--group", "--help", "--index", "--index-strategy",
    "--index-url", "--inexact", "--isolated", "--keyring-provider",
    "--link-mode", "--managed-python", "--native-tls", "--no-all-extras",
    "--no-binary", "--no-break-system-packages", "--no-build",
    "--no-build-isolation", "--no-build-isolation-package", "--no-cache",
    "--no-cache-dir", "--no-color", "--no-compile", "--no-compile-bytecode",
    "--no-config", "--no-deps", "--no-editable", "--no-editable-package",
    "--no-exact", "--no-index", "--no-installer-metadata",
    "--no-managed-python", "--no-native-tls", "--no-offline", "--no-preview",
    "--no-progress", "--no-python-downloads", "--no-refresh", "--no-reinstall",
    "--no-require-build-hashes", "--no-require-hashes", "--no-sources",
    "--no-sources-package", "--no-strict", "--no-system", "--no-system-certs",
    "--no-upgrade", "--no-verify-hashes", "--offline", "--only-binary",
    "--output-format", "--override", "--overrides", "--pre", "--prefix",
    "--prerelease", "--prerelease-package", "--preview", "--preview-feature",
    "--preview-features", "--project", "--python", "--python-fetch",
    "--python-platform", "--python-preference", "--python-version", "--quiet",
    "--refresh", "--refresh-package", "--reinstall", "--reinstall-package",
    "--require-build-hashes", "--require-hashes", "--requirement",
    "--requirements", "--resolution", "--show-settings", "--strict", "--system",
    "--system-certs", "--target", "--torch-backend", "--trusted-host",
    "--upgrade", "--upgrade-group", "--upgrade-package", "--user", "--verbose",
    "--verify-hashes",
})
# The short options each installer accepts; any other is refused. pip's come from each
# supported version's install parser, merged (identical in pip 24.0, 25.3, 26.1.2, 26.2.2;
# 26.3 drops -V, which the older ones still accept); uv's
# from probing every letter as `uv pip install -<letter> --help` (uv 0.13.13).
_PIP_INSTALL_SHORT_OPTIONS = frozenset({
    "-C", "-I", "-U", "-V", "-c", "-e", "-f", "-h", "-i", "-q", "-r", "-t", "-v"})
_UV_PIP_INSTALL_SHORT_OPTIONS = frozenset({
    "-C", "-P", "-U", "-b", "-c", "-e", "-f", "-h", "-i", "-n", "-p", "-q", "-r", "-t", "-v"})
# Every spelling uv accepts for a requirements file (`uv pip install`, `uv add`):
# `--requirements`, and the hidden `--requirement` alias.
_UV_PIP_REQUIREMENT_FLAGS = frozenset({"-r", "--requirement", "--requirements"})

# uv's global options that consume the next argument. uv accepts global options
# BEFORE the subcommand (`uv -q add requests`, `uv --directory backend sync`),
# so the subcommand is the first argument that is neither one of these, nor its
# value, nor a boolean flag. Audited against: uv 0.13.13 `uv --help`.
_UV_GLOBAL_VALUE_FLAGS = frozenset({
    "--cache-dir",
    "--color",
    "--allow-insecure-host",
    "--directory",
    "--project",
    "--config-file",
    # Hidden from --help (clap `hide`/`alias`), found by probing every long
    # name in uv's CLI source (crates/uv-cli/src/lib.rs) — see CLAUDE.md.
    "--preview-feature", "--preview-features", "--python-fetch", "--python-preference", "--trusted-host",
})


class InvalidInvocationDirectory(ValueError):
    """A directory option (`--directory`, `-C`, `--lockfile-dir`, …) that
    cannot be resolved — a symlink loop, or an unreadable path component.
    Callers must treat the invocation as unusable (fail closed), never fall
    back to the process cwd: that would scan a different project from the one
    the command names."""


def _canonical(path: Path) -> Path:
    """Resolve `path`, rejecting a symlink loop on every supported Python.

    A non-strict resolve() cannot be relied on to notice a loop: Python 3.12
    raises RuntimeError, but 3.13+ returns the loop UNRESOLVED, so the loop
    would be accepted there. strict=True reports it on every version (3.12:
    RuntimeError; 3.13+: OSError ELOOP) and reports a merely MISSING path as
    FileNotFoundError on every version — which is legitimate (pnpm creates its
    `--lockfile-dir`), so only that falls back to a non-strict resolve.
    """
    try:
        return path.resolve(strict=True)
    except FileNotFoundError:
        pass
    except (OSError, RuntimeError) as exc:
        raise InvalidInvocationDirectory(f"cannot resolve {path}: {exc}") from exc
    try:
        return path.resolve()
    except (OSError, RuntimeError) as exc:
        raise InvalidInvocationDirectory(f"cannot resolve {path}: {exc}") from exc


def resolve_invocation_dirs(
    cwd: Path, working_dir: str | None, project_dir: str | None
) -> tuple[Path, Path]:
    """Return (work_dir, project_dir) for a command run from `cwd`.

    Mirrors uv's own rules: `--directory` changes the working directory, and
    relative paths (requirement files included) resolve against it;
    `--project` only moves project discovery and resolves relative to that
    working directory. Either defaults to the directory before it, so a
    command that moves neither gets (cwd, cwd).

    A moved directory is CANONICALISED (`..` and symlinks resolved): the
    sandbox decides what may become writable by comparing these against cwd,
    and a lexical `cwd / "../elsewhere"` would pass `is_relative_to(cwd)`.
    Raises InvalidInvocationDirectory if a moved directory cannot be resolved.
    """
    work = _canonical(cwd / working_dir) if working_dir else cwd
    project = _canonical(work / project_dir) if project_dir else work
    return work, project


def resolve_lockfile_dir(cwd: Path, lockfile_dir: str | None, project_dir: Path) -> Path:
    """The directory a command's lock file lives in: `lockfile_dir` resolved
    against the process `cwd` (see ParsedInstall.lockfile_dir), else the
    project directory."""
    return _canonical(cwd / lockfile_dir) if lockfile_dir else project_dir


def parse_uv_args(argv: list[str]) -> ParsedInstall | None:
    if not argv or _cmd(argv[0]) != "uv":
        return None
    args = argv[1:]
    result, i = _dispatch_subcommand(
        args,
        _in_set(_UV_GLOBAL_VALUE_FLAGS),
        lambda rest: _parse_uv_subcommand(argv[0], rest),
    )
    if result is not None:
        # Global options may also follow the subcommand, so read them from the
        # whole command line. `--project` has no effect under `uv pip`.
        #
        # Their env-var forms (UV_WORKING_DIR, UV_PROJECT) are deliberately
        # NOT read here: this parser also runs in the daemon, whose
        # os.environ is the daemon's own rather than the observed process's,
        # so a stray value there would redirect every uv process's lock-file
        # scan to the wrong directory.
        result.working_dir = _last_flag_value(args, frozenset({"--directory"}))
        if args[i:i + 1] != ["pip"]:
            result.project_dir = _last_flag_value(args, frozenset({"--project"}))
        # Every option on the line, global ones included (`uv --offline tool install x`).
        result.installs_newest = result.installs_newest and _only_neutral_options(
            args, _UV_NEUTRAL_LONG, _UV_NEUTRAL_SHORT, _UV_VALUE_SHORT)
        if result.extra_write_home_dirs and result.working_dir:
            # `uv tool`: uv resolves a relative UV_TOOL_DIR / UV_TOOL_BIN_DIR after
            # --directory moved it (--project does not move it).
            moved = Path(os.path.join(os.getcwd(), result.working_dir))
            result.extra_write_home_dirs = [_uv_tool_dir(cwd=moved), _uv_tool_bin_dir(cwd=moved)]
    return result


def _parse_uv_subcommand(venv_exe: str, args: list[str]) -> ParsedInstall | None:
    """Parse `args`, which start at uv's subcommand."""
    if not args:
        return None
    subcmd = args[0]
    if subcmd in ("pip", "tool"):
        # uv accepts its GLOBAL options between command levels too (`uv pip
        # --color never sync r.txt`, `uv tool -q install ruff`), and only
        # those — a level-specific option there (`uv pip --system sync`) is
        # rejected. Without skipping them the nested command was unrecognised:
        # `uv tool -q install x` parsed to None and ran unsandboxed, and
        # `uv pip -q install x` resolved to no packages at all.
        j = _skip_options(args, 1, _in_set(_UV_GLOBAL_VALUE_FLAGS))
        args = [subcmd, *args[j:]]
    if subcmd == "add":
        packages = _positionals(args[1:], _UV_PROJECT_VALUE_FLAGS)
        # Every spelling uv accepts, the hidden `--requirement` alias included:
        # an alias that is only SKIPPED as a value drops the file entirely.
        req_files = _value_flag_args(args[1:], _UV_PIP_REQUIREMENT_FLAGS)
        return ParsedInstall(manager="uv-project", packages=packages, ecosystem="pypi", venv_exe=venv_exe, req_files=req_files)
    if subcmd == "remove":
        # Removal mutates uv.lock, but removes a package rather than
        # installing one — putting the removed names into `packages` would
        # make the risk/cooldown gates and OSV pre-flight query them as if
        # they were about to be installed, and could block the removal of
        # the very (suspicious) dependency the user is trying to get rid of.
        # Not a lockfile-install case either. Matches the npm/yarn/pnpm
        # `remove` branches below, which likewise return empty `packages`.
        return ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi", venv_exe=venv_exe)
    if subcmd == "sync":
        # Materialises the project's existing lock file with no package names
        # of its own — the one uv subcommand this scan should cover.
        # Exception: `--check` only reports whether the environment is
        # synchronized with the project, and `--dry-run` performs a dry run
        # "without writing the lockfile or modifying the project environment"
        # (both uv's own docs) — nothing to gate regardless of
        # is_lockfile_install.
        is_report_only = "--check" in args[1:] or "--dry-run" in args[1:]
        return ParsedInstall(
            manager="uv-project", packages=[], ecosystem="pypi", venv_exe=venv_exe,
            is_lockfile_install=True,
            should_gate=not is_report_only,
        )
    if subcmd == "lock":
        # Regenerates uv.lock from pyproject.toml's declared dependencies —
        # does not install anything into the environment, and does not even
        # read the *existing* lock file as its surface (it resolves fresh).
        # Scanning the current (about-to-be-replaced) uv.lock here would gate
        # a lock-generation operation against stale contents. Not a
        # lockfile-install case.
        return ParsedInstall(manager="uv-project", packages=[], ecosystem="pypi", venv_exe=venv_exe)
    if subcmd == "pip" and len(args) > 1 and args[1] == "sync":
        # `uv pip sync <SRC_FILE>...` installs exactly the packages listed in
        # the given requirements/pylock files (uv's own docs) — a real
        # install, unlike `uv pip install`'s src files are positional
        # arguments here, not values of a -r/--requirement flag.
        rest = args[2:]
        req_files: list[str] = []
        skip_value_for: str | None = None
        # Audited against: uv 0.13.13 `uv pip sync --help`.
        _UV_PIP_SYNC_VALUE_FLAGS = frozenset({
            "-c", "--constraints", "-b", "--build-constraints",
            "--extra", "--group", "--cert", "--target", "-t",
            "--python", "-p", "--python-version", "--python-platform",
            "--index", "--default-index", "-i", "--index-url", "--extra-index-url",
            "--index-strategy", "--keyring-provider", "--config-setting", "-C",
            "--find-links", "-f", "--cache-dir", "--exclude-newer",
            "--exclude-newer-package",
            "--link-mode", "--prefix",
            "--config-settings-package", "--no-sources-package",
            "--no-binary", "--only-binary",
            "--reinstall-package", "--refresh-package",
            "--torch-backend", "--output-format",
            # Global flags that take values
            "--allow-insecure-host", "--directory", "--project",
            "--config-file", "--color",
            # Hidden from --help (clap `hide`/`alias`), found by probing every
            # long name in uv's CLI source — see CLAUDE.md.
            "--build-constraint", "--config-settings", "--constraint",
            "--preview-feature", "--preview-features", "--python-fetch",
            "--python-preference", "--trusted-host",
            # --no-index is intentionally excluded: it is a boolean flag
            # (uv's own docs) with no value of its own — including it here
            # would consume the very next token (often the requirements
            # filename itself, e.g. `uv pip sync --no-index requirements.txt`)
            # as if it were --no-index's argument, silently dropping the
            # requirements file from req_files.
        })
        for arg in rest:
            if skip_value_for is not None:
                skip_value_for = None
                continue
            if arg in _UV_PIP_SYNC_VALUE_FLAGS:
                skip_value_for = arg
                continue
            if not arg.startswith("-"):
                req_files.append(arg)
        # `--dry-run` resolves dependencies and prints the plan without
        # actually installing anything (uv's own docs) — nothing to gate.
        should_gate = "--dry-run" not in rest
        return ParsedInstall(
            manager="uv", packages=[], ecosystem="pypi", venv_exe=venv_exe,
            req_files=req_files, should_gate=should_gate,
            is_system_python_target=_uv_targets_system_python(rest),
        )
    if subcmd == "pip" and len(args) > 1 and args[1] == "install":
        rest = _split_short_clusters(
            args[2:], _UV_PIP_INSTALL_VALUE_FLAGS, _UV_PIP_INSTALL_SHORT_OPTIONS, clap=True)
        packages: list[str] = []
        req_files: list[str] = []
        skip_value_for: str | None = None
        dry_run = system = local_editable = False
        unread_sources: list[str] = []
        for pos, arg in enumerate(rest):
            if arg == "--" and skip_value_for is None:
                packages.extend(rest[pos + 1:])
                break
            if skip_value_for is not None:
                if skip_value_for in _UV_PIP_REQUIREMENT_FLAGS:
                    req_files.append(arg)
                elif skip_value_for in ("-e", "--editable"):
                    if _is_vcs_editable(arg):
                        packages.append(arg)
                    # uv never reads `#egg=`; an editable without `name @ url` may be any project.
                    local_editable = local_editable or not (_is_vcs_editable(arg) and editable_name(arg, egg=False))
                skip_value_for = None
                continue
            if arg == "--dry-run":
                dry_run = True
                continue
            if arg == "--system":
                system = True
                continue
            if arg in _UV_PIP_REQUIREMENT_FLAGS:
                skip_value_for = arg
                continue
            if arg.startswith(("--requirement=", "--requirements=")):
                req_files.append(arg.split("=", 1)[1])
                continue
            if arg.startswith("-r") and len(arg) > 2:
                req_files.append(arg[2:])
                continue
            if arg in ("-e", "--editable"):
                skip_value_for = arg
                continue
            if arg.startswith("--editable="):
                val = arg[len("--editable="):]
                if _is_vcs_editable(val):
                    packages.append(val)
                # uv never reads `#egg=`; an editable without `name @ url` may be any project.
                local_editable = local_editable or not (_is_vcs_editable(val) and editable_name(val, egg=False))
                continue
            if arg.partition("=")[0] == "--group":
                unread_sources.append("--group")
            if arg in _UV_PIP_INSTALL_VALUE_FLAGS:
                skip_value_for = arg
                continue
            if not arg.startswith("-"):
                packages.append(arg)
        # `--dry-run` resolves dependencies and prints the resulting plan
        # without actually installing anything (uv's own docs) — nothing to
        # gate, regardless of explicit packages or -r/--requirement files.
        # Only the option counts, not an option's value or a positional.
        should_gate = not dry_run
        return ParsedInstall(
            manager="uv", packages=packages, ecosystem="pypi", venv_exe=venv_exe,
            req_files=req_files, should_gate=should_gate, unread_sources=unread_sources,
            # Unless an option says otherwise (parse_uv_args()), or a requirements file is one
            # uv reads as something else (`-r pyproject.toml`, `-` for stdin), not read here, or
            # a local editable, which may be any project.
            installs_newest=not local_editable and not any(
                _uv_reads_as_other_than_requirements(rf) for rf in req_files),
            # The --system option, not an option's value (`-f--system`).
            is_system_python_target=_uv_targets_system_python(["--system"] if system else []),
        )
    if subcmd == "tool":
        tool_subcmd = args[1] if len(args) > 1 else None
        # `update` is uv's alias for `upgrade` (clap `alias`, not shown in help).
        if tool_subcmd in ("install", "upgrade", "update"):
            tool_name = _first_positional(args[2:], _UV_TOOL_VALUE_FLAGS)
            # The hidden `--from <REQ>` is the requirement actually installed
            # (`uv tool install ruff --from 'ruff==0.1.0'`); uv rejects one
            # whose package name differs from the positional, but it can carry
            # the real version, so it is the spec to check.
            from_spec = _last_flag_value(args[2:], frozenset({"--from"}))
            spec = from_spec or tool_name
            packages = [spec] if spec else []
            # Where uv puts the tool and links its executables, as configure_sandbox() then
            # tells the sandboxed uv. Read from this process's environment, which is the
            # command's for pa run, the only consumer of these directories.
            return ParsedInstall(
                manager="uv", packages=packages, ecosystem="pypi", venv_exe=venv_exe,
                extra_write_home_dirs=[_uv_tool_dir(), _uv_tool_bin_dir()],
                # `uv tool upgrade` keeps the constraint the tool was installed with.
                installs_newest=tool_subcmd == "install",  # unless an option says otherwise
            )
        if tool_subcmd == "run":
            # Executes an already-installed tool — not installing anything.
            return ParsedInstall(manager="uv", packages=[], ecosystem="pypi", venv_exe=venv_exe)
        return None
    if subcmd == "self":
        # `uv self update` replaces uv's own binary with a release downloaded
        # from GitHub, in place wherever the standalone installer put it
        # (~/.local/bin, ~/.cargo/bin, …). It installs no package, so there is
        # nothing to check, and in the sandbox that directory is read-only, so
        # the update can only fail. Unrecognised: exec'd directly.
        return None
    if subcmd in ("run", "python", "init", "build", "publish", "export",
                  "cache", "version", "generate-shell-completion",
                  "pip", "venv"):
        # None of these install from the lock file — `run`/`python` execute,
        # `cache`/`version`/`venv` manage local state, `build`/`publish`
        # produce or upload artifacts, `export`/`generate-shell-completion`
        # only read. is_lockfile_install stays False (the default): scanning
        # the lock file here would gate a command that installs nothing.
        return ParsedInstall(manager="uv", packages=[], ecosystem="pypi", venv_exe=venv_exe)
    return None


# pip (optparse), pipenv and pipx (argparse) accept any UNIQUE PREFIX of a
# long option — measured: `pip install --constr c.txt`, `pipenv install --pyth
# 3.12`, `pipx install --suff x` all resolve — so an abbreviation must be
# expanded before any value-flag set is consulted, or its value is read as a
# package (which for pipenv also switched off the Pipfile.lock scan). These are
# EVERY long option at each parser level, Boolean ones included: uniqueness is
# judged against all of them. An ambiguous prefix is left alone — both parsers
# reject it (`pip install --requirem`: "ambiguous option"). uv, composer, pnpm
# and yarn reject unknown prefixes outright. Audited against: pip 25.3,
# pipenv 2026.12.6, pipx 1.19.3 (option columns of each `--help`, and the argparse oracles).
_PIPENV_GLOBAL_LONG_OPTIONS = frozenset({
    "--bare", "--clear", "--envs", "--help", "--man", "--no-site-packages",
    "--py", "--pypi-mirror", "--python", "--quiet", "--rm",
    "--site-packages", "--support", "--venv", "--verbose", "--version",
    "--where",
})
_PIPENV_LONG_OPTIONS: dict[str, frozenset[str]] = {
    "install": frozenset({
        "--all", "--categories", "--clear", "--config-settings", "--deploy", "--dev", "--editable",
        "--extra-pip-args", "--extras", "--help", "--ignore-pipfile",
        "--index", "--no-site-packages", "--pre", "--pypi-mirror", "--python",
        "--quiet", "--requirements", "--resolver", "--site-packages",
        "--skip-lock", "--system", "--verbose",
    }),
    "sync": frozenset({
        "--all", "--bare", "--categories", "--clean", "--clear", "--dev",
        "--extra-pip-args", "--extras", "--help", "--no-site-packages",
        "--pre", "--pypi-mirror", "--python", "--quiet", "--resolver",
        "--site-packages", "--system", "--verbose",
    }),
    "update": frozenset({
        "--all", "--bare", "--categories", "--clear", "--config-settings", "--dev", "--dry-run",
        "--editable", "--extra-pip-args", "--extras", "--help",
        "--ignore-pipfile", "--index", "--lock-only", "--outdated", "--pre",
        "--pypi-mirror", "--python", "--quiet", "--requirements",
        "--resolver", "--skip-lock", "--system", "--verbose",
    }),
}
_PIPX_LONG_OPTIONS: dict[str, frozenset[str]] = {
    "install": frozenset({
        "--app", "--backend", "--cooldown", "--editable",
        "--fetch-missing-python", "--fetch-python", "--force", "--global",
        "--help", "--include-deps", "--include-resources-from", "--index-url",
        "--lock", "--output", "--pip-args", "--preinstall", "--python",
        "--quiet", "--skip-maintenance", "--suffix", "--system-site-packages",
        "--upgrade", "--upgrade-strategy", "--verbose",
    }),
    "inject": frozenset({
        "--backend", "--cooldown", "--editable", "--force", "--global",
        "--help", "--include-apps", "--include-deps",
        "--include-resources-from", "--index-url", "--output", "--pip-args",
        "--quiet", "--requirement", "--skip-maintenance",
        "--system-site-packages", "--verbose", "--with-suffix",
    }),
    "upgrade": frozenset({
        "--backend", "--cooldown", "--editable", "--fetch-missing-python",
        "--fetch-python", "--force", "--global", "--help",
        "--include-injected", "--index-url", "--install", "--output",
        "--pip-args", "--python", "--quiet", "--skip-maintenance",
        "--system-site-packages", "--verbose",
    }),
    "reinstall": frozenset({
        "--backend", "--fetch-missing-python", "--fetch-python", "--global",
        "--help", "--output", "--python", "--quiet", "--skip-maintenance",
        "--verbose",
    }),
    "upgrade-all": frozenset({
        "--backend", "--cooldown", "--editable", "--force", "--global",
        "--help", "--include-injected", "--index-url", "--output",
        "--pip-args", "--quiet", "--skip", "--skip-maintenance",
        "--system-site-packages", "--verbose",
    }),
    "reinstall-all": frozenset({
        "--backend", "--fetch-missing-python", "--fetch-python", "--global",
        "--help", "--output", "--python", "--quiet", "--skip",
        "--skip-maintenance", "--verbose",
    }),
    "install-all": frozenset({
        "--backend", "--cooldown", "--editable", "--fetch-missing-python",
        "--fetch-python", "--force", "--global", "--help", "--index-url",
        "--pip-args", "--python", "--quiet", "--skip-maintenance",
        "--system-site-packages", "--verbose",
    }),
    # Read from pipx 1.19.3's own parser; manifest and interpreter: their sync and upgrade
    # commands (lock, list and prune take a subset of the same options).
    "repair": frozenset({
        "--backend", "--fetch-missing-python", "--fetch-python", "--global",
        "--help", "--output", "--python", "--quiet", "--skip-maintenance",
        "--verbose",
    }),
    "upgrade-shared": frozenset({
        "--global", "--help", "--output", "--pip-args", "--quiet",
        "--skip-maintenance", "--verbose",
    }),
    "manifest": frozenset({
        "--backend", "--global", "--help", "--output", "--prune", "--quiet",
        "--skip-maintenance", "--verbose",
    }),
    "interpreter": frozenset({
        "--global", "--help", "--output", "--quiet", "--skip-maintenance",
        "--verbose",
    }),
}


def _expand_long_prefix(token: str, long_options: frozenset[str]) -> str:
    """Rewrite a unique-prefix abbreviation of one of `long_options` to the
    full option (`--pyth` -> `--python`, `--constr=c` -> `--constraint=c`);
    anything else — an exact option, an ambiguous or unknown prefix, a short
    option, a positional — is returned unchanged."""
    if not token.startswith("--") or token == "--":
        return token
    name, eq, value = token.partition("=")
    if name in long_options:
        return token
    matches = [o for o in long_options if o.startswith(name)]
    return matches[0] + eq + value if len(matches) == 1 else token


def _expand_long_prefix_across(
    token: str,
    by_version: tuple[frozenset[str], ...],
    value_flags: frozenset[str],
    collected: frozenset[str],
) -> str:
    """_expand_long_prefix() for a tool whose option set differs by version
    (pip), when the version in use is unknown.

    A prefix is expanded when every version that resolves it resolves it to the
    SAME option — a version where it is ambiguous or unknown rejects the command
    outright, so nothing installs there. If versions disagree, the choice
    matters only when a candidate is not value-taking or its value is collected
    (a requirements file, an editable): then it is left alone. Otherwise every
    candidate just consumes one value, and any of them gives the same parse
    (pip's `--g`: `--global-option` in 24.0, `--group` from 25).
    """
    if not token.startswith("--") or token == "--":
        return token
    name = token.partition("=")[0]
    if any(name in longs for longs in by_version):
        return token
    targets = {
        expanded.partition("=")[0]
        for longs in by_version
        if (expanded := _expand_long_prefix(token, longs)) != token
    }
    if len(targets) == 1 or (
        targets and all(t in value_flags and t not in collected for t in targets)
    ):
        return _expand_long_prefix(token, frozenset({min(targets)}))
    return token


def _canonicalise_long_options(
    args: list[str],
    expand_top: Callable[[str], str],
    top_level_value_flags: frozenset[str],
    expand_by_subcommand: dict[str, Callable[[str], str]],
) -> list[str]:
    """Expand abbreviated long options level by level, as argparse/optparse
    do: before the subcommand with the top-level expander, after it with that
    subcommand's own. Nothing after `--` is touched."""
    out: list[str] = []
    i = 0
    subcommand: str | None = None
    while i < len(args):
        arg = args[i]
        if arg == "--":
            out.extend(args[i:])
            break
        if subcommand is None:
            if arg.startswith("-"):
                expanded = expand_top(arg)
                out.append(expanded)
                if expanded in top_level_value_flags and i + 1 < len(args):
                    out.append(args[i + 1])
                    i += 2
                    continue
            else:
                subcommand = arg
                out.append(arg)
        else:
            expand = expand_by_subcommand.get(subcommand)
            out.append(expand(arg) if expand is not None else arg)
        i += 1
    return out


def _single_version(options: frozenset[str]) -> Callable[[str], str]:
    return lambda token: _expand_long_prefix(token, options)


_PIP_COLLECTED_FLAGS = frozenset({"-r", "--requirement", "-e", "--editable"})


def _pip_expand_general(token: str) -> str:
    return _expand_long_prefix_across(
        token, _PIP_GENERAL_LONG_OPTIONS_BY_VERSION, _PIP_GLOBAL_VALUE_FLAGS, _PIP_COLLECTED_FLAGS
    )


def _pip_long_resolutions(name: str) -> set[str]:
    """The install option each supported pip reads the long option *name* as: itself, or the
    one option it is a unique prefix of in that version."""
    if not name.startswith("--") or name == "--":
        return set()
    found: set[str] = set()
    for options in _PIP_INSTALL_LONG_OPTIONS_BY_VERSION:
        if name in options:
            found.add(name)
        elif len(matches := [o for o in options if o.startswith(name)]) == 1:
            found.add(matches[0])
    return found


def _pip_expand_install(token: str) -> str:
    return _expand_long_prefix_across(
        token, _PIP_INSTALL_LONG_OPTIONS_BY_VERSION, _PIP_VALUE_FLAGS, _PIP_COLLECTED_FLAGS
    )


def _home_tool_dir(candidate: Path | None, default: Path, name: str) -> Path:
    """*candidate* (a tool's own choice of directory, already absolute) when it resolves under
    $HOME, not $HOME itself, and neither is, lies in nor contains a credential directory
    (~/.config holds ~/.config/gcloud): the only places the sandbox can bind writable, by
    the runner's own rule (_is_safe_sandbox_path()). Else *default*, with a warning naming
    *name*, since the tool there would install somewhere else."""
    from packagealert.sandbox.runner import credential_dirs

    if candidate is None:
        return default
    try:
        # Symlinks first, then "..", as the kernel applies them; $HOME and the credential
        # directories too, so a symlinked $HOME compares like for like.
        resolved = candidate.resolve(strict=False)
        home = Path.home().resolve(strict=False)
        credentials = [c.resolve(strict=False) for c in credential_dirs()]
    except (OSError, RuntimeError):
        resolved = None
    if (resolved is not None and resolved != home and resolved.is_relative_to(home)
            and not any(resolved == c or resolved.is_relative_to(c) or c.is_relative_to(resolved)
                        for c in credentials)):
        # The path as written when it can be mounted there (under $HOME, no ".." that only
        # the kernel resolves): a symlinked alias (~/tool-bin -> real-bin) is what PATH
        # names, so the sandbox must show it at that name.
        if ".." not in candidate.parts and candidate.is_relative_to(Path.home()):
            return candidate
        return resolved
    import logging
    logging.getLogger(__name__).warning(
        "%s=%s is not a directory under $HOME that the sandbox can write; using %s", name, candidate, default)
    return default


def _xdg_dir(env: Mapping[str, str], name: str) -> Path | None:
    """An XDG base directory variable as the XDG spec reads it: an absolute path, else unset."""
    value = env.get(name)
    return Path(value) if value and os.path.isabs(value) else None


def _uv_tool_dir_chosen(env: Mapping[str, str] | None = None, cwd: Path | None = None,
                        ) -> tuple[Path, str | None]:
    """(uv's tool directory, the variable that chose it, None for the default), exactly as uv
    resolves it (uv-tool's InstalledTools::from_settings at 0.13.13): $UV_TOOL_DIR, made
    absolute against uv's working directory (*cwd*, default this process's; ``uv --directory``
    moves it, ``--project`` does not) with ``~`` and ``..`` left as written; else
    $XDG_DATA_HOME/uv/tools; else ~/.local/share/uv/tools."""
    env = os.environ if env is None else env
    if value := env.get("UV_TOOL_DIR"):
        return Path(os.path.join(cwd or os.getcwd(), value)), "UV_TOOL_DIR"
    if (xdg := _xdg_dir(env, "XDG_DATA_HOME")) is not None:
        return xdg / "uv" / "tools", "XDG_DATA_HOME"
    return Path.home() / ".local" / "share" / "uv" / "tools", None


def _uv_tool_dir_exact(env: Mapping[str, str] | None = None, cwd: Path | None = None) -> Path:
    """uv's tool directory wherever it is (_uv_tool_dir_chosen()), for reading it."""
    return _uv_tool_dir_chosen(env, cwd)[0]


def _uv_tool_dir(env: Mapping[str, str] | None = None, cwd: Path | None = None) -> Path:
    """uv's tool directory for a sandboxed command, which may write it: _uv_tool_dir_exact(),
    bounded by _home_tool_dir()."""
    chosen, name = _uv_tool_dir_chosen(env, cwd)
    default = Path.home() / ".local" / "share" / "uv" / "tools"
    return default if name is None else _home_tool_dir(chosen, default, name)


def _uv_tool_bin_dir(env: Mapping[str, str] | None = None, cwd: Path | None = None) -> Path:
    """The directory uv links tool executables into, as uv resolves it (uv-dirs'
    user_executable_directory at 0.13.13): $UV_TOOL_BIN_DIR (relative to uv's working
    directory, *cwd*, as for _uv_tool_dir_chosen()); else $XDG_BIN_HOME; else
    $XDG_DATA_HOME/../bin; else ~/.local/bin. Bounded by _home_tool_dir()."""
    env = os.environ if env is None else env
    default = Path.home() / ".local" / "bin"
    if value := env.get("UV_TOOL_BIN_DIR"):
        return _home_tool_dir(Path(os.path.join(cwd or os.getcwd(), value)), default, "UV_TOOL_BIN_DIR")
    if (xdg := _xdg_dir(env, "XDG_BIN_HOME")) is not None:
        return _home_tool_dir(xdg, default, "XDG_BIN_HOME")
    if (xdg := _xdg_dir(env, "XDG_DATA_HOME")) is not None:
        return _home_tool_dir(xdg / ".." / "bin", default, "XDG_DATA_HOME")
    return default


def _uv_state_dir(env: Mapping[str, str] | None = None) -> Path:
    """uv's state directory (its managed Pythons, tools and credentials by default), as uv
    resolves it (uv-dirs' user_state_dir at 0.13.13): $XDG_DATA_HOME/uv, else
    ~/.local/share/uv. Bounded by _home_tool_dir(); read-only, its credential store is
    hidden by the Python plugin."""
    env = os.environ if env is None else env
    default = Path.home() / ".local" / "share" / "uv"
    if (xdg := _xdg_dir(env, "XDG_DATA_HOME")) is not None:
        return _home_tool_dir(xdg / "uv", default, "XDG_DATA_HOME")
    return default


def _uv_python_dir(env: Mapping[str, str] | None = None) -> Path | None:
    """$UV_PYTHON_INSTALL_DIR, where uv keeps its managed Pythons when set (relative to the
    working directory, ``~`` left as written: measured with `uv python dir`), bounded by
    _home_tool_dir(); None when unset, as they are then under _uv_state_dir()."""
    env = os.environ if env is None else env
    if value := env.get("UV_PYTHON_INSTALL_DIR"):
        default = _uv_state_dir(env) / "python"
        return _home_tool_dir(Path(os.path.join(os.getcwd(), value)), default, "UV_PYTHON_INSTALL_DIR")
    return None


def _pipx_bin_dir(env: Mapping[str, str] | None = None) -> Path:
    """The directory pipx links app executables into, as pipx resolves it (pipx.paths at
    1.18.4 and 1.18.16): $PIPX_BIN_DIR with ``~`` expanded, made absolute; else ~/.local/bin. Bounded by
    _home_tool_dir()."""
    env = os.environ if env is None else env
    default = Path.home() / ".local" / "bin"
    if value := env.get("PIPX_BIN_DIR"):
        return _home_tool_dir(Path(value).expanduser().absolute(), default, "PIPX_BIN_DIR")
    return default


def _pipx_home_exact(env: Mapping[str, str] | None = None) -> Path:
    """pipx's home wherever it is, exactly as pipx resolves it (pipx.paths at 1.18.4 and 1.18.16), for
    reading it: $PIPX_HOME with ``~`` expanded, made absolute; else the legacy ~/.local/pipx
    when it exists; else $XDG_DATA_HOME/pipx when absolute (platformdirs' user_data_path); else
    ~/.local/share/pipx. Linux only, as the sandbox is. _pipx_home() is the bounded form a
    sandboxed command may write."""
    env = os.environ if env is None else env
    if value := env.get("PIPX_HOME"):
        return Path(value).expanduser().absolute()
    legacy = Path.home() / ".local" / "pipx"
    # os.path.exists(), as pipx's Path.exists() is from Python 3.14: a legacy home that cannot
    # be searched for does not exist (3.12 and 3.13 raise there, so no pipx runs on them).
    if os.path.exists(legacy):
        return legacy
    return (_xdg_dir(env, "XDG_DATA_HOME") or Path.home() / ".local" / "share") / "pipx"


def _pipx_home() -> Path:
    """pipx's home for a sandboxed command, which may write it: where pipx itself puts it
    (_pipx_home_exact()), bounded by _home_tool_dir() like the other tool directories, else
    pipx's default (the legacy ~/.local/pipx when it exists, else ~/.local/share/pipx).
    Elsewhere than Linux, without $PIPX_HOME, the platform default (~/pipx on Windows,
    ~/.local/pipx otherwise)."""
    import sys

    home = Path.home()
    legacy = home / ".local" / "pipx"
    override = os.environ.get("PIPX_HOME")
    if not sys.platform.startswith("linux") and not override:
        return legacy if legacy.exists() or sys.platform != "win32" else home / "pipx"
    default = legacy if legacy.exists() else home / ".local" / "share" / "pipx"
    exact = _pipx_home_exact()
    if exact == default:
        return exact
    return _home_tool_dir(exact, default, "PIPX_HOME" if override else "XDG_DATA_HOME")


def _pipx_man_dir() -> Path:
    """The directory pipx links app manual pages into, as pipx resolves it (pipx.paths at
    1.18.4 and 1.18.16): $PIPX_MAN_DIR with ``~`` expanded, made absolute; else ~/.local/share/man. Bounded
    by _home_tool_dir()."""
    default = Path.home() / ".local" / "share" / "man"
    if value := os.environ.get("PIPX_MAN_DIR"):
        return _home_tool_dir(Path(value).expanduser().absolute(), default, "PIPX_MAN_DIR")
    return default


def _pipx_shared_libs() -> Path:
    """pipx's shared libraries (pipx.paths at 1.18.4 and 1.18.16): $PIPX_SHARED_LIBS with ``~`` expanded,
    made absolute; else ``<home>/shared``. Bounded by _home_tool_dir()."""
    default = _pipx_home() / "shared"
    if value := os.environ.get("PIPX_SHARED_LIBS"):
        return _home_tool_dir(Path(value).expanduser().absolute(), default, "PIPX_SHARED_LIBS")
    return default


# The names pipx's valid_pypi_name() treats as archives (it then takes the name from the built
# package): pipx 1.18.4's ARCHIVE_EXTENSIONS, matched case-sensitively, and pipx 1.18.16's
# _is_archive_name(), pip's archive suffixes matched case-insensitively.
_PIPX_ARCHIVE_SUFFIXES_1_18_4 = (".whl", ".tar.gz", ".zip")
_PIPX_ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.bz2", ".tbz", ".tar.gz", ".tgz", ".tar", ".tar.xz",
                          ".txz", ".tlz", ".tar.lz", ".tar.lzma")


def _pipx_pypi_names(spec: str) -> tuple[str | None, str | None]:
    """pipx's ``valid_pypi_name()`` as (pipx 1.18.4, pipx 1.18.16) read it: the canonical name of
    a PEP 508 requirement with no URL whose name is not an archive's, else None. Which pipx
    runs is not known, so callers take whichever reading is safe."""
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import canonicalize_name

    try:
        req = Requirement(spec)
    except InvalidRequirement:
        return None, None
    if req.url:
        return None, None
    name = canonicalize_name(req.name)
    old = None if req.name.endswith(_PIPX_ARCHIVE_SUFFIXES_1_18_4) else name
    new = None if req.name.lower().endswith(_PIPX_ARCHIVE_SUFFIXES) else name
    return old, new


def _pipx_pypi_name(spec: str) -> str | None:
    """The name every supported pipx's ``valid_pypi_name()`` gives *spec*, or None when any of
    them rejects it (a URL, or a name some version takes for an archive)."""
    old, new = _pipx_pypi_names(spec)
    return old if old is not None and new is not None else None


def _pipx_spec_comes_from_lock(spec: str) -> bool:
    """Whether `pipx install <spec> --lock F` takes *spec* from the lock file under every
    supported pipx: ``valid_pypi_name()`` accepts it. When one rejects it, that pipx installs
    it separately, so it is checked as a package."""
    return _pipx_pypi_name(spec) is not None


def _pipx_venv_names(arg: str) -> list[str]:
    """The venv directory a command naming an installed app (upgrade, reinstall, inject, runpip)
    uses: ``get_venv_dir(valid_pypi_name(arg) or arg)``, canonicalised, under each supported
    pipx (one entry when they agree)."""
    from packaging.utils import canonicalize_name

    return list(dict.fromkeys(canonicalize_name(name or arg) for name in _pipx_pypi_names(arg)))


def _is_file(p: Path) -> bool:
    try:
        return p.is_file()
    except OSError:
        return True


def _pipx_install_venvs(specs: list[str], suffix: str) -> list[str] | None:
    """The venv directories `pipx install SPEC... --suffix S` writes, as pipx 1.18.4 and 1.18.16 name them:
    the requirement's canonical name plus the suffix, canonicalised together. None when a spec's
    name is known only after building it (a URL, archive, local path) or may be a script's (a
    file, or a spec ending in .py; an unreadable path counts as a file)."""
    from packaging.utils import canonicalize_name

    names: list[str] = []
    for spec in specs:
        # pipx tries a spec as a script first (script_name_from_spec): a local file, or one
        # ending in .py, names its venv after the file stem or --app.
        if spec.lower().endswith(".py") or _is_file(Path(spec).expanduser()):
            return None
        if (name := _pipx_pypi_name(spec)) is None:
            return None
        names.append(canonicalize_name(f"{name}{suffix}"))
    return names


def _parse_pipx_runpip(argv: list[str]) -> ParsedInstall | None:
    """`pipx runpip [options] APP PIPARGS...`: pip run inside APP's venv.

    runpip's own options (`--quiet`, `--verbose`, `--skip-maintenance`, `--global`) take no
    value and come before APP; everything after APP is pip's, untouched (argparse REMAINDER),
    so pip's options are never abbreviation-expanded against pipx's. A single quoted
    argument (`"install black"`) is split on whitespace, as pipx's get_runpip_args() does.
    Only `pip install` is an install: every other pip command returns None. `--dry-run`
    still is one, since resolving can build an sdist and run its code."""
    from packaging.utils import canonicalize_name

    rest = argv[2:]
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 1
        if rest[i - 1] == "--":
            break
    if i >= len(rest):
        return None
    app, pip_args = rest[i], rest[i + 1:]
    if len(pip_args) == 1 and any(c.isspace() for c in pip_args[0]):
        try:
            pip_args = shlex.split(pip_args[0]) or pip_args
        except ValueError:
            return None
    pip = parse_pip_args(["pip", *pip_args])
    if pip is None:
        return None
    # pipx up to 1.18.4 runs pip in the app's venv (run_raw_pip's run_dir), pipx 1.18.16 in the
    # caller's working directory (in_working_dir), so a relative requirements file is either
    # one. Pre-flight reads both, skipping whichever does not exist: the one pip installs from
    # is among them, whichever pipx runs.
    venv = _pipx_home() / "venvs" / canonicalize_name(app)
    in_venv = [rf if os.path.isabs(rf) else str(venv / rf) for rf in pip.req_files]
    req_files = [p for rf in pip.req_files for p in ([rf] if os.path.isabs(rf) else [str(venv / rf), rf])]
    readings = [in_venv, list(pip.req_files)] if in_venv != pip.req_files else []
    return ParsedInstall(
        manager="pipx", packages=pip.packages, req_files=req_files, req_file_readings=readings, ecosystem="pypi",
        venv_exe=argv[0],
        # The venvs directory, not venvs/APP: PythonLanguage reads the FIRST entry as the
        # venvs parent and joins target_env_name onto it, so naming venvs/APP here would
        # resolve to venvs/APP/APP and miss the scan and snapshot. pip writes console scripts
        # into venvs/APP/bin, so PIPX_BIN_DIR is not writable, nor is the shared directory.
        extra_write_home_dirs=[_pipx_home() / "venvs"],
        target_env_name=app,
        pipx_venvs=_pipx_venv_names(app),
        writes_only_named_envs=True,
    )


def _split_pipx_pip_args(value: str) -> list[str] | None:
    """A `--pip-args` value split into arguments as pipx's _split_pip_args() splits it (the same
    in pipx 1.18.4, 1.18.16, 1.19.2 and 1.19.3): a pair of single quotes wrapping the whole value is
    dropped, then POSIX shell words, with `#` an ordinary character. None when pipx refuses
    the value (an unclosed quote), and so runs nothing."""
    if len(value) > 1 and value[0] == "'" and value.find("'", 1) == len(value) - 1:
        value = value[1:-1]
    lexer = shlex.shlex(value, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        return None


# The short options pipx 1.18.16 and later split out of a group before passing pip arguments
# on (package_specifier._short_options()): pip's and uv's together, flags and value-taking.
_PIPX_SHORT_FLAGS = frozenset({"-h", "-n", "-q", "-v", "-I", "-U", "-V"})
_PIPX_SHORT_VALUE_OPTIONS = frozenset({"-b", "-c", "-e", "-f", "-i", "-p", "-r", "-t", "-C", "-P"})


def _pipx_normalised_pip_args(tokens: list[str], *, legacy: bool = False) -> list[str]:
    """*tokens* as pipx 1.19.3 and later hand them to pip or uv (*legacy*: as pipx 1.18.16 to
    1.19.2 do): each group of short options split, a value attached without `=` kept attached
    (`-qrreqs.txt` is `-q -rreqs.txt`), and one attached with `=` made a token of its own
    (`-Ir=reqs.txt` is `-I -r reqs.txt`). A long option's unique abbreviation is expanded
    (`--edit` is `--editable`), but not where it is one of uv's own names (`--index`,
    `--requirements`), which uv takes exactly. Uniqueness is judged against every supported
    pip's options together, as pipx's single table does: a prefix ambiguous there (`--requirem`)
    is kept as typed, with the value an older pip gives it left as written. A path option's
    value is made absolute (_pipx_absolute_path_args()); pipx 1.19.3 and later also make a local
    index location a file: URL, and pass the operands from a `--` on as written."""
    head, tail = (tokens, []) if legacy else (tokens[:_pipx_operands_start(tokens)], tokens[_pipx_operands_start(tokens):])
    long_values = _pipx_long_value_options(head)
    split = _split_short_clusters(
        head, _PIPX_SHORT_VALUE_OPTIONS | long_values, _PIPX_SHORT_FLAGS | _PIPX_SHORT_VALUE_OPTIONS, clap=True,
        expand_long=_pipx_expand_long, keep_attached=True)
    return _pipx_absolute_path_args(split, long_values, indexes=not legacy) + tail


def _pipx_operands_start(tokens: list[str]) -> int:
    """Where the operands of pipx 1.19.3 and later start in *tokens*: at the first `--` that is
    not an option's value (package_specifier._parse_pip_args(respect_separator=True)), or at
    the end."""
    long_values = _pipx_long_value_options(tokens)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "--":
            return i
        step = 1
        if token.startswith("--"):
            step = 2 if "=" not in token and _pipx_expand_long(token) in long_values else 1
        elif token.startswith("-") and token != "-":
            for j, letter in enumerate(token[1:], start=1):
                if letter not in "hnqvIUV":
                    step = 2 if letter in "bcefiprtCP" and j == len(token) - 1 else 1
                    break
        i += step
    return len(tokens)


def _pipx_long_option_candidates(name: str) -> list[str]:
    """The pip long options *name* is a prefix of, in pipx's single table of every pip's."""
    pip_longs = frozenset().union(*_PIP_INSTALL_LONG_OPTIONS_BY_VERSION)
    return [o for o in pip_longs if o.startswith(name)] if name != "--" else []


def _pipx_expand_long(token: str) -> str:
    """*token* with its long option's unique abbreviation expanded as pipx expands it, uv's own
    names kept exactly."""
    name, separator, value = token.partition("=")
    if name in _UV_PIP_INSTALL_LONG_OPTIONS or name in frozenset().union(*_PIP_INSTALL_LONG_OPTIONS_BY_VERSION):
        return token
    found = _pipx_long_option_candidates(name)
    return f"{found[0]}{separator}{value}" if len(found) == 1 else token


def _pipx_long_value_options(tokens: list[str]) -> frozenset[str]:
    """The long options pipx reads as taking the next argument in *tokens*: pip's and uv's
    value options, and a prefix left as typed when every option it may name takes a value."""
    pip_longs = frozenset().union(*_PIP_INSTALL_LONG_OPTIONS_BY_VERSION)
    pip_values = frozenset(f for f in _PIP_VALUE_FLAGS if f.startswith("--"))
    return pip_values | frozenset(f for f in _UV_PIP_INSTALL_VALUE_FLAGS if f.startswith("--")) | frozenset(
        t for t in tokens if t.startswith("--") and "=" not in t and _pipx_expand_long(t) == t
        and t not in pip_longs and (found := _pipx_long_option_candidates(t)) and set(found) <= pip_values)


def _pipx_arguments(tokens: list[str]) -> tuple[list[list[str]], list[str]]:
    """Normalised *tokens* (_pipx_normalised_pip_args()) grouped as pipx 1.19.3 and later parse
    them (package_specifier._parse_install_args()): each option with its value, each positional
    on its own, and the operands from a `--` on, `--` included, apart."""
    long_values = _pipx_long_value_options(tokens)
    arguments: list[list[str]] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "--":
            return arguments, tokens[i:]
        takes_next = (token.startswith("--") and "=" not in token and token in long_values) or (
            token in _PIPX_SHORT_VALUE_OPTIONS)
        arguments.append(tokens[i:i + 2] if takes_next else [token])
        i += 2 if takes_next else 1
    return arguments, []


def _pipx_may_name(argument: list[str], options: frozenset[str]) -> bool:
    """Whether a pipx argument names one of *options* (package_specifier._may_name()): by its
    name, or as a prefix pipx left as typed which, given a value, may name one of them."""
    token = argument[0]
    name = token[:2] if token[:1] == "-" and token[1:2] != "-" else token.partition("=")[0]
    has_value = len(argument) == 2 or "=" in token or (len(token) > 2 and token[1:2] != "-")
    return name in options or (
        has_value and name.startswith("--") and _pipx_expand_long(name) == name
        and name not in frozenset().union(*_PIP_INSTALL_LONG_OPTIONS_BY_VERSION, _UV_PIP_INSTALL_LONG_OPTIONS)
        and any(o.startswith(name) for o in options))


_PIPX_EDITABLE_OPTIONS = frozenset({"--editable", "-e"})


def _pipx_without_editables(tokens: list[str]) -> list[str]:
    """Normalised *tokens* with every editable option and its value dropped, operands kept, as
    pipx 1.19.3 and later pass them to the shared libraries' pip and to `install --lock`'s
    install from the lock file (without_editable_pip_args())."""
    arguments, operands = _pipx_arguments(tokens)
    return [t for a in arguments if not _pipx_may_name(a, _PIPX_EDITABLE_OPTIONS) for t in a] + operands


def _pipx_without_requirements(tokens: list[str]) -> list[str]:
    """Normalised *tokens* as pipx 1.19.3 and later keep them for the shared libraries'
    maintenance (without_requirements()): options only, up to a `--`, less those naming
    requirements, editables or an install destination."""
    dropped = frozenset({"-r", "--requirement", "--requirements", "--requirements-from-script", "--group",
                         "-t", "--target", "--root", "--prefix", "--user"}) | _PIPX_EDITABLE_OPTIONS
    arguments, _operands = _pipx_arguments(tokens)
    return [t for a in arguments if a[0].startswith("-") and not _pipx_may_name(a, dropped) for t in a]


def _pipx_without_implicit_editables(tokens: list[str]) -> list[str]:
    """Normalised *tokens* as pipx 1.19.3 and later pass them to an app's install when its spec
    is not a local path (parse_specifier_for_install()): each `--editable` given as a token of
    its own is dropped with its value when that value is missing, or is option-like (`--x`, no
    path separator, not a directory), so the next argument after it stands on its own."""
    def implicit(argument: list[str]) -> bool:
        if argument[0] != "--editable":
            return False
        if len(argument) == 1:
            return True
        value = argument[1]
        m = re.fullmatch(r"(.*?)\[[^\]]*\]", value)
        return value.startswith("--") and os.path.basename(value) == value and not os.path.isdir(
            m.group(1) if m else value)

    arguments, operands = _pipx_arguments(tokens)
    return [t for a in arguments if not implicit(a) for t in a] + operands


# What pipx 1.18.16 and later make absolute against the working directory is written under this
# stand-in for it, so a reading can tell such a file (read relative to the working directory)
# from one pipx left relative (read in the directory pip runs in). It holds a NUL, which no
# argument can, so no path a command names is taken for it.
_PIPX_CWD = "/\0package-alert-pipx-cwd"


def _pipx_cwd_relative(value: str) -> str:
    """*value* with the working-directory stand-in (_PIPX_CWD) made relative again: a path
    under it relative to the working directory, the stand-in alone `.` (pipx makes an empty
    path the working directory itself). Any other value as it is."""
    if value == _PIPX_CWD:
        return "."
    value = value.removeprefix(_PIPX_CWD + "/")
    # A local index pipx made a file: URL under it (_pipx_file_uri()), wherever it sits in the
    # value (`name=file://...` too): a relative file: URL.
    return value.replace(f"file://{_PIPX_CWD}/", "file:").replace(f"file://{_PIPX_CWD}", "file:.")


def _pipx_file_uri(path: str) -> str:
    """*path*, absolute or under _PIPX_CWD, as the file: URL pipx 1.19.3 and later make of a local
    index (`Path.as_uri()`, percent-encoding all but `/` in the UTF-8 path). The part under
    _PIPX_CWD is normalised as a relative path, so a leading `..` stays rather than climbing
    out of the stand-in."""
    if path == _PIPX_CWD or path.startswith(_PIPX_CWD + "/"):
        rest = posixpath.normpath(path[len(_PIPX_CWD) + 1:] or ".")
        return f"file://{_PIPX_CWD}" + ("" if rest == "." else "/" + urllib.parse.quote_from_bytes(os.fsencode(rest), safe="/"))
    return "file://" + urllib.parse.quote_from_bytes(os.fsencode(os.path.normpath(path)), safe="/")


def _pipx_absolute_path_args(tokens: list[str], long_values: frozenset[str], *, indexes: bool = False) -> list[str]:
    """*tokens* (already split as pipx splits them) with each path option's value made absolute
    as pipx 1.18.16 and later make it (`absolute_path_pip_args()`): against the working
    directory (under _PIPX_CWD), after expanding a leading `~`, unless it is `-` or has a URL
    scheme. *indexes*: each local index location made a file: URL too, as pipx 1.19.3 and later
    make it (_absolute_index()). Every other value, and every positional, stays as written."""

    def absolute(value: str) -> str:
        if value == "-" or _url_scheme(value) != "":
            return value
        expanded = os.path.expanduser(value)
        return expanded if os.path.isabs(expanded) else f"{_PIPX_CWD}/{value}" if value else _PIPX_CWD

    def index(value: str, *, named: bool) -> str:
        name, separator, location = value.partition("=")
        prefix = f"{name}=" if named and separator and _PIPX_INDEX_NAME.fullmatch(name) else ""
        if not prefix:
            location = value
        if not location or (named and not prefix and location not in (".", "..") and _PIPX_INDEX_NAME.fullmatch(location)):
            return value
        path = absolute(location)
        return prefix + _pipx_file_uri(path) if path.startswith("/") else value

    def converted(name: str, value: str) -> str:
        if name in _PIPX_PATH_OPTIONS:
            return absolute(value)
        if indexes and name == "--index":
            return " ".join(index(location, named=True) for location in value.split())
        if indexes and name in _PIPX_INDEX_OPTIONS:
            return index(value, named=name == "--default-index")
        return value

    out: list[str] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        i += 1
        if token.startswith("--"):
            name, separator, value = token.partition("=")
            if separator:
                out.append(f"{name}={converted(name, value)}")
            elif name in long_values and i < len(tokens):
                out += [token, converted(name, tokens[i])]
                i += 1
            else:
                out.append(token)
        elif token[:2] in _PIPX_SHORT_VALUE_OPTIONS:
            if len(token) > 2:
                out.append(token[:2] + converted(token[:2], token[2:]))
            elif i < len(tokens):
                out += [token, converted(token, tokens[i])]
                i += 1
            else:
                out.append(token)
        else:
            out.append(token)
    return out


# The index options whose local location pipx 1.19.3 and later make a file: URL, and the names
# a named index option may give instead of a location.
_PIPX_INDEX_OPTIONS = frozenset({"--index", "--default-index", "--index-url", "--pypi-url", "--extra-index-url", "-i"})
_PIPX_INDEX_NAME = re.compile(r"[A-Za-z0-9._-]+")


# The options whose value pipx 1.18.16 and later make an absolute path (package_specifier's
# _PIP_ONE_SHOT_OPTIONS and _PIP_SOURCE_PATH_OPTIONS, less --group), unless it is `-` or has
# a URL scheme.
_PIPX_PATH_OPTIONS = frozenset({
    "--build-constraint", "--build-constraints", "--cache-dir", "--cert", "--client-cert", "--config-file",
    "--constraint", "--constraints", "--directory", "--exclude", "--excludes", "--find-links", "--local-log",
    "--log", "--log-file", "--override", "--overrides", "--prefix", "--project", "--report", "--requirement",
    "--requirements", "--requirements-from-script", "--root", "--source", "--source-dir", "--source-directory",
    "--src", "--target", "-b", "-c", "-f", "-r", "-t",
})


def _url_scheme(value: str) -> str | None:
    """*value*'s URL scheme ('' for none), or None when urlsplit() cannot parse it."""
    try:
        return urllib.parse.urlsplit(value).scheme
    except ValueError:
        return None


def _is_url_requirement(value: str) -> bool:
    """Whether pip or uv fetches a requirements file named *value* rather than opening it: a
    file:, http: or https: URL, or one urlsplit() cannot parse (refused alike)."""
    return _url_scheme(value) in ("file", "http", "https", None)


def _uv_reads_as_other_than_requirements(value: str) -> bool:
    """Whether uv reads a requirements file named *value* as something other than a
    requirements file (uv-requirements' from_local_requirements_file()): stdin (`-`), a
    pyproject.toml, setup.py, setup.cfg or environment.yml, or a `.py`/`.pyw` script."""
    name = PurePosixPath(value).name
    return value == "-" or name in ("pyproject.toml", "setup.py", "setup.cfg", "environment.yml") or (
        PurePosixPath(name).suffix.lower() in (".py", ".pyw"))


def _pip_reads_as_a_lock(value: str) -> bool:
    """Whether pip 26.3 and later read a requirements file named *value* as a PEP 751 lock file
    (req_command.py _collect_requirement_sources()): `pylock.toml` or `pylock.<name>.toml`,
    with any `[extras]` it selects stripped first. Older pips read it as requirements."""
    m = re.match(r"^(.+)\[[^\]]+\]$", value)
    return _is_pylock_filename(PurePosixPath(m.group(1).rstrip() if m else value).name)


def _pipx_legacy_pip_args(tokens: list[str], base: str) -> list[str]:
    """*tokens* as pipx 1.18.4's parse_specifier_for_install() passes them to an app's install:
    each token on its own, with no regard to the option it belongs to, the value of `-c`/`-f`
    (attached, `=`, or the next token) and of `--constraint`/`--find-links` made absolute
    against *base* unless it has a URL scheme."""
    def absolute(value: str) -> str:
        if _url_scheme(value) != "":
            return value
        return os.path.normpath(os.path.join(base, os.path.expanduser(value)))

    out = list(tokens)
    for i, option in enumerate(out):
        if len(option) > 2 and option[:2] in ("-c", "-f") and option[2] != "=":
            out[i] = option[:2] + absolute(option[2:])
            continue
        name, separator, value = option.partition("=")
        if name not in ("-c", "--constraint", "-f", "--find-links"):
            continue
        if separator:
            out[i] = f"{name}={absolute(value)}"
        elif i + 1 < len(out):
            out[i + 1] = absolute(out[i + 1])
    return out


def _with_pipx_pip_args(result: ParsedInstall, args: list[str]) -> ParsedInstall:
    """Add what the command's `--pip-args` installs to *result*'s packages and requirement files.

    pipx puts those arguments before the requirement in every install it runs (`pip install
    <pip args> <spec>`, or `uv pip install` under the uv backend, one spec at a time), and also
    records them with the app. argparse keeps the last `--pip-args`. They are read as pip and as
    uv read them, since either backend may run, ahead of each spec the command names, so an
    option left without its value takes that spec as pip does. The uv backend first drops each
    `-q`/`-qq`/`--quiet` token, an option's value included. An app's install drops the
    first `--editable` when its spec is not a local path (up to pipx 1.19.2), or each implicit
    editable with its value (1.19.3 and later), so every form is read.

    Which requirement files that installs from depends on pipx's version and backend, so each
    is a reading of its own, pip's and uv's apart and each spec's apart, since pipx runs one
    install per spec. Each reading is pre-flighted independently, so one reading's include
    chain cannot hide a file another installs from; a file that does not exist is skipped:
    - pipx 1.18.16 and later normalise the arguments first (_pipx_normalised_pip_args()) and
      make a path option's value absolute against the working directory, expanding a leading
      `~`, except `-` and a value with a URL scheme. Whatever stays relative (those, and a
      positional the shared libraries' dropped `--editable` leaves to an option) pip opens in
      the directory it runs in: the app's venv (pipx's home from 1.19.3), the shared
      libraries for their own pip, or uv's --directory, which pipx makes absolute too.
      pipx 1.19.3 and later stop normalising at the first `--`, make a local index location
      a file: URL, and give the shared libraries' pip the arguments less every editable and
      requirements option with its value (less only the editables under upgrade-shared);
      `install --lock` drops every editable option with its value;
    - pipx 1.18.4 passes them as written and runs pip inside the app's venv, so a relative path
      is read there (or in uv's --directory, under the uv backend), for each venv the command
      names (every venv when it names none); its shared libraries' pip runs in the working
      directory, so a relative path is read there too. An app's install first rewrites `-c`
      and `-f` values token by token (_pipx_legacy_pip_args()); a command where that changes
      which packages or requirement files are read is refused, since they are then named
      after the absolute working directory.
    """
    values = _value_flag_args(args, frozenset({"--pip-args"}))
    tokens = _split_pipx_pip_args(values[-1]) if values else None
    if not tokens:
        return result
    venvs_dir = _pipx_home() / "venvs"
    venvs = result.pipx_venvs or sorted(_listdir(venvs_dir))
    shared_dir = _pipx_shared_libs()
    specs = [[p] for p in result.packages] or [[]]

    # What an install reads that pre-flight cannot: a dependency group or script source, or a
    # file uv reads as something other than a requirements file.
    unread: list[str] = []
    # Requirements files pip reads as text before 26.3 and as a PEP 751 lock file from 26.3.
    pip_locks: list[str] = []

    def read(pip_args: list[str], specs: list[list[str]], *, uv: bool = True, normalised: bool = False,
             uv_directory: bool = False) -> tuple[list[str], list[list[str]], list[list[str]], list[list[str]]]:
        """The packages, the requirement files each install reads (pip's and uv's apart, and
        each spec's apart, since pipx runs one install per spec), uv's alone and pip's alone.
        *uv_directory*: a relative file is read in uv's --directory, which pipx left as written."""
        packages: list[str] = []
        files: list[list[str]] = []
        uv_files: list[list[str]] = []
        pip_files: list[list[str]] = []
        for spec in specs:
            pip = parse_pip_args(["pip", "install", *pip_args, *spec])
            readings: list[tuple[ParsedInstall | None, str | None]] = [(pip, None)]
            if uv:
                reading = parse_uv_args(["uv", "pip", "install", *uv_args(pip_args), *spec])
                # Normalised, the directory was made absolute too, and only a file pipx left
                # relative is read in it.
                readings.append((reading, reading.working_dir if reading and (uv_directory or normalised) else None))
            for parsed, directory in readings:
                if parsed is not None:
                    unread.extend(parsed.unread_sources)
                    if parsed.manager == "uv":
                        unread.extend(rf for rf in parsed.req_files if _uv_reads_as_other_than_requirements(rf))
                    else:
                        pip_locks.extend(rf for rf in parsed.req_files if _pip_reads_as_a_lock(rf))
                    packages += parsed.packages
                    # A URL is fetched, not read in the directory, and is refused below; a
                    # path pipx made absolute stays as it is.
                    files.append(list(dict.fromkeys(
                        os.path.join(directory, rf) if directory and not _is_url_requirement(rf)
                        else rf for rf in parsed.req_files)))
                    (uv_files if parsed.manager == "uv" else pip_files).append(files[-1])
        return packages, files, uv_files, pip_files

    def uv_args(pip_args: list[str]) -> list[str]:
        """What the uv backend passes on: every version drops each literal `-q`, `-qq` and
        `--quiet` token (_strip_pip_quiet_flags()), an option's value included. Normalised,
        a path option's value has already been made absolute, so it is never one of them."""
        return [t for t in pip_args if t not in ("-q", "-qq", "--quiet")]

    def without_first_editable(pip_args: list[str]) -> list[str]:
        if "--editable" not in pip_args:
            return pip_args
        i = pip_args.index("--editable")
        return pip_args[:i] + pip_args[i + 1:]

    # An app's install: as written (pipx 1.18.4) and normalised (1.18.16 and later), each with
    # and without its first --editable. upgrade-shared runs only the shared libraries' pip
    # (pipx's commands/upgrade_shared.py).
    main_written = [] if args[:1] == ["upgrade-shared"] else [
        list(t) for t in dict.fromkeys((tuple(tokens), tuple(without_first_editable(tokens))))]
    normalised_tokens = _pipx_normalised_pip_args(tokens)
    # pipx 1.19.3 and later drop each implicit editable, value and all, when the spec is not a
    # local path, and keep the arguments whole when it is.
    main_legacy = [_pipx_normalised_pip_args(t, legacy=True) for t in main_written]
    main_current = [normalised_tokens, _pipx_without_implicit_editables(normalised_tokens)] if main_written else []
    main_normalised = [list(t) for t in dict.fromkeys(tuple(t) for t in main_legacy + main_current)]
    # pipx's shared libraries' pip (`pip install --upgrade <pip args> pip`, run on every command
    # taking --pip-args) drops every `--editable` token up to pipx 1.19.2, so a value it took is
    # a package there. pipx 1.19.3 and later drop each editable option with its value, and for
    # every command but upgrade-shared keep only options that name no requirement.
    shared_written = [t for t in tokens if t != "--editable"]
    shared_normalised = [t for t in _pipx_normalised_pip_args(tokens, legacy=True) if t != "--editable"]
    shared_current = _pipx_without_editables(
        normalised_tokens if args[:1] == ["upgrade-shared"] else _pipx_without_requirements(normalised_tokens))
    # `install --lock F` installs from the lock file with the app's normalised arguments, less
    # every `--editable` token up to pipx 1.19.2 (venv.py _install_locked_package()), and less
    # every editable option with its value from 1.19.3.
    locked = args[:1] == ["install"] and bool(_value_flag_args(args[1:], frozenset({"--lock"})))
    lock_normalised = [list(t) for t in dict.fromkeys(
        [*(tuple(t for t in m if t != "--editable") for m in main_legacy),
         *(tuple(_pipx_without_editables(m)) for m in main_current)])] if locked else []
    forms = [*((t, True, False) for t in main_written), *((t, True, True) for t in main_normalised),
             *((t, True, True) for t in lock_normalised),
             (shared_written, False, False), (shared_normalised, False, True), (shared_current, False, True)]
    # An option left without its value takes whatever pipx appends: the spec (an app's recorded
    # one, or an entry of inject's requirement file), or the shared libraries' own arguments,
    # which differ by version. What that installs cannot be told, so the command is refused.
    # A value-taking option is dangling when it takes a stand-in spec; -e/--editable taking a
    # spec is pipx's own editable install, so the stand-in is one they keep as a package.
    # The value itself is left out of the message, since it can hold an index's credentials.
    sentinel = "git+https://package-alert.invalid/dangling#egg=dangling"
    for pip_args, uv, normalised in forms:
        if any(sentinel not in reading.packages for reading in (
                parse_pip_args(["pip", "install", *pip_args, sentinel]),
                parse_uv_args(["uv", "pip", "install", *uv_args(pip_args), sentinel]) if uv else None)
               if reading is not None):
            result.refusal = ("its --pip-args end in an option with no value, which takes whatever "
                              "pipx appends, so what it installs cannot be checked")
            break
    if result.refusal is None and any(
            read(_pipx_legacy_pip_args(t, "/package-alert-cwd"), specs) != read(t, specs)
            for t in main_written):
        result.refusal = ("pipx 1.18.4 rewrites part of its --pip-args into a path under the working "
                          "directory, changing what pip installs, so it cannot be checked")
    packages = list(result.packages)
    for pip_args, uv, normalised in forms:
        packages += read(pip_args, specs, uv=uv, normalised=normalised)[0]
    result.packages = list(dict.fromkeys(_pipx_cwd_relative(p) for p in packages))

    def under(directory: Path, files: list[str]) -> list[str]:
        return [rf if os.path.isabs(rf) else str(directory / rf) for rf in files]

    def placed(files: list[str], run_dir: Path | None) -> list[str]:
        """A normalised reading's files where pip opens them: one pipx made absolute relative to
        the working directory, one it left relative in the directory pip runs in (*run_dir*;
        the working directory when that is unknown)."""
        return [_pipx_cwd_relative(rf) if rf == _PIPX_CWD or rf.startswith(_PIPX_CWD + "/")
                else rf if os.path.isabs(rf) or run_dir is None else str(run_dir / rf) for rf in files]

    normalised_reads = [read(t, specs, normalised=True) for t in main_normalised + lock_normalised]
    normalised = [files for r in normalised_reads for files in r[1]]
    shared_norm = [*read(shared_normalised, [[]], uv=False, normalised=True)[1],
                   *read(shared_current, [[]], uv=False, normalised=True)[1]]
    written_reads = [read(t, specs, uv_directory=True) for t in main_written]
    written = [files for r in written_reads for files in r[1]]
    shared = read(shared_written, [[]], uv=False)[1]
    # pip fetches a requirements file named by a file:, http: or https: URL through its own
    # session, and its includes relative to that URL, which pre-flight does not read. The URL is
    # left out of the message, since it can hold credentials.
    # A value urlsplit() cannot parse is refused alike.
    if result.refusal is None and any(
            _is_url_requirement(rf) for files in normalised + shared_norm + written + shared for rf in files):
        result.refusal = ("its --pip-args name a requirements file by URL, which pre-flight cannot "
                          "read, so what it installs cannot be checked")
    # pip installs a dependency group's or a script's declared dependencies, and uv a
    # pyproject.toml's, setup.py's, setup.cfg's, environment.yml's, script's or stdin's.
    if result.refusal is None and unread:
        result.refusal = ("its --pip-args install from a dependency group, a script, a project file or "
                          "stdin, which pre-flight cannot read, so what it installs cannot be checked")
    if result.refusal is None and pip_locks:
        result.refusal = ("its --pip-args name a lock file as a requirements file, which pip reads as "
                          "requirements before 26.3 and as a lock file from 26.3, so what it installs "
                          "cannot be checked")
    if not any(normalised + shared_norm + written + shared):
        return result
    # The command's own requirement files (inject's -r, install's --lock) are a reading of their
    # own: pipx reads them itself, never as an include of what --pip-args names, and the shared
    # libraries' pip never sees them, so their index options cannot vouch for those files.
    # pip runs an app's install in its venv up to pipx 1.19.2 and in pipx's home from 1.19.3.
    # (uv runs in the working directory when an index is named from 1.19.3, where the readings
    # as written already place a relative file.)
    run_dirs: list[Path | None] = [*([venvs_dir / venv for venv in venvs] or [None]), _pipx_home()]
    pip_args_readings = [
        *(files for files in written + shared),
        *(under(venvs_dir / venv, files) for venv in venvs for files in written),
        *(placed(files, run_dir) for run_dir in run_dirs for files in normalised),
        *(placed(files, shared_dir) for files in shared_norm),
    ]
    readings = [list(result.req_files), *pip_args_readings]
    # What uv reads under the uv backend, placed as pip's are; pip's alone, the shared
    # libraries' and the command's own files never reach it.
    written_uv = [files for r in written_reads for files in r[2]]
    normalised_uv = [files for r in normalised_reads for files in r[2]]
    uv_readings = [
        *written_uv,
        *(under(venvs_dir / venv, files) for venv in venvs for files in written_uv),
        *(placed(files, run_dir) for run_dir in run_dirs for files in normalised_uv),
    ]
    result.uv_req_files = list(dict.fromkeys(rf for r in uv_readings for rf in r))
    # And what pip reads, placed alike.
    written_pip = [files for r in written_reads for files in r[3]]
    normalised_pip = [files for r in normalised_reads for files in r[3]]
    pip_readings = [
        *written_pip, *shared,
        *(under(venvs_dir / venv, files) for venv in venvs for files in written_pip),
        *(placed(files, run_dir) for run_dir in run_dirs for files in normalised_pip),
        *(placed(files, shared_dir) for files in shared_norm),
    ]
    result.pip_req_files = list(dict.fromkeys(rf for r in pip_readings for rf in r))
    result.req_file_readings = [list(r) for r in dict.fromkeys(tuple(dict.fromkeys(r)) for r in readings) if r]
    result.req_files = list(dict.fromkeys(rf for r in result.req_file_readings for rf in r))
    return result


def _listdir(path: Path) -> list[str]:
    try:
        return os.listdir(path)
    except OSError:
        return []


def parse_pipx_args(argv: list[str], *, with_pip_args: bool = True) -> ParsedInstall | None:
    """What a pipx command installs. *with_pip_args* False leaves out what its `--pip-args`
    names, for a caller that wants only the apps and specs pipx itself was given."""
    if not argv or _cmd(argv[0]) != "pipx":
        return None
    if argv[1:2] == ["runpip"]:
        return _parse_pipx_runpip(argv)
    # pipx's top level accepts only -h/--version, so abbreviations matter only
    # after the subcommand (`pipx install --suff x tool`).
    args = _canonicalise_long_options(
        argv[1:], _single_version(frozenset({"--help", "--version"})), frozenset(),
        {sub: _single_version(opts) for sub, opts in _PIPX_LONG_OPTIONS.items()},
    )
    result = _parse_pipx_command(argv[0], args)
    if result is not None:
        result.pipx_pythons = _value_flag_args(args[1:], frozenset({"--python"}))
        result.pipx_fetch_python = _pipx_fetch_option(args[1:])
        options = args[:args.index("--")] if "--" in args else args  # after --, a package
        result.pipx_creates_envs = args[0] == "install-all" or (args[0] == "upgrade" and "--install" in options)
        # upgrade and reinstall keep what the app's record says (reinstall its specifiers,
        # upgrade its cooldown); --pip-args, --cooldown, --index-url, --preinstall and the like
        # can hold an install back.
        result.installs_newest = args[0] in ("install", "inject", "upgrade-shared") and _only_neutral_options(
            options[1:], _PIPX_NEUTRAL_LONG, _PIPX_NEUTRAL_SHORT, _PIPX_VALUE_SHORT)
    return _with_pipx_pip_args(result, args) if result is not None and with_pip_args else result


def _pipx_fetch_option(args: list[str]) -> str | None:
    """The last of a pipx command's --fetch-python values (``--fetch-missing-python`` is
    ``missing``), before any ``--``; None when it gives none."""
    found: str | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            break
        if arg == "--fetch-missing-python":
            found = "missing"
        elif arg.startswith("--fetch-python="):
            found = arg.partition("=")[2]
        elif arg == "--fetch-python":
            found = args[i + 1] if i + 1 < len(args) else None
            i += 1
        elif arg in _PIPX_VALUE_FLAGS:
            i += 1
        i += 1
    return found


def _parse_pipx_command(exe: str, args: list[str]) -> ParsedInstall | None:
    if not args:
        return None
    subcmd = args[0]
    nested = (_positionals(args[1:], _PIPX_VALUE_FLAGS) or [None])[0]
    if subcmd == "repair":
        # repair reinstalls the environments it names, or every one that cannot run its
        # Python (pipx's commands/health.py repair()), as reinstall and reinstall-all do.
        subcmd = "reinstall" if nested else "reinstall-all"
    # What each subcommand writes, measured with pipx 1.18.4 (tests/fixtures/pip_trial/README.md,
    # "Step 5"): install and reinstall (and reinstall-all) lock PIPX_HOME/.shared.lock and link
    # executables and manual pages; reinstall also renames the old venv into PIPX_HOME/.trash,
    # which must share a mount with the venvs. upgrade writes only the venvs (and its log).
    # manifest sync and interpreter upgrade install and reinstall as those do (pipx 1.19.2's source).
    recreates = subcmd in ("install", "reinstall", "reinstall-all", "manifest", "interpreter")
    tool_dirs = [_pipx_home() / "venvs", _pipx_bin_dir(), *([_pipx_man_dir()] if recreates else [])]
    home = _pipx_home() if recreates else None
    if subcmd in ("install", "upgrade", "reinstall"):
        # `install`/`upgrade` take ONE OR MORE packages (pipx's own parser:
        # nargs="+"); checking only the first let `pipx install black evil`
        # install `evil` unchecked.
        packages = _positionals(args[1:], _PIPX_VALUE_FLAGS)
        suffix = (_value_flag_args(args[1:], frozenset({"--suffix"})) or [""])[-1]
        venvs = (_pipx_install_venvs(packages, suffix) if subcmd == "install"
                 else [v for p in packages for v in _pipx_venv_names(p)])
        # `install --lock pylock.toml` installs EVERY package in the lock file
        # (pipx's backend.install_lock()); collect_requirements_packages()
        # reads it as PEP 751. A named spec pipx then satisfies FROM the lock
        # is dropped: checking it unpinned would judge the newest release, not
        # the locked one pipx installs. Only a URL or archive spec is still
        # installed separately (pipx's valid_pypi_name()).
        req_files = _value_flag_args(args[1:], frozenset({"--lock"})) if subcmd == "install" else []
        if req_files:
            packages = [p for p in packages if not _pipx_spec_comes_from_lock(p)]
        return ParsedInstall(
            manager="pipx", packages=packages, ecosystem="pypi", venv_exe=exe,
            extra_write_home_dirs=tool_dirs, req_files=req_files, writable_tool_home=home,
            rebuilds_recorded_envs=subcmd != "install", pipx_venvs=venvs,
        )
    if subcmd in ("inject",):
        positionals = _positionals(args[1:], _PIPX_VALUE_FLAGS)
        venv_name = positionals[0] if positionals else None
        packages = positionals[1:]
        # `-r FILE` names packages to inject; its value is skipped as a
        # package above and scanned as a requirements file here.
        req_files = _value_flag_args(args[1:], frozenset({"-r", "--requirement"}))
        return ParsedInstall(
            manager="pipx", packages=packages, ecosystem="pypi", venv_exe=exe,
            extra_write_home_dirs=[_pipx_home() / "venvs", _pipx_bin_dir()],
            target_env_name=venv_name,
            req_files=req_files,
            pipx_venvs=_pipx_venv_names(venv_name) if venv_name else [],
        )
    if subcmd in ("upgrade-all", "reinstall-all", "install-all"):
        # Packages are unknown but the command installs/upgrades tool venvs —
        # sandbox it with the full venvs dir writable so no install escapes.
        spec = _positionals(args[1:], _PIPX_VALUE_FLAGS)[:1] if subcmd == "install-all" else []
        return ParsedInstall(
            manager="pipx", packages=[], ecosystem="pypi", venv_exe=exe,
            extra_write_home_dirs=tool_dirs, writable_tool_home=home,
            rebuilds_recorded_envs=subcmd != "install-all",
            pipx_spec_file=spec[0] if spec else None,
        )
    if subcmd == "manifest" and nested == "sync":
        # Installs, upgrades or downgrades each tool its manifest declares (pipx's
        # commands/manifest.py sync_manifest()), so it is sandboxed as install-all is: what
        # the manifest names is not read here, and every venv is scanned after the run.
        # With --prune, the venvs it does not declare are uninstalled.
        manifest = (_positionals(args[1:], _PIPX_VALUE_FLAGS)[1:] or [None])[0]
        options = args[:args.index("--")] if "--" in args else args  # after --, a file name
        return ParsedInstall(
            manager="pipx", packages=[], ecosystem="pypi", venv_exe=exe,
            extra_write_home_dirs=tool_dirs, writable_tool_home=home,
            pipx_prune_manifest=manifest if "--prune" in options else None,
        )
    if subcmd == "interpreter" and nested == "upgrade":
        # Downloads newer standalone Pythons into PIPX_HOME/py and reinstalls every venv
        # built on an older one (pipx's commands/interpreter.py upgrade_interpreters()).
        return ParsedInstall(
            manager="pipx", packages=[], ecosystem="pypi", venv_exe=exe,
            extra_write_home_dirs=tool_dirs, writable_tool_home=home,
            rebuilds_recorded_envs=True, pipx_writes=["py"],
        )
    if subcmd == "upgrade-shared":
        # Installs pip into pipx's shared libraries, creating them first when they are missing
        # or broken (pipx's shared_libs.py); nothing else of pipx's is written.
        return ParsedInstall(
            manager="pipx", packages=["pip"], ecosystem="pypi", venv_exe=exe,
            pipx_writes=["shared"],
        )
    # Not gated: run and exec run an app (run fetches it into a cache first, as npx does: #94),
    # and manifest lock only runs nab, a separate command, to write lock files; the others
    # install nothing.
    return None


# Composer options that consume the next argument when given as `--opt VALUE`
# (they are shown as `--opt=VALUE`; Symfony Console accepts both, and also an
# attached short value such as `-dsub`). `-d`/`--working-dir` is the only one
# composer accepts before the subcommand. Audited against: Composer 2.11.3
# `composer --help` / `composer require --help` / `install --help` /
# `update --help`.
_COMPOSER_VALUE_FLAGS = frozenset({
    "-d", "--working-dir",
    "--prefer-install", "--audit-format", "--ignore-platform-req",
    "--apcu-autoloader-prefix", "--with",
})


# Options with an OPTIONAL value (`--opt[=VALUE]` in composer's help): Symfony
# Console consumes the next argument for these when it does not start with `-`
# (the composer oracle confirms it). Audited against: Composer 2.11.3.
_COMPOSER_OPTIONAL_VALUE_FLAGS = frozenset({"--bump-after-update"})


def _composer_consumes(flag: str, nxt: str | None) -> bool:
    if flag in _COMPOSER_VALUE_FLAGS:
        return True
    return flag in _COMPOSER_OPTIONAL_VALUE_FLAGS and nxt is not None and not nxt.startswith("-")


def parse_composer_args(argv: list[str]) -> ParsedInstall | None:
    if not argv:
        return None
    cmd = _cmd(argv[0])
    if cmd == "composer":
        args = argv[1:]
    elif cmd in ("php", "php8", "php7") and len(argv) > 1 and "composer" in _basename(argv[1]):
        args = argv[2:]
    else:
        return None
    result, _i = _dispatch_subcommand(args, _composer_consumes, _parse_composer_subcommand)
    if result is not None:
        # --prefer-lowest installs the lowest version allowed; Symfony reads it anywhere
        # before `--`, before the command name included.
        options = args[:args.index("--")] if "--" in args else args
        result.installs_newest = result.installs_newest and "--prefer-lowest" not in options
        # `-d`/`--working-dir` changes the directory composer runs in,
        # composer.json and composer.lock included.
        result.working_dir = _last_flag_value(args, frozenset({"-d", "--working-dir"}))
    return result


# Every spelling composer resolves to an install-family command (names, aliases,
# unique abbreviations), from Symfony's Application::find(). GENERATED against
# Composer 2.11.3 by tests/fixtures/argv_oracles/generate_composer_commands.php.
_COMPOSER_COMMANDS: dict[str, str] = {
    "g": "global",
    "gl": "global",
    "glo": "global",
    "glob": "global",
    "globa": "global",
    "global": "global",
    "i": "install",
    "ins": "install",
    "inst": "install",
    "insta": "install",
    "instal": "install",
    "install": "install",
    "r": "require",
    "req": "require",
    "requ": "require",
    "requi": "require",
    "requir": "require",
    "require": "require",
    "u": "update",
    "up": "update",
    "upd": "update",
    "upda": "update",
    "updat": "update",
    "update": "update",
    "upg": "update",
    "upgr": "update",
    "upgra": "update",
    "upgrad": "update",
    "upgrade": "update",
}


def _parse_composer_subcommand(args: list[str]) -> ParsedInstall | None:
    """Parse `args`, which start at composer's subcommand. The command is
    resolved as composer itself resolves it (`i`, `req`, `upg`, …); an
    unrecognised spelling used to parse to None and run ungated."""
    if not args:
        return None
    subcmd = _COMPOSER_COMMANDS.get(args[0], args[0])
    if subcmd == "global":
        # `composer global <cmd>` runs <cmd> in COMPOSER_HOME: a global
        # install, handled like `npm install -g` (pre-flight on the named
        # packages, not sandboxed). It used to parse to None and run with no
        # pre-flight at all. The lock file it acts on is COMPOSER_HOME's, not
        # the cwd's, so it must not be read as a project lock-file install.
        nested = _parse_composer_subcommand(
            args[_skip_options(args, 1, _composer_consumes):]
        )
        if nested is not None:
            nested.global_install = True
            nested.is_lockfile_install = False
        return nested
    # `--dry-run` outputs the operations but executes nothing (Composer's own
    # docs) — nothing to gate, regardless of explicit packages or
    # is_lockfile_install.
    should_gate = "--dry-run" not in args[1:]
    if subcmd == "require":
        packages = _positionals_by(args[1:], _composer_consumes)
        return ParsedInstall(
            manager="composer", packages=packages, ecosystem="packagist",
            # Unless --prefer-lowest, anywhere on the line (parse_composer_args()).
            should_gate=should_gate, installs_newest=True,
        )
    if subcmd in ("update", "upgrade"):
        # `composer update <pkg>` installs NEWER versions of exactly the named
        # packages (UpdateCommand's setUpdateAllowList), so those must be
        # checked — the current composer.lock still holds the old ones. A bare
        # `update` re-resolves everything.
        packages = _positionals_by(args[1:], _composer_consumes)
        return ParsedInstall(
            manager="composer", packages=packages, ecosystem="packagist",
            is_lockfile_install=not packages, should_gate=should_gate,
        )
    if subcmd == "install":
        # Materialises composer.lock. Package arguments are rejected by
        # composer ("Invalid argument ... Use composer require"), so none are
        # ever installed this way.
        return ParsedInstall(
            manager="composer", packages=[], ecosystem="packagist", is_lockfile_install=True,
            should_gate=should_gate,
        )
    return None


# pipenv options that consume the next argument, before the subcommand
# (`--pypi-mirror`, `--python`) or after it. `-e`/`--editable` and
# `-r`/`--requirements` are listed too, so their values are never mistaken for
# package names — parse_pipenv_args() then reads both back explicitly, since
# each names something that IS installed. Audited against: pipenv 2026.12.6
# `pipenv --help` / `pipenv install --help` / `sync --help` / `update --help`.
_PIPENV_VALUE_FLAGS = frozenset({
    "--pypi-mirror", "--python",
    "--categories", "--extra-pip-args", "--extras", "-i", "--index",
    "-e", "--editable", "-r", "--requirements",
    "--resolver", "--config-settings",
})


def parse_pipenv_args(argv: list[str]) -> ParsedInstall | None:
    if not argv:
        return None
    cmd = _cmd(argv[0])
    if cmd == "pipenv":
        args = argv[1:]
    elif cmd in ("python", "python3") and len(argv) > 1 and "pipenv" in _basename(argv[1]):
        args = argv[2:]
    else:
        return None
    # Expand abbreviated long options first: `pipenv install --pyth 3.12` read
    # "3.12" as a package, which also switched off the Pipfile.lock scan.
    args = _canonicalise_long_options(
        args, _single_version(_PIPENV_GLOBAL_LONG_OPTIONS), _PIPENV_VALUE_FLAGS,
        {sub: _single_version(opts) for sub, opts in _PIPENV_LONG_OPTIONS.items()},
    )
    result, _i = _dispatch_subcommand(
        args, _in_set(_PIPENV_VALUE_FLAGS), _parse_pipenv_subcommand
    )
    return result


def _parse_pipenv_subcommand(args: list[str]) -> ParsedInstall | None:
    """Parse `args`, which start at pipenv's subcommand."""
    if not args:
        return None
    subcmd = args[0]
    # venv_exe is intentionally None for pipenv: argv[0] is the Python that runs
    # the pipenv tool itself (e.g. pipx's venv), not the project venv that pipenv
    # manages. The project venv path isn't known until pipenv resolves it at runtime.
    if subcmd in ("install", "sync"):
        # An option's VALUE is not a package: `pipenv install --python 3.12`
        # used to yield packages ["3.12"], which also switched off the
        # Pipfile.lock scan below. Editable paths ARE installed, so they stay
        # packages; requirement files are scanned as such.
        rest = args[1:]
        packages = (
            _positionals(rest, _PIPENV_VALUE_FLAGS)
            + _value_flag_args(rest, frozenset({"-e", "--editable"}))
        )
        req_files = _value_flag_args(rest, frozenset({"-r", "--requirements"}))
        # A bare `pipenv install`/`sync` (no explicit packages or requirement
        # files) installs the existing Pipfile.lock in full — that case should
        # scan it. An explicit `pipenv install requests` already carries its
        # own package name and does not need the lock-file branch at all.
        return ParsedInstall(
            manager="pipenv", packages=packages, ecosystem="pypi", venv_exe=None,
            req_files=req_files,
            is_lockfile_install=not packages and not req_files,
        )
    if subcmd == "update":
        # `pipenv update` resolves/re-locks and then always syncs
        # (installs) the result into the environment — a real install of
        # the resulting lock file's contents. Exception: `--dry-run` and
        # `--outdated` both route entirely to do_outdated() in pipenv's own
        # do_update() (dry-run sets outdated=True), which only lists
        # updatable packages and never locks or syncs anything — nothing to
        # gate regardless of is_lockfile_install.
        is_report_only = "--dry-run" in args[1:] or "--outdated" in args[1:]
        # `pipenv update <pkg>` installs a NEW version of the named packages,
        # so those are what must be checked — the lock file still holds the
        # old one. A bare `update` re-locks and syncs everything.
        rest = args[1:]
        packages = (
            _positionals(rest, _PIPENV_VALUE_FLAGS)
            + _value_flag_args(rest, frozenset({"-e", "--editable"}))
        )
        req_files = _value_flag_args(rest, frozenset({"-r", "--requirements"}))
        return ParsedInstall(
            manager="pipenv", packages=packages, ecosystem="pypi", venv_exe=None,
            req_files=req_files,
            is_lockfile_install=not packages and not req_files,
            should_gate=not is_report_only,
        )
    if subcmd == "upgrade":
        # Unlike `update`, `upgrade` only re-resolves the named (or
        # Pipfile-modified) packages and rewrites Pipfile.lock — it never
        # calls pipenv's sync/install routine. Scanning the current lock
        # file here would gate a command that installs nothing. Not a
        # lockfile-install case.
        return ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi", venv_exe=None)
    if subcmd == "lock":
        # Regenerates Pipfile.lock from Pipfile's declared requirements —
        # does not install anything into the environment. Scanning the
        # current (about-to-be-replaced) Pipfile.lock here would gate a
        # lock-generation operation against stale contents. Not a
        # lockfile-install case.
        return ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi", venv_exe=None)
    if subcmd in ("create", "graph", "check", "requirements",
                  "verify", "run", "shell", "scripts", "open", "uninstall",
                  "clean", "envs"):
        # None of these install anything: create/envs manage the venv itself,
        # graph/check/requirements/verify only read, run/shell execute,
        # scripts/open are utilities, and uninstall removes — scanning the
        # lock file here would gate a command that installs nothing, or
        # block a legitimate removal over a signal on the package being
        # removed.
        return ParsedInstall(manager="pipenv", packages=[], ecosystem="pypi", venv_exe=None)
    return None


# yarn 1 global options (they apply to every subcommand; `add`/`install` add
# no value-taking options of their own). Audited against: yarn 1.22.22
# `yarn --help` / `yarn add --help` / `yarn install --help`.
_YARN_VALUE_FLAGS = frozenset({
    "--cache-folder", "--cwd", "--global-folder", "--https-proxy",
    "--link-folder", "--modules-folder", "--mutex", "--network-concurrency",
    "--network-timeout", "--otp", "--preferred-cache-folder", "--proxy",
    "--registry", "--use-yarnrc",
})
# Options with an OPTIONAL value (`--prod [prod]`). yarn's commander consumes
# the next argument for these whenever it does not start with `-` — measured:
# `yarn --prod versions` consumed "versions" and ran a bare `yarn` install.
_YARN_OPTIONAL_VALUE_FLAGS = frozenset({
    "--emoji", "--prod", "--production", "--scripts-prepend-node-path",
})


# Options that make yarn print and exit instead of running a command.
_YARN_TERMINAL_FLAGS = frozenset({"-v", "--version", "-h", "--help"})


def _yarn_consumes(flag: str, nxt: str | None) -> bool:
    if flag in _YARN_VALUE_FLAGS:
        return True
    return flag in _YARN_OPTIONAL_VALUE_FLAGS and nxt is not None and not nxt.startswith("-")


def parse_yarn_args(argv: list[str]) -> ParsedInstall | None:
    if not argv:
        return None
    cmd = _cmd(argv[0])
    if cmd != "yarn":
        return None
    args = argv[1:]
    # A bare `yarn` (options only) is an install, but `yarn --version`/`-v`/
    # `--help` only print. Only an UNCONSUMED option counts: measured, yarn
    # reads `yarn --cwd --help …` as a directory named "--help", so treating
    # that token as help would let a real install run ungated.
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "--":
        if args[i] in _YARN_TERMINAL_FLAGS:
            return None
        nxt = args[i + 1] if i + 1 < len(args) else None
        i += 2 if _yarn_consumes(args[i], nxt) else 1
    result, _i = _dispatch_subcommand(args, _yarn_consumes, _parse_yarn_subcommand)
    if result is not None:
        # `--cwd` is the directory yarn runs in, package.json and yarn.lock
        # included.
        result.working_dir = _last_flag_value(args, frozenset({"--cwd"}))
        # Yarn's offline modes may install a cached release older than the latest.
        if any(a.partition("=")[0] in ("--offline", "--prefer-offline") for a in args):
            result.installs_newest = False
    return result


def _parse_yarn_subcommand(args: list[str]) -> ParsedInstall | None:
    """Parse `args`, which start at yarn's subcommand (or are empty)."""
    if not args:
        # bare `yarn` (options only, or nothing at all) installs all deps from
        # the lockfile
        return ParsedInstall(manager="yarn", packages=[], ecosystem="npm", is_lockfile_install=True)
    subcmd = args[0]
    if subcmd == "global":
        # `yarn global add <pkg>` installs into yarn's global directory — a
        # global install, handled like `npm install -g` (pre-flight on the
        # named packages, not sandboxed). It used to parse to None and run
        # with no pre-flight at all.
        rest = args[_skip_options(args, 1, _yarn_consumes):]
        if rest[:1] in (["add"], ["upgrade"]):
            return ParsedInstall(
                manager="yarn", packages=_positionals_by(rest[1:], _yarn_consumes),
                ecosystem="npm", global_install=True, installs_newest=rest[:1] == ["add"],
            )
        return None
    if subcmd == "add":
        packages = _positionals_by(args[1:], _yarn_consumes)
        return ParsedInstall(manager="yarn", packages=packages, ecosystem="npm", installs_newest=True)
    if subcmd == "upgrade":
        # `yarn upgrade [pkg...]` installs NEWER versions: of the named
        # packages, or of everything.
        packages = _positionals_by(args[1:], _yarn_consumes)
        return ParsedInstall(manager="yarn", packages=packages, ecosystem="npm",
                             is_lockfile_install=not packages)
    if subcmd in ("upgrade-interactive", "upgradeInteractive"):
        # Installs whichever upgrades the user picks — unknown in advance.
        return ParsedInstall(manager="yarn", packages=[], ecosystem="npm", is_lockfile_install=True)
    if subcmd == "workspace":
        # `yarn workspace <name> <command> ...` re-runs yarn with <command> in
        # that workspace (yarn's cli: PROXY_COMMANDS workspace=2), so the
        # nested command decides. The workspace's directory comes from
        # package.json, which argv alone cannot resolve.
        return _parse_yarn_subcommand(args[2:]) if len(args) > 2 else None
    if subcmd in ("install", "dedupe"):
        return ParsedInstall(manager="yarn", packages=[], ecosystem="npm", is_lockfile_install=True)
    if subcmd == "remove":
        # Removal mutates yarn.lock, but removes a package rather than
        # installing one — scanning the lock file here would gate the very
        # dependency being removed. Not a lockfile-install case.
        return ParsedInstall(manager="yarn", packages=[], ecosystem="npm")
    return None


# Executable names: `pn` and `pnx` ship from pnpm 11. pnpx/pnx run `dlx`, a
# download-and-run command, which (like npx) is not gated.
_PNPM_NAMES = frozenset({"pnpm", "pn"})
# Commands that install from the lock file with no package names of their own.
_PUBLIC_NPM_REGISTRY = "https://registry.npmjs.org/"
# Each scope a named package spec names: `@corp/pkg@1`, and both of an alias's
# (`@alias/x@npm:@corp/pkg`).
_NPM_SPEC_SCOPE = re.compile(r"(?:^|@npm:)(@[^/@]+)/")
_PNPM_LOCKFILE_COMMANDS = frozenset({
    "install", "install-test", "ci", "dedupe", "fetch", "deploy", "pipeline", "unlink", "recursive",
})


def _pnpm_args(argv: list[str]) -> list[str] | None:
    """The arguments after pnpm's executable, or None if *argv* is not pnpm.

    pnpm 8-11 are JavaScript run by node, so a process may show as
    `node …/.bin/pnpm …` or `node …/pnpm/bin/pnpm.cjs …`.
    """
    def name(path: str) -> str:
        n = _cmd(path)
        for suffix in (".cjs", ".mjs", ".js"):
            n = n.removesuffix(suffix)
        return n

    if not argv:
        return None
    if name(argv[0]) in _PNPM_NAMES:
        return argv[1:]
    if _cmd(argv[0]) in ("node", "nodejs") and len(argv) > 1 and name(argv[1]) in _PNPM_NAMES:
        return argv[2:]
    return None


def parse_pnpm_args(argv: list[str]) -> ParsedInstall | None:
    """Parse a pnpm invocation as every supported pnpm version would, and merge.

    pnpm 8-11 are parsed by a port of their own parseCliArgs() over tables
    generated from each version, pnpm 12+ by its clap rules (see pnpm_argv).
    Which pnpm runs is not known here, so each version's reading is turned into
    an install and the readings are merged to fail closed: a command any
    version installs is gated, with every version's packages; the lock file is
    scanned if any version installs it; and it is global (unsandboxed) only if
    every version that installs agrees. See _merge_pnpm() for directories and
    registries.
    """
    args = _pnpm_args(argv)
    return None if args is None else _parse_pnpm(args, {})


def _parse_pnpm(args: list[str], spawned: dict[tuple[str, ...], ParsedInstall | None]) -> ParsedInstall | None:
    """parse_pnpm_args() for pnpm's own arguments. *spawned* caches the parse of
    each `with <version> <args>` child: several versions read the same child,
    and parsing it once per reading doubles the work at every nesting level."""
    from packagealert.parsers import pnpm_argv

    readings = [_pnpm_install(pnpm_argv.parse_cli_args(v, args), spawned) for v in pnpm_argv.versions()]
    readings += [_pnpm_install(pnpm_argv.parse_native(args, pnpm_version=v), spawned, native=True)
                 for v in pnpm_argv.native_versions()]
    merged = _merge_pnpm(readings)
    if merged is not None:
        return merged
    # No reading installs. pnpm 12 rewrites argv before clap in ways a table can
    # miss, so a lenient pnpm 12 reading (unknown options skipped) still gates a
    # command it might run: at worst a command pnpm rejects is checked.
    return _merge_pnpm([_pnpm_install(pnpm_argv.parse_native(args, lenient=True, pnpm_version=v), spawned, native=True)
                        for v in pnpm_argv.native_versions()])


def _pnpm_install(r: object, spawned: dict[tuple[str, ...], ParsedInstall | None], *,
                  native: bool = False) -> ParsedInstall | None:
    """What one pnpm version's parse installs, or None. *native*: pnpm 12's parse,
    which resolves a relative `--lockfile-dir` against `--dir` (LockfileDirArg),
    where pnpm 8-11 resolve it against the cwd, as ParsedInstall.lockfile_dir is."""
    from packagealert.parsers.pnpm_argv import PnpmParse

    if not isinstance(r, PnpmParse) or r.fallback or r.rejected or r.cmd is None:
        return None
    cmd, params, o = r.cmd, list(r.params), r.options
    if cmd == "with":
        # `with <version> <args>` runs that pnpm with only <args>, in this cwd.
        if len(params) < 2:
            return None
        child = tuple(params[1:])
        if child not in spawned:
            spawned[child] = _parse_pnpm(list(child), spawned)
        return spawned[child]
    # pnpm's config reader tests truthiness. Another spelling of `global` or `check`
    # (`--config.Global=false`; the reader camel-cases names, later entries winning)
    # may override the canonical one, so neither exemption is granted then: the
    # install is sandboxed, its packages looked up publicly, and it is gated.
    # pnpm 12's dotted overrides go to its config loader, so any of them, even the
    # canonical spelling, is uncertain.
    overrides = list(getattr(r, "overrides", []))
    uncertain_global = any(_loose_key(k) == "global" and k != "global" for k in o) \
        or any(_loose_key(k) == "global" for k in overrides)
    uncertain_check = any(_loose_key(k) == "check" and k != "check" for k in o) \
        or any(_loose_key(k) == "check" for k in overrides)
    is_global = bool(o.get("global")) and not uncertain_global
    common = {
        "manager": "pnpm", "ecosystem": "npm",
        "working_dir": o["dir"] if isinstance(o.get("dir"), str) and o["dir"] else None,
        "lockfile_dir": _pnpm_lockfile_dir(o, native),
        "registries": _pnpm_registries(o, list(getattr(r, "dropped", [])), force_public=uncertain_global, packages=params),
        "ambiguous_dirs": any(_loose_key(k) in _PNPM_LOOSE_DIR_KEYS and k not in _PNPM_DIR_KEYS for k in o)
        or any(_loose_key(k) in _PNPM_LOOSE_DIR_KEYS for k in overrides),
    }
    if cmd in ("add", "update") or (cmd == "install" and params):
        return ParsedInstall(packages=params, global_install=is_global,
                             is_lockfile_install=not params and not is_global, **common)
    if cmd in _PNPM_LOCKFILE_COMMANDS:
        return ParsedInstall(
            packages=[], global_install=is_global and cmd == "install",
            is_lockfile_install=not (is_global and cmd == "install"),
            # `dedupe --check` only reports, installing nothing.
            should_gate=not (cmd == "dedupe" and o.get("check") is True and not uncertain_check),
            # deploy's destination, so its node_modules is scanned and restored.
            install_dirs=params[:1] if cmd == "deploy" else [], **common,
        )
    if cmd == "self-update":
        # Installs pnpm itself from the registry, like `npm install -g pnpm`.
        return ParsedInstall(packages=[f"pnpm@{params[0]}" if params else "pnpm"], global_install=True, **common)
    if cmd in ("remove", "import"):
        # A removal, or a lock file generated from another manager's: nothing installed,
        # and scanning the lock file would gate what is being removed.
        return ParsedInstall(packages=[], **common)
    return None


def _loose_key(key: str) -> str:
    """A setting name with case and punctuation ignored: every spelling pnpm's config
    reader might take as that setting (it camel-cases names)."""
    return re.sub(r"[^a-z0-9]", "", key.lower())


# A plain http(s) URL with an unambiguous ASCII hostname: a percent escape, a
# backslash or a non-ASCII host is canonicalised by pnpm's URL parser (pnpm 11:
# `%72egistry.npmjs.org` is registry.npmjs.org), so it is not taken as written.
_STRICT_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[^\s\\]*)?$", re.IGNORECASE)


def _pnpm_registries(o: dict[str, object], dropped: list[str], *, force_public: bool = False,
                     packages: list[str] | None = None) -> dict[str, str]:
    """The registry settings in one reading's options, failing safe.

    Only the exact keys (`registry`, `@scope:registry`) with a plain http(s) URL are
    taken as written. Anything less certain counts as the public registry, so the
    package is looked up: another spelling of the name (`Registry`, `registry!` —
    pnpm's config reader camel-cases names, by rules that keep some punctuation), a
    value that is not a plain URL (a null one included), or one nopt's validator dropped (pnpm canonicalises
    URLs with a parser that differs by version, and may keep it)."""
    found: dict[str, str] = {}
    for key, value in o.items():
        scoped = key.startswith("@") and key.endswith(":registry")
        if not scoped and _loose_key(key) != "registry":
            continue
        exact = scoped or key == "registry"
        found[key if scoped else "registry"] = (
            value if exact and isinstance(value, str) and _STRICT_URL_RE.match(value) else _PUBLIC_NPM_REGISTRY)
    for key in dropped:
        # A dropped value overrides any surviving one: a `--config.<key>=` override
        # our validator rejects may be one pnpm canonicalises and applies.
        if key.startswith("@") and key.endswith(":registry"):
            found[key] = _PUBLIC_NPM_REGISTRY
        elif _loose_key(key) == "registry":
            found["registry"] = _PUBLIC_NPM_REGISTRY
    if force_public:
        # The install may be global, which ignores the project's .npmrc.
        for key in ("registry", *(f"{m.group(1)}:registry" for p in packages or []
                                  for m in _NPM_SPEC_SCOPE.finditer(p))):
            found.setdefault(key, _PUBLIC_NPM_REGISTRY)
    return found


# The directory settings a reading takes from their canonical keys; any other
# spelling of them (`--config.lockfileDir=`, `--config.prefix=`) is one pnpm's config
# reader may apply, so such a reading's directories are not known.
_PNPM_DIR_KEYS = frozenset({"dir", "lockfile-dir"})
_PNPM_LOOSE_DIR_KEYS = frozenset({"dir", "prefix", "lockfiledir", "lockfiledirectory", "shrinkwrapdirectory"})


def _pnpm_lockfile_dir(o: dict[str, object], native: bool) -> str | None:
    lockfile_dir, work = o.get("lockfile-dir"), o.get("dir")
    if not isinstance(lockfile_dir, str) or not lockfile_dir:
        return None
    if native and isinstance(work, str) and work and not os.path.isabs(lockfile_dir):
        return os.path.join(work, lockfile_dir)
    return lockfile_dir


def _merge_pnpm(results: list[ParsedInstall | None]) -> ParsedInstall | None:
    """Combine every version's reading so the result fails closed (see parse_pnpm_args).

    Directories follow the newest reading, and the result is marked
    ambiguous_dirs when the readings name different directories (`./sub` and
    `sub` are the same one; `..` is kept, as a symlink can make it differ). A
    registry setting is kept only where every reading agrees; otherwise a
    named package could come from the public registry under some version, so
    the key is set to the public registry, which only ever adds lookups. The
    same holds when the readings disagree on global mode: a global install
    ignores the project's .npmrc, so its registry settings cannot be relied on.
    """
    installs = [r for r in results if r is not None]
    if not installs:
        return None
    packages = list(dict.fromkeys(p for r in installs for p in r.packages))
    registries: dict[str, str] = {}
    for key in dict.fromkeys(k for r in installs for k in r.registries):
        values = {r.registries.get(key) for r in installs}
        agreed = values.pop() if len(values) == 1 else None
        registries[key] = agreed if agreed is not None else _PUBLIC_NPM_REGISTRY
    if len({r.global_install for r in installs}) > 1:
        for key in ("registry", *(f"{m.group(1)}:registry" for p in packages
                                  for m in _NPM_SPEC_SCOPE.finditer(p))):
            registries.setdefault(key, _PUBLIC_NPM_REGISTRY)
    newest = installs[-1]
    return ParsedInstall(
        manager="pnpm", ecosystem="npm", packages=packages,
        global_install=all(r.global_install for r in installs),
        is_lockfile_install=any(r.is_lockfile_install for r in installs),
        should_gate=any(r.should_gate for r in installs),
        working_dir=newest.working_dir, lockfile_dir=newest.lockfile_dir,
        ambiguous_dirs=any(r.ambiguous_dirs for r in installs)
        or len({(PurePosixPath(r.working_dir or "."), r.lockfile_dir and PurePosixPath(r.lockfile_dir))
                for r in installs}) > 1,
        install_dirs=list(dict.fromkeys(d for r in installs for d in r.install_dirs)),
        registries=registries,
    )


def parse_npm_args(argv: list[str]) -> ParsedInstall | None:
    """Parse an npm invocation the way npm itself does.

    Options go through a port of npm's own parser (nopt over npm's config
    definitions — see packagealert.parsers.npm_argv), and the command through
    a port of npm's `deref()`, so every spelling npm accepts is handled: option
    abbreviations and shorthands (`--prefi`, `-s`, `--local`), runs of
    single-letter shorthands, and command aliases and abbreviations (`inst`,
    `isntall`, `ic`, `upd`). Approximating those rules by hand left real
    installs unrecognised, which the sandbox runner then executes unchecked.
    """
    from packagealert.parsers import npm_argv

    if not argv:
        return None
    # Node.js sets process.title, so psutil may report the full invocation as
    # a single packed argv[0] e.g. "npm install react" with empty trailing slots.
    if " " in argv[0] and argv[0].lstrip().startswith("npm"):
        argv = argv[0].split() + [a for a in argv[1:] if a]
    cmd = _cmd(argv[0])
    if cmd == "npm":
        args = argv[1:]
    elif cmd in ("node", "nodejs") and len(argv) > 1 and _cmd(argv[1]) == "npm":
        # node /path/to/npm-cli.js install ...
        args = argv[2:]
    else:
        return None
    config, positionals = npm_argv.parse(args)
    if not positionals:
        return None
    command = npm_argv.deref(positionals[0])
    rest = positionals[1:]
    # npm's own flatten step: global mode is `global`, or `location=global`
    # (which wins even over --no-global).
    is_global = config.get("global") is True or config.get("location") == "global"
    # `--dry-run` reports what a command would do without doing it;
    # `--package-lock-only` only rewrites package-lock.json. Neither installs,
    # whatever the command would otherwise carry — nothing to gate.
    should_gate = not (config.get("dry-run") is True or config.get("package-lock-only") is True)
    prefix = config.get("prefix")
    # `--prefix`/`-C` sets the directory npm installs into and reads
    # package.json / package-lock.json from.
    working_dir = prefix if isinstance(prefix, str) and prefix else None
    # `--registry` and `--@scope:registry` choose where the named packages come from;
    # `--userconfig`, `--globalconfig` and `--prefix` move the config files that can.
    registries = {k: v for k, v in config.items() if isinstance(v, str) and v
                  and (k == "registry" or (k.startswith("@") and k.endswith(":registry")))}
    registries.update({k: str(config[k]) for k in ("userconfig", "globalconfig", "prefix") if k in config})

    def result(packages: list[str], lockfile: bool, *, installs_newest: bool = False) -> ParsedInstall:
        return ParsedInstall(
            manager="npm", packages=packages, ecosystem="npm",
            global_install=is_global,
            # A global install's lock file is not the project's.
            is_lockfile_install=lockfile and not is_global,
            should_gate=should_gate, working_dir=working_dir, registries=registries,
            installs_newest=installs_newest,
        )

    if command == "install":
        # A package-less `install` materialises package-lock.json in full. A global install
        # takes the latest dist-tag unless --tag, --before or --min-release-age says otherwise,
        # or the cache may answer for the registry (--offline, --prefer-offline, and the
        # deprecated --cache-min, its alias); a project's keeps the range package.json
        # already holds for the package (arborist's add-rm-pkg-deps).
        newest = (is_global and config.get("tag") in (None, "latest") and not config.get("before")
                  and config.get("min-release-age") is None
                  and not config.get("offline") and not config.get("prefer-offline")
                  and config.get("cache-min") is None)
        return result(rest, lockfile=not rest, installs_newest=newest)
    if command == "ci":
        # `ci` ignores any arguments and installs the lock file exactly —
        # reading them as packages also switched the lock-file scan off.
        return result([], lockfile=True)
    if command == "update":
        # `npm update <pkg>` installs a NEW version of the named packages,
        # so those are what must be checked; a bare `update` re-resolves the
        # whole tree.
        return result(rest, lockfile=not rest)
    if command == "dedupe":
        return result([], lockfile=True)
    if command == "uninstall":
        # Removal mutates package-lock.json, but removes a package rather than
        # installing one — scanning the lock file here would gate the very
        # dependency being removed. Not a lockfile-install case.
        return ParsedInstall(manager="npm", packages=[], ecosystem="npm", working_dir=working_dir,
                             registries=registries)
    if command == "audit" and rest[:1] == ["fix"]:
        # Rewrites package-lock.json to non-vulnerable versions — an install
        # of (updated) dependencies, not a removal.
        return result([], lockfile=True)
    return None
