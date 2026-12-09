from __future__ import annotations

import codecs
import dataclasses
import locale
import logging
import os
import re
import shlex
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from packagealert import safe_read

if TYPE_CHECKING:
    from packaging.requirements import Requirement

log = logging.getLogger(__name__)

_DISTINFO_RE = re.compile(r"^(.+)-(\d[^-]*)\.dist-info$")


@dataclass
class LockedPackage:
    name: str
    version: str | None  # None = unpinned
    ecosystem: str
    is_dev: bool | None = None  # True/False = dev/prod known; None = unknown (format lacks the concept, or source data was unavailable)
    from_public_registry: bool = True  # see PackageSpec.from_public_registry
    # True only for an unpinned requirement known to name no version constraint at all (a bare
    # name, with extras or a marker at most), so the installer picks the newest version it can.
    bare: bool = False


@dataclass
class ProjectScan:
    sources: list[str]  # human-readable descriptions of what was found
    pinned: list[LockedPackage]
    unpinned: list[LockedPackage]
    dev_undetectable: list[str] = field(default_factory=list)  # sources where dev/prod couldn't be distinguished


def scan_lockfiles(paths: list[Path], *, prod_only: bool = False) -> ProjectScan:
    """Parse each path in *paths* directly via its owning language module.

    Unlike scan_project(), this does not apply first-match-per-language logic —
    every supplied path is parsed regardless of whether a higher-priority lock
    file for the same language also exists.  Used when specific lock files are
    known to have changed and must all be scanned.
    """
    from packagealert.languages import registry as lang_registry
    lang_registry.load()
    pinned: list[LockedPackage] = []
    unpinned: list[LockedPackage] = []
    sources: list[str] = []
    dev_undetectable: list[str] = []

    for path in paths:
        if not path.exists():
            continue
        lang = lang_registry.for_lockfile(path)
        if lang is None:
            continue
        try:
            specs = lang.parse_lockfile(path)
        except Exception:
            log.warning(
                "parse_lockfile raised unexpectedly for lang=%s path=%s — skipping",
                getattr(lang, "name", "?"), path, exc_info=True,
            )
            continue
        if not specs:
            continue
        if prod_only:
            if any(s.is_dev is None for s in specs):
                dev_undetectable.append(path.name)
            specs = [s for s in specs if s.is_dev is not True]
        sources.append(f"{lang.name} ({path.name})")
        for spec in specs:
            pkg = LockedPackage(name=spec.name, version=spec.version, ecosystem=spec.ecosystem.lower(), is_dev=spec.is_dev,
                                    from_public_registry=spec.from_public_registry)
            if spec.version:
                pinned.append(pkg)
            else:
                unpinned.append(pkg)

    return ProjectScan(sources=sources, pinned=pinned, unpinned=unpinned, dev_undetectable=dev_undetectable)


def scan_project(root: Path, *, prod_only: bool = False) -> ProjectScan:
    from packagealert.languages import registry as lang_registry
    lang_registry.load()
    pinned: list[LockedPackage] = []
    unpinned: list[LockedPackage] = []
    sources: list[str] = []
    dev_undetectable: list[str] = []

    for lang in lang_registry.all_languages():
        try:
            patterns = lang.lockfile_patterns()
        except Exception:
            log.warning(
                "lockfile_patterns raised unexpectedly for lang=%s — skipping language",
                getattr(lang, "name", "?"), exc_info=True,
            )
            continue
        for pattern in patterns:
            lock_path = root / pattern
            if not lock_path.exists():
                continue
            try:
                specs = lang.parse_lockfile(lock_path)
            except Exception:
                log.warning(
                    "parse_lockfile raised unexpectedly for lang=%s path=%s — skipping pattern",
                    getattr(lang, "name", "?"), lock_path, exc_info=True,
                )
                continue
            if not specs:
                # File exists but yielded nothing — may be an unsupported format
                # or a genuinely empty lock file. Try the next pattern rather than
                # treating this as a successful match and skipping higher-quality
                # lock files that may also be present.
                continue
            if prod_only:
                if any(s.is_dev is None for s in specs):
                    dev_undetectable.append(pattern)
                specs = [s for s in specs if s.is_dev is not True]
                if not specs:
                    # All packages were dev-only — this is still a successful match.
                    # Record the source and stop; don't fall through to a lower-priority
                    # lockfile that might include packages from a different source.
                    sources.append(f"{lang.name} ({pattern})")
                    break
            for spec in specs:
                pkg = LockedPackage(name=spec.name, version=spec.version, ecosystem=spec.ecosystem.lower(), is_dev=spec.is_dev,
                                    from_public_registry=spec.from_public_registry)
                if spec.version:
                    pinned.append(pkg)
                else:
                    unpinned.append(pkg)
            sources.append(f"{lang.name} ({pattern})")
            break  # first pattern that yielded packages wins

    return ProjectScan(sources=sources, pinned=pinned, unpinned=unpinned, dev_undetectable=dev_undetectable)


_PUBLIC_PYPI_INDEXES = frozenset({"https://pypi.org/simple", "https://pypi.python.org/simple"})
# pip's requirements-file options (pip._internal.req.req_file.build_parser(),
# pip 26.3): every long spelling, and the short ones, mapped to whether the
# option takes a value. The source options (where pip finds packages) are
# separate below. Generate this from pip when it changes.
_REQ_LONG_OPTIONS = {
    "--index-url": True, "--pypi-url": True, "--extra-index-url": True, "--no-index": False,
    "--constraint": True, "--requirement": True, "--editable": True, "--find-links": True,
    "--no-binary": True, "--only-binary": True, "--prefer-binary": False, "--require-hashes": False,
    "--no-require-hashes": False, "--pre": False, "--all-releases": True, "--only-final": True, "--trusted-host": True,
    "--use-feature": True, "--hash": True, "--config-settings": True,
}
_REQ_SHORT_OPTIONS = {"-i": "--index-url", "-c": "--constraint", "-r": "--requirement", "-e": "--editable",
                      "-f": "--find-links", "-C": "--config-settings"}
_REQ_INDEX_URL_OPTIONS = frozenset({"--index-url", "--pypi-url"})
# Each of these sends pip somewhere other than, or as well as, public PyPI.
_REQ_OTHER_SOURCE_OPTIONS = frozenset({"--extra-index-url", "--find-links", "--no-index"})


def is_public_pypi_index(url: object) -> bool:
    """Whether *url* is public PyPI's simple index (any case, with or without a trailing slash)."""
    return isinstance(url, str) and url.strip().rstrip("/").lower() in _PUBLIC_PYPI_INDEXES


def _requirements_option_is_private(line: str) -> bool:
    """Whether a requirements-file option line points pip at a source other than public PyPI.

    Parsed as pip parses it (requirements_line_options()). pip applies these options to
    every requirement, whichever file they are in. A line pip could not parse counts as
    private: its packages are then not looked up.
    """
    options = requirements_line_options(line)
    if options is None:
        return True
    index_url: str | None = None  # the last --index-url wins, as in optparse
    for option, value in options:
        if option in _REQ_OTHER_SOURCE_OPTIONS:
            return True
        if option in _REQ_INDEX_URL_OPTIONS:
            index_url = value
    return index_url is not None and not is_public_pypi_index(index_url)


# Requirements-file options known not to change which release pip installs for an
# unconstrained requirement; any other (a constraints file, an index, a binary preference,
# pre-releases) may (see collect_requirements_packages()'s *holds*). --requirement is not one:
# an include reaching option parsing is spelled in a way _req_include() does not read
# (`--requirem f`, a tab, `-r-f`), so the file it names is not read here.
_REQ_NEUTRAL_OPTIONS = frozenset({"--config-settings", "--editable", "--hash", "--no-require-hashes",
                                  "--only-final", "--require-hashes", "--trusted-host"})


def requirements_line_options(line: str) -> list[tuple[str, str | None]] | None:
    """A requirements-file option line's options, each as (canonical long name, value), or
    None when pip could not parse it.

    Parsed as pip does (its break_args_options(), shlex, then optparse): options
    start at the first token beginning with "-", a long option may be any unique
    prefix and take its value after "=" or as the next token, and a short option
    takes the rest of its token or the next one.
    """
    words = line.split(" ")
    while words and not words[0].startswith("-"):
        words.pop(0)
    try:
        tokens = shlex.split(" ".join(words))
    except ValueError:
        return None
    options: list[tuple[str, str | None]] = []
    i = 0
    while i < len(tokens):
        token, i = tokens[i], i + 1
        value: str | None = None
        if token.startswith("--"):
            name, eq, attached = token.partition("=")
            matches = [o for o in _REQ_LONG_OPTIONS if o == name] or [o for o in _REQ_LONG_OPTIONS if o.startswith(name)]
            if len(matches) != 1:
                return None  # pip rejects an unknown or ambiguous option
            option = matches[0]
            if _REQ_LONG_OPTIONS[option]:
                if eq:
                    value = attached
                elif i < len(tokens):
                    value, i = tokens[i], i + 1
                else:
                    return None
        elif token.startswith("-") and len(token) > 1:
            option = _REQ_SHORT_OPTIONS.get(token[:2], "")
            if not option:
                return None
            if len(token) > 2:
                value = token[2:]
            elif i < len(tokens):
                value, i = tokens[i], i + 1
            else:
                return None
        else:
            continue  # a positional argument, which pip ignores on an option line
        options.append((option, value))
    return options


def _mark_private(packages: list[LockedPackage]) -> list[LockedPackage]:
    return [dataclasses.replace(p, from_public_registry=False) for p in packages]
_UNPINNED_RE = re.compile(r"^([A-Za-z0-9_.-]+)")


def is_bare_requirement(line: str) -> bool:
    """Whether a requirements-file *line* names a package with no version constraint and no
    URL. A line PEP 508 cannot parse (per-requirement options such as --hash included) counts
    as constrained."""
    req = _pep508(line)
    return req is not None and req.url is None and not req.specifier


def _pep508(text: str) -> Requirement | None:
    """The name, extras, specifier and URL of the requirement *text*, parsed as PEP 508 without
    its marker, which none of its readers needs (pip drops an empty one: `requests==2.29.0;`),
    or None when it cannot be parsed."""
    from packaging.requirements import InvalidRequirement, Requirement

    try:
        return Requirement(requirement_name_part(text))
    except InvalidRequirement:
        return None


def direct_reference_name(line: str, *, egg: bool = True) -> str | None:
    """The package name a direct-reference requirement installs (``name @ url``, a VCS or
    archive URL with ``#egg=name``, or a wheel's path or URL), or None when it does not say.
    *egg* False for uv, which never reads ``#egg=``: only ``name @ url`` and a wheel's file
    name are trusted there. Never raises."""
    if (req := _pep508(line)) is not None and req.url is not None:
        return req.name  # `name @ …/other-1.0-py3-none-any.whl` installs it as name
    if wheel := _wheel_reference_name(line):
        return wheel
    # A marker's `#egg=` (`os_name!="#egg=x"`) names nothing.
    return egg_name(requirement_name_part(line)) if egg else None


def egg_name(line: str) -> str | None:
    """The project a requirement's URL names by its ``#egg=`` fragment, as pip reads it
    (parse_req_from_line()), or None. *line* is the URL alone, without a marker. Only a URL
    has a fragment (pip's is_url(): a scheme it fetches from, then a colon, so neither
    ``./fork#egg=flask`` nor ``foo://h/x#egg=flask`` names one), and a ``file:`` URL holding
    ``../`` is rebuilt from its path, which drops it."""
    if (scheme := _pip_scheme(line)) is None or (scheme == "file" and "../" in line):
        return None
    return _egg_fragment(line)


def editable_name(value: str, *, egg: bool = True) -> str | None:
    """The project an editable (``-e VALUE``) installs as pip names it (parse_editable()),
    or None when only a build says (a local directory) or pip refuses it: ``name @ url``
    (pip 26.3; pip 24.0 refuses it), or the ``#egg=`` of a ``file:`` or VCS URL, which a
    ``git:``/``svn:`` prefix makes ``git+git:``/``svn+svn:``. *egg* False for uv, which never
    reads ``#egg=``; only ``name @ url`` is trusted there. Never raises."""
    if (req := _pep508(value)) is not None and req.url is not None:
        return req.name
    if not egg:
        return None
    if value.lower().startswith("file:"):
        return _egg_fragment(value)
    for vcs in ("bzr", "git", "hg", "svn"):  # pip's vcs registry, in its order
        if value.lower().startswith(f"{vcs}:"):
            value = f"{vcs}+{value}"
            break
    scheme = _pip_scheme(value)
    return _egg_fragment(value) if scheme is not None and "+" in scheme else None


def _egg_fragment(url: str) -> str | None:
    """The project a URL's ``#egg=`` names when it is a valid name (pip's Link.egg_fragment)."""
    match = _EGG_RE.search(url)
    return match.group(1) if match and _EGG_NAME_RE.fullmatch(match.group(1)) else None


# pip's archive suffixes (pip._internal.utils.filetypes.ARCHIVE_EXTENSIONS).
_PIP_ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.bz2", ".tbz", ".tar.xz", ".txz", ".tlz", ".tar.lz",
                         ".tar.lzma", ".tar.gz", ".tgz", ".tar")


def unnamed_source(requirement: str, *, egg: bool = True) -> bool:
    """Whether *requirement* installs from a local path, a URL or an archive without saying
    which project it is (``./fork``, ``git+https://…`` with no ``#egg=``, ``fork.tar.gz``): only
    a build tells, so it may be any name the command also installs from the index. *egg* as
    for direct_reference_name(). Never raises."""
    if direct_reference_name(requirement, egg=egg):
        return False
    r = requirement_name_part(requirement)
    # pip finds an archive by its path, without [extras] (`fork.tar.gz[extra]`).
    path = _EXTRAS_SUFFIX_RE.sub("", r).strip()
    return (r.startswith((".", "~")) or "/" in r or "\\" in r or _pip_url(r)
            or _SCP_VCS_RE.match(r) is not None or _pip_archive(path))


def _pip_archive(name: str) -> bool:
    """Whether pip reads *name* as an archive file (is_archive_file()): its extension, as
    pip's splitext() takes it (`.tar` joined to the next: `fork.tar.zip` is `.tar.zip`, an
    index project), is an archive's."""
    base, ext = os.path.splitext(name)
    if base.lower().endswith(".tar"):
        ext = base[-4:] + ext
    return ext.lower() in _PIP_ARCHIVE_SUFFIXES


def requirement_name_part(requirement: str) -> str:
    """The part of *requirement* (one without per-requirement options) that pip reads as a
    name, path or URL: what comes before its marker (pip's parse_req_from_line()), whose
    strings (`os_name != "/"`, `os_name != "#egg=x"`) are never part of it. pip ends a URL at
    `; ` rather than `;`; cut at `;`, a URL still starts with its scheme, and one with a `;`
    before its `#egg=` is read as naming no project, which holds the command."""
    return requirement.split(";", 1)[0].strip()


def continued_index_name(argument: str) -> str | None:
    """The index project a requirement continued onto the next line names when pip joins
    the two, or None. *argument* is the line's requirement part, its trailing `\\` kept. pip
    joins `fork.tar.gz\\` and `==1.0` into the project fork.tar.gz at 1.0, while the same
    line before an option line is the archive, and pipx inject reads each line alone, so a
    file or wheel named this way may also be that project. Never raises."""
    if not argument.endswith("\\"):
        return None
    req = _pep508(argument.removesuffix("\\").strip())
    return req.name if req is not None and req.url is None else None


def _wheel_reference_name(line: str) -> str | None:
    """The distribution a wheel named by path or URL installs, or None. Read as pip reads a
    path or URL requirement: a marker after `;` (`; ` in a URL) and trailing [extras] are
    not part of it, nor a URL's query or fragment. A URL urlsplit() rejects is None."""
    from urllib.parse import unquote, urlsplit

    is_url = _pip_url(line)
    ref = _EXTRAS_SUFFIX_RE.sub("", line.split("; " if is_url else ";", 1)[0].strip()).strip()
    if is_url:
        try:
            ref = urlsplit(ref).path
        except ValueError:
            return None
    wheel = _PIP_WHEEL_RE.match(Path(unquote(ref)).name)
    return wheel.group("name").replace("_", "-").lower() if wheel else None


# The project a wheel's file name says it installs, as pip reads it: the name ends at the
# first `-`, and a build tag (`requests-2.29.0-1-py3-none-any.whl`) is not part of it (pip
# 24's Wheel.wheel_file_re; pip 25 and later use packaging's parse_wheel_filename(), which
# also refuses a name or version that is not valid).
_PIP_WHEEL_RE = re.compile(
    r"(?P<name>[^\s-]+?)-(?P<ver>[^\s-]*?)(-(?P<build>\d[^-]*?))?-(?P<pyver>[^\s-]+?)"
    r"-(?P<abi>[^\s-]+?)-(?P<plat>[^\s-]+?)\.whl\Z")


# The schemes pip's is_url() accepts: its own and every VCS backend's (vcs.all_schemes), the
# same in pip 24.0 and 26.3.
_PIP_URL_SCHEMES = frozenset({
    "file", "ftp", "http", "https",
    "bzr+file", "bzr+ftp", "bzr+http", "bzr+https", "bzr+lp", "bzr+sftp", "bzr+ssh",
    "git+file", "git+git", "git+http", "git+https", "git+ssh",
    "hg+file", "hg+http", "hg+https", "hg+ssh", "hg+static-http",
    "svn+file", "svn+http", "svn+https", "svn+ssh", "svn+svn",
})


def _pip_url(requirement: str) -> bool:
    """Whether pip reads *requirement* as a URL: a `://` (a direct reference `name @ url`
    among them), or a scheme pip fetches from followed by its colon (``file:fork.tar.gz``,
    ``git+file:fork``; pip's is_url()). A bare name such as ``http`` is no URL."""
    return "://" in requirement or _pip_scheme(requirement.strip()) is not None


def _pip_scheme(text: str) -> str | None:
    """The scheme of *text* when pip's is_url() reads it as a URL (the part before its first
    colon, lower-cased, among the schemes pip fetches from), else None."""
    # pip 26.3 splits it with urlsplit(), which drops leading control characters and spaces
    # and every tab and line break.
    text = text.lstrip(_C0_CONTROL_OR_SPACE).translate(_URL_BYTES_REMOVED)
    scheme, colon, _ = text.partition(":")
    return scheme.lower() if colon and scheme.lower() in _PIP_URL_SCHEMES else None


_C0_CONTROL_OR_SPACE = "".join(map(chr, range(0x21)))
_URL_BYTES_REMOVED = str.maketrans("", "", "\t\r\n")


def exact_pin(line: str) -> tuple[str, str] | None:
    """(name, version) when the requirement *line* pins one version exactly
    (``requests==2.29.0``, ``requests[socks] == 2.29.0``, ``requests===2.29.0``,
    ``requests==2.29.0,<3``), else None. Its marker and per-requirement options do not
    count. Never raises."""
    req = _pep508(_requirement_argument(line).removesuffix("\\").strip())
    if req is None:
        return None
    exact = {s.version for s in req.specifier if s.operator in ("==", "===") and not s.version.endswith("*")}
    if req.url is not None or len(exact) != 1:
        return None
    version = exact.pop()
    try:
        allowed = req.specifier.contains(version, prereleases=True)  # `==2.29.0,<3` is 2.29.0 too
    except ValueError:
        allowed = False
    return (req.name, version) if allowed else None


_EXTRAS_SUFFIX_RE = re.compile(r"(?<=.)\[[^\]]+\]\Z")  # pip's _strip_extras(): `^(.+)(\[[^\]]+\])$`


def _requirement_argument(line: str) -> str:
    """The requirement part of a requirements-file *line* (its comment removed), before its
    per-requirement options, split as pip's break_args_options() splits it. A trailing `\\`
    stays: pip joins such a line to the next (`x.whl\\` then `==1.0` names a project, not a
    wheel), but uv and pipx can read the next line as a requirement of its own, so lines are
    never joined."""
    args: list[str] = []
    for token in line.split(" "):
        if token.startswith("-"):
            break
        args.append(token)
    return " ".join(args).strip()


# pip's Link._egg_fragment(): the first `egg=` after a `#` or `&` anywhere in the URL, which must
# be a project name whole (`#egg=a&egg=b` installs a; an invalid one is an error).
_EGG_RE = re.compile(r"[#&]egg=([^&]*)")
_EGG_NAME_RE = re.compile(r"[A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9]", re.IGNORECASE)
# pip's comment rule: a `#` at the start of a line or after whitespace (a URL's `#egg=` is not one).
_PIP_COMMENT_RE = re.compile(r"(^|\s+)#.*$")


# Scp-style VCS ref: git@host:path (colon not slash after hostname).
_SCP_VCS_RE = re.compile(r"^git@[^/:]+:[^/]")


def scan_installed(root: Path) -> ProjectScan:
    """Scan venv/.venv site-packages and node_modules for installed packages."""
    from packagealert.languages import registry as lang_registry
    lang_registry.load()
    pinned: list[LockedPackage] = []
    sources: list[str] = []

    for lang in lang_registry.all_languages():
        try:
            pkgs = lang.detect_installed_packages(root)
        except Exception:
            log.warning(
                "detect_installed_packages raised unexpectedly for lang=%s root=%s — skipping",
                getattr(lang, "name", "?"), root, exc_info=True,
            )
            continue
        if pkgs:
            for pkg in pkgs:
                if pkg.version:
                    pinned.append(LockedPackage(name=pkg.name, version=pkg.version, ecosystem=pkg.ecosystem.lower(),
                                                from_public_registry=getattr(pkg, "from_public_registry", True) is not False))
            sources.append(f"{lang.name} (installed)")

    return ProjectScan(sources=sources, pinned=pinned, unpinned=[])


_PROJECT_MARKERS = frozenset({
    "pyproject.toml", "setup.py", "setup.cfg",
    "requirements.txt", "Pipfile", "uv.lock",
    "package.json", "composer.json", "Cargo.toml",
    ".git",
})


def _find_project_root(start: Path) -> Path:
    """Walk up from *start* to find the nearest directory containing a project
    marker file.  Returns *start* itself if no marker is found before the
    filesystem root, which is safe — it simply means includes must stay within
    the starting directory.
    """
    current = start.resolve()
    while True:
        if any((current / marker).exists() for marker in _PROJECT_MARKERS):
            return current
        parent = current.parent
        if parent == current:
            return start.resolve()
        current = parent


# The byte-order marks pip looks for, and the PEP 263 declaration it reads on a `#` line among
# the first two (req_file.py's _decode_req_file(), utils/encoding.py in pip 24.0). The marks are
# in pip 26.3's order: a UTF-32-LE mark starts with the UTF-16-LE one, and pip 24.0, testing
# UTF-16 first, decodes such a file into lines holding NULs and installs nothing from it.
_PIP_BOMS = (
    (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF32, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF16, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
)
_PEP263_ENCODING_RE = re.compile(rb"coding[:=]\s*([-\w.]+)")

# An environment variable pip puts in a requirements line (expand_env_variables()).
_PIP_ENV_VAR_RE = re.compile(r"\$\{[A-Z0-9_]+\}")


def read_requirements_text(path: Path, *, utf8: bool = False) -> tuple[list[str], bool] | None:
    """Each text of a requirements file as a pip decodes it, and whether they are one: after a
    byte-order mark in that mark's encoding, else in the encoding a PEP 263 declaration names,
    else as UTF-8 (pip 25.0 and later) and in the locale's encoding (pip 24.0 always, later
    pips when the file is not UTF-8), where a byte may be a line break or a space. A file that
    is not UTF-8 is read with such a byte replaced as well, and is never one. *utf8*: uv or
    pipx inject may read it too, which never read a declaration: uv decodes after a UTF-8 or
    UTF-16 byte-order mark and otherwise as UTF-8 (uv-fs read_to_string_transcode()), pipx
    inject as UTF-8 (pipx 1.19.3 drops a UTF-8 mark, earlier ones refuse the line holding it),
    so that text is read as well, unless they refuse the file. None when no tool's text can be decoded. Raises OSError, as safe_read does."""
    data = safe_read.read_bytes(path)
    readings = _pip_readings(data)
    texts, exact = readings if readings is not None else ([], False)
    if utf8 and (text := _utf8_reading(data)) is not None:
        _add_reading(texts, text)
        exact = exact and len(texts) == 1
    return (texts, exact) if texts else None


def _pip_readings(data: bytes) -> tuple[list[str], bool] | None:
    """read_requirements_text()'s texts as pip decodes them."""
    encoding = "utf-8"
    for bom, name in _PIP_BOMS:
        if data.startswith(bom):
            data, encoding = data[len(bom):], name
            break
    else:
        for first in data.split(b"\n")[:2]:
            if first[:1] == b"#" and (declared := _PEP263_ENCODING_RE.search(first)):
                encoding = declared.group(1).decode("ascii")
                break
        else:
            return _locale_readings(data)
    try:
        return [data.decode(encoding)], True
    except (LookupError, UnicodeDecodeError):
        return None


# The byte-order marks uv sniffs (encoding_rs's decoder); a file without one is UTF-8.
_UTF8_READER_BOMS = (
    (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"),
)


def _utf8_reading(data: bytes) -> str | None:
    """A requirements file's text as uv decodes it: a byte it cannot decode is replaced after a
    byte-order mark, and without one uv and pipx inject refuse the file, which is None."""
    for bom, encoding in _UTF8_READER_BOMS:
        if data.startswith(bom):
            return data[len(bom):].decode(encoding, errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _locale_readings(data: bytes) -> tuple[list[str], bool]:
    """read_requirements_text() of a file with no byte-order mark or encoding declaration. The
    locale's encoding is locale.getpreferredencoding(False) to pip 26.1 and earlier and
    locale.getencoding() to pip 26.2 and later on Python 3.11 and later, which differ in
    Python's UTF-8 mode; each is read for every file, since pip 24.0 may run under a Python
    that is not in UTF-8 mode, where its getpreferredencoding(False) is this one's
    getencoding()."""
    try:
        texts, exact = [data.decode("utf-8")], True
    except UnicodeDecodeError:
        texts, exact = [data.decode("utf-8", errors="replace")], False
    for name in dict.fromkeys((locale.getpreferredencoding(False), locale.getencoding())):
        try:
            if codecs.lookup(name).name != "utf-8":
                _add_reading(texts, data.decode(name))
        except (LookupError, UnicodeDecodeError):
            pass  # that pip cannot decode it either, and installs nothing
    return texts, exact and len(texts) == 1


def _add_reading(texts: list[str], text: str) -> None:
    """Add *text* to *texts* unless one of them reads alike outside comments."""
    if all(_without_comments(text) != _without_comments(other) for other in texts):
        texts.append(text)


def _without_comments(text: str) -> list[str]:
    return [_PIP_COMMENT_RE.sub("", line).strip() for line in text.splitlines()]


def pip_joined_lines(lines: list[str]) -> list[str]:
    """The lines pip makes by joining a line ending in ``\\`` to the next (join_lines(): every
    ``\\`` at either end of the continued line dropped, the next appended as it is, a comment
    ending the run), each one it joined or stripped. Read beside the lines as they are, which
    pipx inject reads alone: ``evil\\`` then ``pkg==1.0`` is ``evilpkg==1.0`` to pip."""
    joined: list[str] = []
    run: list[str] = []
    for line in lines:
        comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not comment:
            run.append(line.strip("\\"))
            continue
        if run:
            joined.append("".join([*run, " " + line if comment else line]))
            run = []
    if run:
        joined.append("".join(run))
    return joined


def _joins_next_line(raw: str, following: list[str]) -> bool:
    """Whether pip joins *raw*, a line of a requirements file, to the next one in *following*
    so that the pair reads otherwise than each alone (join_lines(): a line ending in `\\`
    that is not a comment). A next line that is blank, a comment or one of the options pip
    keeps for the requirement (``--hash``, ``--config-settings``) reads the same either way."""
    if not raw.endswith("\\") or raw.lstrip().startswith("#") or not following:
        return False
    nxt = _PIP_COMMENT_RE.sub("", following[0]).strip()
    return bool(nxt) and not nxt.startswith(("--hash", "--config-settings"))


def _req_include(line: str) -> str | None:
    """Return the included path if *line* is a -r/--requirement directive, else None."""
    if line.startswith("--requirement="):
        return line[len("--requirement="):]
    if line.startswith("--requirement "):
        return line[len("--requirement "):].lstrip()
    if line.startswith("-r") and len(line) > 2 and not line[2:].startswith("-"):
        return line[2:].lstrip()
    if line.startswith("-r "):
        return line[3:].lstrip()
    return None


# PEP 751's exact naming rule: ``pylock.toml`` itself, or ``pylock.<name>.toml``
# where <name> is non-empty and dot-free (distinguishes purpose-specific
# lockfiles like ``pylock.dev.toml`` from an unrelated file that merely ends
# in .toml, e.g. a requirements file someone named ``requirements.toml`` —
# `-r`/`--requirement` places no restriction on the file's extension or name).
_PYLOCK_NAME_RE = re.compile(r"^pylock(\.[^.]+)?\.toml$")


def _is_pylock_filename(name: str) -> bool:
    return bool(_PYLOCK_NAME_RE.match(name))


class _TargetVersionUnknown:
    """Sentinel: a target environment was selected (VIRTUAL_ENV/CONDA_PREFIX
    set, or a .venv found) but its Python version could not be read.

    Distinct from returning ``None`` (no target environment applies at all —
    safe to fall back to evaluating markers against package-alert's own
    interpreter, the closest available approximation). Here a target was
    positively identified, so falling back to package-alert's own
    interpreter would silently substitute an unrelated Python version — no
    better than a coin flip on whether a `python_version`/
    `python_full_version` marker happens to agree with the real target. The
    caller must not supply *any* version override in this case, and must
    treat a marker that references either variable as unresolvable (fail
    open, keep the package) rather than let it evaluate against the wrong
    interpreter.
    """


_TARGET_VERSION_UNKNOWN = _TargetVersionUnknown()

# Marker grammar identifiers for the two PEP 508 version-comparison
# variables. Checked against the marker string with quoted segments
# stripped first, so a marker like `sys_platform == 'python_version'` (the
# variable name only coincidentally appearing inside a string literal) is
# correctly NOT treated as version-dependent.
_VERSION_MARKER_VAR_RE = re.compile(r"\bpython_version\b|\bpython_full_version\b")
_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")


def _marker_references_python_version(marker: str) -> bool:
    return bool(_VERSION_MARKER_VAR_RE.search(_QUOTED_RE.sub("", marker)))


def _read_pyvenv_python_version(venv_root: Path) -> str | None:
    """Read the Python version a venv was created for, from its pyvenv.cfg.

    Static (no interpreter execution, matching THREAT_MODEL.md's "No code
    execution" property): the venv's own creation-time metadata already
    records this. Key name differs by creator — stdlib `venv` writes
    ``version`` (full, e.g. "3.14.3"); `uv venv` writes ``version_info``
    (short, e.g. "3.12"). Either is accepted; malformed/missing content
    returns None. The caller (`_discover_target_python_version`) treats
    that as "target selected but version unknown", not "no target" — see
    `_TARGET_VERSION_UNKNOWN`.
    """
    cfg = venv_root / "pyvenv.cfg"
    try:
        text = safe_read.read_text(cfg, errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        if key in ("version", "version_info"):
            value = value.strip()
            if value:
                return value
    return None


def _read_conda_python_version(env_root: Path) -> str | None:
    """Read the Python version of a conda/mamba environment, from its own metadata.

    Verified empirically against a real conda-compatible environment
    (`micromamba create -p ./env python=3.11`): unlike a venv, a conda
    environment has no `pyvenv.cfg` at all — its installed-package records
    live under `conda-meta/<name>-<version>-<build>.json`, one file per
    package. `python-3.11.15-h8ab3286_2_cpython.json` has top-level `name`
    and `version` fields. The filename alone is not a safe match: real
    conda-forge packages such as `python-dateutil` or `python-json-logger`
    also produce `conda-meta/python-*.json` files, so every candidate is
    opened and its `"name"` field is checked for the exact string
    ``"python"`` before trusting its `"version"`.
    """
    import json

    meta_dir = env_root / "conda-meta"
    try:
        candidates = list(meta_dir.glob("python-*.json"))
    except OSError:
        return None
    for candidate in candidates:
        try:
            data = json.loads(safe_read.read_text(candidate, errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("name") != "python":
            continue
        version = data.get("version")
        if isinstance(version, str) and version:
            return version
    return None


def _discover_target_python_version(cwd: Path) -> str | _TargetVersionUnknown | None:
    """Best-effort match of uv/pip's own bare-invocation interpreter discovery.

    A bare `uv pip sync`/`uv pip install` (no --python/--python-version
    flag) does not target package-alert's own running interpreter — uv
    documents and this was verified empirically (`uv pip sync -v`, DEBUG
    "Searching for default Python interpreter in virtual environments") to
    resolve, in order: the `VIRTUAL_ENV` environment variable, then
    `CONDA_PREFIX`, then a `.venv` directory found by walking up from *cwd*.
    Only the version actually matters for marker evaluation
    (`python_version`/`python_full_version`), so this reads it statically
    rather than resolving/invoking the interpreter.

    `VIRTUAL_ENV` and `CONDA_PREFIX` are each read with the metadata format
    that actually matches what sets them: `VIRTUAL_ENV` names a venv
    (`pyvenv.cfg`); `CONDA_PREFIX` names a conda/mamba environment
    (`conda-meta/python-*.json` — conda environments routinely have no
    `pyvenv.cfg` at all, verified against a real `micromamba`-created
    environment).

    Three-way return, not two: a target can be *positively selected*
    (`VIRTUAL_ENV`/`CONDA_PREFIX` set, or a `.venv` directory found) with
    its version still unreadable (corrupted/unusually-packaged
    environment). That is not the same as *no target applying at all* —
    conflating the two by returning `None` for both would let the caller
    fall back to evaluating markers against package-alert's own
    interpreter, an arbitrary, unrelated Python version with no better than
    coincidental odds of matching the real target. So once a target is
    selected, its outcome is terminal in both directions: a version return
    stops here, and an unreadable one returns `_TARGET_VERSION_UNKNOWN`
    (not `None`) rather than falling through to a lower-priority location —
    uv itself does not fall back once it has committed to an environment
    (uv's own docs), and neither should this. Plain `None` is reserved for
    the genuine absence of any target: neither env var set, and no `.venv`
    found anywhere walking up from *cwd* — which also covers plain `pip`
    (no venv/conda discovery of its own).
    """
    import os

    virtual_env = os.environ.get("VIRTUAL_ENV")
    if virtual_env:
        version = _read_pyvenv_python_version(Path(virtual_env))
        return version if version is not None else _TARGET_VERSION_UNKNOWN

    conda_prefix = os.environ.get("CONDA_PREFIX")
    if conda_prefix:
        version = _read_conda_python_version(Path(conda_prefix))
        return version if version is not None else _TARGET_VERSION_UNKNOWN

    current = cwd.resolve()
    while True:
        venv_dir = current / ".venv"
        if venv_dir.is_dir():
            # A .venv directory here IS the target (uv doesn't keep
            # searching parents for a different one once it finds one) —
            # so an unreadable pyvenv.cfg is terminal too, not "not found."
            version = _read_pyvenv_python_version(venv_dir)
            return version if version is not None else _TARGET_VERSION_UNKNOWN
        parent = current.parent
        if parent == current:
            return None
        current = parent


def _collect_pylock_packages(
    path: Path, *, cwd: Path | None = None, is_system_python_target: bool = False
) -> tuple[list[LockedPackage], list[LockedPackage]]:
    """Parse a PEP 751 pylock.toml file (e.g. ``pylock.toml``, ``pylock.dev.toml``).

    Structurally unrelated to requirements.txt — a line-oriented read of a
    pylock.toml (as `collect_requirements_packages` does) matches TOML syntax
    like ``name = "requests"`` against the same regexes used for requirements
    lines, producing bogus packages literally named "name"/"version" while
    never surfacing the real ones. See PEP 751 for the schema:
    https://packaging.python.org/en/latest/specifications/pylock-toml/

    Honours ``packages.marker``: PEP 751's installation algorithm requires
    "If packages.marker is specified, check if it is satisfied; if it
    isn't, skip to the next package." A universal (multi-platform) pylock
    routinely contains mutually-exclusive platform variants of the same or
    different packages (e.g. a Windows-only package alongside its Linux
    counterparts) — evaluating every entry unconditionally would gate a
    package that uv/pip will never actually install on this environment.

    Evaluated against the *target* environment, not necessarily
    package-alert's own running interpreter: a bare `uv pip sync`/`uv pip
    install` (no --python/--python-version flag) does not target
    package-alert's interpreter — it targets whatever `VIRTUAL_ENV`/
    `CONDA_PREFIX` names, or a `.venv` found by walking up from *cwd*
    (verified empirically via `uv pip sync -v`'s own DEBUG output; see
    `_discover_target_python_version`). If package-alert runs under a
    different Python than that target — the common case whenever a
    project's `.venv` pins a version other than package-alert's own — a
    marker like `python_version == '3.12'` must be evaluated against the
    *target's* version, or a real dependency the sync installs gets
    silently excluded from every gate. Only the version is overridden
    (`python_version`/`python_full_version`, read statically from the
    target's own metadata — no interpreter execution); *cwd* is optional
    and omitting it (or a target genuinely not applying at all) falls back
    to evaluating against package-alert's own interpreter, matching the
    prior, narrower behaviour.

    A target can also be *positively selected* (`VIRTUAL_ENV`/
    `CONDA_PREFIX` set, or a `.venv` found) with its version unreadable
    (see `_discover_target_python_version`'s three-way return and
    `_TARGET_VERSION_UNKNOWN`). That is not treated the same as no target
    applying: falling back to package-alert's own interpreter there would
    silently compare against an unrelated Python version with no better
    than coincidental odds of being right. Instead, any marker referencing
    `python_version`/`python_full_version` (`_marker_references_python_version`,
    quote-stripped so a string literal that merely contains the substring
    isn't mistaken for the variable) fails open in this case — retained
    rather than excluded on a guess — while markers that don't reference
    either variable (platform, extras, dependency-group markers) are still
    evaluated normally.

    *is_system_python_target=True* (the caller's `uv pip sync`/`uv pip
    install --system` or UV_SYSTEM_PYTHON) short-circuits straight to this
    same target-unknown, fail-open treatment, skipping VIRTUAL_ENV/
    CONDA_PREFIX/`.venv` discovery entirely — `--system` switches uv's own
    interpreter discovery to a PATH-walk/managed-installation search that
    explicitly ignores any active venv (verified empirically), so applying
    VIRTUAL_ENV-based discovery here would evaluate markers against an
    environment uv was never going to use for this invocation.

    `--python-platform`/an explicit `--python <path>` override are
    separate, still-undocumented-and-unfixed gaps — see THREAT_MODEL.md's
    Out of Scope.

    An unparseable or unresolvable marker fails open (kept, not skipped) so
    a malformed pylock still gets the package scanned rather than silently
    ignored — covers all three of Marker.evaluate()'s documented raises:
    InvalidMarker (construction-time syntax error), UndefinedEnvironmentName
    (references an environment variable this evaluation doesn't provide),
    and UndefinedComparison (parses fine but applies an operator to values
    it can't compare, e.g. `python_version ~= 'dog'` — ~= requires a valid
    version on both sides). Letting any of these three propagate would
    abort the whole pylock scan instead of failing open on the one bad
    entry.

    Evaluated with context="lock_file" (packaging>=25 — see pyproject.toml's
    floor), which PEP 751 requires: a marker can reference the `extra`/
    `dependency_groups` variables (PEP 751's own extension covering
    packages.marker's use of dependency-group selection), and per the
    spec's install algorithm these default to the empty set unless the
    installing command selects specific extras/groups, OR — for
    dependency_groups specifically — unless the pylock's own top-level
    `default-groups` key names groups to install by default even on a bare
    sync/install. PEP 751: "dependency_groups SHOULD be the set created
    from default-groups by default." A package marked e.g. `marker =
    "'runtime' in dependency_groups"` is meant to represent what a bare
    install pulls in implicitly (the key's own doc: "meant to be used in
    situations where packages.marker necessitates such a group to exist") —
    seeding dependency_groups from default-groups here (still ∅ if the key
    is absent, its own spec default) is what makes a bare `uv pip sync
    pylock.toml` see it, without needing any --group flag from the
    invocation. Evaluating with the default "metadata" context instead
    leaves `extra`/`dependency_groups` undefined, so any such marker raises
    UndefinedEnvironmentName and gets caught by the fail-open fallback
    below — incorrectly retaining a package the extras default (empty set)
    would exclude, and which `uv pip sync`'s own `--extra`/`--group`
    selection (not yet threaded through this parser — see the module's
    callers) would need to explicitly opt into.
    """
    import tomllib

    from packaging.markers import (
        InvalidMarker,
        Marker,
        UndefinedComparison,
        UndefinedEnvironmentName,
    )

    pinned: list[LockedPackage] = []
    unpinned: list[LockedPackage] = []
    try:
        with safe_read.open_regular(path) as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        return pinned, unpinned

    default_groups = data.get("default-groups")
    marker_environment: dict[str, str | AbstractSet[str]] = (
        {"dependency_groups": frozenset(default_groups)}
        if isinstance(default_groups, list) and all(isinstance(g, str) for g in default_groups)
        else {}
    )

    target_version_unknown = False
    if is_system_python_target:
        # `uv pip sync`/`uv pip install --system` (or UV_SYSTEM_PYTHON)
        # switches uv's interpreter discovery to ignore any active
        # VIRTUAL_ENV/CONDA_PREFIX entirely (verified empirically — see
        # ParsedInstall.is_system_python_target's docstring) in favour of a
        # PATH-walk/managed-installation search this module does not
        # attempt to reproduce. Applying VIRTUAL_ENV/CONDA_PREFIX-based
        # discovery here would evaluate markers against an environment uv
        # was never going to use, so treat the target version as unknown
        # and fail open on version-dependent markers instead of guessing.
        target_version_unknown = True
    elif cwd is not None:
        target_python_version = _discover_target_python_version(cwd)
        if isinstance(target_python_version, str):
            marker_environment["python_full_version"] = target_python_version
            # python_version is the major.minor pair only — derive it rather
            # than trust a pyvenv.cfg that already recorded the short form
            # (uv's version_info) at face value for both keys.
            parts = target_python_version.split(".")
            marker_environment["python_version"] = ".".join(parts[:2])
        elif target_python_version is _TARGET_VERSION_UNKNOWN:
            # A target was positively selected (VIRTUAL_ENV/CONDA_PREFIX set,
            # or a .venv found) but its version couldn't be read. Evaluating
            # a python_version/python_full_version marker here would compare
            # against package-alert's own interpreter — an arbitrary,
            # unrelated Python version — so any such marker must fail open
            # instead (see the loop below).
            target_version_unknown = True

    for entry in data.get("packages", []):
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        marker = entry.get("marker")
        if isinstance(marker, str) and marker:
            if target_version_unknown and _marker_references_python_version(marker):
                pass  # target's version unknown: fail open, don't guess
            else:
                try:
                    if not Marker(marker).evaluate(marker_environment, context="lock_file"):
                        continue
                except (InvalidMarker, UndefinedEnvironmentName, UndefinedComparison):
                    pass  # malformed/unresolvable marker: fail open, still scan the package
        version = entry.get("version")
        index = entry.get("index")
        public = (is_public_pypi_index(index) if index is not None
                  else not any(k in entry for k in ("vcs", "directory", "archive")))
        if isinstance(version, str) and version:
            pinned.append(LockedPackage(name=name, version=version, ecosystem="pypi", from_public_registry=public))
        else:
            # A pylock.toml entry can be VCS/directory/archive-sourced with no
            # PyPI version string — same "no fixed version" concept as an
            # unpinned requirements.txt line.
            unpinned.append(LockedPackage(name=name, version=None, ecosystem="pypi", from_public_registry=public))
    return pinned, unpinned


def include_readings(path: Path, given: Path, include: str) -> list[tuple[Path, Path]]:
    """Each file a requirements file's relative include may name, with the path it is named by.

    *path* is the including file resolved and *given* the path the command names it by. pip
    24.0 opens the include joined to *given*'s directory, pip 26.3 normalises that join first,
    and a link to the file leads to another directory, whose include a reader of the resolved
    file would take. A file's own includes are read beside the path naming it.
    """
    joined = given.parent / include
    beside_target = path.parent / include
    return sorted({
        (Path(os.path.realpath(joined)), joined),
        (Path(os.path.realpath(os.path.normpath(joined))), Path(os.path.normpath(joined))),
        (beside_target.resolve(), beside_target),
    })


# A requirements file resolved, with what decides where pip reads its includes: pip 24.0
# opens them through the directory it was named in, pip 26.3 normalises that name first.
ReadName = tuple[Path, str, str]


def read_name(path: Path, given: Path) -> ReadName:
    """*path* (resolved) as read under *given*, the name the command or an include gave it:
    two names giving one read_name() read the same includes."""
    return path, os.path.realpath(given.parent), os.path.normpath(given.parent)


# How many names one requirements file is read under before the command is held: each name
# reads its includes in its own directory, and a link into an ancestor makes names without end.
_MAX_REQ_FILE_NAMES = 8


def collect_requirements_packages(
    path: Path,
    visited: set[ReadName] | None = None,
    allowed_root: Path | None = None,
    *,
    is_system_python_target: bool = False,
    _privacy: dict[ReadName, bool] | None = None,
    holds: list[bool] | None = None,
    direct: list[str] | None = None,
    as_given: Path | None = None,
    egg_names: bool = True,
    utf8: bool = False,
) -> tuple[list[LockedPackage], list[LockedPackage]]:
    """Parse *path* and all transitively included requirement files.

    Returns ``(pinned, unpinned)`` combining results from all included files.
    *visited* holds each file read with the name it was read under (read_name()), so a file
    is read again only where its includes may lead elsewhere, and a file read under more
    than _MAX_REQ_FILE_NAMES names holds the command instead.

    *allowed_root* constrains recursive includes: any -r path that resolves
    outside this directory is not read (and counts in *holds*). Callers should
    pass the project root (e.g. cwd) so that monorepo patterns like
    ``requirements/base.txt`` including ``../root.txt`` work, while traversal
    to ``../../../../etc/passwd`` is blocked. Defaults to the nearest directory
    above the initial *path* holding a project marker (_find_project_root()).

    An index option (a non-PyPI ``--index-url``, or any ``--extra-index-url``,
    ``--find-links`` or ``--no-index``) marks every requirement of the tree not from the
    public registry when every text of the file (read_requirements_text()) sends the
    install there, by its own option lines or an include. An include does so only when
    every file it may name does (include_readings()); one not read, outside
    *allowed_root*, does not.

    *is_system_python_target* should be the invoking command's
    `ParsedInstall.is_system_python_target` (`uv pip sync`/`uv pip install
    --system` or UV_SYSTEM_PYTHON) — forwarded to `_collect_pylock_packages`
    so it never applies VIRTUAL_ENV/CONDA_PREFIX-based version discovery
    when uv itself would ignore an active venv for this invocation.

    A filename matching PEP 751's pylock.toml convention (``pylock.toml`` or
    ``pylock.<name>.toml`` — uv's own `pip sync`/`pip install` accept such a
    file wherever a requirements.txt is accepted) is delegated to
    `_collect_pylock_packages` instead of being read as requirements.txt —
    the two formats are structurally unrelated and parsing one as the other
    silently drops every real package (see `_collect_pylock_packages`'s
    docstring). Matched by filename, not merely a ``.toml`` suffix: `-r`/
    `--requirement` places no restriction on the requirements file's name or
    extension, so an unrelated file that happens to end in .toml (e.g.
    ``requirements.toml``) must still be read as requirements.txt. Not
    itself recursive (a pylock.toml has no -r-style include directive), so
    *visited*/*allowed_root* don't apply to it.

    *holds*, when given, receives True for each option line in the tree under which pip may
    install something other than the newest release of an unconstrained requirement (any
    option but those in _REQ_NEUTRAL_OPTIONS, or a line pip cannot parse), and for each
    include that is not read here. pip applies such an option to the whole command, so a
    caller reading several files passes one list to all of them. An unpinned entry's
    ``bare`` describes its own line alone.

    *direct*, when given, receives the name each direct reference installs (``name @ url``,
    a VCS URL with ``#egg=name``, an editable one, a wheel's path or URL), which is not
    returned as an entry.

    *as_given* is *path* as the command names it (absolute, links unresolved), when *path*
    is not: pip reads an include relative to it.

    *egg_names* False when uv or pipx inject may read the file: uv never names a URL or
    editable by ``#egg=`` (only ``name @ url`` and a wheel's file name are trusted here), so
    another one holds the command. *utf8* (or *egg_names* False): the file is also read as uv
    and pipx inject decode it (read_requirements_text()).
    """
    if visited is None:
        visited = set()
    # The file as the command names it: pip reads an include beside it, not beside the
    # file a link leads to.
    given = as_given if as_given is not None else path if path.is_absolute() else Path.cwd() / path
    path = path.resolve()
    if allowed_root is None:
        allowed_root = _find_project_root(path.parent)
    read_as = read_name(path, given)
    if read_as in visited:
        return [], []
    if sum(seen[0] == path for seen in visited) >= _MAX_REQ_FILE_NAMES:
        held = [] if holds is None else holds
        held.append(True)  # a link leading back into its own directory names it without end
        return [], []
    visited.add(read_as)

    if _is_pylock_filename(path.name):
        return _collect_pylock_packages(
            path, cwd=allowed_root, is_system_python_target=is_system_python_target
        )

    top = _privacy is None
    privacy: dict[ReadName, bool] = {} if _privacy is None else _privacy
    held: list[bool] = [] if holds is None else holds
    pinned: list[LockedPackage] = []
    unpinned: list[LockedPackage] = []
    try:
        text = read_requirements_text(path, utf8=utf8 or not egg_names)
    except OSError:
        text = None  # pip may read it (an include named by URL, say), but it is not read here
    if text is None:
        held.append(True)  # nor one in an encoding pip reads it in and Python cannot
        return pinned, unpinned
    texts, exact = text
    if not exact:
        held.append(True)
    # Each line alone, as pipx inject reads its -r file, then each line pip joins, of every
    # text a pip may decode.
    entries: list[tuple[int, str, list[str]]] = []
    for index, text in enumerate(texts):
        lines = text.splitlines()
        entries += [(index, raw, lines[number + 1:number + 2]) for number, raw in enumerate(lines)]
        entries += [(index, raw, []) for raw in pip_joined_lines(lines)]
    # Whether each text sends the install to an index other than PyPI, by its own option
    # lines or a file it includes. Only the tool reading that text follows it.
    text_private = [False] * len(texts)

    for text_index, raw, following in entries:
        line = _PIP_COMMENT_RE.sub("", raw).strip()  # as pip reads it: `#egg=` in a URL is no comment
        if not line:
            continue
        if _PIP_ENV_VAR_RE.search(line) or _joins_next_line(raw, following):
            # pip reads this line with an environment variable's value in place of `${NAME}`,
            # or joined to the next one (a requirement continued onto its own options excepted),
            # and either may make it an option or another requirement.
            held.append(True)
        include = _req_include(line)
        if include:
            if Path(include).is_absolute():
                held.append(True)  # pip reads it, but it is not read here
                continue
            # Each file pip may read for it is read, and the command held when they are not one.
            readings = include_readings(path, given, include)
            if len({ref_path for ref_path, _ in readings}) > 1:
                held.append(True)
            # The include makes this text private only when every file pip may read for it does.
            reading_private: list[bool] = []
            for ref_path, ref_given in readings:
                if not ref_path.is_relative_to(allowed_root):
                    held.append(True)
                    reading_private.append(False)
                    continue
                p, u = collect_requirements_packages(
                    ref_path, visited, allowed_root, is_system_python_target=is_system_python_target,
                    _privacy=privacy, holds=held, direct=direct, as_given=ref_given, egg_names=egg_names, utf8=utf8,
                )
                pinned.extend(p)
                unpinned.extend(u)
                reading_private.append(bool(privacy.get(read_name(ref_path, ref_given))))
            if reading_private and all(reading_private):
                text_private[text_index] = True
            continue
        if line.startswith("-"):
            line = line.removesuffix("\\").strip()
            if _requirements_option_is_private(line):
                text_private[text_index] = True
            options = requirements_line_options(line)
            if options is None or any(name not in _REQ_NEUTRAL_OPTIONS for name, _value in options):
                held.append(True)
            else:
                # An editable installs its own copy of a name. A VCS one says which
                # (`-e git+…#egg=name`); a local directory does not, so it holds the command.
                for name, value in options:
                    if name != "--editable":
                        continue
                    if not value or not (editable := editable_name(value, egg=egg_names)):
                        held.append(True)
                    elif direct is not None:
                        direct.append(editable)
            continue
        # pip ignores a requirement line's options but its own: --hash, --config-settings and,
        # in pip 24.0, --global-option, which then installs no wheel for any requirement
        # (check_legacy_setup_py_options()). The option table here is pip 26.3's, which has no
        # --global-option, so a line carrying it in any spelling cannot be read, and holds.
        if requirements_line_options(line.removesuffix("\\").strip()) is None:
            held.append(True)
        # Skip local paths (./pkg, ../pkg, /abs/path), VCS URLs — scheme-based
        # (git+https://, git+ssh://, etc.) and scp-style (git@host:path) — and wheel files.
        # _UNPINNED_RE would otherwise extract "git" or "." as a package name.
        argument = _requirement_argument(line)
        # Without a trailing `\`: `./w/x-1.0-py3-none-any.whl \` still installs x.
        continued = argument.removesuffix("\\").strip()
        part = requirement_name_part(continued)  # a marker's strings (`os_name != "/"`) are no path
        if (part.startswith((".", "/", "git+", "hg+", "svn+", "bzr+")) or _pip_url(part)
                or _SCP_VCS_RE.match(part) or _wheel_reference_name(argument) or direct_reference_name(argument)):
            if not (name := direct_reference_name(continued, egg=egg_names)):
                held.append(True)  # a local directory or archive, or a URL with no #egg=: any name
            elif direct is not None:
                direct.append(name)
            continue
        if direct is not None and continued != argument and (name := _wheel_reference_name(continued)):
            # pip joins `x-1.0-py3-none-any.whl \` to the next line: a wheel before an option
            # line or the end of the file, an index project before `==1.0`. Both are counted.
            direct.append(name)
        if unnamed_source(continued):
            # An archive named by its file (`fork.tar.gz`): pip installs the file, even when it
            # warns that no such file exists, so it is no index package, unless pip joins it to
            # a version on the next line (`fork.tar.gz\` then `==1.0`).
            held.append(True)
            if index := continued_index_name(argument):
                unpinned.append(LockedPackage(name=index, version=None, ecosystem="pypi"))
            continue
        if pin := exact_pin(line):
            pinned.append(LockedPackage(name=pin[0], version=pin[1], ecosystem="pypi"))
            continue
        m = _UNPINNED_RE.match(line)
        if m:
            unpinned.append(LockedPackage(name=m.group(1), version=None, ecosystem="pypi",
                                          bare=is_bare_requirement(line)))
    if top:
        # A line pip joins is read joined as well as alone, which may name one entry twice.
        pinned = list({dataclasses.astuple(p): p for p in pinned}.values())
        unpinned = list({dataclasses.astuple(p): p for p in unpinned}.values())
    # Private only when every text is: a package one reading fetches from PyPI is looked up.
    privacy[read_as] = all(text_private)
    if top and privacy[read_as]:
        # Every text sends the install to the index, which then applies to every requirement.
        return _mark_private(pinned), _mark_private(unpinned)
    return pinned, unpinned
