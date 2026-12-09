"""Python/pip/uv/pipenv language module implementing the LanguageBase contract."""
from __future__ import annotations

import csv
import dataclasses
import json
import logging
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

import httpx

from packagealert import safe_read
from packagealert.fs_identity import entry_names
from packagealert.heuristics.base import AbstractHeuristic
from packagealert.languages.base import (
    CURRENT_CONTRACT_VERSION,
    PackageMetadata,
    PackageSpec,
    PreRunResult,
    ProcessInstall,
    SandboxEnvError,
    SandboxPaths,
    SandboxTargets,
    ShellEnvironment,
    Snapshot,
    normalise_package_name,
    parse_registry_timestamp,
)
from packagealert.models.risk import RiskSignal
from packagealert.parsers.lockfiles import (
    _MAX_REQ_FILE_NAMES,
    _PIP_COMMENT_RE,
    _QUOTED_RE,
    ReadName,
    _find_project_root,
    _marker_references_python_version,
    _pip_url,
    _requirement_argument,
    _requirements_option_is_private,
    direct_reference_name,
    exact_pin,
    include_readings,
    is_bare_requirement,
    is_public_pypi_index,
    pip_joined_lines,
    read_name,
    read_requirements_text,
    requirement_name_part,
    unnamed_source,
)
from packagealert.parsers.wheel import parse_wheel_filename
from packagealert.safe_output import make_console

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Internal regex constants
# ---------------------------------------------------------------------------
_DISTINFO_RE = re.compile(r"^(.+)-(\d[^-]*)\.dist-info\Z")
# uv wheel-cache index leaf, name prefix already stripped. Two shapes:
# "<version>-<build>?-<python>-<abi>-<platform>" for prebuilt wheels (each of
# python/abi/platform is itself a dot-separated PEP 425 "compressed tag set"
# whenever a wheel satisfies more than one of that field — e.g. "py2.py3-none-
# any", a python tag compressing py2 and py3 — not just platform, which
# commonly compresses as "manylinux_2_17_x86_64.manylinux2014_x86_64"; all
# three are matched as hyphen-delimited, not dot-delimited, fields, each a
# dot-separated run of real PEP 425 tag characters ([A-Za-z0-9_]+) — no
# component is excluded by content (a tag's CONTENT isn't constrained by PEP
# 425 beyond its character set — see _WHEEL_RE in parsers/wheel.py for the
# fuller version of this same comment, and why reserving a word there was
# tried and reverted after it caused a real cache-detection bypass). The
# optional PEP 427 build tag (e.g. "202206090410" in
# "1.2.3-202206090410-py3-none-any") sits between version and python tag —
# uv's own WheelFilename::cache_key() is "{version}-{tags}" where `tags`'
# Display impl writes the wheel's ORIGINAL tag repr verbatim (uv-distribution-
# filename/src/wheel_tag.rs, WheelTagLarge's Display), including the build tag
# prefix exactly as it appeared in the source filename — so a build-tagged
# wheel's index leaf genuinely has 4 hyphen-delimited fields after the
# version, not 3. uv's own parser (WheelFilename::parse(), uv-distribution-
# filename/src/wheel.rs) distinguishes the two shapes purely by FIELD COUNT (5
# vs 6 total fields from name through platform), never by a tag's content, and
# BuildTag::from_str (uv-distribution-filename/src/build_tag.rs) requires a
# build tag to start with a digit and contain only ASCII-
# alphanumeric/underscore/period — no hyphens — so a leading digit-prefixed
# field, matched non-greedily against this narrower BUILD_TAG character class,
# unambiguously means "build tag present" in exactly the same way uv's own
# count-based grammar decides it: a real wheel filename can only have 3 or 4
# fields after the version, never an ambiguous "malformed 4-field, no-build-
# tag" case. Confirmed against uv's actual source, not just the filename
# convention — a missing build-tag case previously caused a real build-tagged
# wheel's leaf to be rejected outright, producing no cache event at all (the
# same failure mode as every other missed cache-layout shape this module has
# been audited for — see "Auditing the uv cache-layout assumptions" in
# .claude/CLAUDE.md). Or "<version>-<build-hash>" (a 16-char lowercase hex
# build cache key) for wheels built locally from an sdist. Version char class
# matches _WHEEL_RE. The ".http"/".msgpack"/".rev"/".lock" companion files
# written alongside a leaf are told apart from the real entry STRUCTURALLY
# (the entry is a symlink, a companion a regular file), not by suffix alone,
# which a wheel whose tag set ends in one of those suffixes would defeat —
# see _uv_wheel_index_entry_to_metadata(). Audited against: uv 0.13.13 — see
# "Auditing the uv cache-layout assumptions" in .claude/CLAUDE.md for how/when
# to re-check this.
_UV_TAG_COMPONENT_RE = r"[A-Za-z0-9_]+"
_UV_TAG_SET_RE = rf"{_UV_TAG_COMPONENT_RE}(\.{_UV_TAG_COMPONENT_RE})*"
_UV_BUILD_TAG_RE = r"\d[A-Za-z0-9_.]*"
_UV_WHEEL_INDEX_TAGS_RE = re.compile(
    rf"^(?P<version>[A-Za-z0-9_.!+]+?)-(?:(?P<build>{_UV_BUILD_TAG_RE})-)?"
    rf"{_UV_TAG_SET_RE}-{_UV_TAG_SET_RE}-{_UV_TAG_SET_RE}\Z"
)
_UV_WHEEL_INDEX_BUILD_HASH_RE = re.compile(r"^(?P<version>[A-Za-z0-9_.!+]+?)-[0-9a-f]{16}\Z")
# Matches both the alternative-index digest ("index/<hash>/...") and the
# direct-URL digest ("url/<hash>/...", wheels-v* only — see
# _uv_index_name_dir()) — both are uv's cache_digest(), a fixed 16-hex-char
# hash (uv-cache-key/src/digest.rs). Git's short SHA (as_short_str()) is also
# exactly 16 characters. Matched at exactly this width, not merely a minimum,
# so a lookalike subtree using a shorter hex string in the same position
# doesn't get treated as a real digest and misclassified. Audited against: uv
# 0.13.0 — see "Auditing the uv cache-layout assumptions" in .claude/CLAUDE.md
# for how/when to re-check this.
_UV_CACHE_HASH_RE = re.compile(r"^[0-9a-f]{16}\Z")
# uv cache-schema root directory names: "wheels-v6", "sdists-v9", etc. — the
# version suffix is always digits-only. A bare Path.glob("wheels-v*") also
# matches "wheels-v6.backup", "wheels-vNext", or a non-directory like
# "wheels-v6.txt"; recursively watching any such lookalike (e.g. a manual
# backup of the whole cache) could reopen the inotify watch exhaustion this
# scoping was meant to prevent, so glob matches are filtered through this
# pattern before being watched. Audited against: uv 0.13.13 — see "Auditing the
# uv cache-layout assumptions" in .claude/CLAUDE.md for how/when to re-check
# this.
_UV_CACHE_SCHEMA_DIR_RE = re.compile(r"^(?:wheels|sdists)-v\d+\Z")
# Dist-info normalisation: collapse runs of [-_.] to a single underscore for
# comparison. PEP 503 uses hyphens, but dist-info stems use underscores, so we
# normalise to underscores to match the filesystem representation.
_PKG_NORM_RE = re.compile(r"[-_.]+")


def _norm_pkg(name: str) -> str:
    return _PKG_NORM_RE.sub("_", name).lower()


def _versions_equal(dist_version: str, wanted: str) -> bool:
    """Compare a dist-info version against a requested one.

    dist-info stems carry PEP 440 *normalised* versions, which can differ in form
    from what a lock file or CLI reports for the same release — "1.0" vs "1.0.0",
    or a stripped leading "v". Compare on the normalised form where possible and
    fall back to a trailing-zero-insensitive string compare, so a genuine version
    difference is still detected without rejecting equivalent spellings.
    """
    from packaging.version import InvalidVersion, Version

    a, b = dist_version.strip().lstrip("vV"), wanted.strip().lstrip("vV")
    if a == b:
        return True
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        # Non-PEP 440 version (local build tag, VCS revision). Fall back to a
        # trailing-zero-insensitive compare rather than rejecting outright.
        def _trim(v: str) -> list[str]:
            parts = v.split(".")
            while len(parts) > 1 and parts[-1] == "0":
                parts.pop()
            return parts

        return _trim(a) == _trim(b)
_VALID_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9]")

# Heuristic regexes (mirrors heuristics/python.py logic)
_SUBPROCESS_RE = re.compile(r"\bsubprocess\b", re.MULTILINE)
_SOCKET_RE = re.compile(r"\bsocket\s*\.\s*(socket|connect|create_connection)\b", re.MULTILINE)
_REQUESTS_RE = re.compile(r"\b(requests|urllib|httpx|aiohttp)\s*\.", re.MULTILINE)
_CREDENTIAL_RE = re.compile(
    r"(\.ssh|\.aws|HOME|USERPROFILE|keyring|password|passwd|credentials)", re.IGNORECASE
)
_EXEC_RE = re.compile(r"\b(exec|eval|compile)\s*\(", re.MULTILINE)
_MAX_FILE_SIZE = 512 * 1024

# Requirements-file line regexes
_UNPINNED_RE = re.compile(r"^([A-Za-z0-9_.-]+)")
_SCP_VCS_RE = re.compile(r"^git@[^/:]+:[^/]")


# ---------------------------------------------------------------------------
# Inline heuristic
# ---------------------------------------------------------------------------

class _PythonHeuristic(AbstractHeuristic):
    """Inline reimplementation of PythonHeuristics — checks setup.py and binaries."""

    async def analyze(self, package_dir: Path) -> list[RiskSignal]:
        signals: list[RiskSignal] = []
        setup_py = package_dir / "setup.py"
        if setup_py.exists() and setup_py.stat().st_size < _MAX_FILE_SIZE:
            try:
                code = safe_read.read_text(setup_py, errors="replace")
                signals.extend(_analyze_setup_py(code))
            except OSError:
                pass
        for p in package_dir.rglob("*"):
            if not p.is_file():
                continue
            if p.suffix in ("", ".so", ".exe", ".dll", ".dylib"):
                try:
                    with safe_read.open_regular(p) as _fh:
                        magic = _fh.read(4)
                    if magic[:2] in (b"MZ", b"\x7fE") or magic == b"\xca\xfe\xba\xbe":
                        signals.append(
                            RiskSignal(
                                name="embedded_binary",
                                score=15,
                                reason=f"Embedded binary found: {p.name}",
                            )
                        )
                        break
                except OSError:
                    pass
        return signals


def _analyze_setup_py(code: str) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    if _SUBPROCESS_RE.search(code):
        signals.append(RiskSignal(name="subprocess_in_setup", score=30, reason="subprocess usage in setup.py"))
    if _SOCKET_RE.search(code):
        signals.append(RiskSignal(name="network_in_setup", score=30, reason="socket/network usage in setup.py"))
    if _REQUESTS_RE.search(code):
        signals.append(RiskSignal(name="http_in_setup", score=25, reason="HTTP library usage in setup.py"))
    if _CREDENTIAL_RE.search(code):
        signals.append(RiskSignal(name="credential_in_setup", score=30, reason="Credential access pattern in setup.py"))
    if _EXEC_RE.search(code):
        signals.append(RiskSignal(name="exec_in_setup", score=20, reason="exec/eval in setup.py"))
    return signals


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalize_name(name: str) -> str:
    """PEP 503 normalisation: collapse runs of [-_.] to '-' and lowercase."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _req_include(line: str) -> str | None:
    """Return the included path if line is a -r/--requirement directive, else None."""
    if line.startswith("--requirement="):
        return line[len("--requirement="):]
    if line.startswith("--requirement "):
        return line[len("--requirement "):].lstrip()
    if line.startswith("-r") and len(line) > 2 and not line[2:].startswith("-"):
        return line[2:].lstrip()
    if line.startswith("-r "):
        return line[3:].lstrip()
    return None


def _parse_requirements_txt(
    path: Path,
    visited: set[ReadName] | None = None,
    allowed_root: Path | None = None,
    _privacy: dict[ReadName, bool] | None = None,
    as_given: Path | None = None,
) -> list[PackageSpec]:
    """Parse a requirements.txt file recursively, returning PackageSpec objects.

    *allowed_root* constrains recursive includes: any -r path resolving outside
    this directory is not read.  Defaults to the nearest directory above
    *path* holding a project marker, or *path*'s own directory when none does.

    An index option anywhere in the tree (a non-PyPI ``--index-url``, or any
    ``--extra-index-url``, ``--find-links`` or ``--no-index``) applies to every
    requirement, so all of them are then marked not from the public registry, when every
    text of the file read (read_requirements_text()) sends the install there. An include
    sends a text there only when every file it may name does; one not read, outside
    *allowed_root*, does not.

    An include is read beside the file as it is named (*as_given*, by default *path*) and
    beside the file a link leads to, as collect_requirements_packages() reads it.
    """
    if visited is None:
        visited = set()
    given = as_given if as_given is not None else path if path.is_absolute() else Path.cwd() / path
    path = path.resolve()
    if allowed_root is None:
        allowed_root = _find_project_root(path.parent)
    read_as = read_name(path, given)
    if read_as in visited or sum(seen[0] == path for seen in visited) >= _MAX_REQ_FILE_NAMES:
        return []
    visited.add(read_as)
    top = _privacy is None
    privacy: dict[ReadName, bool] = {} if _privacy is None else _privacy

    results: list[PackageSpec] = []
    try:
        # As pip decodes it (a BOM, a coding declaration, the locale), and as uv does.
        text = read_requirements_text(path, utf8=True)
    except OSError:
        return results
    if text is None:
        return results
    # Each line alone, as pipx inject reads it, and as pip joins them, of every text read.
    entries = [(index, raw) for index, t in enumerate(text[0]) for lines in [t.splitlines()]
               for raw in [*lines, *pip_joined_lines(lines)]]
    # Whether each text sends the install to an index other than PyPI (see collect_requirements_packages()).
    text_private = [False] * len(text[0])

    for text_index, raw in entries:
        line = _PIP_COMMENT_RE.sub("", raw).strip()
        if not line:
            continue
        include = _req_include(line)
        if include:
            if Path(include).is_absolute():
                log.debug("Skipping absolute requirements include: %s", include)
                continue
            # The include makes this text private only when every file pip may read for it does.
            reading_private: list[bool] = []
            for ref_path, ref_given in include_readings(path, given, include):
                if not ref_path.is_relative_to(allowed_root):
                    log.debug("Skipping out-of-root requirements include: %s", ref_path)
                    reading_private.append(False)
                    continue
                results.extend(_parse_requirements_txt(ref_path, visited, allowed_root, privacy, ref_given))
                reading_private.append(bool(privacy.get(read_name(ref_path, ref_given))))
            if reading_private and all(reading_private):
                text_private[text_index] = True
            continue
        if line.startswith("-"):
            if _requirements_option_is_private(line.removesuffix("\\").strip()):
                text_private[text_index] = True
            continue
        # Skip local paths (./pkg, ../pkg, /abs/path), VCS URLs, and a wheel or archive named
        # by its file (requests-1.0-py3-none-any.whl, fork.tar.gz): none is an index package.
        # Read as pip reads it: without per-requirement options, and with no marker, whose
        # strings (`os_name != "/"`) are no path. A line continued onto the next (`x \`) is
        # the project pip makes of it when it joins the two, if it names one: a file or wheel
        # named so (`fork.tar.gz\` then `==1.0`) is that project too.
        argument = _requirement_argument(line)
        part = requirement_name_part(argument)
        if (part.startswith((".", "/", "git+", "hg+", "svn+", "bzr+")) or _pip_url(part)
                or _SCP_VCS_RE.match(part) or unnamed_source(argument) or direct_reference_name(argument)):
            continue
        if pin := exact_pin(line):
            results.append(PackageSpec(name=_normalize_name(pin[0]), version=pin[1], ecosystem="PyPI"))
            continue
        m = _UNPINNED_RE.match(line)
        if m:
            name = _normalize_name(m.group(1))
            results.append(PackageSpec(name=name, version=None, ecosystem="PyPI"))
    if top:
        # A line pip joins is read joined as well as alone, which may name one package twice.
        results = list({(r.name, r.version): r for r in results}.values())
    privacy[read_as] = all(text_private)
    if top and privacy[read_as]:
        return [dataclasses.replace(r, from_public_registry=False) for r in results]
    return results


# Marker grammar identifiers for PEP 508 variables that describe *which
# interpreter* is running rather than the OS/platform it runs on —
# implementation_name/platform_python_implementation (CPython vs PyPy vs
# GraalPy, etc.) and implementation_version, same false-negative risk as
# python_version/python_full_version (see _uv_lock_marker_applies). Checked
# with quoted segments stripped first, same rationale as
# parsers.lockfiles._VERSION_MARKER_VAR_RE.
_UV_LOCK_INTERPRETER_IDENTITY_MARKER_VAR_RE = re.compile(
    r"\bimplementation_name\b|\bimplementation_version\b|\bplatform_python_implementation\b"
)


def _marker_references_interpreter_identity(marker: str) -> bool:
    return bool(_UV_LOCK_INTERPRETER_IDENTITY_MARKER_VAR_RE.search(_QUOTED_RE.sub("", marker)))


# `extra` is PEP 508's selection variable for optional dependency groups
# (`package[foo]`). Marker.evaluate() defaults it to '' when no environment
# dict is supplied — unlike `dependency_groups` (PEP 751's analogous selection
# variable), which has no default and raises UndefinedEnvironmentName, already
# caught by the exception-based fail-open path below. That means `extra ==
# 'foo'` silently evaluates False here regardless of what extras a real
# install selected, rather than failing loudly. parse_lockfile() receives no
# selected-extras context, so this must be checked explicitly and failed open
# too.
_EXTRA_MARKER_VAR_RE = re.compile(r"\bextra\b")


def _marker_references_extra(marker: str) -> bool:
    return bool(_EXTRA_MARKER_VAR_RE.search(_QUOTED_RE.sub("", marker)))


def _uv_lock_marker_applies(marker: str) -> bool:
    """Whether a single uv.lock marker string applies to this interpreter.

    Evaluated against package-alert's own running interpreter, not a
    possibly-different target venv — parse_lockfile() takes no cwd/target
    context today (unlike the pylock.toml marker evaluation in
    parsers/lockfiles.py, which resolves a target venv for
    python_version-sensitive markers). A python_version/python_full_version
    marker therefore fails open unconditionally (kept, not excluded): scanning
    a project whose target Python differs from package-alert's own could
    otherwise evaluate the marker against the wrong interpreter and silently
    drop a dependency the target actually installs — a false negative, worse
    than the false positive this function otherwise fixes. The same applies
    to implementation_name/implementation_version/
    platform_python_implementation (CPython vs PyPy, etc.) — package-alert's
    own interpreter's identity is no more likely to match the target's than
    its version is, so these fail open too. `extra` (optional-dependency-group
    selection, e.g. `package[foo]`) fails open for the same reason:
    parse_lockfile() doesn't know which extras a real install would select,
    and Marker.evaluate() silently defaults `extra` to '' rather than raising
    — evaluating it here would treat `extra == 'foo'`-gated dependencies as
    never selected, when `uv sync --extra foo` may install them. Markers
    insensitive to that ambiguity (sys_platform, os_name, platform_machine,
    etc.) are still evaluated normally. A malformed or unresolvable marker
    also fails open so a lock file we can't fully evaluate still gets its
    packages scanned rather than silently dropped.
    """
    if (
        _marker_references_python_version(marker)
        or _marker_references_interpreter_identity(marker)
        or _marker_references_extra(marker)
    ):
        return True
    try:
        from packaging.markers import (
            InvalidMarker,
            Marker,
            UndefinedComparison,
            UndefinedEnvironmentName,
        )

        return Marker(marker).evaluate()
    except (InvalidMarker, UndefinedEnvironmentName, UndefinedComparison):
        return True


def _uv_lock_dep_applies(dep: dict) -> bool:
    """Whether a uv.lock dependency edge's marker applies to this interpreter.

    uv.lock records environment markers (``sys_platform``, ``os_name``, etc.)
    on individual dependency edges to express platform-conditional deps —
    e.g. httpx2's real dependency on httpx2-jsfetch is gated behind
    ``sys_platform == 'emscripten'``. Evaluating unconditionally would treat
    such deps as reachable even though uv would never actually install them
    here, over-reporting them as installed dependencies.
    """
    marker = dep.get("marker")
    if not isinstance(marker, str) or not marker:
        return True
    return _uv_lock_marker_applies(marker)


def _uv_lock_resolution_markers_apply(pkg: dict) -> bool:
    """Whether a uv.lock [[package]] record's resolution-markers apply here.

    When resolution forks by environment, uv emits multiple [[package]]
    records for the same name, each scoped by a package-level
    ``resolution-markers`` list — distinct from the per-dependency ``marker``
    field ``_uv_lock_dep_applies`` handles. The list entries are disjoint
    conditions covering one fork branch, so the record applies if *any* of
    them evaluates true. A record with no resolution-markers (unforked
    resolution, the common case) always applies.
    """
    markers = pkg.get("resolution-markers")
    if not isinstance(markers, list) or not markers:
        return True
    valid_markers = [m for m in markers if isinstance(m, str) and m]
    if not valid_markers:
        # Every entry was malformed (non-string, or empty) — indistinguishable
        # from "genuinely inapplicable" via any() alone, so this must be
        # checked explicitly to fail open rather than silently dropping the
        # package.
        return True
    return any(_uv_lock_marker_applies(m) for m in valid_markers)


def _uv_lock_adjacency(packages: list) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Build uv.lock's name -> dependency-names maps, keyed by PEP 503 name.

    Returns (deps_of, deps_of_unfiltered). deps_of drops edges whose marker
    does not apply here, and a record whose own resolution-markers do not apply
    contributes no edges (uv would never install it). deps_of_unfiltered keeps
    every edge; it distinguishes a package excluded only by a marker from one
    unreachable for other reasons. A forked resolution emits several records
    for one name, each with its own dependency list, so edges are unioned.
    """
    deps_of: dict[str, set[str]] = {}
    deps_of_unfiltered: dict[str, set[str]] = {}
    for pkg in packages:
        norm = _normalize_name(pkg.get("name", "") or "")
        if not norm:
            continue
        record_applies = _uv_lock_resolution_markers_apply(pkg)
        raw_deps = pkg.get("dependencies", [])
        deps_of.setdefault(norm, set()).update(
            _normalize_name(d["name"])
            for d in raw_deps
            if d.get("name") and record_applies and _uv_lock_dep_applies(d)
        )
        deps_of_unfiltered.setdefault(norm, set()).update(
            _normalize_name(d["name"]) for d in raw_deps if d.get("name")
        )
    return deps_of, deps_of_unfiltered


def _is_uv_lock_root(src: object) -> bool:
    """Whether a uv.lock entry's source is the project itself: editable "." for a
    package, virtual "." for a project that is not one (`[tool.uv] package = false`
    or no build system). Other workspace members live elsewhere and are not the root."""
    return isinstance(src, dict) and (src.get("editable") == "." or src.get("virtual") == ".")


def _parse_uv_lock(path: Path) -> list[PackageSpec]:
    """Parse a uv.lock TOML file into PackageSpec objects."""
    try:
        data = tomllib.loads(safe_read.read_text(path))
        packages = data.get("package", [])

        deps_of, deps_of_unfiltered = _uv_lock_adjacency(packages)

        # Find the root project entry (see _is_uv_lock_root) and collect its
        # direct prod and dev dep seeds.
        prod_seeds: set[str] = set()
        dev_seeds: set[str] = set()
        prod_seeds_unfiltered: set[str] = set()
        dev_seeds_unfiltered: set[str] = set()
        found_root = False
        for pkg in packages:
            src = pkg.get("source", {})
            if _is_uv_lock_root(src):
                found_root = True
                for dep in pkg.get("dependencies", []):
                    if dep_name := dep.get("name"):
                        prod_seeds_unfiltered.add(_normalize_name(dep_name))
                        if _uv_lock_dep_applies(dep):
                            prod_seeds.add(_normalize_name(dep_name))
                for group_deps in pkg.get("dev-dependencies", {}).values():
                    for dep in group_deps:
                        if dep_name := dep.get("name"):
                            dev_seeds_unfiltered.add(_normalize_name(dep_name))
                            if _uv_lock_dep_applies(dep):
                                dev_seeds.add(_normalize_name(dep_name))
                break

        # BFS/DFS reachability from each seed set.
        def _reachable(seeds: set[str], graph: dict[str, set[str]]) -> set[str]:
            visited: set[str] = set()
            queue = list(seeds)
            while queue:
                name = queue.pop()
                if name in visited:
                    continue
                visited.add(name)
                queue.extend(graph.get(name, set()) - visited)
            return visited

        if found_root:
            prod_reachable = _reachable(prod_seeds, deps_of)
            dev_reachable = _reachable(dev_seeds, deps_of)
            # Reachable at all, ignoring markers — used only to detect marker-
            # excluded packages below, never for is_dev classification.
            reachable_unfiltered = _reachable(
                prod_seeds_unfiltered | dev_seeds_unfiltered, deps_of_unfiltered
            )
        else:
            prod_reachable = set()
            dev_reachable = set()
            reachable_unfiltered = set()

        results = []
        for pkg in packages:
            name = pkg.get("name", "")
            if not name:
                continue
            # Skip the root project itself — it's the package being scanned,
            # not a dependency.
            src = pkg.get("source", {})
            if _is_uv_lock_root(src):
                continue
            if not _uv_lock_resolution_markers_apply(pkg):
                # This record is one fork-specific variant (e.g. a Windows-
                # only resolution of a package that also has a non-Windows
                # record) and doesn't apply on this platform — uv would never
                # install it here.
                continue
            norm = _normalize_name(name)
            in_prod = norm in prod_reachable
            in_dev = norm in dev_reachable
            if found_root and norm in reachable_unfiltered and not in_prod and not in_dev:
                # Only reachable from root through edges whose marker doesn't
                # apply to this platform (e.g. httpx2-jsfetch, gated behind
                # sys_platform == 'emscripten') — uv would never install this
                # here, so it isn't a real dependency of this project.
                continue
            version = pkg.get("version")
            if in_prod:
                is_dev: bool | None = False  # reachable from prod — treat as prod
            elif in_dev:
                is_dev = True
            else:
                is_dev = None  # unreachable from root (workspace member, etc.)
            public = not isinstance(src, dict) or not src or is_public_pypi_index(src.get("registry"))
            results.append(PackageSpec(name=norm, version=version, ecosystem="PyPI", is_dev=is_dev,
                                       from_public_registry=public))
        return results
    except Exception:
        log.debug("Failed to parse uv.lock at %s", path, exc_info=True)
        return []


def _parse_pipfile_lock(path: Path) -> list[PackageSpec]:
    """Parse a Pipfile.lock JSON file into PackageSpec objects.

    A package is from the public registry only when the source it was locked
    from (its ``index``, else pipenv's default, the first source) is public PyPI.
    """
    try:
        data = json.loads(safe_read.read_text(path))
        meta = data.get("_meta")
        sources = meta.get("sources") if isinstance(meta, dict) else None
        sources = [s for s in sources if isinstance(s, dict)] if isinstance(sources, list) else []
        url_of = {s.get("name"): s.get("url") for s in sources}
        default_url = sources[0].get("url") if sources else "https://pypi.org/simple"
        results = []
        for section in ("default", "develop"):
            is_dev = section == "develop"
            for name, info in data.get(section, {}).items():
                # VCS entries (git/hg/svn/bzr) have a ref but no PyPI version;
                # they can't be queried against OSV so skip them entirely.
                if any(k in info for k in ("git", "hg", "svn", "bzr")):
                    continue
                raw_version = info.get("version", "").lstrip("=") or None
                local = any(k in info for k in ("path", "file", "editable"))
                index_url = url_of.get(info["index"]) if "index" in info else default_url
                results.append(PackageSpec(name=_normalize_name(name), version=raw_version, ecosystem="PyPI",
                                           is_dev=is_dev,
                                           from_public_registry=not local and is_public_pypi_index(index_url)))
        return results
    except Exception:
        log.debug("Failed to parse Pipfile.lock at %s", path, exc_info=True)
        return []


# Conventional virtualenv directory names, searched in preference order.
#
# Defined once because several call sites need the same answer and had drifted
# apart: installed-package detection scanned all four while the interpreter
# lookup and site-packages discovery scanned only the first two, so packages
# in `env` or `.env` were found by one code path and invisible to another.
VENV_DIR_NAMES: tuple[str, ...] = (".venv", "venv", "env", ".env")


def _venv_is_contained(venv_root: Path, project_root: Path) -> bool:
    """True if *venv_root* is a real directory inside *project_root*.

    The single gate every venv discovery path must pass. A ``.venv`` that is itself
    a symlink to an external tree is the dangerous case: anchoring containment
    checks on the venv root then validates the external contents against that
    external root, so they pass — and detection would go on to **execute**
    ``<external>/bin/python`` and trust its ``pip list`` output. A link that stays
    inside the project (``.venv -> .venvs/py312``) is legitimate and accepted.
    """
    if not venv_root.is_dir():
        return False
    return _contained_in(venv_root, project_root)


def _find_venv_python(root: Path) -> Path | None:
    """Return the first venv Python interpreter under root, or None.

    Prefer :func:`find_venv_pythons` when enumerating installed packages — a
    project can have several environments and stopping at the first hides the rest.
    """
    pythons = find_venv_pythons(root)
    return pythons[0] if pythons else None


def find_venv_pythons(root: Path) -> list[Path]:
    """Return every venv Python interpreter under *root*, in preference order.

    Only interpreters inside the project are returned: these paths get *executed*,
    so a venv symlinked to an external tree would mean running an attacker-supplied
    binary and trusting its output.
    """
    found: list[Path] = []
    for name in VENV_DIR_NAMES:
        venv_root = root / name
        if not _venv_is_contained(venv_root, root):
            continue
        p = venv_root / "bin" / "python"
        if p.exists() and _contained_in(p, root):
            found.append(p)
    return found


def all_installed_site_packages(root: Path) -> list[Path]:
    """Return every venv site-packages directory under *root*, in preference order.

    Searches the same environments as ``PythonLanguage.detect_installed_packages``,
    so anything that command can find, a caller resolving package directories can
    also find.

    All candidates are returned because a project may have more than one
    environment: detection aggregates packages across them, so a resolver that
    stopped at the first match would score a package 0 whenever an earlier, empty
    venv shadowed the one actually containing it.

    A venv whose ``pyvenv.cfg`` is malformed or unreadable is *not* skipped: its
    ``lib/python*/site-packages`` trees are enumerated directly (see
    :func:`_enumerate_site_packages`), matching what detection's dist-info scan does
    — it never reads ``pyvenv.cfg``. Skipping made such packages detectable but
    unresolvable, silently downgrading them to metadata-only scoring, which is the
    worst outcome for an environment already flagged as possibly tampered with.

    Every candidate must resolve to a location inside *root* — the **project**, not
    the venv. ``is_dir()`` follows symlinks, so a crafted ``.venv``,
    ``lib/pythonX.Y`` or ``site-packages`` link would otherwise hand the caller an
    external directory, and the downstream ``resolve_package_dir`` treats whatever
    it is given as its own containment root, so the escape would go unchecked.
    Anchoring on the venv root is not enough: when ``.venv`` is itself the symlink,
    its contents validate against the external root and pass.
    """
    found: list[Path] = []
    for name in VENV_DIR_NAMES:
        venv_root = root / name
        if not _venv_is_contained(venv_root, root):
            continue
        try:
            sp = venv_site_packages(venv_root)
            if sp is not None and not _contained_in(sp, root):
                # A crafted lib/pythonX.Y or site-packages symlink escapes the
                # project. Applies to the primary path as much as the fallback
                # below: an attacker who controls the venv can simply write a
                # well-formed pyvenv.cfg.
                sp = None
        except ValueError:
            # Invalid/unreadable pyvenv.cfg — already warned by the helper.
            # Fall back to enumerating the site-packages trees directly,
            # matching what detect_installed_packages' dist-info scan does: it
            # never reads pyvenv.cfg, so it finds packages here regardless.
            # Skipping the environment made those packages detectable but
            # unresolvable, silently downgrading them to metadata-only scoring
            # — and an invalid cfg is flagged as a possible sign of tampering,
            # which is precisely when source-code heuristics matter most.
            found.extend(_enumerate_site_packages(venv_root, root))
            continue
        # Union the primary result with every contained tree, rather than
        # trusting venv_site_packages alone. Without a pyvenv.cfg it returns
        # the *first* lib/python*/site-packages glob match, while detection's
        # dist-info scan walks them all — so a venv holding two interpreter
        # trees left every package in the others detectable but unresolvable,
        # silently downgraded to metadata-only scoring. Detection and
        # resolution must agree on what is in scope.
        if sp is not None and sp.is_dir():
            found.append(sp)
        for extra in _enumerate_site_packages(venv_root, root):
            if extra not in found:
                found.append(extra)
    return found


def _safe_site_packages_child(
    name: str, site_packages_dir: Path, sp_resolved: Path
) -> Path | None:
    """Return *name* as a directory directly inside site-packages, or None.

    Applies the same containment rules as the top_level.txt path: no absolute paths,
    no separators, no dot components, and the resolved result must still lie inside
    site-packages so a symlink cannot walk out of the tree being scanned.
    """
    if not name or name.startswith("/") or os.sep in name or "/" in name:
        return None
    if name in (".", ".."):
        return None
    candidate = site_packages_dir / name
    try:
        if not candidate.resolve().is_relative_to(sp_resolved):
            return None
    except OSError:
        return None
    return candidate if candidate.is_dir() else None


def _safe_site_packages_subpath(
    parts: list[str], site_packages_dir: Path, sp_resolved: Path
) -> Path | None:
    """Return *parts* joined as a directory nested inside site-packages, or None.

    Like :func:`_safe_site_packages_child`, but for a multi-segment path — needed
    because a namespace-package distribution's owned directory can be several
    levels deep (``google/auth``), not just one. Each segment is validated
    individually against the same rules (no absolute paths, no path separators
    within a segment, no dot components), so a crafted RECORD entry containing
    ``..`` or an embedded separator is rejected exactly as it would be for a
    single-segment name; containment is then checked once against the fully
    joined, resolved path.
    """
    if not parts:
        return None
    for part in parts:
        if not part or part.startswith("/") or os.sep in part or "/" in part:
            return None
        if part in (".", ".."):
            return None
    candidate = site_packages_dir.joinpath(*parts)
    try:
        if not candidate.resolve().is_relative_to(sp_resolved):
            return None
    except OSError:
        return None
    return candidate if candidate.is_dir() else None


# Sentinel distinct from both `None` ("RECORD absent/unreadable — no manifest
# at all") and `{}` ("RECORD present, parsed, genuinely has nothing for any
# name"). RECORD is package-controlled data: a distribution can ship one that
# exists but is deliberately unparseable (e.g. a line exceeding csv's field
# size limit). Collapsing that into either of the other two states is unsafe
# in the same way — `None` would re-enable the bare-name-guess fallback in
# resolve_package_dir, and `{}` would let a name that happens to also appear
# in top_level.txt be trusted as "RECORD legitimately says nothing about it",
# when in truth RECORD said nothing about *anything* because it could not be
# read at all. Both call sites in resolve_package_dir must check for this
# sentinel and refuse to fall back to *any* bare-name guess — RECORD's
# corruption forfeits trust in the distribution's whole manifest, not just the
# names it happened to enumerate correctly.
_RECORD_CORRUPT = object()


def _record_paths_by_top_level(
    dist_info: Path,
) -> dict[str, list[list[str]]] | None | object:
    """Group a distribution's RECORD entries by their top-level path segment.

    Returns None if RECORD is absent or an I/O error prevents reading it at
    all — genuinely no manifest to consult. Returns `_RECORD_CORRUPT` if
    RECORD exists and was read but could not be *parsed* (malformed CSV) — see
    that sentinel's own docstring for why this must not collapse into either
    `None` or `{}`. The result feeds :func:`_owned_subpaths` per top-level
    name in `resolve_package_dir`, so a namespace-package distribution's
    ownership is judged from the full path depth RECORD provides rather than
    the single flat name top_level.txt gives.

    RECORD is CSV (path, hash, size), matching the format `importlib.metadata`
    itself reads via `csv.reader` — used here too rather than a naive
    ``line.split(",", 1)``, which mis-splits a path containing a literal comma
    (legal, if rare, per RECORD's own CSV quoting rules) into garbage. Declared
    paths are kept whether or not they currently exist on disk (unlike
    `Distribution.files`, which silently drops missing ones) — RECORD's
    declared shape is what `_owned_subpaths` needs to judge ownership
    correctly, independent of what happens to be present on disk right now.
    """
    record = dist_info / "RECORD"
    if not record.exists():
        return None
    try:
        text = safe_read.read_text(record, errors="replace")
    except OSError:
        return None

    by_top: dict[str, list[list[str]]] = {}
    try:
        for row in csv.reader(text.splitlines()):
            if not row:
                continue
            path = row[0].strip()
            if not path:
                continue
            parts = path.replace("\\", "/").split("/")
            head = parts[0]
            if not head or head == dist_info.name:
                continue
            # Skip sibling .dist-info/.data trees.
            if head.endswith((".dist-info", ".data")):
                continue
            by_top.setdefault(head, []).append(parts)
    except csv.Error:
        # Discard whatever was parsed before the error — a truncated partial
        # read of a corrupted file is not trustworthy either.
        return _RECORD_CORRUPT
    return by_top


def _owned_subpaths(file_parts: list[list[str]], depth: int = 0) -> list[list[str]]:
    """Every distinct maximal common-prefix directory path among *file_parts*.

    Stopping at the *first* divergence and returning a single shallow ancestor
    would collapse a distribution owning both `google/auth/` and `google/oauth2/`
    down to `["google"]` — the directory a sibling distribution's files also live
    under. Recursing into each diverging branch instead yields
    `[["google", "auth"], ["google", "oauth2"]]`: every directory this
    distribution's files actually occupy, and nothing shared with a sibling.

    A bare file terminating at `depth` (nothing beyond it) is ordinarily proof
    that ownership goes no deeper here. But divergence within *this*
    distribution's own RECORD proves nothing about *other* distributions —
    `google/cloud/foo.py` (bare) alongside `google/cloud/storage/__init__.py`
    diverges from `google/auth/...` at the top level, yet `google/cloud/` can
    itself be a further-shared namespace root (`google-cloud-bigquery` installs
    into `google/cloud/bigquery/` independently), just as `google/` is. A
    directory only stops being potentially-shared once something marks it as a
    *regular* package rather than a PEP 420 implicit namespace — its own
    `__init__.py` — so that test applies at every depth, not just before the
    first split: a bare file with no `__init__.py` sibling at the same
    directory is dropped rather than reported as owned, no matter how many
    levels of divergence led there.

    *depth* is the number of leading path components already confirmed common
    across all of *file_parts* on entry (0 at the top call); it is threaded through
    recursive calls rather than re-derived, since the caller has already walked
    that far to detect divergence. Because of that invariant, `parts[:depth]` is
    identical for every `parts` in *file_parts* — taking it from the first entry
    is equivalent to (but cheaper than) computing it across all of them.
    """
    # Any path with nothing beyond `depth` is a file directly in the directory
    # this recursion has reached.
    if any(depth >= len(parts) - 1 for parts in file_parts):
        has_init = any(
            depth == len(parts) - 1 and parts[depth] == "__init__.py"
            for parts in file_parts
        )
        if has_init:
            # A regular package directory (marked by its own __init__.py):
            # this distribution's own regardless of what else the group
            # contains, and not a namespace root another distribution could
            # also share.
            return [file_parts[0][:depth]]
        # No __init__.py at this directory: an implicit namespace directory,
        # at any depth — divergence from a sibling branch within this
        # distribution's own RECORD says nothing about whether some other
        # distribution also installs into this same directory. No marker
        # proves exclusive ownership, so the unownable bare files are dropped
        # rather than reporting the (possibly shared) directory as owned.
        # Anything among the siblings that goes deeper is still handled below
        # — only paths with nothing beyond `depth` are discarded.
        file_parts = [parts for parts in file_parts if depth < len(parts) - 1]
        if not file_parts:
            return []

    by_next: dict[str, list[list[str]]] = {}
    order: list[str] = []
    for parts in file_parts:
        nxt = parts[depth]
        if nxt not in by_next:
            order.append(nxt)
        by_next.setdefault(nxt, []).append(parts)

    if len(order) == 1:
        # No divergence at this depth: still one shared branch, so keep
        # walking down together rather than recursing into a group of one.
        return _owned_subpaths(file_parts, depth + 1)

    # Diverged: each next-component group may itself still share more depth
    # below it (google/auth/transport/... alongside google/auth/_helpers.py),
    # so recurse into each rather than stopping at this single level. No
    # prefix is re-added here: each group in by_next still carries the *full*
    # original path (including everything up to `depth`), so the recursive
    # call's own base case reconstructs the complete path via `parts[:depth]`
    # once it stops — prepending anything here too would duplicate that
    # prefix. Divergence bounds this branch to paths distinct from its
    # siblings *within this distribution's own files* — it does not establish
    # exclusivity against another distribution, so the __init__.py test above
    # still applies independently at every depth reached from here.
    results: list[list[str]] = []
    for nxt in order:
        results.extend(_owned_subpaths(by_next[nxt], depth + 1))
    return results


def _enumerate_site_packages(venv_root: Path, boundary: Path) -> list[Path]:
    """Return every lib/python*/site-packages directory inside *venv_root*.

    Used when pyvenv.cfg cannot tell us which one is active. A venv normally has
    exactly one, but enumerating all of them is consistent with the dist-info scan
    in detect_installed_packages.

    Every candidate is resolved and required to stay beneath *boundary* — the
    project root, not the venv. `is_dir()` alone follows symlinks, so a crafted
    ``lib/python3.12`` (or ``site-packages``) link could point anywhere on disk —
    and the downstream ``resolve_package_dir`` uses whatever site-packages path it
    is handed as its *own* containment root, so an escaped root makes that check
    vacuous and an external tree gets read. This is the same resolve-before-use
    rule applied to lock files and sandbox binds. Reaching this code already means
    the environment looked tampered with, so the check matters more here, not less.
    """
    lib = venv_root / "lib"
    if not lib.is_dir():
        return []
    try:
        entries = sorted(lib.iterdir())
    except OSError:
        return []

    found: list[Path] = []
    for pyver in entries:
        sp = pyver / "site-packages"
        try:
            if not sp.is_dir():
                continue
        except OSError:
            continue
        if _contained_in(sp, boundary):
            found.append(sp)
    return found


def _contained_in(candidate: Path, boundary: Path) -> bool:
    """True if *candidate* resolves to a location beneath *boundary*.

    Both are resolved first, so a symlinked component cannot smuggle the path out.
    Returns False (and warns) on escape or on any resolution error, since an
    unverifiable path must not be scanned or executed.

    *boundary* must be a path the caller trusts — normally the **project root**.
    Anchoring on the venv root instead is unsound when the venv root is itself a
    symlink to an external tree: its contents then validate against that external
    root and pass. See :func:`_venv_is_contained`.
    """
    try:
        resolved = candidate.resolve()
        root_resolved = boundary.resolve()
    except (OSError, RuntimeError):     # Python 3.12 reports a symlink loop as RuntimeError
        return False
    if not resolved.is_relative_to(root_resolved):
        log.warning(
            "⚠ %s resolves outside %s (%s) — refusing to scan it. "
            "This may indicate a tampered environment.", candidate, boundary, resolved,
        )
        return False
    return True


def find_installed_site_packages(root: Path) -> Path | None:
    """Return the first venv site-packages directory under *root*, or None.

    Convenience wrapper over :func:`all_installed_site_packages` for callers that
    only need one. Prefer the plural form when resolving package directories — see
    its docstring for why first-match-wins is not sufficient there.
    """
    candidates = all_installed_site_packages(root)
    return candidates[0] if candidates else None


def _distinfo_to_metadata(path: Path) -> PackageMetadata | None:
    """Convert a .dist-info directory path to PackageMetadata, or None if not parseable."""
    m = _DISTINFO_RE.match(path.name)
    if not m:
        return None
    name = _normalize_name(m.group(1))
    if not _VALID_PKG_NAME_RE.match(name):
        return None
    return PackageMetadata(name=name, version=m.group(2), ecosystem="PyPI")


def _uv_index_name_dir(path: Path, root_prefix: str) -> Path | None:
    """Return the "<name>" directory of a uv wheels-v*/sdists-v* index entry,
    or None unless `path` sits exactly at "<root_prefix*>/pypi/<name>/<leaf>",
    "<root_prefix*>/index/<hash>/<name>/<leaf>", or — "wheels-v" only, see
    below — "<root_prefix*>/url/<hash>/<name>/<leaf>", relative to its
    nearest ancestor matching `root_prefix` (e.g. "wheels-v", "sdists-v").

    Other subtrees under the same root — sdists-v*/git/<hash>,
    sdists-v*/path/<hash>, sdists-v*/editable/<hash>, or an intermediate
    "<name>" directory before any leaf has been created under it — must not
    reach the caller's name/version extraction, since path.parent.name there
    is a hash or a literal "pypi"/"index"/"url", not a package name.

    An ancestor further up the path (e.g. a home directory or mount point
    literally named "wheels-volume") can also start with `root_prefix`
    without being the real cache root. Trying only the first such match from
    the filesystem root would reject a valid entry in that case, so every
    matching component is tried, nearest to `path` first, until one yields
    a valid relative shape.

    A bare startswith(root_prefix) is not enough on its own, though: it
    would also accept "wheels-volume" or "wheels-vNext" as if they were a
    real cache root, since nothing constrains what follows the prefix. Each
    candidate is additionally checked against _UV_CACHE_SCHEMA_DIR_RE (the
    same "wheels-v<digits>"/"sdists-v<digits>" pattern cache_paths() uses to
    filter its own glob matches), so a lookalike directory that happens to
    contain a pypi/<name>/<leaf>-shaped subtree can't produce a false
    PackageEvent.

    The "url" bucket (a direct-URL dependency, e.g. `pip install
    https://.../pkg-1.0-py3-none-any.whl`) is real and distinct from "pypi"/
    "index"/"git"/"path"/"editable" — uv's WheelCache::Url (uv-cache/src/
    wheel.rs) roots it at "url/<16-hex digest of the canonical URL>", and
    for a WHEEL fetched this way that's followed by `.wheel_dir(name)`
    (uv-distribution/src/distribution_database.rs), giving exactly
    "url/<hash>/<name>/<leaf>" — the same shape as "index/<hash>/<name>/
    <leaf>", just keyed by URL digest instead of index-URL digest. archive-
    v0 being unwatched means this class of install produced no cache event
    at all before this shape was recognised here.

    This does NOT extend to sdists-v*, though: a direct-URL SOURCE
    distribution shards by revision hash directly under "url/<hash>/"
    (uv-distribution/src/source/mod.rs, BuildableSource::Dist(SourceDist::
    DirectUrl(..))) — there is no "<name>" directory in that path at all,
    unlike the wheel case, so it has the same "no name/version encoded in
    the index path" shape as git/path/editable and must be left
    unclassified here for the same reason (a real
    `uv pip install <direct-url-sdist>` produces "sdists-v9/url/<hash>/
    <revision-hash>/...", not "sdists-v9/url/<hash>/<name>/<version>"). Its
    built wheel is still correctly picked up by the .whl-under-sdists-v*
    handling in classify_cache_file() regardless, exactly as for git/path/
    editable sdists.
    """
    parts = path.parts
    root_indices = [
        i for i, part in enumerate(parts)
        if part.startswith(root_prefix) and _UV_CACHE_SCHEMA_DIR_RE.match(part)
    ]
    for root_idx in reversed(root_indices):
        rel = parts[root_idx + 1:]
        if len(rel) == 3 and rel[0] == "pypi":
            return path.parent
        if len(rel) == 4 and rel[0] == "index" and _UV_CACHE_HASH_RE.match(rel[1]):
            return path.parent
        if (
            root_prefix == "wheels-v"
            and len(rel) == 4
            and rel[0] == "url"
            and _UV_CACHE_HASH_RE.match(rel[1])
        ):
            return path.parent
    return None


def _uv_wheel_index_entry_to_metadata(path: Path) -> PackageMetadata | None:
    """Convert a uv wheels-v*/pypi/<name>/<leaf> index entry to PackageMetadata.

    `path` is the entry watchdog reports on creation — a symlink into
    archive-v0 on current uv (wheels-v6+), whose target holds the extracted
    wheel including its .dist-info. archive-v0 itself is unwatched (content-
    addressed, hundreds of thousands of dirs — see cache_paths()), so this
    classifies from the index path alone rather than the target's contents,
    EXCEPT for the build-hash leaf shape below, which must resolve into
    archive-v0 to get a trustworthy version.

    The parent directory is always the normalised package name. The leaf is
    "<version>-<build>?-<python>-<abi>-<platform>" for a prebuilt wheel
    (the PEP 427 build tag is optional — see _UV_WHEEL_INDEX_TAGS_RE's own
    comment for why uv's index leaf can genuinely carry it), or
    "<version>-<build-hash>" (current schema) — or either prefixed with
    "<name>-" (legacy, e.g. wheels-v4) — strip a matching name prefix
    first, then extract the version. See _UV_WHEEL_INDEX_TAGS_RE /
    _UV_WHEEL_INDEX_BUILD_HASH_RE. The stripped form is adopted only if it
    actually matches one of those two regexes; a leaf that merely starts
    with the name as a coincidence of its OWN version/build-hash value
    (e.g. a package named "1" at version "1": leaf "1-py3-none-any" would
    otherwise strip to the unparseable "py3-none-any") falls back to
    parsing the original, unstripped leaf instead; an unconditional strip
    silently misses such an entry entirely.

    The build-hash form is NOT reliably "<version>-<16-hex build cache
    key>": uv's WheelFilename::cache_key() also produces this exact shape
    when the normal "<version>-<tags>" key exceeds 64 characters, and in
    that case it truncates the *version itself* (to 64 - 1 - 16 = 47 chars,
    trimming trailing "." / "+") before appending the digest — see uv's
    crates/uv-distribution-filename/src/wheel.rs. So the "version" the
    build-hash regex extracts can be a truncated prefix of the real
    version, not the real version, whenever the true version is longer than
    that width (uv's own cache_key() test covers exactly this with a
    69-character version). Reporting that prefix as the install's version
    would query OSV and risk-score a version that was never installed.
    Since only the build-hash form is ambiguous like this — the tags form's
    version is always the literal, complete version, uv never truncates
    that shape — this resolves the symlink and re-derives the version from
    the linked archive-v0 entry's own "<name>-<version>.dist-info" (whose
    version is never truncated, and is what's actually authoritative for
    what was really installed) rather than trusting the leaf name's
    (possibly-truncated) version group. If that can't be recovered — the
    symlink is broken, or no .dist-info is found alongside it — the entry
    is not classified at all rather than risking a wrong version.

    Each entry has companion metadata files alongside it, all named
    "<leaf>.<ext>" (e.g. "1.0.0-py3-none-any.http") — reject those
    rather than relying on the tags regex alone, whose greedy platform
    group would otherwise swallow the extension and double-classify (or,
    for ".lock", prematurely classify before the real entry even exists —
    see below) the same install:
      - ".http": the pointer uv's RegistryWheelIndex reads for a wheel
        downloaded from a remote registry (PyPI or a URL index).
      - ".msgpack": companion metadata cached alongside a ".http" pointer.
      - ".rev": the equivalent pointer for a wheel resolved from a local/
        `--find-links` (path) index — same role as ".http", different index
        kind (uv-distribution/src/distribution_database.rs, load_wheel()).
      - ".lock": an advisory cross-process lock file uv creates at the very
        start of loading a wheel (uv-distribution/src/distribution_database.rs,
        lock_wheel()) — i.e. before extraction, so watchdog can observe it
        created well before the real archive-v0 symlink exists. It is never
        deleted after use (only unlocked — see uv-fs/src/locked_file.rs,
        Drop for LockedFile), so it also persists on disk exactly like the
        other companions once the install finishes.

    The suffix alone is NOT sufficient to identify a companion, and using
    it alone was a real cache-detection bypass: a wheel's platform field
    is a PEP 425 "compressed tag set" whose components are constrained
    only by character class, and uv preserves an UNRECOGNISED component
    verbatim rather than rejecting the wheel — WheelFilename::parse()
    builds WheelTagLarge with `repr` set to the original tag string, and
    parse_large_tag_component() SKIPS any component T::from_str() can't
    parse (`if let Ok(tag) = T::from_str(tag)`) instead of erroring. So
    "evil-1.0.0-py3-none-any.http.whl" parses fine, stays installable
    (its parsed platform set still contains the compatible "any"; only
    the unparseable "http" is dropped for compatibility purposes), and
    its WheelFilename::cache_key() — "{version}-{tags}", using that
    verbatim `repr` — yields the index leaf "1.0.0-py3-none-any.http".
    A suffix-only check discards that as if it were the ".http"
    companion, so the install produces NO cache event at all. Confirmed
    empirically. The same applies to ".rev", ".lock" and ".msgpack".

    The discriminator is therefore structural, not lexical: a real index
    entry is the archive-v0 SYMLINK uv creates via Cache::persist_with_id
    (uv-cache/src/lib.rs), while every companion is an ordinary regular
    file written alongside it. Verified against a real populated cache:
    of 6,974 companion-suffixed paths, zero were symlinks, and of 1,442
    genuine wheel index entries, every single one was a symlink (none
    was a regular file). A companion-suffixed path is therefore only
    suppressed when it is NOT a symlink — a symlinked leaf is a real
    entry whose platform tag merely happens to end in one of these
    words, and must still classify. Deliberately not the inverse rule
    ("only classify symlinks"): an index entry that is a plain file for
    any reason must still be classified rather than silently dropped,
    matching this module's standing preference for an occasional
    duplicate over a silent miss.

    Only paths sitting exactly at "pypi/<name>/<leaf>" or
    "index/<hash>/<name>/<leaf>" are classified — see _uv_index_name_dir().
    Any other path under wheels-v* (an index hash dir, the bare "pypi"/
    "index" dir, an intermediate "<name>" dir with no leaf yet) is rejected
    rather than risking a shape-shaped-like-a-leaf coincidence.
    """
    if path.suffix in (".http", ".msgpack", ".rev", ".lock") and not path.is_symlink():
        return None
    name_dir = _uv_index_name_dir(path, "wheels-v")
    if name_dir is None:
        return _uv_git_wheel_leaf_to_metadata(path)
    name = _normalize_name(name_dir.name)
    if not _VALID_PKG_NAME_RE.match(name):
        return None
    leaf = path.name
    # Candidate legacy "<name>-" prefixes. The directory holds the name in one
    # spelling and the leaf embeds it in the WHEEL FILENAME spelling, which
    # PEP 503/427 escape by collapsing every run of [-_.] to a single "_" — so
    # a dotted or hyphenated distribution ("zope.interface", "my-pkg") appears
    # in the leaf as "zope_interface"/"my_pkg". Trying only the raw directory
    # name and a naive "-"->"_" swap missed exactly those: for
    # wheels-v4/pypi/zope.interface/zope_interface-6.0-py3-none-any neither
    # candidate matched, so the UNSTRIPPED leaf was parsed and
    # _UV_WHEEL_INDEX_TAGS_RE matched it with version="zope_interface" (the
    # name itself read as the version, "6.0" absorbed as a build tag) — a
    # bogus OSV query and alert for a version that does not exist. The mirror
    # case (underscored dir, hyphenated leaf) matched nothing at all and
    # returned None: a silent miss. Bothinterface, backports.zoneinfo,
    # ruamel.yaml).
    escaped = _PKG_NORM_RE.sub("_", name_dir.name)
    for prefix in (
        name_dir.name + "-",
        name_dir.name.replace("-", "_") + "-",
        escaped + "-",
    ):
        if not leaf.startswith(prefix):
            continue
        stripped = leaf[len(prefix):]
        # Only adopt the stripped form if it actually matches one of the two
        # supported leaf schemas — otherwise this "prefix" was never a genuine
        # legacy name prefix at all, just a coincidence where the package's
        # OWN version (or a build-hash version prefix) happens to equal its
        # name (e.g. a package named "1" at version "1": leaf "1-py3-none-any"
        # strips to "py3-none-any", which has too few hyphen-separated fields
        # to match _UV_WHEEL_INDEX_TAGS_RE at all) Falling back to the
        # ORIGINAL, unstripped leaf lets the regexes below parse it correctly
        # instead.
        #
        # Deliberately keeps trying the remaining candidates rather than
        # breaking on the first one that merely string-matches: an earlier
        # version broke unconditionally, so a candidate that matched but did
        # not yield a parseable leaf shadowed a later candidate that would
        # have.
        if _UV_WHEEL_INDEX_TAGS_RE.match(stripped) or _UV_WHEEL_INDEX_BUILD_HASH_RE.match(stripped):
            leaf = stripped
            break
    tags_match = _UV_WHEEL_INDEX_TAGS_RE.match(leaf)
    if tags_match:
        return PackageMetadata(name=name, version=tags_match.group("version"), ecosystem="PyPI")
    if not _UV_WHEEL_INDEX_BUILD_HASH_RE.match(leaf):
        return None
    version = _version_from_archive_dist_info(path, name)
    if version is None:
        return None
    return PackageMetadata(name=name, version=version, ecosystem="PyPI")


def _version_from_archive_dist_info(path: Path, expected_name: str) -> str | None:
    """Resolve `path` (a uv wheels-v* index entry symlinked into archive-v0)
    and return the untruncated version from its "<name>-<version>.dist-info"
    entry, or None if the symlink is broken, doesn't resolve to a directory,
    or no matching .dist-info is found — see
    _uv_wheel_index_entry_to_metadata()'s docstring for why the build-hash
    leaf name alone can't be trusted for the version.

    `expected_name` guards against a .dist-info for some other package
    sitting alongside — shouldn't happen for a single-wheel archive-v0
    entry, but classification must still decline rather than guess if it
    ever does.
    """
    try:
        target = path.resolve(strict=True)
    except OSError:
        return None
    if not target.is_dir():
        return None
    try:
        entries = list(target.iterdir())
    except OSError:
        return None
    for entry in entries:
        m = _DISTINFO_RE.match(entry.name)
        if not m:
            continue
        if _normalize_name(m.group(1)) != expected_name:
            continue
        return m.group(2)
    return None


def _uv_git_wheel_leaf_to_metadata(path: Path) -> PackageMetadata | None:
    """Convert a uv wheels-v*/git/<url-digest>/<git-sha>/<wheel-filename-stem>
    index entry to PackageMetadata, or None if `path` doesn't sit at that
    exact shape.

    A wheel file committed directly to a Git repository (`pip install
    "pkg @ git+https://...#egg=pkg&path=dist/pkg-1.0-py3-none-any.whl"`,
    uv's BuiltDist::GitPath) is cached differently from every other index
    shape _uv_index_name_dir() recognises: uv-cache/src/wheel.rs's
    WheelCacheKind::Git enum-doc comment claims "wheels can't be delivered
    through Git", but that's stale — uv-distribution/src/
    distribution_database.rs's `BuiltDist::GitPath(wheel) =>` arm
    contradicts it directly, persisting the entry at exactly this shape:
    `cache.entry(CacheBucket::Wheels, WheelCache::Git(&wheel.url,
    git_sha).root(), wheel.filename.stem())` — the third argument, the
    leaf, is the WHEEL'S OWN FILENAME STEM, not a leaf under a "<name>"
    directory the way pypi/index/url are. Verified against a
    real isolated `uv pip install` of a wheel committed to a local git
    repo: wheels-v6/git/<16-hex URL digest>/<16-hex short git SHA>/
    <name>-<version>-<python>-<abi>-<platform> (a bare symlink into
    archive-v0, same as every other index shape), with a companion
    "<version>-<tags>.rev" pointer file (excluded by suffix in the caller,
    same as the other companion kinds — note its base name differs from
    the leaf's, since it's keyed by WheelFilename::cache_key() rather than
    the full stem, but the suffix check doesn't care).

    Since there's no name-bearing parent directory here — the name is only
    ever present in the leaf itself — this parses the leaf the same way a
    real *.whl file is parsed elsewhere in classify_cache_file(): append
    ".whl" back onto the stem and hand it to the shared PEP 427 filename
    parser, rather than duplicating that regex. If it doesn't parse as a
    valid wheel filename, declines rather than guessing.
    """
    parts = path.parts
    root_indices = [
        i for i, part in enumerate(parts)
        if part.startswith("wheels-v") and _UV_CACHE_SCHEMA_DIR_RE.match(part)
    ]
    matches_shape = False
    for root_idx in reversed(root_indices):
        rel = parts[root_idx + 1:]
        if (
            len(rel) == 4
            and rel[0] == "git"
            and _UV_CACHE_HASH_RE.match(rel[1])
            and _UV_CACHE_HASH_RE.match(rel[2])
        ):
            matches_shape = True
            break
    if not matches_shape:
        return None
    info = parse_wheel_filename(path.with_name(path.name + ".whl"))
    if info is None or not _VALID_PKG_NAME_RE.match(info.name):
        return None
    return PackageMetadata(name=info.name, version=info.version, ecosystem="PyPI")


def _uv_sdist_index_entry_to_metadata(path: Path) -> PackageMetadata | None:
    """Convert a uv sdists-v*/{pypi,index/<hash>}/<name>/<version> index entry
    to PackageMetadata. Unlike the wheel index, the leaf is a bare version —
    no tags to strip.

    Only paths sitting exactly at "pypi/<name>/<version>" or
    "index/<hash>/<name>/<version>" are classified — see
    _uv_index_name_dir(). sdists-v* also holds git/<hash>, path/<hash>, and
    editable/<hash> subtrees (locally-sourced sdists, not registry
    packages); without shape validation, a path.parent.name of "git" or a
    hex hash starting with a digit could otherwise be misread as a package
    name/version.
    """
    name_dir = _uv_index_name_dir(path, "sdists-v")
    if name_dir is None:
        return None
    name = _normalize_name(name_dir.name)
    if not _VALID_PKG_NAME_RE.match(name):
        return None
    version = path.name
    if not version or not version[0].isdigit():
        return None
    return PackageMetadata(name=name, version=version, ecosystem="PyPI")


def _fingerprint_distinfo(path: Path) -> str:
    """Return a fingerprint string for a dist-info directory."""
    m = _DISTINFO_RE.match(path.name)
    if m:
        return f"{_normalize_name(m.group(1))}-{m.group(2)}"
    return path.name


def _venv_targets(venv_root: Path) -> list[Path]:
    """Return [venv_root, site_packages] for a venv, or [venv_root] if pyvenv.cfg
    is invalid.  Returns [] if site_packages is None (venv not yet populated).
    """
    try:
        sp = venv_site_packages(venv_root)
    except ValueError:
        return [venv_root]
    return [venv_root, sp] if sp else []


class _ResolutionBlocked(Exception):
    """Raised by _strict_resolve() when a path cannot be resolved.

    Carries a ready-to-return PreRunResult so the single catch site can
    return it directly without any isinstance() checks.
    """

    def __init__(self, result: PreRunResult) -> None:
        super().__init__(result.message)
        self.result = result


def _strict_resolve(path: Path, label: str, hint: str, fields: dict[str, str]) -> Path:
    """Resolve *path* strictly, raising _ResolutionBlocked on any OSError.

    *fields* is an ordered mapping of display-name → value rendered as aligned
    ``key = value`` lines.  The OS error is appended automatically as a final
    field so callers never need to manage message formatting.

    OSError covers all CPython 3.6+ resolution failures: missing paths
    (ENOENT), permission denied (EACCES), symlink loops (ELOOP), and other
    platform-specific errno values.
    """
    try:
        return path.resolve(strict=True)
    except OSError as exc:
        if exc.strerror:
            err = f"[errno {exc.errno}] {exc.strerror}" if exc.errno is not None else exc.strerror
        else:
            err = f"{type(exc).__name__}: {exc}"
        all_fields = {**fields, "Error": err}
        width = max(len(k) for k in all_fields)
        field_lines = "\n".join(
            f"  {k:<{width}} = {v}" for k, v in all_fields.items()
        )
        raise _ResolutionBlocked(
            PreRunResult(
                ok=False,
                message=(
                    f"✗ Blocked — {label} could not be resolved "
                    f"(not found, permission error, or broken symlink):\n"
                    f"{field_lines}\n"
                    f"\n{hint}"
                ),
                required_flag="",
            )
        ) from exc


def venv_site_packages(venv_root: Path) -> Path | None:
    """Return the site-packages directory for a virtualenv.

    pyvenv.cfg's version is checked (a value that is not a version is refused) but does not
    choose among several ``lib/pythonX.Y``: an install can rewrite it while the interpreter keeps
    using its own directory, so it could point every scan at an empty decoy. The directory that
    holds packages is the one returned; ValueError when more than one does (which one Python uses
    cannot be told). With none populated, pyvenv.cfg's, else the first (a freshly created venv
    has exactly one).
    """
    wanted: Path | None = None
    cfg = venv_root / "pyvenv.cfg"
    if cfg.exists():
        try:
            for line in safe_read.read_text(cfg, errors="replace").splitlines():
                key, _, value = line.partition("=")
                if key.strip().lower() == "version":
                    parts = value.strip().split(".")[:2]
                    # Validate each component is purely numeric to prevent
                    # path traversal via a crafted pyvenv.cfg version field.
                    if not all(p.isdigit() for p in parts) or not parts:
                        msg = (
                            f"⚠ pyvenv.cfg in {venv_root} contains an invalid/unexpected "
                            f"version value {value.strip()!r} — cannot determine site-packages path. "
                            f"Python packages will not be scanned. This may indicate a tampered environment."
                        )
                        log.warning(msg)
                        raise ValueError(msg)
                    wanted = venv_root / "lib" / f"python{'.'.join(parts)}" / "site-packages"
                    break
        except ValueError:
            raise  # invalid version — let caller surface the warning
        except OSError as exc:
            msg = f"⚠ Could not read pyvenv.cfg in {venv_root}: {exc} — Python packages may not be scanned correctly."
            log.warning(msg)
            raise ValueError(msg) from exc
    candidates = sorted(venv_root.glob("lib/python*/site-packages"))
    if separate_lib64(venv_root):
        try:
            candidates += lib64_site_packages(venv_root)
        except OSError as exc:
            msg = (f"⚠ {venv_root / 'lib64'} cannot be listed ({exc.strerror or exc}); packages a Python whose "
                   "platlibdir is lib64 imports from it cannot be told apart from lib's. Python packages there "
                   "will not be scanned.")
            log.warning(msg)
            raise ValueError(msg) from exc
    populated = [c for c in candidates if _has_entries(c)]
    if len(populated) > 1:
        msg = (f"⚠ {venv_root} has packages under more than one interpreter's directory "
               f"({', '.join(str(c.relative_to(venv_root)) for c in populated)}); which one Python uses cannot be "
               "told from pyvenv.cfg, which an install can rewrite. Python packages there will not be scanned.")
        log.warning(msg)
        raise ValueError(msg)
    if populated:
        return populated[0]
    if wanted is not None and wanted in candidates:
        return wanted
    return candidates[0] if candidates else None


def separate_lib64(venv: Path) -> bool:
    """Whether *venv*'s lib64 is a directory of its own: a Python whose platlibdir is lib64
    (Fedora, RHEL) imports lib64/pythonX.Y/site-packages too. A venv normally has lib64 as a link
    to lib; a real one, or a link that leads anywhere else, is a second place packages load from."""
    lib64 = venv / "lib64"
    return lib64.is_dir() and os.path.realpath(lib64) != os.path.realpath(venv / "lib")


def lib64_site_packages(venv: Path) -> list[Path]:
    """Each ``lib64/python*/site-packages`` in *venv*, listed explicitly: OSError when lib64 cannot
    be listed (Path.glob() would skip it silently). An interpreter directory that cannot be
    searched is included, since what it holds cannot be told."""
    lib64 = venv / "lib64"
    with os.scandir(lib64) as it:
        names = sorted(e.name for e in it if e.name.startswith("python"))
    return [lib64 / n / "site-packages" for n in names
            if os.path.lexists(lib64 / n / "site-packages") or not os.access(lib64 / n, os.X_OK)]


def _named_or_every_env(root: Path, names: Sequence[str] | None) -> list[Path]:
    """``root/<name>`` for each of *names* that is one path component; every directory in *root*
    when *names* is None (a command whose environments only a build names)."""
    if names is not None:
        return [root / n for n in names if n and "/" not in n and n not in (".", "..")]
    try:
        return sorted(e for e in root.iterdir() if not e.name.startswith("."))
    except OSError:
        return []


def tool_env_problem(venv: Path) -> str | None:
    """Why the directories pa derives inside the tool environment *venv* (``bin``, ``lib``,
    ``lib64``, each ``lib/python*`` and ``lib64/python*`` and its ``site-packages``) must not be bound writable on their
    own: one of them resolves outside the environment. A link there, left by build code in an
    earlier run (the tools directory is writable then), would make whatever it names writable,
    since bwrap binds the link's target. *venv* itself must not be a link either: each path is
    checked against where the environment lies in its (resolved) tools directory, never against
    where a link would take it. None when every one resolves inside it, or *venv* does not exist
    yet."""
    if os.path.islink(venv):
        return (f"the tool environment {venv} is a link ({os.readlink(venv)}); pa run will not write through it "
                "(an earlier install may have left it: remove the link and reinstall the tool)")
    if not os.path.lexists(venv):
        return None
    paths = [venv / "bin", venv / "lib", venv / "lib64"]
    # venv_site_packages() searches a real lib64 as well as lib, so both levels beneath each are checked.
    # A lib that is a link is listed through the link: the paths beneath it are what gets bound, and a
    # link inside the environment can still lead to one that resolves outside it.
    for lib in (venv / "lib", venv / "lib64"):
        if not lib.is_dir():
            continue
        try:
            with os.scandir(lib) as it:
                for entry in it:
                    if entry.name.startswith(("python", "pypy")):
                        paths += [lib / entry.name, lib / entry.name / "site-packages"]
        except OSError as exc:
            return f"the environment {venv} cannot be listed ({exc.strerror or exc})"
    for p in paths:
        if os.path.lexists(p) and (problem := _resolves_outside(p, venv)) is not None:
            return problem
    return None


def _resolves_outside(path: Path, venv: Path) -> str | None:
    """Why *path*, inside the tool environment *venv*, must not be bound writable: it resolves
    outside the environment (bwrap binds a link's target). None when it resolves inside."""
    root = Path(os.path.realpath(venv.parent)) / venv.name
    real = Path(os.path.realpath(path))
    if real.is_relative_to(root):
        return None
    return (f"{path} in the tool environment {venv} resolves outside it ({real}) (an earlier install may "
            "have left it: remove the environment and reinstall the tool)")


def _has_entries(directory: Path) -> bool:
    """Whether *directory* holds anything; one that cannot be read counts as holding something."""
    try:
        with os.scandir(directory) as it:
            return next(it, None) is not None
    except OSError:
        return True


# Matches scp-style git@host:path — colon (not slash) after hostname
# distinguishes this from HTTPS URLs like git+https://git@host/path which are
# NOT SSH.
_SCP_SSH_RE = re.compile(r"git@[^/:]+:[^/]")


def _is_ssh_vcs_url(s: str) -> bool:
    return (
        "git+ssh://" in s
        or "ssh://" in s
        or bool(_SCP_SSH_RE.search(s))
    )


def _req_file_has_ssh(path: Path, visited: set[Path]) -> bool:
    path = path.resolve()
    if path in visited:
        return False
    visited.add(path)
    try:
        lines = safe_read.read_text(path, errors="replace").splitlines()
    except OSError:
        return False
    from packagealert.parsers.lockfiles import _req_include
    base = path.parent
    for line in lines:
        line = _PIP_COMMENT_RE.sub("", line).strip()
        if not line:
            continue
        if _is_ssh_vcs_url(line):
            return True
        include = _req_include(line)
        if include and _req_file_has_ssh(base / include, visited):
            return True
    return False


def _has_ssh_vcs_deps(parsed: Any, cwd: Path) -> bool:
    if parsed is None:
        return False
    if any(_is_ssh_vcs_url(p if isinstance(p, str) else p.name) for p in parsed.packages):
        return True
    if parsed.manager == "pipenv":
        candidates: list[Path] = [cwd / "Pipfile.lock"]
        for path in candidates:
            try:
                if _is_ssh_vcs_url(safe_read.read_text(path, errors="replace")):
                    return True
            except OSError:
                pass
    elif parsed.manager in ("pip", "uv", "uv-project"):
        if parsed.req_files:
            roots = [cwd / f for f in parsed.req_files]
        elif not parsed.packages:
            roots = sorted(cwd.glob("requirements*.txt"))
        else:
            roots = []
        visited: set[Path] = set()
        for root in roots:
            if _req_file_has_ssh(root, visited):
                return True
    return False


def _find_venv_root(scan_targets: list[Path]) -> Path | None:
    for target in scan_targets:
        candidate = target.parent.parent.parent
        if (candidate / "pyvenv.cfg").exists():
            return candidate
    return None


def _find_pipenv_venv(cwd: Path) -> Path | None:
    try:
        result = subprocess.run(
            ["pipenv", "--venv"],
            capture_output=True, text=True, cwd=cwd, check=False,
        )
        if result.returncode == 0:
            venv = Path(result.stdout.strip())
            if venv.exists():
                return venv
    except FileNotFoundError:
        pass
    return None


def _pipenv_venv_dir() -> Path:
    """Return the pipenv external venv root (WORKON_HOME or default).

    If WORKON_HOME is set but resolves outside $HOME, fall back to the default
    so that values like ``WORKON_HOME=/`` cannot expand the external-venv allowlist
    to the entire filesystem.
    """
    home = Path.home()
    default = home / ".local" / "share" / "virtualenvs"
    workon = os.environ.get("WORKON_HOME")
    if not workon:
        return default
    expanded = Path(workon).expanduser()
    if not expanded.is_absolute():
        log.debug("WORKON_HOME=%r is a relative path; using default pipenv venv dir", workon)
        return default
    candidate = expanded.resolve(strict=False)
    if candidate == home or candidate.is_relative_to(home):
        return candidate
    log.debug("WORKON_HOME=%r resolves outside $HOME; using default pipenv venv dir", workon)
    return default


def _pyenv_versions_dir() -> Path:
    """Return the pyenv versions directory (PYENV_ROOT/versions or default).

    If PYENV_ROOT resolves outside $HOME, fall back to the default so that
    values like ``PYENV_ROOT=/`` cannot expand the external-venv allowlist.
    """
    home = Path.home()
    default = home / ".pyenv" / "versions"
    pyenv_root = os.environ.get("PYENV_ROOT")
    if not pyenv_root:
        return default
    expanded = Path(pyenv_root).expanduser()
    if not expanded.is_absolute():
        log.debug("PYENV_ROOT=%r is a relative path; using default pyenv versions dir", pyenv_root)
        return default
    candidate = expanded.resolve(strict=False)
    if candidate == home or candidate.is_relative_to(home):
        return candidate / "versions"
    log.debug("PYENV_ROOT=%r resolves outside $HOME; using default pyenv versions dir", pyenv_root)
    return default


def _looks_like_venv(resolved: Path) -> bool:
    """Return True if *resolved* looks like a real virtualenv.

    Checks that pyvenv.cfg contains a 'home' key (required by PEP 405 for all
    compliant venv creators) and that bin/python or bin/activate exists.  An
    attacker-controlled directory is unlikely to satisfy both conditions.
    """
    cfg = resolved / "pyvenv.cfg"
    try:
        text = safe_read.read_text(cfg, errors="replace")
    except OSError:
        return False
    has_home = any(
        line.split("=", 1)[0].strip().lower() == "home"
        for line in text.splitlines()
        if "=" in line
    )
    if not has_home:
        return False
    bin_dir = resolved / "bin"
    return (bin_dir / "python").exists() or (bin_dir / "activate").exists()


def _is_external_managed_venv(resolved: Path) -> bool:
    """Return True if *resolved* (an already-resolved absolute path) is under a known
    external venv manager's directory AND structurally resembles a real virtualenv.

    Callers must pass a resolved path — this function does not call resolve() itself,
    both to avoid redundant filesystem operations and to keep path comparisons consistent
    with the resolved candidate roots built here.

    Covers pyenv-virtualenv, pipenv (WORKON_HOME), and virtualenvwrapper so that
    pa does not block these when VIRTUAL_ENV points outside the project root.

    Pipenv's external dir is only treated as managed when PIPENV_VENV_IN_PROJECT is
    not set — if it is set, the venv is expected inside the project tree, so an
    outside location should still be blocked.

    Validation requires pyvenv.cfg to contain a 'home' key (PEP 405 mandatory field)
    and bin/python or bin/activate to exist, making it hard to spoof with a bare
    directory planted under the managed root.
    """
    try:
        if not _looks_like_venv(resolved):
            return False
        candidates = [_pyenv_versions_dir().resolve()]
        if not os.environ.get("PIPENV_VENV_IN_PROJECT"):
            candidates.append(_pipenv_venv_dir().resolve())
        return any(resolved.is_relative_to(c) for c in candidates)
    except (ValueError, OSError):
        return False


# Why a pipx checkout overlapping pipx's home is not bound writable for an install or rebuild.
_PIPX_CHECKOUT_WHY = "whose shared libraries pa run keeps read-only and whose venvs it snapshots"


# pipx's own settings, passed to a sandboxed pipx command as the user set them, so it builds
# and links as it would outside the sandbox (PIPX_DEFAULT_PYTHON picks the interpreter a
# reinstall rebuilds the venv with), and picks the interpreters the host checked the owners of
# (_pipx_owner_checked() reads the fetch settings from this process's environment).
_PIPX_VALUE_SETTINGS = ("PIPX_DEFAULT_PYTHON", "PIPX_DEFAULT_BACKEND", "PIPX_FETCH_PYTHON", "PIPX_FETCH_MISSING_PYTHON")


def _forward_pipx_settings(sandbox_env: dict[str, str], home_ro: list[Path]) -> None:
    """Pass the pipx settings the user set into a sandboxed pipx command: its default Python
    and backend as set, and its directories as pipx resolves them, bounded to $HOME
    (process_args), never as a raw ``--env`` value. A shared-libraries directory it names is
    shown read-only."""
    from packagealert.parsers.process_args import (
        _pipx_bin_dir,
        _pipx_man_dir,
        _pipx_shared_libs,
    )

    for name in _PIPX_VALUE_SETTINGS:
        if value := os.environ.get(name):
            sandbox_env[name] = value
    for name, resolve in (("PIPX_BIN_DIR", _pipx_bin_dir), ("PIPX_MAN_DIR", _pipx_man_dir),
                          ("PIPX_SHARED_LIBS", _pipx_shared_libs)):
        if os.environ.get(name):
            sandbox_env[name] = str(resolve())
    shared = _pipx_shared_libs()
    if "PIPX_SHARED_LIBS" in sandbox_env and shared.is_dir() and shared not in home_ro:
        home_ro.append(shared)


def _pipx_prunable_venvs(manifest: Path, cwd: Path, venvs: Path) -> list[Path]:
    """The venvs ``pipx manifest sync --prune`` uninstalls: each under *venvs* whose name is not
    an environment the manifest (relative to *cwd*) declares, i.e. a key of its
    ``dependency-groups`` (pipx's commands/manifest.py _prune_environments()). Read before the
    run, as pipx reads it before any build code runs; none when it cannot be read as one."""
    try:
        data = tomllib.loads(safe_read.read_text(manifest if manifest.is_absolute() else cwd / manifest))
    except (OSError, UnicodeDecodeError, ValueError):
        return []
    groups = data.get("dependency-groups")
    names = entry_names(venvs)
    if not isinstance(groups, dict) or not groups or names is None:
        return []
    return [venvs / n for n in names if not n.startswith(".") and n not in groups]


def _pipx_writes(parsed: Any) -> list[str]:
    """The directories of pipx's a pipx command writes that its others only read (ParsedInstall's
    ``pipx_writes``), keeping only the names pa knows."""
    if getattr(parsed, "manager", None) != "pipx":
        return []
    names = getattr(parsed, "pipx_writes", None)
    return [n for n in names if n in ("shared", "py")] if isinstance(names, list) else []


def _pipx_write_dir(name: str) -> Path:
    """Where pipx keeps the directory *name* of ``pipx_writes``, as pipx resolves it."""
    from packagealert.parsers.process_args import _pipx_home, _pipx_shared_libs

    return _pipx_shared_libs() if name == "shared" else _pipx_home() / name


def _pipx_write_problem(name: str, d: Path) -> str | None:
    """Why the ``pipx_writes`` directory *d* must not be bound writable: it is a link (bwrap would
    make its target writable), or, for the shared libraries (a venv), a path pa binds inside them
    resolves outside them."""
    if name == "shared":
        return tool_env_problem(d)
    if os.path.islink(d):
        return f"pipx's {d} is a link ({os.readlink(d)}); pa run will not write through it"
    return None


def _pipx_venvs_dir() -> Path:
    from packagealert.parsers.process_args import _pipx_home
    return _pipx_home() / "venvs"


def _pipx_owner_checked(parsed: Any, cwd: Path) -> tuple[list[Path], bool]:
    """The paths pipx 1.19.3 and later refuse to use unless only root and the user can change them
    (SandboxTargets.owner_checked): its home, venvs and shared libraries, the Python and
    site-packages (_site_packages_dirs()) of each environment the command uses, the shared
    libraries' Python, and, for a command that creates
    environments (install-all and upgrade --install among them, ParsedInstall.pipx_creates_envs)
    or names an interpreter, the interpreter it creates them with: each --python given as a path or a
    command on the PATH (_pipx_python_commands(): each one there), else PIPX_DEFAULT_PYTHON, else the one pipx
    itself runs on (its executable's ``#!`` line); and what an install-all spec file names
    (_pipx_spec_paths()). And whether that is every path it may check: not when an interpreter
    is found some other way (``--python 3.12`` through a Python manager), pipx's own cannot be
    read, the spec file cannot, or an environment's site-packages cannot be listed, which
    SandboxTargets.owner_checks_incomplete must then say,
    since under the overflow uid what another account owns would look like the user's."""
    from packagealert.parsers.process_args import _pipx_home, _pipx_shared_libs

    venvs = _pipx_venvs_dir()
    shared = _pipx_shared_libs()
    paths = [_pipx_home(), venvs, shared, shared / "bin" / "python"]
    complete = True
    if isinstance(spec := getattr(parsed, "pipx_spec_file", None), str):
        if (named := _pipx_spec_paths(cwd / spec, venvs)) is None:
            complete = False
        else:
            paths += [p for p in named if p not in paths]
    if getattr(parsed, "extra_write_home_dirs", None):
        for env in _named_or_every_env(venvs, _tool_venv_names(parsed)):
            paths.append(env / "bin" / "python")
            try:
                paths += [p for p in _site_packages_dirs(env) if p not in paths]
            except OSError:
                complete = False
    if _pipx_writes_bin_dir(parsed):
        # pipx removes a launcher or manual page only when no other account can change the
        # way to it (commands/common.py _can_remove_resource()), so these directories and the
        # ``man*`` ones in the man directory are checked as the rest are.
        from packagealert.parsers.process_args import _pipx_bin_dir, _pipx_man_dir

        man = _pipx_man_dir()
        try:
            dirs = [_pipx_bin_dir(), man, *(sorted(man.glob("man*")) if man.is_dir() else [])]
        except OSError:
            dirs, complete = [_pipx_bin_dir(), man], False
        paths += [d for d in dirs if d not in paths]
    # An interpreter given on any command is checked too, whether or not pipx uses it there.
    if (getattr(parsed, "writable_tool_home", None) is None and not _pipx_writes(parsed)
            and getattr(parsed, "pipx_creates_envs", False) is not True and not getattr(parsed, "pipx_pythons", None)):
        return paths, complete
    pythons = [p for p in getattr(parsed, "pipx_pythons", None) or [] if isinstance(p, str) and p]
    named = bool(pythons)
    fetch = _pipx_fetch_python(parsed)
    if not pythons and (default := os.environ.get("PIPX_DEFAULT_PYTHON")):
        pythons = [default]
    for python in pythons:
        if named and fetch == "always":
            # pipx takes a standalone build from its cache for a version given with --python, and
            # refuses a path (interpreter.py find_python_interpreter()).
            paths.append(_pipx_standalone_python(python))
        elif "/" in python:
            paths.append(cwd / Path(python).expanduser())
        elif found := _pipx_python_commands(python):
            paths += [p for p in found if p not in paths]
        elif named and fetch == "missing" and not _on_path("py"):
            paths.append(_pipx_standalone_python(python))
        else:
            complete = False
    if not pythons:
        if (own := _shebang_interpreters(getattr(parsed, "venv_exe", None))) is not None:
            paths += [p for p in own if p not in paths]
        else:
            complete = False
    return paths, complete


# pipx's FetchPythonOptions, from --fetch-python (or --fetch-missing-python), else PIPX_FETCH_PYTHON,
# else PIPX_FETCH_MISSING_PYTHON (_env_parsing.py compute_fetch_python()).
_PIPX_FALSE_WORDS = frozenset({"", "0", "false", "f", "no", "n", "off"})
# The Python minors pipx 1.19.3 looks for, newest first, when a package's requires-python rules out
# the interpreter it would use (requires_python.py _candidate_versions(): 3.15 down to its minimum).
_PIPX_FALLBACK_MINORS = tuple(f"3.{minor}" for minor in range(15, 10, -1))


def _pipx_fetch_python(parsed: Any) -> str:
    """When pipx fetches a standalone Python: ``never``, ``missing`` or ``always``."""
    if isinstance(value := getattr(parsed, "pipx_fetch_python", None), str) and value:
        return value
    if value := os.environ.get("PIPX_FETCH_PYTHON"):
        return value
    missing = os.environ.get("PIPX_FETCH_MISSING_PYTHON", "").strip().lower() not in _PIPX_FALSE_WORDS
    return "missing" if missing else "never"


def _pipx_standalone_python(version: str) -> Path:
    """The interpreter of the standalone build pipx keeps in its cache for *version*
    (standalone_python.py download_python_build_standalone(): ``<home>/py/<version>/bin/python3``,
    a leading ``python`` or ``cpython`` dropped), which it reuses once fetched."""
    from packagealert.parsers.process_args import _pipx_home

    return _pipx_home() / "py" / re.sub(r"[c]?python", "", version) / "bin" / "python3"


def _pipx_fallback_interpreters(parsed: Any) -> tuple[list[Path], bool]:
    """The interpreters a pipx command that creates environments without ``--python`` may use
    instead of its own when a package's requires-python rules that out (commands/install.py
    _supported_python(), requires_python.py interpreter_for()): each ``python3.X`` on the PATH
    for the minors pipx tries (_on_path()), and, when it may fetch one, the standalone build it
    would keep for each (_pipx_standalone_python()). Which one, if any, depends on the package,
    so these are SandboxTargets.owner_checked_fallbacks. With whether that is all of them: not
    when a ``py`` launcher on the PATH may pick one pa cannot name."""
    if getattr(parsed, "pipx_pythons", None):
        return [], True
    if (getattr(parsed, "writable_tool_home", None) is None and not _pipx_writes(parsed)
            and getattr(parsed, "pipx_creates_envs", False) is not True):
        return [], True
    fetch = _pipx_fetch_python(parsed)
    paths: list[Path] = []
    for minor in _PIPX_FALLBACK_MINORS:
        paths += [p for p in _on_path(f"python{minor}") if p not in paths]
        if fetch != "never":
            paths.append(_pipx_standalone_python(minor))
    return paths, not _on_path("py")


def _pipx_writes_bin_dir(parsed: Any) -> bool:
    """Whether a pipx command writes its bin directory (it exposes or removes apps)."""
    from packagealert.parsers.process_args import _pipx_bin_dir

    return _pipx_bin_dir() in (getattr(parsed, "extra_write_home_dirs", None) or [])


def _pipx_exposed_by_others(parsed: Any) -> bool:
    """Whether running a pipx command that exposes apps as the overflow uid would let it remove a
    launcher or manual page that is not the user's: pipx 1.19.3 and later remove one only when the
    user owns it (commands/common.py _can_remove_resource(): root's does not count), and under
    the overflow uid root's would look like the user's. True when its bin directory, its man
    directory or one of the ``man*`` directories in it (each followed when a link, as pipx resolves
    them and the sandbox binds their targets) holds an entry the user does not own, or cannot be
    listed; False for a command that does not write its bin directory."""
    from packagealert.parsers.process_args import _pipx_bin_dir, _pipx_man_dir

    if not _pipx_writes_bin_dir(parsed):
        return False
    me = os.geteuid()
    man = _pipx_man_dir()
    try:
        dirs = [_pipx_bin_dir(), man, *(sorted(man.glob("man*")) if man.is_dir() else [])]
        for d in dirs:
            try:
                names = os.listdir(d)
            except (FileNotFoundError, NotADirectoryError):
                continue  # none, or removed meanwhile: nothing of another's in it
            for name in names:
                try:
                    if (d / name).lstat().st_uid != me:
                        return True
                except FileNotFoundError:
                    continue  # removed meanwhile; the others are still checked
    except OSError:
        return True
    return False


def _site_packages_dirs(env: Path) -> list[Path]:
    """Each site-packages directory of the environment *env* (``lib*/*/site-packages``:
    python3.12, pypy3.10), as named and resolved: pipx 1.19.3 and later check the owners of an
    app's (resolved) before pointing it at the shared libraries (shared_libs.py
    write_shared_pth()). None when *env* does not exist. OSError when a directory on the way
    cannot be listed or searched, which a glob would skip without saying so."""
    def listing(directory: Path) -> list[str]:
        try:
            return sorted(os.listdir(directory))
        except (FileNotFoundError, NotADirectoryError):
            return []  # none, a file, or removed meanwhile

    out: list[Path] = []
    for lib in (env / n for n in listing(env) if n.startswith("lib")):
        for version in listing(lib):
            found = lib / version / "site-packages"
            try:
                found.lstat()
            except (FileNotFoundError, NotADirectoryError):
                continue
            out += [p for p in (found, Path(os.path.realpath(found))) if p not in out]
    return out


def _pipx_spec_paths(spec: Path, venvs: Path) -> list[Path] | None:
    """The local paths the ``pipx install-all`` spec file *spec* may name (ownership.named_paths()):
    pipx 1.19.3 and later check the owners of the sources, interpreters and pip arguments it
    replays from each entry, relative ones in the entry's venv. None when it cannot be read
    (nested too deeply included) or what it names cannot be parsed."""
    from packaging.utils import canonicalize_name

    from packagealert.sandbox import ownership

    try:
        data = json.loads(safe_read.read_text(spec) or "null")
        entries = data.get("venvs") if isinstance(data, dict) else None
        out = ownership.named_paths(_json_strings(data), venvs)
        for name, entry in entries.items() if isinstance(entries, dict) else ():
            envs = [venvs / str(name)]
            main = entry.get("metadata", {}).get("main_package") if isinstance(entry, dict) else None
            if isinstance(main, dict) and isinstance(package := main.get("package"), str):
                envs.append(venvs / canonicalize_name(f"{package}{main.get('suffix') or ''}"))
            for env in envs:
                out += [p for p in ownership.named_paths(_json_strings(entry), env) if p not in out]
    except (OSError, ValueError, RecursionError, AttributeError):
        return None
    return out


def _pipx_python_commands(python: str) -> list[Path]:
    """The commands on the PATH pipx 1.19.3 and later may run for ``--python`` *python* when it
    is not a path (interpreter.py find_python_interpreter()): a name that is not a version as it
    is, and a final release's version by the command of its major and minor (``3.14.0`` is
    ``python3.14``); each one on the PATH (_on_path()). None when there is none; pipx then asks
    a Python manager or fetches one."""
    from packaging.version import InvalidVersion, Version

    try:
        version = Version(python)
    except InvalidVersion:
        return _on_path(python)
    if version.epoch or version.is_devrelease or version.is_postrelease or version.is_prerelease:
        return []
    return _on_path(f"python{'.'.join(python.split('.')[:2])}")


def _on_path(name: str) -> list[Path]:
    """Each executable named *name* in a directory on the PATH, in order, up to the first the
    sandbox certainly shows, with every link it leads through (``_sandbox_shows_through_links()``). The sandbox passes the same
    PATH on but hides the home and /tmp behind a tmpfs, so the command it runs may be a later
    one than the host would run, though never one past a directory it shows."""
    if "/" in name or not name:
        return []
    out: list[Path] = []
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory or ".") / name
        if candidate not in out and candidate.is_file() and os.access(candidate, os.X_OK):
            out.append(candidate)
            if _sandbox_shows_through_links(candidate):
                break
    return out


def _sandbox_shows_through_links(path: Path) -> bool:
    """Whether the sandbox shows *path* and every link on the way to what it names, one in an
    ancestor included (_sandbox_shows(); ownership._locations() walks them as pipx does): a link
    the sandbox hides is broken there, whatever directory it is reached from."""
    from packagealert.sandbox import ownership

    if not _sandbox_shows(path):
        return False
    for location, status, _ in ownership._locations(path):
        if status is None or (stat.S_ISLNK(status.st_mode) and not _sandbox_shows(location)):
            return False
    return True


def _sandbox_shows(directory: Path) -> bool:
    """Whether the running command's sandbox shows *directory* as the host has it, judged as
    written and resolved, from the layout the runner settles before the plugins are asked
    (``SANDBOX_*`` in packagealert.parsers.process_args): it lies outside /tmp, the home and
    each ``sandbox.extra_tmpfs`` directory (each covered by an empty tmpfs), or in a read-only
    bind that shows part of them again (the runtime installations, ``sandbox.extra_ro_paths``),
    and under none of the plugins' hidden paths or the log directories laid over afterwards.
    False outside a sandboxed command, where that layout is not known."""
    from packagealert.parsers.process_args import (
        SANDBOX_ENV,
        SANDBOX_HIDDEN,
        SANDBOX_HOME_VISIBLE,
        SANDBOX_POST_RO_TMPFS,
        SANDBOX_TMPFS,
    )

    if SANDBOX_ENV.get() is None:
        return False

    def both(paths: Iterable[Path]) -> set[Path]:
        return {q for p in paths for q in (p.absolute(), p.resolve())}

    try:
        forms = both([directory])
        covered = both([Path.home(), Path("/tmp"), *SANDBOX_TMPFS.get()])
        shown = both(SANDBOX_HOME_VISIBLE.get())
        overlaid = both([*SANDBOX_HIDDEN.get(), *SANDBOX_POST_RO_TMPFS.get()])
    except (OSError, RuntimeError):
        return False

    def under(path: Path, dirs: set[Path]) -> bool:
        return any(path.is_relative_to(d) for d in dirs)

    return all(not under(f, overlaid) and (not under(f, covered) or under(f, shown)) for f in forms)


def _pipx_recorded_paths(venvs: Path) -> tuple[list[Path], bool]:
    """Each app's record, and the local paths it may name: its sources, the interpreter it was
    made with, the locations its recorded pip arguments name (relative ones in its venv, where
    pipx resolves them), generously (ownership.named_paths()). The records are each app's
    ``<venvs>/<app>/pipx_metadata.json`` and each recovery record ``<venvs>/.<app>.txn`` an
    interrupted pipx 1.19.3 or later left, which pipx reads in its place when it is a regular file,
    and those of the venvs an interrupted reinstall left backed up in pipx's trash (``.trash`` or
    ``trash`` beside the venvs directory), which pipx restores, each such backup included, since
    pipx checks its owner before restoring it, with its Python and site-packages, which pipx
    then uses. pipx 1.19.3 and later check the owners of those it
    replays. With whether that is all of them:
    not when the venvs directory cannot be listed, or a record exists but cannot be read (nested
    too deeply included) or what it names cannot be parsed; the other records' paths stand."""
    from packagealert.sandbox import ownership

    complete = True
    records = [(env / "pipx_metadata.json", env) for env in _named_or_every_env(venvs, None)]
    try:
        recovery = sorted(e for e in venvs.iterdir() if e.name.startswith(".") and e.name.endswith(".txn"))
    except FileNotFoundError:
        recovery = []
    except OSError:
        recovery, complete = [], False
    records += [(r, venvs / r.name[1:].removesuffix(".txn")) for r in recovery]
    out: list[Path] = []
    for trash in (venvs.parent / ".trash", venvs.parent / "trash"):
        try:
            backups = _pipx_pending_backups(trash)
        except OSError:
            complete = False
            continue
        for app, backup in backups:
            try:  # pipx runs the restored venv: its Python and site-packages, as for an app's
                env_paths = [backup / "bin" / "python", *_site_packages_dirs(backup)]
            except OSError:
                env_paths, complete = [], False
            out += [p for p in [backup, *env_paths] if p not in out]
            records.append((backup / "pipx_metadata.json", venvs / app))
    for record, env in records:
        try:
            if not os.path.lexists(record) or (record.suffix == ".txn" and (record.is_symlink() or not record.is_file())):
                continue
            data = json.loads(safe_read.read_text(record, follow_symlinks=False) or "null")
            named = ownership.named_paths(_json_strings(data), env)
        except (OSError, ValueError, RecursionError):
            complete = False
            if record not in out:
                out.append(record)  # pipx checks its owner before reading it
            continue
        out += [p for p in [record, *named] if p not in out]
    return out, complete


def _pipx_pending_backups(trash: Path) -> list[tuple[str, Path]]:
    """Each venv an interrupted reinstall left backed up in pipx's trash *trash* that pipx 1.19.3
    and later restore (commands/transaction.py _pending_reinstall_backups()), with the app it is
    restored to: a directory, not a link, named ``<app>-<random>-pipx-recovery`` without a
    ``<app>-<random>.pipx-complete`` beside it, or ``<app>-<random>-pipx-backup`` with a
    ``<app>-<random>.pipx-backup`` or ``.pipx-publish`` beside it. None from a trash that is a
    link or no directory. OSError when it cannot be listed."""
    if trash.is_symlink() or not trash.is_dir():
        return []
    out: list[tuple[str, Path]] = []
    for entry in sorted(trash.iterdir()):
        name = entry.name
        if entry.is_symlink() or not entry.is_dir():
            continue
        if name.endswith("-pipx-recovery"):
            stem = name.removesuffix("-pipx-recovery")
            if (trash / f"{stem}.pipx-complete").is_file():
                continue
        elif name.endswith("-pipx-backup"):
            stem = name.removesuffix("-pipx-backup")
            if not any((trash / f"{stem}.pipx-{kind}").is_file() for kind in ("backup", "publish")):
                continue
        else:
            continue
        if (app := stem.rpartition("-")[0]) not in ("", ".", ".."):
            out.append((app, entry))
    return out


def _json_strings(value: object) -> Iterator[str]:
    """Every string in the JSON value *value*, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _json_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _json_strings(item)


# The names a Python interpreter goes by: python, python3, python3.12, python3.13t, pypy3.10.
_PYTHON_INTERPRETER = re.compile(r"(?:python|pypy)(?:\d+(?:\.\d+)?t?)?\Z")


def _shebang_interpreters(exe: object) -> list[Path] | None:
    """The absolute Python interpreters the ``#!`` line of the executable *exe* may name: of *exe*
    when a path (a relative one in the working directory, where pa run starts it), else of each executable of that name on the PATH (_on_path()), since the
    sandbox may hide the one the host would run; through ``env``, each Python of that name on
    the PATH. None when there is none, or one cannot be read or names something not named as a
    Python, as for a wrapper whose own interpreter is a shell (``#!/bin/bash`` then ``exec
    /srv/py/bin/python -m pipx``), since what it runs is not known. A package-alert shim's is
    that of the original it replaced (its ``.__pa_real`` sibling), which is what pa run starts."""
    if not isinstance(exe, str) or not exe:
        return None
    out: list[Path] = []
    for candidate in [os.path.abspath(exe)] if "/" in exe else [str(p) for p in _on_path(exe)]:
        found = _shebang_paths(candidate)
        if not found or not all(_PYTHON_INTERPRETER.match(f.name) for f in found):
            return None
        out += [f for f in found if f not in out]
    return out or None


def _shebang_paths(found: str) -> list[Path]:
    """The absolute interpreters the ``#!`` line of the executable at *found* names
    (_shebang_interpreters()): through ``env`` each of that name on the PATH, and through the
    ``sh`` launcher pip and uv write for a long interpreter path. Empty when it names none."""
    try:
        resolved = Path(found).resolve()
    except (OSError, RuntimeError):
        resolved = Path(found)
    if os.path.lexists(real := resolved.with_name(f"{resolved.name}.__pa_real")):
        found = str(real)
    try:
        with safe_read.open_regular(found) as fh:
            line, following = fh.readline(4096), fh.readline(4096)
    except OSError:
        return []
    if not line.startswith(b"#!"):
        return []
    words = line[2:].decode("utf-8", "replace").split()
    if not words or not words[0].startswith("/"):
        return []
    if Path(words[0]).name == "env" and len(words) > 1:
        return _on_path(words[1])
    if Path(words[0]).name == "sh":
        # The launcher pip and uv write for an interpreter path too long for a #! line, whose
        # next line is: '''exec' "/path/to/python" "$0" "$@"
        # (the path quoted when it holds a space).
        match = re.match(rb"'''exec' (?:\"([^\"]+)\"|'([^']+)'|([^\s\"']+))", following)
        named = next((g for g in match.groups() if g), b"") if match else b""
        return [Path(named.decode("utf-8", "replace"))] if named.startswith(b"/") else []
    return [Path(words[0])]


def _safe_tool_name(name: str) -> bool:
    """Return True if *name* is a safe single-component directory name.

    Rejects anything containing path separators or traversal sequences so that
    ``venvs_dir / name`` cannot escape the intended venvs directory.
    """
    if not name or name in (".", ".."):
        return False
    p = Path(name)
    return p.name == name


def _tool_name_from_spec(spec: str, ecosystem: str) -> str | None:
    """Extract the bare tool/package name from a raw spec string.

    Strips version pins (``==3.2.1``), extras (``[dev]``), and other PEP 508
    decorations so that ``pipx install httpie==3.2.1`` maps to the venv name
    ``httpie`` rather than the non-existent ``httpie==3.2.1``.

    Returns None for empty or unparseable specs.
    """
    from packagealert.parsers.process_args import parse_package_spec
    name, _ = parse_package_spec(spec, ecosystem)
    return name or None


def _tool_venv_names(parsed: Any, warnings: list[str] | None = None) -> list[str] | None:
    """The tool environments under the command's venvs directory: for pipx, every venv the parser
    named as pipx names it (``pipx_venvs``); for another tool manager, the one its spec or target
    names. None when there is no usable name, or one is unsafe as a single path component: the
    caller then treats the whole venvs directory, which fails closed."""
    if getattr(parsed, "manager", None) == "pipx":
        names = getattr(parsed, "pipx_venvs", None)
        names = list(names) if isinstance(names, list) and names else None
    else:
        raw_spec = parsed.packages[0] if parsed.packages else None
        tool_name = getattr(parsed, "target_env_name", None) or (
            _tool_name_from_spec(raw_spec, parsed.ecosystem) if raw_spec else None
        )
        names = [tool_name] if tool_name else None
    for name in names or []:
        if not _safe_tool_name(name):
            msg = f"⚠ Tool name {name!r} is an unsafe path component (separators or traversal sequences) — ignoring."
            log.warning("%s", msg)
            if warnings is not None:
                warnings.append(msg)
            return None
    return names


def _venv_scan_targets(parent: Path, names: list[str]) -> list[tuple[Path, Path | None]]:
    """``(venv, site-packages)`` for each environment among the entries *names* of *parent*, with
    None for one that cannot be scanned safely (_safe_site_packages()). Entries that are not
    directories (pipx's ``.<name>.lock`` files) and hidden ones are not environments and are left
    out."""
    try:
        real_parent = parent.resolve(strict=True)
    except (OSError, RuntimeError):
        return [(parent / n, None) for n in names if not n.startswith(".")]
    out: list[tuple[Path, Path | None]] = []
    for name in names:
        if name.startswith(".") or "/" in name or name in ("", "..", "."):
            continue
        venv = parent / name
        if venv.is_symlink():
            out.append((venv, None))
            continue
        if not venv.is_dir():
            continue
        out.append((venv, _safe_site_packages(venv, real_parent / name)))
    return out


def _safe_site_packages(venv: Path, real_venv: Path) -> Path | None:
    """*venv*'s site-packages (*real_venv* its resolved path), or None when it cannot be scanned
    safely: its site-packages cannot be found, or is a link or resolves outside the venv."""
    try:
        site = venv_site_packages(venv)
    except ValueError:
        return None
    if site is None:
        return None
    try:
        real_site = site.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return None if site.is_symlink() or not real_site.is_relative_to(real_venv) else site


def _find_site_packages(parsed: Any, cwd: Path) -> Path | None:
    if parsed is None:
        return None
    if parsed.venv_exe:
        from packagealert.parsers.process_args import derive_site_packages
        sp = derive_site_packages(parsed.venv_exe)
        if sp and sp.exists():
            return sp
    if parsed.manager in ("pip", "pipenv", "uv"):
        venv_env = os.environ.get("VIRTUAL_ENV")
        if venv_env:
            sp = venv_site_packages(Path(venv_env))
            if sp:
                return sp
    if parsed.manager == "pipenv" and not os.environ.get("PIPENV_VENV_IN_PROJECT"):
        pipenv_venv = _find_pipenv_venv(cwd)
        if pipenv_venv:
            sp = venv_site_packages(pipenv_venv)
            if sp:
                return sp
    for name in (".venv", "venv"):
        sp = venv_site_packages(cwd / name)
        if sp:
            return sp
    return None


# ---------------------------------------------------------------------------
# PythonLanguage
# ---------------------------------------------------------------------------

# Options whose value is a local source installed in editable mode (uv tool install takes
# --with-editable as well as --editable).
_EDITABLE_OPTIONS = ("-e", "--editable", "--with-editable")


class PythonLanguage:
    """Language module for Python / pip / uv / pipenv."""

    name: str = "python"
    # Not annotated ClassVar: LanguageBase declares these as read-only
    # properties (to admit both class-level and per-instance implementers -
    # see base.py), and pyright only accepts a plain class attribute against a
    # property, not one explicitly typed ClassVar. Safe to share across calls
    # regardless — there is exactly one PythonLanguage instance per process
    # and nothing ever mutates the list in place.
    ecosystems = ["PyPI"]  # noqa: RUF012
    process_names = ["pip", "pip3", "uv", "pipenv", "pipx", "python", "python3"]  # noqa: RUF012
    contract_version: int = CURRENT_CONTRACT_VERSION
    author: str = "builtin"
    repository: str = "builtin"

    # ------------------------------------------------------------------
    # parse_process_install
    # ------------------------------------------------------------------

    def parse_package_spec(self, raw: str) -> tuple[str, str | None]:
        from packagealert.parsers.process_args import _parse_pip_spec
        return _parse_pip_spec(raw)

    def serialise_package_spec(self, name: str, version: str | None) -> str:
        return f"{name}=={version}" if version else name

    def parse_process_install(self, args: list[str]) -> ProcessInstall | None:
        from packagealert.parsers.process_args import (
            parse_pip_args,
            parse_pipenv_args,
            parse_pipx_args,
            parse_uv_args,
        )

        for parser in (parse_pip_args, parse_uv_args, parse_pipenv_args, parse_pipx_args):
            result = parser(args)
            if result is None:
                continue
            specs: list[PackageSpec] = []
            # A name the command also installs from a URL (`requests "requests @ git+…"`) is
            # never judged at the registry's latest version (installed_elsewhere).
            # uv (pipx's uv backend too) builds a URL to learn its name, ignoring `#egg=`.
            egg = parser not in (parse_uv_args, parse_pipx_args)
            direct = {_normalize_name(n) for raw in result.packages or []
                      if (n := direct_reference_name(raw, egg=egg))}
            # A local directory, archive or URL that does not say which project it is may be
            # any of them, so no requirement of the command is judged at the latest version.
            installs_newest = result.installs_newest and not any(
                unnamed_source(raw, egg=egg) for raw in result.packages or [])
            for raw in result.packages or []:
                name, version = self.parse_package_spec(raw)
                if name:
                    specs.append(PackageSpec(name=_normalize_name(name), version=version, ecosystem="PyPI",
                                             bare=installs_newest and version is None
                                             and is_bare_requirement(raw)))
            _LOCKFILE_HINTS = {
                "pipenv": "Pipfile.lock",
                "uv-project": "uv.lock",
            }
            # If argv[0] is inside a venv's bin/ but VIRTUAL_ENV is not set
            # (e.g. venv not activated, called directly via shim), derive it
            # so the sandbox runner and pip both see the correct venv.
            suggested_env: dict[str, str] = {}
            if result.venv_exe and not os.environ.get("VIRTUAL_ENV"):
                venv_bin = Path(result.venv_exe).resolve().parent
                venv_root = venv_bin.parent
                if (venv_root / "pyvenv.cfg").exists():
                    suggested_env["VIRTUAL_ENV"] = str(venv_root)

            virtual_env = suggested_env.get("VIRTUAL_ENV") or os.environ.get("VIRTUAL_ENV")
            global_install = (
                result.manager == "pip"
                and not virtual_env
            ) or "--user" in args
            return ProcessInstall(
                manager=result.manager,
                packages=specs,
                # defer_to_lockfile: any pipenv/uv-project command changes the
                # lock file (install AND removal alike), so the daemon's
                # process monitor must always read it back afterwards —
                # correctly keyed on manager alone.
                defer_to_lockfile=result.manager in _LOCKFILE_HINTS,
                venv_exe=result.venv_exe,
                lockfile_hint=_LOCKFILE_HINTS.get(result.manager),
                req_files=result.req_files,
                req_file_readings=result.req_file_readings,
                uv_req_files=result.uv_req_files,
                pip_req_files=result.pip_req_files,
                refusal=result.refusal,
                global_install=global_install,
                suggested_env=suggested_env,
                extra_write_home_dirs=result.extra_write_home_dirs,
                target_env_name=result.target_env_name,
                # Distinct from defer_to_lockfile: only True for the specific
                # subcommand shapes parse_pipenv_args/parse_uv_args already
                # classify as installing the existing lock file in full (bare
                # `pipenv install`/`sync`, `uv sync`/`lock`) — not for a
                # removal or a read-only/execution subcommand, even though
                # those share the same manager and the same empty `packages`.
                is_lockfile_install=result.is_lockfile_install,
                installs_newest=installs_newest,
                installed_elsewhere=sorted(direct),
                should_gate=result.should_gate,
                is_system_python_target=result.is_system_python_target,
                working_dir=result.working_dir,
                project_dir=result.project_dir,
                writable_tool_home=result.writable_tool_home,
                rebuilds_recorded_envs=result.rebuilds_recorded_envs,
                pipx_venvs=result.pipx_venvs,
                pipx_pythons=result.pipx_pythons,
                pipx_fetch_python=result.pipx_fetch_python,
                writes_only_named_envs=result.writes_only_named_envs,
                pipx_writes=result.pipx_writes,
                pipx_prune_manifest=result.pipx_prune_manifest,
                pipx_spec_file=result.pipx_spec_file,
                pipx_creates_envs=result.pipx_creates_envs,
            )
        return None

    # ------------------------------------------------------------------
    # parse_lockfile
    # ------------------------------------------------------------------

    def parse_lockfile(self, path: Path) -> list[PackageSpec]:
        """Parse a lockfile at *path* into PackageSpec objects.

        Supports: uv.lock (TOML), Pipfile.lock (JSON), requirements*.txt (text).
        Returns [] for unknown formats.
        """
        name = path.name
        if name == "uv.lock":
            return _parse_uv_lock(path)
        if name == "Pipfile.lock":
            return _parse_pipfile_lock(path)
        if name.endswith(".txt"):
            return _parse_requirements_txt(path)
        return []

    # ------------------------------------------------------------------
    # inspect_package
    # ------------------------------------------------------------------

    def inspect_package(self, path: Path) -> PackageMetadata | None:
        """Inspect a wheel or sdist artifact. Returns None if unsupported."""
        # Python: wheel files only. Sdists are handled by classify_cache_file.
        if path.suffix == ".whl":
            info = parse_wheel_filename(path)
            if info:
                return PackageMetadata(name=info.name, version=info.version, ecosystem="PyPI")
        return None

    # ------------------------------------------------------------------
    # cache_paths
    # ------------------------------------------------------------------
    #
    # cache_paths(), cache_file_globs(), classify_cache_file(), and the
    # _uv_wheel_index_entry_to_metadata() /
    # _uv_sdist_index_entry_to_metadata() / _uv_index_name_dir() helpers below
    # all hardcode assumptions about uv's ~/.cache/uv on-disk layout, which uv
    # does not document as a stable interface and has changed before
    # (wheels-v4 -> wheels-v6, sdists-v9). See "Auditing the uv cache-layout
    # assumptions" in .claude/CLAUDE.md for how and when to re-verify all of
    # this against a real cache and uv's actual source — last done against uv
    # 0.13.0.

    def cache_paths(self) -> list[Path]:
        # Watch only the structured wheel index, not uv's archive-v0
        # (extracted package contents, no classifiable filenames), git-v* (git
        # checkouts), sdists-v* (see poll_only_cache_paths() — its index
        # entries are shallow like wheels-v*'s, but each source-build shard
        # also unpacks a full sdist into a `src/` subdirectory right alongside
        # the built wheel, which a recursive watch here can't avoid descending
        # into), or pip's http/http-v2 (opaque HTTP response cache). Those
        # content-addressed/unpacked stores add unboundedly many dirs of zero
        # classification value and exhaust inotify watch limits — see
        # NodeLanguage.cache_paths() for the same fix applied to npm's
        # _cacache.
        uv_cache = Path.home() / ".cache" / "uv"
        pip_cache = Path.home() / ".cache" / "pip"
        candidates = sorted(uv_cache.glob("wheels-v*"))
        # glob("wheels-v*") also matches lookalikes like "wheels-v6.backup" or
        # "wheels-vNext", and glob doesn't filter by type — a stray non-
        # directory ("wheels-v6.txt") would match too. Recursively watching an
        # unintended directory here (e.g. a manual backup of the whole cache)
        # could reopen the watch exhaustion this scoping exists to prevent, so
        # only exact "wheels-v<digits>" directories are kept.
        paths = [
            p for p in candidates
            if _UV_CACHE_SCHEMA_DIR_RE.match(p.name) and p.is_dir()
        ]
        paths.append(pip_cache / "wheels")
        return paths

    def poll_only_cache_paths(self) -> list[Path]:
        # sdists-v*'s index entries (pypi/<name>/<version>, index/<hash>/
        # <name>/<version>) are as shallow as wheels-v*'s, but uv unpacks each
        # source-build shard into a real `src/` directory containing the
        # sdist's full extracted contents (its own subpackages, build/, egg-
        # info/, etc.) sitting right alongside the built .whl — confirmed
        # against a real ~/.cache/uv (a single package revision can easily add
        # tens of directories under src/ alone). There is no way to
        # recursively watch deep enough to catch the .whl via inotify (it's a
        # sibling of src/ in the same directory) without also recursing into
        # src/ itself: watchdog's/inotify's recursive watch has no path-
        # exclusion or depth limit. See CacheMonitor._poll_cache_dirs(), which
        # classifies this root's cache_file_globs() matches via a periodic
        # glob() walk instead of a permanent recursive watch — bounding the
        # cost to one traversal per maintenance interval rather than a
        # permanently-held kernel resource that scales with the number of
        # packages ever built from source, the same failure mode this file
        # exists to prevent.
        uv_cache = Path.home() / ".cache" / "uv"
        return [
            p for p in sorted(uv_cache.glob("sdists-v*"))
            if _UV_CACHE_SCHEMA_DIR_RE.match(p.name) and p.is_dir()
        ]

    # ------------------------------------------------------------------
    # classify_cache_file / cache_file_globs
    # ------------------------------------------------------------------

    def cache_file_globs(self) -> list[str]:
        return [
            "**/*.whl", "**/*.dist-info", "**/*.tar.gz",
            # uv index entries: wheels-v*/pypi/<name>/<leaf>,
            # sdists-v*/pypi/<name>/<version>,
            # sdists-v*/index/<hash>/<name>/<version>,
            # wheels-v*/url/<hash>/<name>/<leaf> (a direct-URL wheel
            # dependency — see _uv_index_name_dir() for why this doesn't
            # extend to sdists-v*), wheels-v*/git/<url-digest>/<git-
            # sha>/<wheel-filename-stem> (a wheel committed directly to a Git
            # repo — see _uv_git_wheel_leaf_to_metadata()). This glob list is
            # shared across BOTH cache_paths() (wheels-v*, watched with a live
            # inotify watch) AND poll_only_cache_paths() (sdists-v*,
            # periodically glob-scanned instead — see
            # CacheMonitor._poll_cache_dirs()); classify_cache_file() itself
            # is what rejects a git/*/*/* match under an sdists-v* root
            # (confirmed against a real sdists-v*/git/<hash>/<revision>/...
            # tree: its own .whl already classifies through the dedicated .whl
            # branch, and the bare revision-hash-dir entries correctly stay
            # unclassified since _uv_git_wheel_leaf_to_metadata() only matches
            # under a wheels-v* ancestor), not this glob.
            "pypi/*/*", "index/*/*/*", "url/*/*/*", "git/*/*/*",
        ]

    def classify_cache_file(self, path: Path) -> PackageMetadata | None:
        """Classify a path in the cache or site-packages as a known package artifact."""
        # uv unpacks each source build's own sources into a `src/` directory
        # inside the revision shard, and cache_file_globs()' artifact patterns
        # (**/*.whl, **/*.dist-info, **/*.tar.gz) are recursive, so they also
        # match anything a source distribution happens to BUNDLE — test
        # fixtures, vendored wheels, nested sdists. Those are file contents,
        # not installed packages: classifying one reported a package that was
        # never installed.
        #
        # Verified against a real populated cache: uv writes the BUILT wheel
        # directly into the revision shard, as a SIBLING of `src/` — never
        # inside it — so excluding src/ descendants cannot hide a genuine
        # build output. Applied before every branch below so it covers all
        # three artifact patterns at once, not just .whl.
        #
        # SCOPED to a validated sdists-v<digits> root, not the whole path: an
        # unscoped `"src" in path.parts` check also matched ordinary project
        # layouts — a venv under `/project/src/.venv/lib/.../site-packages/`
        # stopped classifying entirely, so installs in any project whose path
        # merely CONTAINS a `src` component produced no events at all.
        #
        # Only counted BELOW the <name>/<version> pair, never at the name
        # position itself: `src` is a real PyPI package, and its own entries
        # put that component in the NAME slot —
        # sdists-v*/pypi/src/<version>/<revision>/src-<version>-*.whl — where
        # a plain membership check suppressed both the built wheel and the
        # version directory, so installing it produced no event at all. uv's
        # unpacked tree only ever appears as a child of the revision shard,
        # which always follows <name>/<version>, so skipping that many
        # components separates the two. The name offset is bucket-dependent
        # (pypi/<name>, index/<hash>/<name> — the same shapes
        # _uv_sdist_index_entry_to_metadata() validates), and depth below the
        # shard is deliberately not fixed: uv's optional build shard adds a
        # level, and a real cache shows src/ at three different depths.
        parts = path.parts
        for i, part in enumerate(parts[:-1]):
            if _UV_CACHE_SCHEMA_DIR_RE.match(part) and part.startswith("sdists-v"):
                rel = parts[i + 1 : -1]
                # Components before the revision shard: the bucket, the name
                # and the version. Anything at or after that index is inside
                # the shard, which is the only place uv unpacks sources.
                name_offset = 2 if rel[:1] == ("index",) else 1
                shard_start = name_offset + 2
                if "src" in rel[shard_start:]:
                    return None
                break

        # .whl files
        if path.suffix == ".whl":
            # uv builds a wheel from a cached sdist several levels beneath
            # that sdist's own pypi/<name>/<version> (or index/<hash>/
            # <name>/<version>) index entry — sdists-v9/pypi/<name>/
            # <version>/<revision-hash>/<name>-<version>-*.whl — the current
            # uv cache layout explicitly stores the built wheel there. This is
            # always classified as its own event: a version directory can
            # exist (and still classify as a valid index entry, purely by its
            # shape on disk) without this daemon session ever having actually
            # emitted an event for it — the directory persists across
            # installs/builds (it's uv's own cache, not deleted after use),
            # and a daemon started after the directory already existed, or a
            # second build under an already-cached version (e.g. a hash
            # mismatch, or a different platform tag, forcing a rebuild), both
            # leave the wheel as the ONLY signal for that specific install.
            # Suppressing it based on "does a classifiable ancestor exist
            # right now" — rather than "did this session actually emit an
            # event for it" — can silently drop the install with zero events
            # at all, A wheel is always the last, definitive signal a build
            # produced *something*, so it is never worth risking that over
            # avoiding an occasional duplicate: if the version-directory event
            # for the same build also happens to have been observed in this
            # same session, daemon.py's own per-batch dedup (same
            # ecosystem/name/version/ project_path) already collapses the two
            # when they land in the same batch; when they don't (the original
            # motivation for trying to suppress this — see git history), a
            # duplicate alert is a UX annoyance, not a missed one, which is
            # the asymmetry that matters here.
            info = parse_wheel_filename(path)
            if info and _VALID_PKG_NAME_RE.match(info.name):
                return PackageMetadata(name=info.name, version=info.version, ecosystem="PyPI")
            return None

        # .dist-info directories
        if path.name.endswith(".dist-info") and path.is_dir():
            return _distinfo_to_metadata(path)

        # .tar.gz sdists: name-version.tar.gz
        if path.name.endswith(".tar.gz"):
            stem = path.name[: -len(".tar.gz")]
            # Try to split on last hyphen-followed-by-digit sequence
            m = re.match(r"^(.+)-(\d[^-]*)$", stem)
            if m:
                name = _normalize_name(m.group(1))
                if _VALID_PKG_NAME_RE.match(name):
                    return PackageMetadata(name=name, version=m.group(2), ecosystem="PyPI")
            return None

        # uv wheels-v*/sdists-v* index entries — see cache_paths() for why
        # archive-v0 (where the actual .dist-info lives) is unwatched, and
        # poll_only_cache_paths() for why sdists-v* is polled rather than
        # watched; either way, these index paths are classified directly from
        # the path shape rather than the target's contents.
        #
        # A path can have a "wheels-v"-prefixed ancestor without that being
        # the real cache root — e.g. a mount point or directory literally
        # named "wheels-volume" that happens to contain a genuine sdists-v9
        # entry further down (/mnt/wheels-volume/.../sdists-v9/pypi/foo/1.0).
        # Returning unconditionally the moment any ancestor merely starts with
        # "wheels-v" would report None for that entry without ever trying the
        # sdist classifier, even though _uv_wheel_index_entry_to_metadata()
        # itself correctly rejects the lookalike (via _uv_index_name_dir()'s
        # _UV_CACHE_SCHEMA_DIR_RE check) — so only a genuine wheel match
        # short-circuits here; a rejection falls through to the sdist check
        # below instead of ending classification outright.
        parts = path.parts
        if any(part.startswith("wheels-v") for part in parts):
            wheel_result = _uv_wheel_index_entry_to_metadata(path)
            if wheel_result is not None:
                return wheel_result
        if any(part.startswith("sdists-v") for part in parts):
            return _uv_sdist_index_entry_to_metadata(path)

        return None

    # ------------------------------------------------------------------
    # heuristics
    # ------------------------------------------------------------------

    def heuristics(self) -> list[AbstractHeuristic]:
        return [_PythonHeuristic()]

    # ------------------------------------------------------------------
    # lockfile_patterns
    # ------------------------------------------------------------------

    def lockfile_patterns(self) -> list[str]:
        return [
            "uv.lock",
            "Pipfile.lock",
            "requirements.txt",
            # Subdirectory variants — only reached when no top-level file
            # matched.
            "requirements/base.txt",
            "requirements/prod.txt",
            "requirements/production.txt",
            "requirements-prod.txt",
            "requirements-base.txt",
        ]

    # ------------------------------------------------------------------
    # detect_installed_packages
    # ------------------------------------------------------------------

    def _pip_list(self, venv_python: Path) -> list[PackageMetadata] | None:
        """Ask one venv's pip for its installed packages. None if the query failed.

        Returning None is what triggers the caller's dist-info fallback, so *every*
        failure mode has to end up here rather than propagating. That includes
        well-formed JSON of the wrong shape: this executes an interpreter from the
        scanned project, so the output is attacker-influenced, and `{}` or
        `["astring"]` previously raised out of detect_installed_packages entirely —
        skipping the fallback and losing packages that the dist-info scan would have
        found. The transformation is therefore inside the try, not after it.
        """
        try:
            raw = subprocess.check_output(
                [str(venv_python), "-m", "pip", "list", "--format=json"],
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            pkgs = json.loads(raw)
            if not isinstance(pkgs, list):
                raise TypeError(f"expected a JSON array, got {type(pkgs).__name__}")
            results = [
                PackageMetadata(
                    name=_normalize_name(p["name"]),
                    version=p.get("version"),
                    ecosystem="PyPI",
                )
                for p in pkgs
                if isinstance(p, dict) and p.get("name")
            ]
            # A non-empty response that yields nothing usable is a failure,
            # not an empty environment: returning [] would suppress the dist-
            # info fallback and silently lose every package in this venv. A
            # genuinely empty venv sends [], which correctly returns [] and
            # skips the fallback.
            if pkgs and not results:
                raise ValueError("no usable entries in the pip list response")
        except Exception:
            log.debug("pip list failed for venv at %s, falling back", venv_python, exc_info=True)
            return None
        return results

    def _scan_dist_infos(self, venv_root: Path, boundary: Path) -> list[PackageMetadata]:
        """Scan one venv's site-packages for *.dist-info metadata.

        Shares :func:`_enumerate_site_packages` with the resolver so both apply the
        same containment rule — a divergence here is what let packages be detected
        in a location the resolver refused to read.
        """
        results: list[PackageMetadata] = []
        for site_pkgs in _enumerate_site_packages(venv_root, boundary):
            for dist_info in site_pkgs.glob("*.dist-info"):
                if dist_info.is_dir() and _contained_in(dist_info, boundary):
                    meta = _distinfo_to_metadata(dist_info)
                    if meta:
                        results.append(meta)
        return results

    def detect_installed_packages(self, root: Path) -> list[PackageMetadata]:
        """Return installed packages across *every* venv under *root*.

        A project can hold several environments, and a package present in only one
        of them is still installed. Previously the first working `pip list` returned
        immediately, so anything living solely in a later venv/env/.env was
        invisible — and duplicates across environments were never emitted, so the
        scoring layer's duplicate handling never saw them.

        Each environment is queried both ways and the results merged: `pip list`
        (what is actually importable) plus that venv's own dist-info scan, deduped
        by (name, version) within the venv. `pip list` output is executed from
        <venv>/bin/python — an interpreter living inside the project being scanned —
        so it is attacker-influenced, and an *empty* result is exactly as easy to
        fabricate as any other. Trusting `[]` as "genuinely empty" let a tampered
        interpreter print nothing and hide every real .dist-info package that a
        disk scan would otherwise have found; the dist-info scan is therefore run
        unconditionally rather than only as a fallback when `pip list` fails
        outright.

        Duplicates are deliberately *not* collapsed **across** environments — one
        entry per environment is what lets the scorer inspect every copy — only
        within the merge of the two sources for one venv.
        """
        results: list[PackageMetadata] = []
        for venv_name in VENV_DIR_NAMES:
            venv_root = root / venv_name
            # Containment first, and against the *project* root: this path
            # executes <venv>/bin/python, so a .venv symlinked to an external
            # tree would run an attacker-supplied binary and trust its
            # fabricated pip output.
            if not _venv_is_contained(venv_root, root):
                continue
            venv_python = venv_root / "bin" / "python"
            listed = (
                self._pip_list(venv_python)
                if venv_python.exists() and _contained_in(venv_python, root)
                else None
            )
            from_disk = self._scan_dist_infos(venv_root, root)
            if listed is None:
                # pip list failed outright (missing/broken interpreter,
                # unparseable output) — the disk scan is all there is for this
                # venv.
                results.extend(from_disk)
                continue
            results.extend(listed)
            seen = {(m.name, m.version) for m in listed}
            results.extend(m for m in from_disk if (m.name, m.version) not in seen)
        return results

    # ------------------------------------------------------------------
    # sandbox_paths
    # ------------------------------------------------------------------

    def sandbox_paths(self) -> SandboxPaths:
        home = Path.home()
        return SandboxPaths(
            read_only=[
                Path("/etc/pip.conf"),
                home / ".config" / "pip",
                home / ".pyenv",
            ],
            writable=[
                home / ".cache" / "pip",
                home / ".cache" / "uv",
            ],
            hidden=[
                home / ".ssh",
                home / ".aws",
                home / ".gnupg",
            ],
        )

    def sandbox_env(self) -> list[str]:
        return [
            "VIRTUAL_ENV",
            "PYTHONPATH", "PYTHONDONTWRITEBYTECODE",
            "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST", "PIP_CERT",
            "PIP_REQUIRE_VIRTUALENV",
            "UV_INDEX_URL", "UV_INDEX", "UV_CACHE_DIR", "UV_PYTHON",
            "UV_PROJECT_ENVIRONMENT", "UV_SYSTEM_PYTHON",
            "PYENV_ROOT", "PYENV_VERSION", "PYENV_VERSION_FILE",
            "PIPENV_VENV_IN_PROJECT", "PIPENV_IGNORE_VIRTUALENVS", "PIPENV_VERBOSITY",
            "WORKON_HOME",
            # Forward PIPX_HOME so _build_sandbox_env includes it;
            # configure_sandbox then overwrites it with the sanitised
            # _pipx_home() result and drops XDG_DATA_HOME, so the sandbox
            # process always sees the resolved value.
            "PIPX_HOME",
        ]

    # ------------------------------------------------------------------
    # top_packages_url / top_packages_fallback
    # ------------------------------------------------------------------

    def top_packages_url(self) -> str | None:
        return "https://hugovk.dev/top-pypi-packages/top-pypi-packages-30-days.min.json"

    async def fetch_top_packages(self, client: httpx.AsyncClient, url: str) -> list[str] | None:
        from packagealert.languages.base import MAX_TOP_PACKAGES
        resp = await client.get(url)
        resp.raise_for_status()
        data = resp.json()
        rows = data.get("rows", [])
        # self.normalise_name, not the module-level normalise_package_name
        # directly: they happen to be the same PEP 503 rule for PyPI, but
        # calling the method keeps every fetcher's normalisation traceable to
        # its own normalise_name hook rather than three independent call sites
        # relying on the same helper.
        packages = [self.normalise_name(r["project"]) for r in rows[:MAX_TOP_PACKAGES]]
        return packages if packages else None

    def top_packages_fallback(self) -> list[str]:
        return [
            "requests", "boto3", "urllib3", "botocore", "setuptools", "pip", "certifi",
            "charset-normalizer", "idna", "s3transfer", "six", "python-dateutil", "pyyaml",
            "numpy", "packaging", "typing-extensions", "attrs", "cryptography", "cffi",
            "click", "flask", "django", "fastapi", "pydantic", "sqlalchemy", "celery",
            "pillow", "pandas", "scipy", "matplotlib", "pytest", "mypy", "black", "isort",
            "httpx", "aiohttp", "starlette", "uvicorn", "gunicorn", "paramiko", "fabric",
            "ansible", "docker", "kubernetes", "boto", "awscli", "google-cloud-storage",
            "google-auth", "azure-storage-blob", "psycopg2", "pymongo", "redis",
            "elasticsearch", "twisted", "werkzeug", "jinja2", "markupsafe", "itsdangerous",
            "pygments", "colorama", "tqdm", "rich", "typer", "pydantic-settings",
        ]

    def prepare_sandbox_argv(self, argv: list[str], cwd: Path) -> list[str]:
        """Resolve relative -e/--editable/--with-editable paths to absolute for bwrap compatibility.

        Preserves PEP 508 extras suffixes (e.g. '.[dev]', '../proj[extra]').
        """
        result = list(argv)
        i = 0
        while i < len(result):
            tok = result[i]
            if tok in _EDITABLE_OPTIONS and i + 1 < len(result):
                result[i + 1] = self._abs_editable(result[i + 1], cwd)
                i += 2
                continue
            for flag in ("--editable=", "--with-editable="):
                if tok.startswith(flag):
                    result[i] = f"{flag}{self._abs_editable(tok[len(flag):], cwd)}"
            i += 1
        return result

    def sandbox_extra_ro_paths(self, argv: list[str], cwd: Path) -> list[Path]:
        """The local sources a uv tool's trial resolve or reinstall, or a pipx app's trial or fix,
        builds from (pa fix --tools): read-only, subject to sandbox.editable_roots."""
        from packagealert.languages.python_fix import pipx_app
        from packagealert.languages.python_fix.uv_tool import local_sources

        return [*local_sources(argv), *pipx_app.local_sources(argv)]

    def sandbox_extra_write_paths(self, argv: list[str], cwd: Path) -> list[Path]:
        """Editable install source dirs need to be writable for egg-info generation, including
        ``uv tool install --with-editable``'s, the local checkouts a pipx app's trial builds
        in place (pa fix --tools; a scratch run makes them writable only for that trial), and
        the local checkouts a pipx install, reinstall or upgrade builds from (a plain local one
        too: pip writes its egg-info there). One that is, holds or lies in pipx's home is left
        out (pre_run_check() refuses a rebuild from one)."""
        from packagealert.languages.python_fix import pipx_app
        from packagealert.parsers.process_args import _pipx_home

        if pipx_app.is_trial_command(argv):
            return pipx_app.trial_checkouts(argv, _pipx_venvs_dir())
        paths: list[Path] = []
        for checkout in pipx_app.rebuild_checkouts(argv, cwd, _pipx_venvs_dir()):
            if (problem := pipx_app.checkout_problem(checkout, _pipx_home(), why=_PIPX_CHECKOUT_WHY)) is not None:
                log.warning("sandbox_extra_write_paths: %s", problem)
            elif checkout not in paths:
                paths.append(checkout)
        i = 0
        while i < len(argv):
            tok = argv[i]
            if tok in _EDITABLE_OPTIONS and i + 1 < len(argv):
                val = argv[i + 1]
                i += 2
            elif tok.startswith(("--editable=", "--with-editable=")):
                val = tok.split("=", 1)[1]
                i += 1
            else:
                i += 1
                continue
            if not val.startswith(("git+", "hg+", "svn+", "bzr+")):
                bracket = val.find("[")
                path_part = val[:bracket] if bracket != -1 else val
                p = Path(path_part)
                resolved = p.resolve() if p.is_absolute() else (cwd / p).resolve()
                # Only return paths outside cwd — the runner already binds cwd
                # writable.
                if resolved.exists() and not resolved.is_relative_to(cwd) and resolved not in paths:
                    paths.append(resolved)
        return paths

    def post_run_scan_targets(self, parsed: Any, cwd: Path) -> list[Path]:
        """Return [venv_root, site_packages] if a fresh venv was created during the run.

        The runner uses the first path as the rollback root (removes the entire venv)
        and the last path as the scan target (diffs for new packages).
        """
        if "shared" in _pipx_writes(parsed):
            # pipx upgrade-shared: the shared libraries as the run left them, on whichever
            # lib/pythonX.Y pipx rebuilt them. Ones that cannot be scanned safely (a link, an
            # invalid pyvenv.cfg, site-packages outside them) fail the run: scanning the whole
            # directory instead would not follow a link the run left inside it.
            from packagealert.languages.base import SandboxScanError
            from packagealert.parsers.process_args import _pipx_shared_libs

            shared = _pipx_shared_libs()
            if not os.path.lexists(shared) or (shared.is_dir() and entry_names(shared) == []):
                return []  # nothing there to scan
            # Checked as a venv in its own right: its name, set by PIPX_SHARED_LIBS, may be
            # hidden (~/.pipx-shared), which _venv_scan_targets() leaves out as not an app's.
            try:
                real = shared.resolve(strict=True)
            except (OSError, RuntimeError):
                real = None
            site = (None if real is None or shared.is_symlink() or not shared.is_dir()
                    else _safe_site_packages(shared, real))
            if site is None:
                raise SandboxScanError(f"pipx's shared libraries {shared} cannot be scanned safely after the run "
                                       "(a link, an invalid pyvenv.cfg, or site-packages outside them)")
            return [shared, site]
        # Tool installs (uv tool, pipx) — venv created inside a tool venvs
        # directory. extra_write_home_dirs carries the venvs parent; derive
        # the tool venv from it.
        extra_write_home_dirs: list[Path] = getattr(parsed, "extra_write_home_dirs", [])
        # The command's own manager's root, as the parser resolved it (first): one manager's
        # root may lie inside the other's (UV_TOOL_DIR=~/.local/share).
        tool_venvs_dirs = extra_write_home_dirs[:1]
        is_tool_manager_cmd = False
        for venvs_dir in tool_venvs_dirs:
            if any(p == venvs_dir or p.is_relative_to(venvs_dir) for p in extra_write_home_dirs):
                is_tool_manager_cmd = True
                for tool_name in _tool_venv_names(parsed) or []:
                    tool_venv = venvs_dir / tool_name
                    if (tool_venv / "pyvenv.cfg").exists():
                        targets = _venv_targets(tool_venv)
                        if targets:
                            return targets
        # Tool-manager commands must never fall back to project-local venvs —
        # doing so would cause the runner to delete an unrelated .venv on
        # rollback.
        if is_tool_manager_cmd:
            return []

        from packagealert.parsers.process_args import derive_site_packages
        # 1. Try the venv exe path from the parsed install
        if parsed.venv_exe:
            try:
                sp = derive_site_packages(parsed.venv_exe)
            except ValueError:
                # Which site-packages Python uses cannot be told: the whole venv is scanned.
                return [Path(parsed.venv_exe).parent.parent]
            if sp and sp.exists():
                venv_root = sp.parent.parent.parent
                if (venv_root / "pyvenv.cfg").exists():
                    return [venv_root, sp]
        # 2. Fall back to project-local .venv / venv
        for name in (".venv", "venv"):
            venv_root = cwd / name
            if (venv_root / "pyvenv.cfg").exists():
                targets = _venv_targets(venv_root)
                if targets:
                    return targets
        # 3. pipenv-managed venv outside the project (common on first sync).
        # pipenv creates the venv under WORKON_HOME, not under cwd.
        manager = getattr(parsed, "manager", None)
        if manager == "pipenv" and not os.environ.get("PIPENV_VENV_IN_PROJECT"):
            pipenv_venv = _find_pipenv_venv(cwd)
            if pipenv_venv:
                targets = _venv_targets(pipenv_venv)
                if targets:
                    return targets
        # 4. External managed venv (pyenv-virtualenv, etc.) — VIRTUAL_ENV set
        # but venv lives outside the project tree.
        venv_env = os.environ.get("VIRTUAL_ENV")
        if venv_env and manager in ("pip", "pipenv", "uv"):
            venv_root = Path(venv_env)
            if venv_root.is_absolute() and _is_external_managed_venv(venv_root.resolve()):
                targets = _venv_targets(venv_root)
                if targets:
                    return targets
        return []

    def pre_run_check(
        self,
        parsed: Any | None,
        cwd: Path,
        flags: frozenset[str] = frozenset(),
    ) -> PreRunResult:
        # A pipx rebuild (reinstall, upgrade) builds each app's recorded local checkout in place,
        # so the sandbox binds it writable; one overlapping pipx's home is refused.
        if parsed is not None and parsed.manager == "pipx":
            from packagealert.languages.python_fix import pipx_app
            from packagealert.parsers.process_args import _pipx_home

            # Every pipx command makes the venvs directory, or something under it, writable.
            if (problem := pipx_app.venvs_problem(_pipx_venvs_dir(), _pipx_home())) is not None:
                return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
            names = getattr(parsed, "pipx_venvs", None)
            if (problem := pipx_app.app_venv_problem(names, _pipx_venvs_dir())) is not None:
                return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
            for venv in _named_or_every_env(_pipx_venvs_dir(), names):
                if (problem := tool_env_problem(venv)) is not None:
                    return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
            home = getattr(parsed, "writable_tool_home", None)
            if isinstance(home, Path) and (problem := pipx_app.home_problem(home)) is not None:
                return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
            for name in _pipx_writes(parsed):
                if (problem := _pipx_write_problem(name, _pipx_write_dir(name))) is not None:
                    return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
        if parsed is not None and parsed.manager == "uv" and (roots := getattr(parsed, "extra_write_home_dirs", None)):
            # uv's counterpart: a tool environment the command names is bound writable on its own.
            for name in _tool_venv_names(parsed, []) or []:
                if (problem := tool_env_problem(roots[0] / name)) is not None:
                    return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
        if parsed is not None and parsed.manager == "pipx" and getattr(parsed, "rebuilds_recorded_envs", False):
            from packagealert.languages.python_fix import pipx_app
            from packagealert.parsers.process_args import _pipx_home

            # By the venvs the command names (none: every app), not its packages, which include
            # what --pip-args installs.
            apps = getattr(parsed, "pipx_venvs", None) or []
            for checkout in pipx_app.recorded_checkouts(apps, _pipx_venvs_dir()):
                if (problem := pipx_app.checkout_problem(checkout, _pipx_home(), why=_PIPX_CHECKOUT_WHY)) is not None:
                    return PreRunResult(ok=False, message=f"✗ Blocked — {problem}.")
        # 1. VIRTUAL_ENV cross-project scope check (pip/pipenv/uv, skipped in
        # cross-namespace calls)
        if parsed is not None and parsed.manager in ("pip", "pipenv", "uv"):
            virtual_env = os.environ.get("VIRTUAL_ENV")
            if virtual_env:
                venv_path = Path(virtual_env)
                if not venv_path.is_absolute():
                    try:
                        _process_cwd: str = str(Path.cwd())
                    except OSError:
                        _process_cwd = "<unavailable>"
                    return PreRunResult(
                        ok=False,
                        message=(
                            f"✗ Blocked — VIRTUAL_ENV is a relative path, which is not supported:\n"
                            f"  VIRTUAL_ENV = {virtual_env}\n"
                            f"  Project     = {cwd}\n"
                            f"  Process CWD = {_process_cwd}\n"
                            f"Relative paths are resolved against the process working directory, "
                            f"which may differ from the project root and cause incorrect allow/block decisions.\n"
                            f"Re-activate your virtualenv to set an absolute path."
                        ),
                        required_flag="",
                    )
                try:
                    resolved_venv = _strict_resolve(
                        venv_path,
                        label="VIRTUAL_ENV path",
                        hint="Verify the path exists and is accessible, then re-activate your virtualenv.",
                        fields={"VIRTUAL_ENV": virtual_env, "Project": str(cwd)},
                    )
                    resolved_cwd = _strict_resolve(
                        cwd,
                        label="project path",
                        hint=(
                            "Ensure the project directory exists and is accessible, "
                            "or run package-alert from an existing project folder."
                        ),
                        fields={"Project": str(cwd), "VIRTUAL_ENV": virtual_env},
                    )
                except _ResolutionBlocked as exc:
                    return exc.result
                if not resolved_venv.is_relative_to(resolved_cwd) and not _is_external_managed_venv(resolved_venv):
                    return PreRunResult(
                        ok=False,
                        message=(
                            f"✗ Blocked — VIRTUAL_ENV points to a virtualenv outside this project:\n"
                            f"  VIRTUAL_ENV = {virtual_env}\n"
                            f"  Project     = {cwd}\n"
                            f"Run 'deactivate' before using package-alert run, "
                            f"or cd to the project that owns this virtualenv."
                        ),
                        required_flag="",
                    )

        # 2. SSH VCS dependency check
        ssh_granted = "ssh-keys" in flags
        has_ssh_deps = _has_ssh_vcs_deps(parsed, cwd) if parsed is not None else False
        if has_ssh_deps and not ssh_granted:
            return PreRunResult(
                ok=False,
                message=(
                    "⚠ This install includes SSH VCS dependencies.\n"
                    "SSH keys are not exposed in the sandbox by default.\n"
                    "Re-run with --flags python:ssh-keys to allow SSH key access (example):\n"
                    "  package-alert run --flags python:ssh-keys <your command here>"
                ),
                required_flag="python:ssh-keys",
            )

        # SSH keys granted — confirm interactively before proceeding. Only
        # warn/prompt when ~/.ssh actually exists; configure_sandbox only
        # mounts it conditionally, so there is nothing to warn about
        # otherwise.
        if ssh_granted and (Path.home() / ".ssh").exists():
            import sys

            _con = make_console(stderr=True)
            if sys.stdin.isatty():
                from rich.prompt import Confirm
                _con.print(
                    "[yellow]⚠  SSH keys (python:ssh-keys): your ~/.ssh directory will be mounted "
                    "read-only inside the sandbox.[/yellow]"
                )
                _con.print(
                    "[dim]Install-time scripts will be able to read your private keys "
                    "and SSH config. Only proceed if you trust the packages being installed.[/dim]"
                )
                # On stderr like the warning above: stdout may be a JSON plan (pa fix --format json).
                if not Confirm.ask("Continue with SSH keys exposed?", default=False, console=_con):
                    return PreRunResult(ok=False, message="Aborted by user.", required_flag="")
            else:
                _con.print(
                    "[yellow]⚠  SSH keys (python:ssh-keys): ~/.ssh mounted read-only inside the sandbox "
                    "(non-interactive, proceeding automatically).[/yellow]"
                )

        return PreRunResult(ok=True)

    def configure_sandbox(
        self,
        parsed: Any | None,
        cwd: Path,
        flags: frozenset[str],
        targets: SandboxTargets,
        home_ro: list[Path],
        sandbox_env: dict[str, str],
    ) -> None:
        if "ssh-keys" in flags:
            ssh_dir = Path.home() / ".ssh"
            if ssh_dir.exists():
                home_ro.append(ssh_dir)
                ssh_config = ssh_dir / "config"
                if ssh_config.exists():
                    sandbox_env["GIT_SSH_COMMAND"] = f"ssh -F {shlex.quote(str(ssh_config))}"
                else:
                    sandbox_env["GIT_SSH_COMMAND"] = "ssh -F /dev/null"

        # Normalise PIPX_HOME so the sandboxed process uses the same install
        # location that resolve_sandbox_targets() snapshotted/bind-mounted.
        # _pipx_home() rejects unsafe overrides (traversal, credential dirs)
        # and falls back to the platform default — setting it explicitly here
        # ensures the sandbox never honours a raw unsafe host env var that we
        # already rejected on the host side. XDG_DATA_HOME is removed
        # afterwards because pipx derives its data dir from PIPX_HOME when
        # that is set, so forwarding a potentially unsafe XDG_DATA_HOME
        # alongside a corrected PIPX_HOME would have no effect on pipx but
        # could confuse other tools.
        from packagealert.parsers.process_args import (
            _pipx_home,
        )
        sandbox_env["PIPX_HOME"] = str(_pipx_home())
        sandbox_env.pop("XDG_DATA_HOME", None)
        # A tool install's directories, as the parser resolved them like the tools themselves
        # (its write dirs: the root, then the executables' directory), are given to the
        # sandboxed uv or pipx explicitly: they are the directories
        # bound writable and scanned (resolve_sandbox_targets(), post_run_scan_targets()), and
        # the variables that chose them (UV_TOOL_DIR, XDG_DATA_HOME, XDG_BIN_HOME,
        # PIPX_BIN_DIR) are not otherwise passed in. Only for a tool install: any other
        # command (a container-isolated trial) is not handed paths into the real $HOME.
        tool_dirs = list(getattr(parsed, "extra_write_home_dirs", None) or [])
        manager = getattr(parsed, "manager", None)
        if len(tool_dirs) == 2 and manager == "uv":
            sandbox_env["UV_TOOL_DIR"], sandbox_env["UV_TOOL_BIN_DIR"] = map(str, tool_dirs)
        elif manager == "pipx":
            _forward_pipx_settings(sandbox_env, home_ro)
            if len(tool_dirs) >= 2:
                sandbox_env["PIPX_BIN_DIR"] = str(tool_dirs[1])
            if len(tool_dirs) >= 3:
                sandbox_env["PIPX_MAN_DIR"] = str(tool_dirs[2])

        # When uv-auth is active, uv inside the sandbox must resolve the same
        # credentials directory that _uv_credentials_dir() snapshotted on the
        # host. If XDG_DATA_HOME was set on the host, removing it would cause
        # uv to fall back to ~/.local/share/uv/credentials — a different path
        # from the bind-mount destination. Restore it in sandbox_env so the
        # paths agree, and ro-bind $XDG_DATA_HOME/uv so the bind-mount point
        # exists inside the sandbox namespace (bwrap requires the dest to
        # exist).
        #
        # Only do this when XDG_DATA_HOME is strictly under $HOME: the
        # runner's _is_safe_writable_bind_dest() will reject bind destinations
        # outside $HOME, so forwarding an out-of-home XDG_DATA_HOME would make
        # uv look somewhere the snapshot was never mounted (silent failure)
        # and would also ro-bind paths outside the intended home boundary.
        if "uv-auth" in flags:
            xdg = os.environ.get("XDG_DATA_HOME")
            if xdg:
                xdg_path = Path(xdg)
                try:
                    xdg_resolved = xdg_path.resolve(strict=False)
                    home_resolved = Path.home().resolve()
                    _xdg_under_home = (
                        xdg_path.is_absolute()
                        and xdg_resolved != home_resolved
                        and xdg_resolved.is_relative_to(home_resolved)
                    )
                except (OSError, RuntimeError):
                    _xdg_under_home = False
                if _xdg_under_home:
                    sandbox_env["XDG_DATA_HOME"] = xdg
                    xdg_uv = xdg_path / "uv"
                    if xdg_uv.is_dir() and not xdg_uv.is_symlink():
                        home_ro.append(xdg_uv)

    @staticmethod
    def _uv_credentials_dir() -> Path:
        """Return the path to uv's credentials directory.

        Tries ``uv auth dir`` first (respects XDG_DATA_HOME); falls back to
        the XDG default when uv is unavailable or the subcommand fails.
        """
        xdg_data_home = os.environ.get("XDG_DATA_HOME")
        if xdg_data_home and Path(xdg_data_home).is_absolute():
            _data_home = Path(xdg_data_home)
        else:
            if xdg_data_home:
                log.debug("_uv_credentials_dir: XDG_DATA_HOME is relative (%r), ignoring", xdg_data_home)
            _data_home = Path.home() / ".local" / "share"
        _fallback = _data_home / "uv" / "credentials"
        try:
            out = subprocess.check_output(
                ["uv", "auth", "dir"],
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            p = Path(out.decode().strip())
            if not p.parts or not p.is_absolute():
                log.debug("_uv_credentials_dir: unexpected output %r, using XDG fallback", out)
                return _fallback
            return p
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired, UnicodeDecodeError) as exc:
            log.debug("_uv_credentials_dir: %s, using XDG fallback", exc)
            return _fallback

    def available_flags(self) -> list[tuple[str, str]]:
        return [
            ("ssh-keys", "Expose ~/.ssh into the sandbox for installs that require SSH-hosted dependencies."),
            ("uv-auth", "Snapshot uv's credential store into the sandbox for private package index authentication."),
        ]

    def configure_sandbox_writable(
        self,
        parsed: Any | None,
        cwd: Path,
        flags: frozenset[str],
        targets: SandboxTargets,
    ) -> list[tuple[Path, Path]]:
        if "uv-auth" not in flags:
            return []
        creds_dir = self._uv_credentials_dir()
        if not creds_dir.exists():
            return []
        # Resolved: bwrap skips a bind whose destination is a symlink (a credential dir linked to
        # ~/.auth/uv). Both isolations also place the snapshot at the other names they hide the
        # store under, from sandbox_hidden_home_paths().
        try:
            source = creds_dir.resolve(strict=True)
        except OSError:
            return []
        tmp = Path(tempfile.mkdtemp(prefix="pa-uv-auth-"))
        try:
            shutil.copytree(
                source,
                tmp,
                dirs_exist_ok=True,
                ignore=lambda _dir, names: {n for n in names if (Path(_dir) / n).is_symlink()},
            )
            # copytree copies the source directory's mode onto tmp; keep the
            # snapshot private whatever the credential dir's mode was.
            os.chmod(tmp, 0o700)
        except Exception:
            log.warning(
                "python:uv-auth — failed to snapshot credentials dir %s, flag will have no effect",
                creds_dir,
                exc_info=True,
            )
            shutil.rmtree(tmp, ignore_errors=True)
            return []
        return [(tmp, source)]

    def configure_sandbox_writable_warning(self, parsed, cwd, flags, targets) -> str | None:
        if "uv-auth" not in flags:
            return None
        return (
            "[yellow]⚠  uv credentials (python:uv-auth): credential store snapshot mounted "
            "writably inside the sandbox — install-time code can read it.[/yellow]"
        )

    def resolve_sandbox_targets(
        self,
        parsed: Any,
        cwd: Path,
    ) -> SandboxTargets:
        targets = SandboxTargets()

        extra_write_home_dirs: list[Path] = getattr(parsed, "extra_write_home_dirs", [])
        pipx_writes = _pipx_writes(parsed)
        if extra_write_home_dirs:
            # The command's own manager's root is the parser's first write dir, the rest (its
            # executables' directory) are snapshotted whole, by position, not by where they
            # lie: one manager's root may hold the other's (UV_TOOL_DIR=~/.local/share), and
            # UV_TOOL_BIN_DIR may sit inside UV_TOOL_DIR.
            only_named = getattr(parsed, "writes_only_named_envs", False) is True
            for index, p in enumerate(extra_write_home_dirs):
                if not (index == 0 and only_named):
                    targets.write_dirs.append(p)
                matched_venvs_dir = p if index == 0 else None
                if matched_venvs_dir is not None:
                    # Derive site-packages for upgrade (venv already exists).
                    # For a fresh install the venv won't exist yet —
                    # post_run_scan_targets() discovers it after the install.
                    tool_names = _tool_venv_names(parsed, targets.warnings)
                    if tool_names:
                        for tool_name in tool_names:
                            tool_venv = matched_venvs_dir / tool_name
                            if (problem := tool_env_problem(tool_venv)) is not None:
                                # Bound on its own, a link would make what it names writable;
                                # left to the root's bind, writing through it fails instead.
                                log.warning("resolve_sandbox_targets: %s", problem)
                                targets.warnings.append(f"⚠ {problem}; it is not made writable or scanned.")
                                targets.unscanned.append(tool_venv)
                                continue
                            if only_named:
                                # pipx's lock for the app beside its venv (runpip opens it read-write
                                # before pip starts), and from pipx 1.19.3 a record of the app's
                                # metadata kept beside it while pip runs, written through a temporary
                                # file there. Taken whether or not the venv is there now: a reinstall
                                # holding the lock may have moved it into the trash, and pa finds it
                                # again once it holds the lock itself.
                                from packagealert.languages.python_fix import pipx_app

                                targets.write_files.append(pipx_app.lock_file(tool_name, matched_venvs_dir))
                                if matched_venvs_dir not in targets.transient_dirs:
                                    targets.transient_dirs.append(matched_venvs_dir)
                                targets.transient_keep.append(pipx_app.metadata_record(tool_name, matched_venvs_dir))
                            existing = tool_venv.is_dir()
                            rebuilds = getattr(parsed, "writable_tool_home", None) is not None
                            if rebuilds and existing:
                                # A command that recreates the venv (pipx reinstall, repair, install
                                # --force) may rebuild it on another Python, leaving a new
                                # lib/pythonX.Y beside the old one, or rebuild a damaged one: the
                                # whole venv is backed up, large files included, whatever state it
                                # is in, so a rollback puts back exactly the tree from before the run.
                                targets.backup_dirs.append(tool_venv)
                            try:
                                site_pkgs = venv_site_packages(tool_venv)
                            except ValueError as exc:
                                msg = str(exc)
                                log.warning("resolve_sandbox_targets: %s", msg)
                                targets.warnings.append(msg)
                                targets.unscanned.append(tool_venv)
                                continue
                            if only_named and tool_venv.is_dir():
                                # The venv alone; the root stays read-only.
                                targets.write_dirs.append(tool_venv)
                                # pipx 1.19.3 rewrites the app's metadata after pip installs (the
                                # main package's recorded version, say); a rollback puts it back.
                                targets.rollback_files.append(tool_venv / "pipx_metadata.json")
                            if site_pkgs and (problem := (_resolves_outside(site_pkgs, tool_venv)
                                                          or _resolves_outside(tool_venv / "bin", tool_venv))) is not None:
                                log.warning("resolve_sandbox_targets: %s", problem)
                                targets.warnings.append(f"⚠ {problem}; it is not made writable or scanned.")
                                targets.unscanned.append(tool_venv)
                                continue
                            if site_pkgs:
                                targets.scan_targets.append(site_pkgs)
                                targets.write_dirs.append(site_pkgs)
                                # Snapshot tool_venv/bin so rollback reverts
                                # entry-point scripts added/modified by an
                                # upgrade. Mirrors the venv/bin handling in
                                # prepare_sandbox_env().
                                tool_bin = tool_venv / "bin"
                                if tool_bin.exists():
                                    targets.write_dirs.append(tool_bin)
                                    targets.snapshot_only_dirs.append(tool_bin)
                            elif existing:
                                # A damaged venv (no site-packages): not scannable before the run;
                                # the runner looks it up again after it (_add_new_env_targets()).
                                msg = (f"⚠ {tool_venv} cannot be scanned (no site-packages found) — "
                                       "packages installed there are checked only if the run rebuilds it.")
                                log.warning("resolve_sandbox_targets: %s", msg)
                                targets.warnings.append(msg)
                                targets.unscanned.append(tool_venv)
                                if not rebuilds:
                                    targets.snapshot_only_dirs.append(tool_venv)
                            else:
                                # Venv absent (fresh install) — pre-register it
                                # with an absent snapshot so rollback can remove a
                                # partially-created venv if the install exits non-
                                # zero before post_run_scan_targets fires. The
                                # backend records existed=False; restore() then
                                # calls shutil.rmtree if the path was created
                                # during the run.
                                targets.snapshot_only_dirs.append(tool_venv)
                    else:
                        if getattr(parsed, "writable_tool_home", None) is not None:
                            # pipx reinstall-all recreates every venv, and an install whose
                            # venv name only a build tells may write any: the venvs directory
                            # is backed up whole.
                            targets.backup_dirs.append(matched_venvs_dir)
                        else:
                            # No usable tool name (e.g. pipx upgrade-all) — snapshot the
                            # entire venvs directory so rollback can revert all mutations.
                            targets.snapshot_only_dirs.append(matched_venvs_dir)
                        # The command may change any venv there: every one is scanned.
                        self._target_every_venv(matched_venvs_dir, targets)
                    if parsed.manager == "pipx" or not tool_names:
                        # A venv the run creates that no name above predicts (a URL install,
                        # the second of `pipx install a b`) is found and scanned after it.
                        targets.env_parents.append(matched_venvs_dir)
                else:
                    targets.snapshot_only_dirs.append(p)
            tool_home = getattr(parsed, "writable_tool_home", None)
            if isinstance(tool_home, Path) and parsed.manager == "pipx":
                self._bind_pipx_home(tool_home, targets, pipx_writes)
            manifest = getattr(parsed, "pipx_prune_manifest", None)
            if parsed.manager == "pipx" and isinstance(manifest, str):
                targets.removable_envs += _pipx_prunable_venvs(Path(manifest).expanduser(), cwd,
                                                               extra_write_home_dirs[0])
        elif pipx_writes:
            pass  # pipx upgrade-shared: only what _target_pipx_writes() adds below
        else:
            try:
                site_pkgs = _find_site_packages(parsed, cwd)
            except ValueError as exc:
                # venv_site_packages raised — invalid pyvenv.cfg, already
                # logged.
                targets.warnings.append(str(exc))
                site_pkgs = None
            if site_pkgs:
                targets.scan_targets.append(site_pkgs)
                try:
                    site_pkgs.relative_to(cwd)
                except ValueError:
                    targets.write_dirs.append(site_pkgs)
            else:
                if not targets.warnings:
                    # Only add the generic message if a more specific one
                    # wasn't already added.
                    msg = "⚠ Could not detect site-packages directory — Python packages will not be scanned for this install."
                    log.warning(msg)
                    targets.warnings.append(msg)

        if pipx_writes:
            self._target_pipx_writes(pipx_writes, targets)
        if getattr(parsed, "manager", None) == "pipx":
            checked, complete = _pipx_owner_checked(parsed, cwd)
            targets.owner_checked += checked
            fallbacks, fallbacks_complete = _pipx_fallback_interpreters(parsed)
            targets.owner_checked_fallbacks += fallbacks
            complete &= fallbacks_complete
            # What was found is checked whatever is missing: the sandbox refuses a command whose
            # way to one leads through a directory it shows as the user's (_concealed_by_sandbox()).
            recorded, recorded_complete = _pipx_recorded_paths(_pipx_venvs_dir())
            targets.owner_checked += [p for p in recorded if p not in targets.owner_checked]
            if not (recorded_complete and complete) or _pipx_exposed_by_others(parsed):
                targets.owner_checks_incomplete = True
            self._target_pipx_shared_lock(parsed, targets)

        for cache in [Path.home() / ".cache" / "pip", Path.home() / ".cache" / "uv"]:
            if cache.exists():
                targets.write_dirs.append(cache)

        if parsed.manager == "pipenv" and not os.environ.get("PIPENV_VENV_IN_PROJECT"):
            venv_dir = _pipenv_venv_dir()
            venv_dir.mkdir(parents=True, exist_ok=True)
            targets.write_dirs.append(venv_dir)
            if not targets.scan_targets:
                pipenv_venv = _find_pipenv_venv(cwd)
                if pipenv_venv:
                    sp = venv_site_packages(pipenv_venv)
                    if sp:
                        targets.scan_targets.append(sp)

        return targets

    @staticmethod
    def _target_every_venv(venvs_dir: Path, targets: SandboxTargets) -> None:
        """Scan every venv under *venvs_dir*; one that cannot be scanned is named as such."""
        names = entry_names(venvs_dir)
        found = (_venv_scan_targets(venvs_dir, names) if names is not None
                 else [(venvs_dir, None)])
        for venv, site in found:
            if site is not None:
                targets.scan_targets.append(site)
                continue
            targets.unscanned.append(venv)
            msg = f"⚠ {venv} cannot be scanned (a link, or no site-packages found) — packages installed there are not checked."
            log.warning("%s", msg)
            targets.warnings.append(msg)

    def post_run_new_env_targets(
        self, parsed: Any, parent: Path, names: list[str],
    ) -> list[tuple[Path, Path | None]]:
        return _venv_scan_targets(parent, names)

    @staticmethod
    def _target_pipx_writes(names: list[str], targets: SandboxTargets) -> None:
        """Make writable the directories of pipx's that the command writes and its others only
        read (``pipx_writes``): its shared libraries, with the lock pipx takes beside them, or its
        standalone Pythons. Neither may be a link (whatever it names would become writable). Each
        is backed up whole, large files included, as a venv the command rebuilds is: pipx swaps a
        newer build in over an old one, whose libpython is beyond a snapshot's size limit. One
        missing before the run gets an absent snapshot, so a rollback removes what the run
        created. The shared libraries are scanned after the run; the standalone Pythons hold no
        packages."""
        for name in names:
            d = _pipx_write_dir(name)
            if (problem := _pipx_write_problem(name, d)) is not None:
                log.warning("resolve_sandbox_targets: %s", problem)
                targets.warnings.append(f"⚠ {problem}; it is not made writable or scanned.")
                targets.unscanned.append(d)
                continue
            targets.write_dirs.append(d)
            targets.stable_dirs.append(d)
            (targets.backup_dirs if d.is_dir() else targets.snapshot_only_dirs).append(d)
            if name != "shared":
                continue
            # pipx's lock around creating or upgrading them (shared_libs.py _maintenance_lock()),
            # in a directory that must exist before the lock file is bound (a fresh pipx home).
            from packagealert.languages.python_fix import pipx_app
            lock = pipx_app.shared_lock_file(d)
            try:
                lock.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                log.warning("resolve_sandbox_targets: cannot create %s: %s", lock.parent, exc)
            targets.write_files.append(lock)
            # Not scanned from a target taken now: pipx rebuilds broken libraries on its own
            # Python, whose lib/pythonX.Y may differ, so post_run_scan_targets() names the
            # site-packages they have after the run, and everything in it is checked.

    @staticmethod
    def _target_pipx_shared_lock(parsed: Any, targets: SandboxTargets) -> None:
        """Bind pipx's lock beside its shared libraries writable in place, unless it lies in
        pipx's home and the command writes that whole: pipx 1.19.3 and later take it whenever they
        use an app's venv, to refresh its link to the shared libraries
        (``SharedLibs._maintenance_lock()``), and PIPX_SHARED_LIBS can put them elsewhere."""
        from packagealert.languages.python_fix import pipx_app
        from packagealert.parsers.process_args import _pipx_shared_libs

        lock = pipx_app.shared_lock_file(_pipx_shared_libs())
        if (home := getattr(parsed, "writable_tool_home", None)) is not None:
            try:
                if lock.parent.resolve().is_relative_to(Path(home).resolve()):
                    return
            except (OSError, RuntimeError):
                pass
        if lock not in targets.write_files and lock.parent.is_dir():
            targets.write_files.append(lock)

    @staticmethod
    def _bind_pipx_home(home: Path, targets: SandboxTargets, writes: list[str] | None = None) -> None:
        """Bind pipx's home writable whole: install, reinstall and reinstall-all rename the old
        venv into ``.trash`` (a bind each for it and ``venvs`` would make that rename fail with
        EXDEV) and lock ``.shared.lock``. Only a home holding nothing but pipx's own entries
        (pre_run_check() refuses any other). Its shared libraries, standalone Pythons and
        ``pipx run`` cache, which these commands only read, are created empty when missing (as
        pipx would) and kept read-only, so build code cannot plant anything there that pipx
        loads later; ``.trash`` is snapshotted, so a rollback removes what the run left there."""
        from packagealert.languages.python_fix import pipx_app
        from packagealert.parsers.process_args import _pipx_shared_libs

        if pipx_app.home_problem(home) is not None:
            return
        # A directory the command itself writes (interpreter upgrade: py) stays writable;
        # _target_pipx_writes() covers it.
        read_only = [d for d in pipx_app.READ_ONLY_HOME_DIRS if d not in (writes or [])]
        try:
            for name in read_only:
                (home / name).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log.warning("cannot prepare pipx's home %s: %s", home, exc)
            return
        targets.write_dirs.append(home)
        targets.read_only_over_write += [_pipx_shared_libs(), *(home / d for d in read_only)]
        # pipx trashes into <home>/.trash, or <home>/trash when its home is the default one.
        targets.snapshot_only_dirs += [home / ".trash", home / "trash"]
        # Build code can write the home: a venvs, logs or trash directory replaced by a link
        # would make its target writable to the next pipx command.
        targets.stable_dirs += [home / d for d in ("venvs", "logs", ".trash", "trash")]

    def prepare_sandbox_env(
        self,
        parsed: Any,
        cwd: Path,
        env: dict[str, str],
    ) -> list[Path]:
        extra_write: list[Path] = []

        if parsed.manager not in ("pip", "pipenv", "uv"):
            return extra_write

        if "VIRTUAL_ENV" in env:
            venv_path: Path | None = Path(env["VIRTUAL_ENV"])
        elif parsed.manager in ("pip", "uv"):
            venv_env = os.environ.get("VIRTUAL_ENV")
            if venv_env:
                venv_path = Path(venv_env)
            else:
                venv_path = None
                for name in (".venv", "venv"):
                    candidate = cwd / name
                    if (candidate / "pyvenv.cfg").exists():
                        venv_path = candidate
                        break
                if venv_path:
                    env["VIRTUAL_ENV"] = str(venv_path)
                    log.debug("No active virtualenv — using detected project venv: %s", venv_path)
                elif parsed.manager == "pip":
                    # uv can create its own venv on first run; only block pip.
                    raise SandboxEnvError(
                        "✗ Blocked — no virtualenv found for this project.\n"
                        "Create one first:  python -m venv .venv  &&  source .venv/bin/activate\n"
                        "Or use uv:         package-alert run uv sync"
                    )
        else:
            # pipenv manages its own virtualenv — don't inject
            # VIRTUAL_ENV/PATH but snapshot the venv root so rollback also
            # reverts venv/bin/ scripts.
            venv_path = None
            if not os.environ.get("PIPENV_VENV_IN_PROJECT"):
                pipenv_venv = _find_pipenv_venv(cwd)
                if pipenv_venv and pipenv_venv.exists():
                    extra_write.append(pipenv_venv)

        if venv_path and venv_path.exists():
            venv_bin = str(venv_path / "bin")
            env["PATH"] = f"{venv_bin}:{env.get('PATH', '')}"
            # Snapshot venv/bin so rollback reverts console scripts added
            # during install. Avoid snapshotting the entire venv root — site-
            # packages is already a scan_target and snapshotting the parent
            # would duplicate ~71 MB of work.
            bin_path = venv_path / "bin"
            if bin_path.exists():
                extra_write.append(bin_path)
            else:
                extra_write.append(venv_path)

        return extra_write

    def shell_environment(self, cwd: Path) -> ShellEnvironment:
        result = ShellEnvironment()

        venv_path: Path | None = None
        for name in (".venv", "venv"):
            candidate = cwd / name
            if (candidate / "pyvenv.cfg").exists():
                venv_path = candidate
                break

        if venv_path:
            result.env_updates["VIRTUAL_ENV"] = str(venv_path)
            result.path_prepends.append(str(venv_path / "bin"))
            bin_path = venv_path / "bin"
            result.write_dirs.append(bin_path if bin_path.exists() else venv_path)
            result.notes.append(f"venv: {venv_path.name}")
            sp = venv_site_packages(venv_path)
            if sp:
                result.scan_targets.append(sp)

        if (cwd / "Pipfile").exists() and not os.environ.get("PIPENV_VENV_IN_PROJECT"):
            pipenv_dir = _pipenv_venv_dir()
            pipenv_dir.mkdir(parents=True, exist_ok=True)
            result.write_dirs.append(pipenv_dir)
            result.notes.append(f"pipenv venvs: {pipenv_dir}")

        for cache_path in [Path.home() / ".cache" / "pip", Path.home() / ".cache" / "uv"]:
            if cache_path.exists():
                result.write_dirs.append(cache_path)

        return result

    def detect_new_packages(
        self,
        new_paths: set[Path],
        walk_root: Path,
    ) -> list[PackageSpec]:
        results = []
        for p in new_paths:
            if p.is_symlink():
                continue  # skip symlinks — could point outside the install target
            if p.is_dir():
                m = _DISTINFO_RE.match(p.name)
                if m:
                    name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
                    results.append(PackageSpec(name=name, version=m.group(2), ecosystem="pypi"))
        return results

    def home_ro_paths(self) -> list[Path]:
        home = Path.home()
        candidates = [
            home / ".config" / "pip",
            home / ".pip",          # legacy pip config location
            home / ".config" / "uv",
        ]
        return [p for p in candidates if p.exists()]

    def sandbox_hidden_home_paths(self) -> list[Path]:
        # uv's credential store sits inside ~/.local/share/uv, a runtime home_ro path; only
        # python:uv-auth's writable snapshot may provide it (#83). The default location is hidden
        # too: the trial's uv may look there when pa's XDG_DATA_HOME differs from its own.
        paths = [self._uv_credentials_dir(), Path.home() / ".local" / "share" / "uv" / "credentials"]
        return list(dict.fromkeys(paths))

    @staticmethod
    def _abs_editable(val: str, cwd: Path) -> str:
        if val.startswith(("git+", "hg+", "svn+", "bzr+")):
            return val
        bracket = val.find("[")
        if bracket != -1:
            path_part, extras = val[:bracket], val[bracket:]
        else:
            path_part, extras = val, ""
        p = Path(path_part)
        if p.is_absolute():
            return val
        return str((cwd / p).resolve()) + extras

    def publication_date_url(self, name: str, version: str) -> str | None:
        return f"https://pypi.org/pypi/{name}/{version}/json"

    def yank_status_url(self, name: str, version: str) -> str | None:
        """PyPI's per-version JSON, which records whether the version is yanked (PEP 592)."""
        return f"https://pypi.org/pypi/{name}/{version}/json"

    def yank_status_parse(self, data: object, version: str | None) -> tuple[bool, str | None] | None:
        """(yanked, reason) from the per-version JSON; None when it does not say."""
        info = data.get("info") if isinstance(data, dict) else None
        if not isinstance(info, dict) or not isinstance(info.get("yanked"), bool):
            return None
        reason = info.get("yanked_reason")
        return info["yanked"], reason if isinstance(reason, str) and reason else None

    def publication_date_parse(self, data: object, version: str | None) -> float | None:
        """Earliest upload_time across the version's distribution files.

        PyPI's per-version endpoint lists one entry per artifact (sdist, wheels);
        the earliest is when the version was published.
        """
        if not isinstance(data, dict):
            return None
        times = [u["upload_time"] for u in data.get("urls", []) if "upload_time" in u]
        if not times:
            return None
        # PyPI's `upload_time` is naive and documented as UTC, so attaching
        # UTC is right; `upload_time_iso_8601` is Zulu. The helper handles
        # both, so this stays correct if the field ever carries an offset.
        earliest = min(parse_registry_timestamp(t) for t in times)
        return earliest.timestamp()

    def osv_ecosystem(self) -> str | None:
        return "PyPI"

    def normalise_name(self, name: str) -> str:
        """PEP 503: lowercase and collapse runs of [-_.] to a single hyphen."""
        return normalise_package_name(name)

    def is_read_only_command(self, argv: list[str]) -> bool:
        """Whether *argv* changes nothing, so the sandbox may run it captured (pa fix's uv and uv tool trials).

        Optional hook: see the comment beside fix_adapters() in base.py.
        """
        from packagealert.languages.python_fix import uv, uv_tool

        return uv.is_read_only_command(argv) or uv_tool.is_read_only_command(argv)

    def is_scratch_command(self, argv: list[str]) -> bool:
        """Whether *argv* is a command pa fix runs in a scratch copy: a uv one (see python_fix.uv)
        or a pipx app's trial (python_fix.pipx_app)."""
        from packagealert.languages.python_fix import pipx_app
        from packagealert.languages.python_fix.uv import is_scratch_command

        return is_scratch_command(argv) or pipx_app.is_trial_command(argv)

    def scratch_write_files(self, argv: list[str], cwd: Path) -> list[Path]:
        """The files a scratch command run in *cwd* writes in place outside its copy: a pipx app's
        trial opens that app's lock in pipx's venvs directory read-write (pa fix --tools).
        ValueError for a trial whose files are not in *cwd*, its scratch copy.

        Optional hook, read by SandboxRunner.run_captured(scratch=True) only."""
        from packagealert.languages.python_fix import pipx_app
        from packagealert.parsers.process_args import _pipx_shared_libs

        if pipx_app.is_trial_command(argv) and pipx_app.trial_workdir(argv) != cwd.resolve():
            raise ValueError("the trial's files are not in its scratch copy")
        return pipx_app.trial_lock_files(argv, _pipx_venvs_dir(), _pipx_shared_libs())

    def scratch_transient_dirs(self, argv: list[str], cwd: Path) -> list[Path]:
        """The directories a scratch command keeps records of its own in while it runs: a pipx
        app's trial in pipx's venvs directory (pipx 1.19.3's runpip writes a record of the app's
        metadata there, through a temporary file, even for a dry run). The command writes a
        private copy, discarded afterwards.

        Optional hook, read by SandboxRunner.run_captured(scratch=True) only."""
        from packagealert.languages.python_fix import pipx_app

        return [_pipx_venvs_dir()] if pipx_app.is_trial_command(argv) else []

    def fix_adapters(self) -> list:
        """`pa fix` adapters for Python package managers (uv only so far).

        Optional hook: see the fix_adapters() comment in base.py.
        Imported here so loading the plugin does not load pa fix.
        """
        from packagealert.languages.python_fix.uv import UvFixAdapter

        return [UvFixAdapter()]

    def popularity_ecosystem(self) -> str | None:
        return "PYPI"

    def resolve_package_dir(
        self,
        package_name: str,
        project_path: Path | None,
        site_packages_dir: Path | None,
        version: str | None = None,
    ) -> list[Path]:
        """Return every directory this distribution owns.

        A distribution can install more than one top-level directory that is
        genuinely all its own — pytest ships `_pytest`, `py` and `pytest` — so every
        one found is returned rather than picking a single "best" candidate; a
        heuristic scanning only one of the three would miss signals in the others.

        A PEP 420 namespace-package distribution (`google-auth`) is the case that
        needs care: it installs into a directory (`google/`) it does *not*
        exclusively own — sibling distributions install into other subdirectories
        of the same shared root. RECORD has full path depth, so for each top-level
        name this distribution's own files are grouped by that name and resolved to
        every distinct directory they actually occupy under it — see
        `_owned_subpaths`. The real `google-auth` owns both `google/auth` and
        `google/oauth2`; both are returned, and the shared `google/` root — which a
        sibling distribution's files also live under — never is.
        """
        if site_packages_dir is None or not site_packages_dir.exists():
            return []
        normalised = _norm_pkg(package_name)
        try:
            sp_resolved = site_packages_dir.resolve()
        except OSError:
            return []
        for entry in site_packages_dir.iterdir():
            if not entry.is_dir() or not entry.name.endswith(".dist-info"):
                continue
            # _DISTINFO_RE captures the name portion as group 1 and the
            # version as group 2; it splits at the last "-\d" boundary so
            # hyphenated names like "google-cloud-storage" are matched
            # correctly.
            m = _DISTINFO_RE.match(entry.name)
            if not m:
                continue
            dist_name = _norm_pkg(m.group(1))
            if dist_name != normalised:
                continue
            # When the caller names a version, it must match: a caller
            # searching several venvs would otherwise get whichever is scanned
            # first, and inspect the wrong source tree for the version it
            # asked about.
            if version is not None and not _versions_equal(m.group(2), version):
                continue

            by_top = _record_paths_by_top_level(entry)
            # RECORD's own account is trustworthy only if it is a real dict —
            # both "absent" (None) and "present but unparseable"
            # (_RECORD_CORRUPT) mean there is no verified per-name data to key
            # off, so top_names below draws solely from top_level.txt in
            # either case, and no name is ever treated as "RECORD covered this
            # and found it unsafe" vs. "RECORD legitimately never mentioned
            # it" — that distinction cannot be trusted once RECORD could not
            # be read at all.
            by_top_dict = by_top if isinstance(by_top, dict) else None
            top_names: list[str] = []
            if by_top_dict is not None:
                top_names.extend(by_top_dict.keys())
            top_level = entry / "top_level.txt"
            if top_level.exists():
                try:
                    for line in safe_read.read_text(top_level).splitlines():
                        name = line.strip()
                        if name and name not in top_names:
                            top_names.append(name)
                except OSError:
                    pass

            owned: list[Path] = []
            seen_paths: set[Path] = set()
            for name in top_names:
                candidates: list[Path] = []
                if by_top_dict is not None and name in by_top_dict:
                    # RECORD has full path depth for this name: find every
                    # distinct directory this distribution actually owns under
                    # it, rather than trusting the bare name — the namespace-
                    # package case, and the reason this can be more than one
                    # path per name (google-auth owns both google/auth and
                    # google/oauth2).
                    for rel in _owned_subpaths(by_top_dict[name]):
                        candidate = _safe_site_packages_subpath(rel, site_packages_dir, sp_resolved)
                        if candidate is not None:
                            candidates.append(candidate)
                elif by_top is not _RECORD_CORRUPT:
                    # top_level.txt named this but RECORD has no entries for
                    # it (or RECORD itself is unavailable) — a single-segment
                    # name is all there is to go on. Skipped entirely when
                    # RECORD is corrupt rather than absent: RECORD's silence
                    # about this specific name is only meaningful if RECORD
                    # could actually be read — a corrupted RECORD has nothing
                    # verified to say about *any* name, so trusting
                    # top_level.txt here would be exactly the same unverified
                    # guess the bare-name fallback below refuses to make.
                    candidate = _safe_site_packages_child(name, site_packages_dir, sp_resolved)
                    if candidate is not None:
                        candidates.append(candidate)
                for candidate in candidates:
                    if candidate not in seen_paths:
                        seen_paths.add(candidate)
                        owned.append(candidate)
            if owned:
                return owned

            # A readable RECORD is the authoritative manifest of what this
            # distribution installs — including its silence about a name it
            # never mentions. Guessing a bare name past that point (e.g.
            # normalised == an unrelated distribution's own directory) would
            # attribute someone else's files to this one, so the fallback
            # below is reached only when RECORD itself was absent (by_top is
            # None) — never when it was present but corrupt (_RECORD_CORRUPT),
            # which is just as authoritative-and-untrustworthy as an empty
            # RECORD — and top_level.txt (if present) yielded nothing
            # resolvable either — there is genuinely no manifest to defer to.
            if by_top is None:
                # Last resort: the normalised distribution name often *is* the
                # import name (checked only after RECORD/top_level.txt so a
                # package whose import name differs, e.g. PyYAML -> yaml, is
                # resolved correctly rather than by luck).
                for guess in (m.group(1), normalised, normalised.replace("-", "_")):
                    candidate = _safe_site_packages_child(guess, site_packages_dir, sp_resolved)
                    if candidate is not None:
                        return [candidate]
            # Nothing usable in this dist-info — continue in case a duplicate
            # dist-info from a previous install has something better.
        return []

    def resolve_package_dir_manifest_warning(
        self,
        package_name: str,
        project_path: Path | None,
        site_packages_dir: Path | None,
        version: str | None = None,
    ) -> str | None:
        """Warn when RECORD exists but could not be parsed for any matching
        distribution — see the base contract docstring for why this matters:
        a manifest this broken is not something a normal build produces, and
        `resolve_package_dir` correctly stays silent about it (refusing to
        guess a directory) rather than raising it as a signal itself.

        Reported independently of whether `resolve_package_dir` resolved a
        directory from a *different* matching `.dist-info`. Two directories
        matching the same normalised name and version are not proven to be
        the same distribution — that's true for an innocuous leftover from a
        broken reinstall, but nothing stops a malicious package from planting
        a second `.dist-info` that collides on name/version with a clean
        decoy specifically to hide behind it: `resolve_package_dir` would
        resolve and scan only the decoy, and suppressing this warning because
        *something* resolved would silence the one signal that the corrupt
        sibling exists at all. The corrupt candidate's files are not scanned
        either way — `resolve_package_dir` never resurrects a directory whose
        own RECORD it rejected — so this warning is the only place that risk
        is surfaced.
        """
        if site_packages_dir is None or not site_packages_dir.exists():
            return None
        normalised = _norm_pkg(package_name)
        for entry in site_packages_dir.iterdir():
            if not entry.is_dir() or not entry.name.endswith(".dist-info"):
                continue
            m = _DISTINFO_RE.match(entry.name)
            if not m:
                continue
            if _norm_pkg(m.group(1)) != normalised:
                continue
            if version is not None and not _versions_equal(m.group(2), version):
                continue
            if _record_paths_by_top_level(entry) is _RECORD_CORRUPT:
                return (
                    f"{entry.name}/RECORD exists but could not be parsed — "
                    "source-code heuristics were skipped for this distribution"
                )
        return None

    def latest_version_url(self, name: str) -> str | None:
        return f"https://pypi.org/pypi/{name}/json"

    def latest_version_parse(self, data: object, name: str) -> str | None:
        if not isinstance(data, dict):
            return None
        return data.get("info", {}).get("version") or None

    def package_manager_names(self) -> list[str]:
        return ["pip", "pip3", "uv", "pipenv", "pipx"]

    def project_shim_names(self) -> list[str]:
        # uv installs a versioned copy of itself into .venv/bin/uv — shimming
        # it causes version mismatches and recursive invocation issues.
        return ["pip", "pip3", "pipenv"]

    def interpreter_names(self) -> list[str]:
        return ["python", "python3"]

    def interpreter_shim_script(self, real: Path, pa: Path) -> str | None:
        import shlex

        from packagealert.cli.setup_cmd import PA_FINGERPRINT, PA_SHIM_VERSION_MARKER
        pa_s = str(pa).replace("\n", "")
        real_s = str(real).replace("\n", "")
        pa_q = shlex.quote(pa_s)
        real_q = shlex.quote(real_s)
        return f'''\
#!/bin/sh
{PA_FINGERPRINT}
{PA_SHIM_VERSION_MARKER}
# __pa_bin__ {pa_s}
pa={pa_q}
real={real_q}
if [ ! -x "$real" ]; then
    printf '\\n✗ %s is a package-alert shim but %s is missing — infinite recursion prevented.\\n' "$0" "$real" >&2
    printf 'The virtual environment may have been recreated. Run package-alert setup project to reinstall shims.\\n' >&2
    exit 1
fi
# Scan for -m <module> in argv, skipping leading flags
found_m=0
module=""
skip_next=0
for arg in "$@"; do
    if [ "$skip_next" = "1" ]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        --|-c|-c*) break ;;
        -m) found_m=1 ;;
        -m*) found_m=1; module="${{arg#-m}}" ;;
        -W|-X) skip_next=1 ;;
        -u|-O|-i) ;;
        -*) ;;
        *)
            if [ "$found_m" = "1" ] && [ -z "$module" ]; then
                module="$arg"
            fi
            break
            ;;
    esac
    if [ "$found_m" = "1" ] && [ -n "$module" ]; then
        break
    fi
done
case "$module" in
    pip|pip3|uv)
        exec "$pa" run "$0" "$@"
        ;;
    *)
        exec "$real" "$@"
        ;;
esac
'''

    def project_bin_dirs(self, root: Path) -> list[Path]:
        dirs: list[Path] = []
        seen: set[Path] = set()

        def _add(p: Path) -> None:
            if p.is_dir():
                resolved = p.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    dirs.append(p)

        for name in VENV_DIR_NAMES:
            _add(root / name / "bin")

        return dirs

    # ------------------------------------------------------------------
    # snapshot
    # ------------------------------------------------------------------

    def snapshot(self, install_root: Path) -> Snapshot:
        """Snapshot all .dist-info directories under *install_root*."""
        data: dict[str, str] = {}
        for dist_info in install_root.rglob("*.dist-info"):
            if dist_info.is_dir():
                data[str(dist_info)] = _fingerprint_distinfo(dist_info)
        return Snapshot(data=data)

    # ------------------------------------------------------------------
    # detect_post_install
    # ------------------------------------------------------------------

    def detect_post_install(self, before: Snapshot, after: Snapshot) -> list[PackageSpec]:
        """Return PackageSpec objects for dist-info dirs that appeared after *before*."""
        new_paths = after.data.keys() - before.data.keys()
        results: list[PackageSpec] = []
        for path_str in new_paths:
            path = Path(path_str)
            m = _DISTINFO_RE.match(path.name)
            if m:
                name = _normalize_name(m.group(1))
                if _VALID_PKG_NAME_RE.match(name):
                    results.append(PackageSpec(name=name, version=m.group(2), ecosystem="PyPI"))
        return results
