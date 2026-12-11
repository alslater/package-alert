from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from functools import cmp_to_key
from urllib.parse import quote as _quote

import aiosqlite
import httpx
import nodesemver
from packaging.version import InvalidVersion, Version

log = logging.getLogger(__name__)

_DEPS_DEV_BASE = "https://api.deps.dev/v3alpha"
_TTL = 24 * 3600  # 24 hours success TTL
_FAILURE_PAYLOAD = "__fetch_failed__"
# line_dependents(): how long before the default release a release may have been published to
# count, how many release lines it reads, and how many lookups and how long it may take in all.
_LINE_WINDOW = timedelta(days=365)
_LINE_LIMIT = 8
_LOOKUP_LIMIT = 40
_DEADLINE_SECONDS = 30.0
_LEADING_NUMBERS = re.compile(r"[\sv=V]*(?:\d+!)?(\d+)(?:\.(\d+))?")


class PopularityFetchResult(Enum):
    FETCH_FAILED = "fetch_failed"
    MISS = "miss"


@dataclass
class PackagePopularity:
    version_count: int
    dependent_count: int
    # The release whose count dependent_count holds, when line_dependents() supplied it.
    dependents_of: str | None = None


class PopularityClient:
    def __init__(self, ecosystem_map: dict[str, str]) -> None:
        self._ecosystem_map = ecosystem_map
        self._client = httpx.AsyncClient(base_url=_DEPS_DEV_BASE, timeout=10.0)
        # line_dependents() answers by (system, name), with the monotonic time they were found.
        self._line_answers: dict[tuple[str, str], tuple[float, tuple[int, str | None]]] = {}
        # The line_dependents() searches under way, by (system, name), which concurrent callers
        # for the same name share.
        self._line_searches: dict[tuple[str, str], asyncio.Task[tuple[int, str | None]]] = {}

    def supports_ecosystem(self, ecosystem: str) -> bool:
        return ecosystem.lower() in self._ecosystem_map

    async def fetch(
        self, ecosystem: str, name: str, version: str | None = None,
    ) -> PackagePopularity | PopularityFetchResult | None:
        """Version count, and dependents: the larger of the default version's and *version*'s.

        deps.dev counts dependents per version, so a package whose newest release
        is fresh (preact 11.0.1: 72) can look unadopted while the release being
        installed is widely used (preact 10.29.8: 31775). A failed lookup of
        *version*'s dependents keeps the default version's count: less evidence
        of adoption, never more.
        """
        system = self._ecosystem_map.get(ecosystem.lower())
        if not system:
            return None
        try:
            encoded_name = _quote(name, safe="")
            resp = await self._client.get(f"/systems/{system}/packages/{encoded_name}")
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            data = resp.json()
            versions = data.get("versions", [])
            version_count = len(versions)

            # Find the default version to query for dependent count.
            # The package endpoint returns isDefault on each version object.
            default_version = next(
                (v["versionKey"]["version"] for v in versions if v.get("isDefault")),
                None,
            )
            dependent_count = 0
            if default_version:
                status, dependent_count = await self._dependents(system, encoded_name, default_version)
                if status not in (200, 404):
                    # Transient failure on the dependents endpoint — don't proceed
                    # with incomplete data that would misclassify the package.
                    log.debug(
                        "deps.dev dependents lookup failed for %s/%s (HTTP %d)",
                        ecosystem, name, status,
                    )
                    return PopularityFetchResult.FETCH_FAILED

            if version and version != default_version:
                dependent_count = max(dependent_count, await self._version_dependents(
                    system, encoded_name, ecosystem, name, version))

            return PackagePopularity(version_count=version_count, dependent_count=dependent_count)
        except Exception as exc:  # noqa: BLE001 — network/parsing failure, degrade to FETCH_FAILED
            log.debug("deps.dev lookup failed for %s/%s: %s", ecosystem, name, exc)
            return PopularityFetchResult.FETCH_FAILED

    async def _version_dependents(self, system: str, encoded_name: str, ecosystem: str, name: str,
                                  version: str) -> int:
        """*version*'s own dependents, or 0 when they cannot be read (any failure: the count is optional)."""
        try:
            status, count = await self._dependents(system, encoded_name, version)
        except Exception as exc:  # noqa: BLE001 — optional evidence: a timeout or bad body keeps the default count
            log.debug("deps.dev dependents lookup for %s/%s@%s failed: %s; using the default version's count",
                      ecosystem, name, version, exc)
            return 0
        if status != 200:
            log.debug("deps.dev dependents lookup for %s/%s@%s returned HTTP %d; using the default "
                      "version's count", ecosystem, name, version, status)
        return count

    async def _dependents(self, system: str, encoded_name: str, version: str) -> tuple[int, int]:
        """(HTTP status, dependent count) of *version*'s dependents lookup. The count is 0 unless
        the status is 200 and the body holds an integer count; a 200 whose body is not a JSON
        object raises, as a failed request does."""
        resp = await self._client.get(
            f"/systems/{system}/packages/{encoded_name}/versions/{_quote(version, safe='')}:dependents")
        if resp.status_code != 200:
            return resp.status_code, 0
        count = resp.json().get("dependentCount", 0)
        return 200, count if isinstance(count, int) and not isinstance(count, bool) else 0

    async def line_dependents(self, ecosystem: str, name: str) -> tuple[int, str | None]:
        """The dependents deps.dev counts on *name*'s most-used release line, read from the
        releases published from _LINE_WINDOW before its default release (its newest, when the
        default has no publication time or there is none) to its newest release: (dependents,
        the release they are counted on), or (0, None).

        deps.dev counts dependents on the release each dependent resolved to when it last
        counted, and a release published since then has none ("dependents not found"), so the
        newest releases of a much-used package can show no adoption at all. A package's
        dependents are also spread over its release lines (keyv 5 holds 11,030 while keyv 6
        holds 396). Each line (a major version, or a 0.x minor) is read at the highest of its
        releases deps.dev has counted, since a dependent's range resolves to the highest release
        it allows, and at a stable release when one is counted, since a range allows a
        pre-release only when it names one: the line's pre-release dependents are then left out,
        which credits less, never more. The answer is the highest of the lines' counts.

        A line's stable releases are asked about one by one, highest first, until one is
        counted: a count of 0 sits anywhere among uncounted releases, so none is skipped. Its
        pre-releases are read the same way only when none of its stable releases was counted,
        and the versions _compare() cannot read (newest published first) only when none of its
        pre-releases was counted either; a count of 0 ends the line's search like any other. The
        _LINE_LIMIT lines with the newest releases are read, with at most _LOOKUP_LIMIT lookups,
        within _DEADLINE_SECONDS; a line whose search runs out of lookups is credited nothing.

        Any failure gives (0, None): less evidence of adoption, never more. A completed
        lookup's answer is kept for _TTL, and concurrent callers for one name share its search.
        """
        system = self._ecosystem_map.get(ecosystem.lower())
        if not system:
            return 0, None
        key = (system, name)
        kept = self._line_answers.get(key)
        if kept is not None and time.monotonic() - kept[0] < _TTL:
            return kept[1]
        search = self._line_searches.get(key)
        if search is None:
            search = asyncio.create_task(self._search_lines(system, name))
            self._line_searches[key] = search
            search.add_done_callback(lambda done: self._line_searches.pop(key, None)
                                     if self._line_searches.get(key) is done else None)
        # Shielded: a caller cancelled while waiting leaves the search to the others. A search
        # cancelled by aclose() gives the callers still waiting nothing, as a failure does.
        try:
            return await asyncio.shield(search)
        except asyncio.CancelledError:
            caller = asyncio.current_task()
            if search.cancelled() and caller is not None and not caller.cancelling():
                return 0, None
            raise

    async def _search_lines(self, system: str, name: str) -> tuple[int, str | None]:
        try:
            async with asyncio.timeout(_DEADLINE_SECONDS):
                answer = await self._read_lines(system, name)
        except Exception as exc:  # noqa: BLE001 — optional evidence: any failure counts nothing
            log.debug("deps.dev release line lookup for %s/%s failed: %s", system, name, exc)
            return 0, None
        now = time.monotonic()
        # Answers past _TTL are never used again; letting them go keeps a long-lived client
        # (the daemon's) holding only the names scored within the last _TTL.
        self._line_answers = {key: kept for key, kept in self._line_answers.items()
                              if now - kept[0] < _TTL}
        self._line_answers[(system, name)] = (now, answer)
        return answer

    async def _read_lines(self, system: str, name: str) -> tuple[int, str | None]:
        encoded_name = _quote(name, safe="")
        resp = await self._client.get(f"/systems/{system}/packages/{encoded_name}")
        if resp.status_code != 200:
            raise _LookupFailed(resp.status_code)
        data = resp.json()
        versions = data.get("versions") if isinstance(data, dict) else None
        if not isinstance(versions, list):
            raise _LookupFailed(resp.status_code)
        releases = _window_releases(versions)
        lines: dict[tuple[str, ...], list[str]] = {}
        for version in releases:
            lines.setdefault(_line(version, system), []).append(version)

        answers: dict[str, int | None] = {}

        async def count_of(version: str) -> int | None:
            """The release's count, or None when deps.dev has not counted it. _first_counted()
            asks about each release once."""
            if len(answers) == _LOOKUP_LIMIT:
                raise _OutOfLookups
            status, count = await self._dependents(system, encoded_name, version)
            if status not in (200, 404):
                raise _LookupFailed(status)
            answers[version] = count if status == 200 else None
            return answers[version]

        best: tuple[int, str | None] = (0, None)
        try:
            for line in list(lines.values())[:_LINE_LIMIT]:
                for order in _ranked_groups(line, system):
                    found = await _first_counted(order, count_of)
                    if found is not None:
                        if (answers[order[found]] or 0) > best[0]:
                            best = (answers[order[found]] or 0, order[found])
                        break
        except _OutOfLookups:
            log.debug("deps.dev release line lookup for %s/%s stopped after %d lookups",
                      system, name, _LOOKUP_LIMIT)
        return best

    async def aclose(self) -> None:
        for search in self._line_searches.values():
            search.cancel()
        await self._client.aclose()


class _LookupFailed(Exception):
    """A deps.dev lookup answered something other than what it is read for."""


class _OutOfLookups(Exception):
    """line_dependents() has made _LOOKUP_LIMIT dependents lookups."""


async def _first_counted(order: list[str], count_of) -> int | None:
    """The position in *order* of the first release deps.dev has counted, asking about each in
    turn; None when it has counted none of them."""
    for position, version in enumerate(order):
        if await count_of(version) is not None:
            return position
    return None


def _published(entry: object) -> datetime | None:
    """A deps.dev version entry's publishedAt, or None when it has none that parses."""
    value = entry.get("publishedAt") if isinstance(entry, dict) else None
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo is not None else when.replace(tzinfo=UTC)


def _version_name(entry: object) -> str | None:
    """A deps.dev version entry's version string, or None when the entry has none."""
    key = entry.get("versionKey") if isinstance(entry, dict) else None
    version = key.get("version") if isinstance(key, dict) else None
    return version if isinstance(version, str) and version else None


def _window_releases(versions: list) -> list[str]:
    """Each release published from _LINE_WINDOW before the default release (the newest, when
    the default has no publication time or there is none) to the newest, newest published
    first. Releases without a publication time or version are left out."""
    dated = [(when, version) for entry in versions
             if (when := _published(entry)) is not None and (version := _version_name(entry)) is not None]
    if not dated:
        return []
    newest = max(when for when, _version in dated)
    default = next((entry for entry in versions if isinstance(entry, dict) and entry.get("isDefault")), None)
    start = (_published(default) or newest) - _LINE_WINDOW
    return [version for when, version in sorted(dated, key=lambda item: item[0], reverse=True)
            if start <= when]


def _line(version: str, system: str) -> tuple[str, ...]:
    """The release line *version* belongs to: its major version, or its major and minor when
    the major is 0, as PEP 440 reads them for PyPI (an omitted minor is 0) and npm's semver
    for every other system. A version the system's reading cannot read is put in the line its
    leading numbers name (after any leading whitespace, v, V or =, and an epoch's N!), where
    _ranked_groups() searches it last; one without a leading number is a line of its own."""
    parts = _major_minor(version, system)
    if parts is None:
        return (version,)
    major, minor = parts
    return (str(major), str(minor)) if major == 0 else (str(major),)


def _major_minor(version: str, system: str) -> tuple[int, int] | None:
    try:
        if system == "PYPI":
            release = Version(version).release
            return release[0], release[1] if len(release) > 1 else 0
        parsed = nodesemver.make_semver(version, False)
        return parsed.major, parsed.minor
    except (InvalidVersion, ValueError):
        pass
    leading = _LEADING_NUMBERS.match(version)
    return (int(leading[1]), int(leading[2] or 0)) if leading else None


def _compare(left: str, right: str, system: str) -> int:
    """Compare two versions by PEP 440 for PyPI and by npm's semver for every other system;
    raises when either cannot be read."""
    if system == "PYPI":
        a, b = Version(left), Version(right)
        return (a > b) - (a < b)
    return nodesemver.compare(left, right, False)


def _readable(version: str, system: str) -> bool:
    try:
        _compare(version, version, system)
    except (InvalidVersion, ValueError):
        return False
    return True


def _is_prerelease(version: str, system: str) -> bool:
    """Whether a version _compare() can read is a pre-release: PEP 440's reading for PyPI
    (a, b, rc, dev), semver's (a hyphen before any build metadata) for every other system."""
    if system == "PYPI":
        return Version(version).is_prerelease
    return "-" in version.split("+", 1)[0]


def _ranked_groups(line: list[str], system: str) -> list[list[str]]:
    """*line*'s releases (newest published first) in the groups a range would prefer, each
    searched on its own: stable releases, then pre-releases, each highest version first; then
    the versions _compare() cannot read, newest published first. Empty groups are left out."""
    readable = [version for version in line if _readable(version, system)]
    unreadable = [version for version in line if not _readable(version, system)]
    readable.sort(key=cmp_to_key(lambda a, b: _compare(b, a, system)))
    stable = [version for version in readable if not _is_prerelease(version, system)]
    pre = [version for version in readable if _is_prerelease(version, system)]
    return [group for group in (stable, pre, unreadable) if group]


def _cache_key(package: str, version: str | None) -> str:
    """The cache row for *package*, per *version* when given (its dependents depend on it)."""
    return f"{package}@{version}" if version else package


class PopularityCache:
    def __init__(self, db: aiosqlite.Connection) -> None:
        self._db = db

    async def get(self, ecosystem: str, package: str, *,
                  version: str | None = None) -> PackagePopularity | PopularityFetchResult:
        now = time.time()
        async with self._db.execute(
            "SELECT queried_at, payload FROM popularity_cache WHERE ecosystem=? AND package=?",
            (ecosystem, _cache_key(package, version)),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return PopularityFetchResult.MISS
        payload = row["payload"]
        queried_at: float = row["queried_at"]
        if payload == _FAILURE_PAYLOAD:
            if now - queried_at > _TTL:
                return PopularityFetchResult.MISS
            return PopularityFetchResult.FETCH_FAILED
        if now - queried_at > _TTL:
            return PopularityFetchResult.MISS
        data = json.loads(payload)
        return PackagePopularity(**data)

    async def set(self, ecosystem: str, package: str, result: PackagePopularity, *,
                  version: str | None = None) -> None:
        payload = json.dumps({"version_count": result.version_count, "dependent_count": result.dependent_count})
        now = time.time()
        await self._db.execute(
            """INSERT INTO popularity_cache(ecosystem, package, queried_at, downloads, payload)
               VALUES(?,?,?,?,?)
               ON CONFLICT(ecosystem, package)
               DO UPDATE SET queried_at=excluded.queried_at, downloads=excluded.downloads, payload=excluded.payload""",
            (ecosystem, _cache_key(package, version), now, result.dependent_count, payload),
        )
        await self._db.commit()

    async def store_failure_sentinel(self, ecosystem: str, package: str, *, ttl_minutes: int,
                                     version: str | None = None) -> None:
        ttl_seconds = min(ttl_minutes * 60, _TTL)
        effective_queried_at = time.time() - (_TTL - ttl_seconds)
        await self._db.execute(
            """INSERT INTO popularity_cache(ecosystem, package, queried_at, downloads, payload)
               VALUES(?,?,?,?,?)
               ON CONFLICT(ecosystem, package)
               DO UPDATE SET queried_at=excluded.queried_at, downloads=excluded.downloads, payload=excluded.payload""",
            (ecosystem, _cache_key(package, version), effective_queried_at, 0, _FAILURE_PAYLOAD),
        )
        await self._db.commit()
