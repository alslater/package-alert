import httpx
import pytest
import respx

from packagealert.osv.popularity import (
    PackagePopularity,
    PopularityClient,
    PopularityFetchResult,
)

_ECO_MAP = {"npm": "NPM"}
_BASE = "https://api.deps.dev/v3alpha"

_PACKAGE_RESP = {
    "versions": [
        {"versionKey": {"version": "1.0.0"}, "isDefault": True},
        {"versionKey": {"version": "0.9.0"}, "isDefault": False},
    ]
}
_DEPENDENTS_RESP = {"dependentCount": 42}


@pytest.mark.asyncio
@respx.mock
async def test_fetch_success_returns_popularity():
    respx.get(f"{_BASE}/systems/NPM/packages/lodash").mock(
        return_value=httpx.Response(200, json=_PACKAGE_RESP)
    )
    respx.get(f"{_BASE}/systems/NPM/packages/lodash/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json=_DEPENDENTS_RESP)
    )

    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "lodash")
    await client.aclose()

    assert isinstance(result, PackagePopularity)
    assert result.version_count == 2
    assert result.dependent_count == 42


@pytest.mark.asyncio
@respx.mock
async def test_fetch_package_404_returns_none():
    respx.get(f"{_BASE}/systems/NPM/packages/no-such-pkg").mock(
        return_value=httpx.Response(404)
    )

    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "no-such-pkg")
    await client.aclose()

    assert result is None


@pytest.mark.asyncio
@respx.mock
async def test_fetch_scoped_package_encodes_slash():
    encoded = "%40types%2Fnode"
    respx.get(f"{_BASE}/systems/NPM/packages/{encoded}").mock(
        return_value=httpx.Response(200, json=_PACKAGE_RESP)
    )
    respx.get(f"{_BASE}/systems/NPM/packages/{encoded}/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json=_DEPENDENTS_RESP)
    )

    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "@types/node")
    await client.aclose()

    assert isinstance(result, PackagePopularity)
    assert result.dependent_count == 42


@pytest.mark.asyncio
@respx.mock
async def test_fetch_dependents_5xx_returns_fetch_failed():
    """A transient error on the dependents endpoint must propagate as FETCH_FAILED,
    not silently default to dependent_count=0 and misclassify the package."""
    respx.get(f"{_BASE}/systems/NPM/packages/lodash").mock(
        return_value=httpx.Response(200, json=_PACKAGE_RESP)
    )
    respx.get(f"{_BASE}/systems/NPM/packages/lodash/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(503)
    )

    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "lodash")
    await client.aclose()

    assert result is PopularityFetchResult.FETCH_FAILED


@pytest.mark.asyncio
@respx.mock
async def test_fetch_dependents_404_falls_back_to_zero():
    """A 404 on the dependents endpoint is not a transient failure — use zero."""
    respx.get(f"{_BASE}/systems/NPM/packages/lodash").mock(
        return_value=httpx.Response(200, json=_PACKAGE_RESP)
    )
    respx.get(f"{_BASE}/systems/NPM/packages/lodash/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(404)
    )

    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "lodash")
    await client.aclose()

    assert isinstance(result, PackagePopularity)
    assert result.dependent_count == 0


# --- adoption counts the installed version too: a fresh latest release has few dependents yet ---

@pytest.mark.asyncio
@respx.mock
async def test_the_installed_versions_dependents_count_when_they_are_more():
    # preact: latest 1.0.0 (a new major) has 72 dependents; the installed 0.9.0 has 31775.
    respx.get(f"{_BASE}/systems/NPM/packages/preact").mock(return_value=httpx.Response(200, json=_PACKAGE_RESP))
    respx.get(f"{_BASE}/systems/NPM/packages/preact/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 72}))
    respx.get(f"{_BASE}/systems/NPM/packages/preact/versions/0.9.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 31775}))
    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "preact", "0.9.0")
    await client.aclose()
    assert isinstance(result, PackagePopularity) and result.dependent_count == 31775


@pytest.mark.asyncio
@respx.mock
async def test_the_latest_versions_dependents_count_when_they_are_more():
    respx.get(f"{_BASE}/systems/NPM/packages/x").mock(return_value=httpx.Response(200, json=_PACKAGE_RESP))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 500}))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/0.9.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 3}))
    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "x", "0.9.0")
    await client.aclose()
    assert isinstance(result, PackagePopularity) and result.dependent_count == 500


@pytest.mark.asyncio
@respx.mock
async def test_a_failed_installed_version_lookup_keeps_the_latest_count():
    # Less adoption evidence means less reduction: the safe direction for a failed extra lookup.
    respx.get(f"{_BASE}/systems/NPM/packages/x").mock(return_value=httpx.Response(200, json=_PACKAGE_RESP))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 42}))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/0.9.0:dependents").mock(
        return_value=httpx.Response(503))
    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "x", "0.9.0")
    await client.aclose()
    assert isinstance(result, PackagePopularity) and result.dependent_count == 42


@pytest.mark.asyncio
async def test_the_cache_keeps_each_version_separately(tmp_path):
    from packagealert.osv.popularity import PopularityCache
    from packagealert.storage.db import open_db

    db = await open_db(tmp_path / "pa.db", enabled_plugins=set())
    try:
        cache = PopularityCache(db)
        await cache.set("npm", "preact", PackagePopularity(288, 31775), version="10.29.8")
        await cache.set("npm", "preact", PackagePopularity(288, 72), version="11.0.1")
        assert (await cache.get("npm", "preact", version="10.29.8")).dependent_count == 31775  # type: ignore[union-attr]
        assert (await cache.get("npm", "preact", version="11.0.1")).dependent_count == 72  # type: ignore[union-attr]
        assert await cache.get("npm", "preact") is PopularityFetchResult.MISS
    finally:
        await db.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["timeout", "connect", "bad_json"])
@respx.mock
async def test_a_raised_failure_of_the_installed_version_lookup_keeps_the_latest_count(failure):
    respx.get(f"{_BASE}/systems/NPM/packages/x").mock(return_value=httpx.Response(200, json=_PACKAGE_RESP))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 42}))
    route = respx.get(f"{_BASE}/systems/NPM/packages/x/versions/0.9.0:dependents")
    if failure == "timeout":
        route.mock(side_effect=httpx.ReadTimeout("slow"))
    elif failure == "connect":
        route.mock(side_effect=httpx.ConnectError("refused"))
    else:
        route.mock(return_value=httpx.Response(200, content=b"not json"))
    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "x", "0.9.0")
    await client.aclose()
    assert isinstance(result, PackagePopularity) and result.dependent_count == 42


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [True, "5000", None])
@respx.mock
async def test_a_count_that_is_not_an_integer_is_zero(count):
    respx.get(f"{_BASE}/systems/NPM/packages/x").mock(return_value=httpx.Response(200, json=_PACKAGE_RESP))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": count}))
    client = PopularityClient(_ECO_MAP)
    result = await client.fetch("npm", "x")
    await client.aclose()
    assert isinstance(result, PackagePopularity) and result.dependent_count == 0


# --- line_dependents(): the dependents of the most-used recent release line ---

def _release(version: str, published: str | None, *, default: bool = False) -> dict:
    entry: dict = {"versionKey": {"version": version}, "isDefault": default}
    if published is not None:
        entry["publishedAt"] = published
    return entry


class _DepsDev:
    """A deps.dev package whose releases have the given counts (None: "dependents not found",
    an int: that count, an httpx.Response or exception: that answer)."""

    def __init__(self, name: str, releases: list[dict], counts: dict, system: str = "NPM") -> None:
        self.routes = {}
        self.package = respx.get(f"{_BASE}/systems/{system}/packages/{name}").mock(
            return_value=httpx.Response(200, json={"versions": releases}))
        for entry in releases:
            version = entry["versionKey"]["version"]
            answer = counts.get(version)
            route = respx.get(f"{_BASE}/systems/{system}/packages/{name}/versions/{version}:dependents")
            if answer is None:
                route.mock(return_value=httpx.Response(404, text="dependents not found"))
            elif isinstance(answer, int):
                route.mock(return_value=httpx.Response(200, json={"dependentCount": answer}))
            elif isinstance(answer, httpx.Response):
                route.mock(return_value=answer)
            else:
                route.mock(side_effect=answer)
            self.routes[version] = route

    def asked(self) -> set[str]:
        return {version for version, route in self.routes.items() if route.called}

    def lookups(self) -> int:
        return sum(route.call_count for route in self.routes.values())


async def _lines(name: str, ecosystem: str = "npm"):
    client = PopularityClient({"npm": "NPM", "pypi": "PYPI"})
    try:
        return await client.line_dependents(ecosystem, name)
    finally:
        await client.aclose()


def _daily(prefix: str, count: int, first_day: int = 1, month: int = 11) -> list[dict]:
    """*count* releases <prefix>.<n>, one a day from 2026-<month>-<first_day>."""
    return [_release(f"{prefix}.{n}", f"2026-{month:02d}-{first_day + n:02d}T10:00:00Z") for n in range(count)]


@pytest.mark.asyncio
@respx.mock
async def test_the_releases_deps_dev_has_not_counted_give_way_to_the_newest_it_has():
    # bare-buffer-shaped, with the counts deps.dev reported on 2026-12-10.
    deps = _DepsDev("bare-buffer", [
        _release("3.6.2", "2026-09-01T10:00:00Z"),
        _release("3.7.0", "2026-10-01T10:00:00Z"),
        _release("3.7.1", "2026-11-01T10:00:00Z"),
        _release("3.7.2", "2026-11-12T10:00:00Z"),
        _release("3.7.3", "2026-11-20T10:00:00Z"),
        _release("3.7.4", "2026-12-01T10:00:00Z", default=True),
    ], {"3.6.2": 3, "3.7.0": 0, "3.7.1": 47469})
    assert await _lines("bare-buffer") == (47469, "3.7.1")
    assert "3.7.0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_many_uncounted_releases_are_each_asked_about_once():
    # boto3-shaped: a release a day since deps.dev last counted.
    deps = _DepsDev("x", [_release("1.0.0", "2026-10-30T10:00:00Z"), *_daily("1.1", 25),
                          _release("2.0.0", "2026-12-01T10:00:00Z", default=True)], {"1.0.0": 16071})
    assert await _lines("x") == (16071, "1.0.0")
    assert deps.lookups() == 27
    assert all(route.call_count <= 1 for route in deps.routes.values())


@pytest.mark.asyncio
@respx.mock
async def test_a_counted_zero_among_uncounted_releases_is_not_skipped():
    # A backport (1.1.0) published since deps.dev last counted sits between 1.2.0, counted
    # with no dependents, and 1.0.0's pinned dependents: the line is read at 1.2.0.
    deps = _DepsDev("x", [
        _release("1.0.0", "2026-03-01T10:00:00Z"),
        _release("1.2.0", "2026-06-01T10:00:00Z"),
        _release("1.3.0", "2026-11-15T10:00:00Z"),
        _release("1.1.0", "2026-11-20T10:00:00Z"),
        _release("1.4.0", "2026-12-01T10:00:00Z", default=True),
    ], {"1.2.0": 0, "1.0.0": 5000})
    assert await _lines("x") == (0, None)
    assert "1.2.0" in deps.asked() and "1.0.0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_the_highest_count_among_the_lines_is_taken():
    # keyv-shaped: most dependents still resolve to the previous major.
    _DepsDev("x", [
        _release("5.6.0", "2026-08-01T10:00:00Z"),
        _release("6.0.0", "2026-09-01T10:00:00Z"),
        _release("6.1.0", "2026-10-01T10:00:00Z"),
        _release("6.2.0", "2026-11-20T10:00:00Z", default=True),
    ], {"5.6.0": 11030, "6.0.0": 50, "6.1.0": 396})
    assert await _lines("x") == (11030, "5.6.0")


@pytest.mark.asyncio
@respx.mock
async def test_the_default_release_is_read_in_its_line():
    _DepsDev("x", [
        _release("0.28.1", "2026-03-01T10:00:00Z"),
        _release("1.0.0.dev6", "2026-11-01T10:00:00Z", default=True),
        _release("0.29.0", "2026-11-26T10:00:00Z"),
    ], {"0.28.1": 88, "1.0.0.dev6": 329}, system="PYPI")
    assert await _lines("x", "pypi") == (329, "1.0.0.dev6")


@pytest.mark.asyncio
@respx.mock
async def test_a_pypi_zero_without_a_minor_is_read_in_the_zero_zero_line():
    # PEP 440 reads 0 as 0.0, so it is in 0.0.1's line, which is read at 0.0.1's counted zero.
    deps = _DepsDev("x", [
        _release("0", "2026-03-01T10:00:00Z"),
        _release("0.0.1", "2026-06-01T10:00:00Z"),
        _release("0.0.2", "2026-12-01T10:00:00Z", default=True),
    ], {"0": 5000, "0.0.1": 0}, system="PYPI")
    assert await _lines("x", "pypi") == (0, None)
    assert "0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_a_v_prefixed_npm_release_is_read_in_its_semver_line():
    # semver reads v1.5.0 as 1.5.0, so the 1.x line is read at its counted zero.
    deps = _DepsDev("x", [
        _release("1.2.0", "2026-03-01T10:00:00Z"),
        _release("v1.5.0", "2026-06-01T10:00:00Z"),
        _release("1.6.0", "2026-12-01T10:00:00Z", default=True),
    ], {"1.2.0": 5000, "v1.5.0": 0})
    assert await _lines("x") == (0, None)
    assert "1.2.0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_a_pypi_version_pep_440_cannot_read_is_searched_last_in_its_line():
    # 1.0-foo is in the 1.x line by its leading number, which is read at 1.0.0's counted zero.
    deps = _DepsDev("x", [
        _release("1.0-foo", "2026-03-01T10:00:00Z"),
        _release("1.0.0", "2026-06-01T10:00:00Z"),
        _release("1.1.0", "2026-12-01T10:00:00Z", default=True),
    ], {"1.0-foo": 5000, "1.0.0": 0}, system="PYPI")
    assert await _lines("x", "pypi") == (0, None)
    assert "1.0-foo" not in deps.asked()


@pytest.mark.asyncio
@pytest.mark.parametrize(("system", "unreadable"), [
    ("PYPI", "0.5-foo"), ("PYPI", "1!0.5-foo"), ("NPM", "=0.5.0"), ("NPM", "v 0.5.0"),
    ("NPM", "\u0660.5.0"),  # an Arabic-Indic zero
])
@respx.mock
async def test_a_version_the_system_cannot_read_joins_the_line_its_leading_numbers_name(system, unreadable):
    # The unreadable version is in the 0.5 line, which is read at 0.5.0's counted zero.
    deps = _DepsDev("x", [
        _release(unreadable, "2026-03-01T10:00:00Z"),
        _release("0.5.0", "2026-06-01T10:00:00Z"),
        _release("0.5.1", "2026-12-01T10:00:00Z", default=True),
    ], {unreadable: 5000, "0.5.0": 0}, system=system)
    assert await _lines("x", system.lower()) == (0, None)
    assert unreadable not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_each_minor_under_zero_is_a_line():
    # qified-shaped: the newest counted 0.x release has no dependents yet.
    _DepsDev("x", [
        _release("0.10.1", "2026-04-24T10:00:00Z"),
        _release("0.13.2", "2026-10-01T10:00:00Z"),
        _release("0.13.3", "2026-11-20T10:00:00Z", default=True),
    ], {"0.10.1": 6828, "0.13.2": 0})
    assert await _lines("x") == (6828, "0.10.1")


@pytest.mark.asyncio
@respx.mock
async def test_a_line_is_a_major_version_so_many_minors_do_not_crowd_out_the_previous_major():
    _DepsDev("x", [
        _release("1.9.0", "2026-01-01T10:00:00Z"),
        *[_release(f"2.{n}.0", f"2026-{n + 2:02}-01T10:00:00Z") for n in range(9)],
        _release("2.9.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.9.0": 50000} | {f"2.{n}.0": n + 1 for n in range(9)})
    assert await _lines("x") == (50000, "1.9.0")


@pytest.mark.asyncio
@respx.mock
async def test_a_line_is_read_from_its_highest_counted_version():
    # django-shaped: 6.0.9 and 5.2.19 were published just after 6.1.3; dependents' ranges
    # resolve to the highest version, and 6.1.4's daily post releases are uncounted.
    _DepsDev("x", [
        _release("6.1.2", "2026-10-01T10:00:00Z"),
        _release("6.1.3", "2026-11-05T10:00:00Z"),
        _release("6.0.9", "2026-11-05T10:01:00Z"),
        _release("5.2.19", "2026-11-05T10:02:00Z"),
        *_daily("6.1.4.post", 4, first_day=10),
        _release("6.1.5", "2026-11-20T10:00:00Z", default=True),
    ], {"6.1.2": 50, "6.1.3": 12206, "6.0.9": 300, "5.2.19": 1716}, system="PYPI")
    assert await _lines("x", "pypi") == (12206, "6.1.3")


@pytest.mark.asyncio
@respx.mock
async def test_a_lines_stable_releases_come_before_its_pre_releases():
    # playwright/next-shaped: a nightly published after the stable release ends up counted with 0.
    _DepsDev("x", [
        _release("1.65.0", "2026-11-05T10:00:00Z"),
        _release("1.66.0-alpha-2026-11-10", "2026-11-10T10:00:00Z"),
        _release("1.65.2", "2026-11-20T10:00:00Z", default=True),
    ], {"1.65.0": 1074, "1.66.0-alpha-2026-11-10": 0})
    assert await _lines("x") == (1074, "1.65.0")


@pytest.mark.asyncio
@respx.mock
async def test_pypi_pre_releases_are_read_by_pep_440():
    _DepsDev("x", [
        _release("2.0.0", "2026-11-01T10:00:00Z"),
        _release("2.1.0rc1", "2026-11-08T10:00:00Z"),
        _release("2.0.1", "2026-11-20T10:00:00Z", default=True),
    ], {"2.0.0": 300, "2.1.0rc1": 0}, system="PYPI")
    assert await _lines("x", "pypi") == (300, "2.0.0")


@pytest.mark.asyncio
@respx.mock
async def test_a_pypi_default_that_is_a_dev_release_still_takes_the_stable_count():
    # python-json-logger-shaped: deps.dev's default on PyPI is the highest version, dev builds included.
    _DepsDev("x", [
        _release("4.2.0", "2026-09-01T10:00:00Z"),
        _release("4.3.0.dev3", "2026-11-01T10:00:00Z"),
        _release("4.3.0.dev4", "2026-11-20T10:00:00Z", default=True),
    ], {"4.2.0": 7434, "4.3.0.dev3": 0}, system="PYPI")
    assert await _lines("x", "pypi") == (7434, "4.2.0")


@pytest.mark.asyncio
@respx.mock
async def test_a_line_of_pre_releases_takes_a_pre_releases_count():
    # The highest pre-release counted, compared as semver does (beta.9 is below beta.10), not
    # the newest or the oldest published.
    _DepsDev("x", [
        _release("3.0.0-beta.10", "2026-11-01T10:00:00Z"),
        _release("3.0.0-beta.11", "2026-11-05T10:00:00Z"),
        _release("3.0.0-beta.12", "2026-11-10T10:00:00Z", default=True),
        _release("3.0.0-beta.9", "2026-11-15T10:00:00Z"),
    ], {"3.0.0-beta.9": 40, "3.0.0-beta.10": 4, "3.0.0-beta.11": 400})
    assert await _lines("x") == (400, "3.0.0-beta.11")


@pytest.mark.asyncio
@respx.mock
async def test_newer_uncounted_pre_releases_do_not_hide_a_counted_stable_release():
    # Stable releases are searched on their own: the uncounted pre-releases ranked after them
    # are not taken to say the stable releases before them are uncounted too.
    deps = _DepsDev("x", [
        _release("1.0.0", "2026-09-01T10:00:00Z"),
        _release("1.0.1", "2026-11-01T10:00:00Z"),
        _release("1.0.2", "2026-11-05T10:00:00Z", default=True),
        _release("1.1.0-beta.1", "2026-11-10T10:00:00Z"),
        _release("1.1.0-beta.2", "2026-11-15T10:00:00Z"),
        _release("1.1.0-beta.3", "2026-11-20T10:00:00Z"),
    ], {"1.0.0": 5000})
    assert await _lines("x") == (5000, "1.0.0")
    assert "1.1.0-beta.1" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_a_counted_stable_release_wins_over_a_pre_release_with_more_dependents():
    # The line is read at its counted stable release: the pre-release's dependents (ranges that
    # name a pre-release) are left out, which credits less, never more.
    deps = _DepsDev("x", [
        _release("1.0.0", "2026-10-01T10:00:00Z"),
        _release("1.1.0-beta.1", "2026-10-15T10:00:00Z"),
        _release("1.0.1", "2026-11-01T10:00:00Z", default=True),
    ], {"1.0.0": 100, "1.1.0-beta.1": 900})
    assert await _lines("x") == (100, "1.0.0")
    assert "1.1.0-beta.1" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_a_stable_release_counted_at_zero_ends_the_lines_search():
    deps = _DepsDev("x", [
        _release("1.0.0", "2026-10-01T10:00:00Z"),
        _release("1.1.0-beta.1", "2026-10-15T10:00:00Z"),
        _release("1.0.1", "2026-11-01T10:00:00Z", default=True),
    ], {"1.0.0": 0, "1.1.0-beta.1": 300})
    assert await _lines("x") == (0, None)
    assert "1.1.0-beta.1" not in deps.asked()
    assert "1.0.0" in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_a_pre_release_counted_at_zero_ends_the_lines_search():
    deps = _DepsDev("x", [
        _release("1.0.0", "2026-10-01T10:00:00Z"),
        _release("1.1.0-beta.1", "2026-10-15T10:00:00Z"),
        _release("1.3", "2026-10-20T10:00:00Z"),
        _release("1.0.1", "2026-11-01T10:00:00Z", default=True),
    ], {"1.1.0-beta.1": 0, "1.3": 500})
    assert await _lines("x") == (0, None)
    assert "1.1.0-beta.1" in deps.asked()
    assert "1.3" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_newer_uncounted_versions_the_ecosystem_cannot_read_do_not_hide_a_pre_release():
    # Pre-releases and the versions _compare() cannot read are searched apart too: the newer
    # uncounted versions ranked after the pre-releases do not hide the one counted.
    _DepsDev("x", [
        _release("1.1.0-beta.1", "2026-09-01T10:00:00Z"),
        _release("1.0.0", "2026-11-01T10:00:00Z"),
        _release("1.0.1", "2026-11-05T10:00:00Z", default=True),
        _release("1.1.0-beta.2", "2026-11-07T10:00:00Z"),
        _release("1.1.0-beta.3", "2026-11-08T10:00:00Z"),
        _release("1.3", "2026-11-10T10:00:00Z"),
        _release("1.4", "2026-11-15T10:00:00Z"),
    ], {"1.1.0-beta.1": 300})
    assert await _lines("x") == (300, "1.1.0-beta.1")


@pytest.mark.asyncio
@respx.mock
async def test_npm_versions_are_compared_as_semver():
    _DepsDev("x", [
        _release("1.10.0", "2026-10-01T10:00:00Z"),
        _release("1.9.5", "2026-11-05T10:00:00Z"),
        _release("1.10.1", "2026-11-20T10:00:00Z", default=True),
    ], {"1.10.0": 5000, "1.9.5": 3})
    assert await _lines("x") == (5000, "1.10.0")


@pytest.mark.asyncio
@respx.mock
async def test_pypi_versions_are_compared_by_pep_440():
    _DepsDev("x", [
        _release("1.10.0", "2026-10-01T10:00:00Z"),
        _release("1.9.5", "2026-11-05T10:00:00Z"),
        _release("1.10.1", "2026-11-20T10:00:00Z", default=True),
    ], {"1.10.0": 5000, "1.9.5": 3}, system="PYPI")
    assert await _lines("x", "pypi") == (5000, "1.10.0")


@pytest.mark.asyncio
@respx.mock
async def test_a_version_the_ecosystem_cannot_read_is_asked_about_after_those_it_can():
    # After the pre-releases too, even when it is the newest published of its line.
    _DepsDev("x", [
        _release("1.2", "2026-11-12T10:00:00Z"),
        _release("1.1.0-beta.1", "2026-11-10T10:00:00Z"),
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.2": 800, "1.1.0-beta.1": 50})
    assert await _lines("x") == (50, "1.1.0-beta.1")


@pytest.mark.asyncio
@respx.mock
async def test_versions_the_ecosystem_cannot_read_are_asked_about_newest_published_first():
    # 1.y is the newest published of them, and neither the first nor the last by text.
    _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("1.x", "2026-10-15T10:00:00Z"),
        _release("1.y", "2026-11-01T10:00:00Z"),
        _release("1.z", "2026-10-01T10:00:00Z"),
        _release("2.0.0", "2026-12-01T10:00:00Z", default=True),
    ], {"1.x": 800, "1.y": 50, "1.z": 900})
    assert await _lines("x") == (50, "1.y")


@pytest.mark.asyncio
@respx.mock
async def test_pypi_lines_are_read_by_pep_440():
    # v2.1.0 is 2.1.0 to PEP 440, so it is in line 2 and read before 2.0.0.
    _DepsDev("x", [
        _release("2.0.0", "2026-10-01T10:00:00Z"),
        _release("v2.1.0", "2026-11-05T10:00:00Z"),
        _release("2.1.1", "2026-11-20T10:00:00Z", default=True),
    ], {"2.0.0": 5000, "v2.1.0": 3}, system="PYPI")
    assert await _lines("x", "pypi") == (3, "v2.1.0")


@pytest.mark.asyncio
@respx.mock
async def test_a_pypi_version_pep_440_cannot_read_is_a_line_of_its_own():
    _DepsDev("x", [
        _release("2004d", "2026-10-01T10:00:00Z"),
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("1.0.1", "2026-11-20T10:00:00Z", default=True),
    ], {"2004d": 3000, "1.0.0": 10}, system="PYPI")
    assert await _lines("x", "pypi") == (3000, "2004d")


@pytest.mark.asyncio
@respx.mock
async def test_a_run_of_older_releases_deps_dev_left_uncounted_does_not_hide_newer_ones():
    # @sinonjs/fake-timers- and workers-types-shaped: deps.dev left a run of releases from
    # April uncounted, older than the ones it did count.
    deps = _DepsDev("x", [
        *[_release(f"15.0.{n}", f"2026-02-{n + 1:02}T10:00:00Z") for n in range(10)],
        *[_release(f"15.1.{n}", f"2026-04-{n + 1:02}T10:00:00Z") for n in range(11)],
        _release("15.3.0", "2026-08-01T10:00:00Z"),
        _release("15.4.0", "2026-10-01T10:00:00Z"),
        _release("15.4.1", "2026-11-15T10:00:00Z"),
        _release("15.5.0", "2026-11-20T10:00:00Z", default=True),
    ], {f"15.0.{n}": 0 for n in range(10)} | {"15.3.0": 0, "15.4.0": 2246})
    assert await _lines("x") == (2246, "15.4.0")
    assert not any(version.startswith("15.1.") for version in deps.asked())


@pytest.mark.asyncio
@respx.mock
async def test_a_line_deps_dev_counted_later_than_another_is_still_read():
    # ai-shaped: deps.dev counted 6.x releases published after the newest 7.x it counted.
    _DepsDev("x", [
        _release("7.0.9", "2026-11-10T10:00:00Z"),
        *[_release(f"7.0.{n}", f"2026-11-{n + 1:02}T12:00:00Z") for n in range(10, 20)],
        *[_release(f"6.0.{n}", f"2026-11-{n - 18:02}T11:00:00Z") for n in range(30, 40)],
        _release("7.1.0", "2026-12-01T10:00:00Z", default=True),
    ], {"7.0.9": 50000} | {f"6.0.{n}": 7 for n in range(30, 40)})
    assert await _lines("x") == (50000, "7.0.9")


@pytest.mark.asyncio
@respx.mock
async def test_releases_from_more_than_a_year_before_lend_nothing():
    # A dormant package published again: its old adoption does not carry over.
    deps = _DepsDev("x", [
        _release("1.0.0", "2025-11-19T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 5000})
    assert await _lines("x") == (0, None)
    assert "1.0.0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_the_first_default_release_listed_anchors_the_year():
    # As fetch() reads the default: the first entry marked isDefault, here neither the
    # earliest nor the latest published of them.
    _DepsDev("x", [
        _release("2.0.0", "2025-10-01T10:00:00Z", default=True),
        _release("3.0.0", "2026-12-01T10:00:00Z", default=True),
        _release("1.0.0", "2024-09-01T10:00:00Z"),
        _release("0.9.0", "2023-01-01T10:00:00Z", default=True),
    ], {"1.0.0": 5000, "2.0.0": 300})
    assert await _lines("x") == (300, "2.0.0")


@pytest.mark.asyncio
@respx.mock
async def test_without_a_default_release_the_year_before_the_newest_is_read():
    # The year runs back from the newest published release (0.9.5, a later backport of 0.9),
    # not today (it was published long ago), the highest version or the release listed last.
    _DepsDev("x", [
        _release("0.9.0", "2023-08-01T10:00:00Z"),
        _release("0.9.5", "2025-01-01T10:00:00Z"),
        _release("1.0.0", "2024-06-01T10:00:00Z"),
    ], {"0.9.0": 50000, "1.0.0": 5000})
    assert await _lines("x") == (5000, "1.0.0")


@pytest.mark.asyncio
@respx.mock
async def test_the_year_before_the_default_is_read_when_a_later_release_follows_it():
    # A dormant default release line and a pre-release published more than a year later.
    deps = _DepsDev("x", [
        _release("0.9.0", "2023-06-01T10:00:00Z"),
        _release("1.9.0", "2024-12-01T10:00:00Z"),
        _release("2.0.0", "2025-01-10T10:00:00Z", default=True),
        _release("3.0.0-beta.1", "2026-12-01T10:00:00Z"),
    ], {"0.9.0": 50000, "1.9.0": 5000, "2.0.0": 300})
    assert await _lines("x") == (5000, "1.9.0")
    assert "0.9.0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_a_release_published_a_year_before_the_newest_is_read():
    _DepsDev("x", [
        _release("1.0.0", "2025-11-20T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 5000})
    assert await _lines("x") == (5000, "1.0.0")


@pytest.mark.asyncio
@respx.mock
async def test_the_year_runs_to_the_newest_release_not_the_default():
    # google-auth-shaped: deps.dev's default on PyPI is a dev build from a year before the
    # newest releases, which hold the adoption.
    _DepsDev("x", [
        _release("2.45.0", "2025-12-10T10:00:00Z"),
        _release("3.0.0.dev0", "2025-12-19T10:00:00Z", default=True),
        _release("2.62.2", "2026-11-10T10:00:00Z"),
        _release("2.63.4", "2026-12-01T10:00:00Z"),
    ], {"2.45.0": 4, "3.0.0.dev0": 0, "2.62.2": 17081}, system="PYPI")
    assert await _lines("x", "pypi") == (17081, "2.62.2")


@pytest.mark.asyncio
@respx.mock
async def test_a_release_published_with_the_default_may_lend_its_count():
    _DepsDev("x", [
        _release("1.9.0", "2026-11-20T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.9.0": 900})
    assert await _lines("x") == (900, "1.9.0")


@pytest.mark.asyncio
@respx.mock
async def test_a_line_is_read_in_version_order_not_the_listed_order():
    # deps.dev does not document the order of versions.
    _DepsDev("x", [
        _release("1.5.0", "2026-11-01T10:00:00Z"),
        _release("1.9.0", "2026-03-01T10:00:00Z"),
        _release("1.6.0", "2026-11-15T10:00:00Z"),
        _release("1.3.0", "2026-10-01T10:00:00Z"),
        _release("2.1.0", "2026-12-01T10:00:00Z", default=True),
    ], {"1.9.0": 7, "1.3.0": 5000, "1.5.0": 900})
    assert await _lines("x") == (7, "1.9.0")


@pytest.mark.asyncio
@pytest.mark.parametrize("first", range(20))
@respx.mock
async def test_a_lines_highest_counted_release_is_found_wherever_it_is(first):
    deps = _DepsDev("x", [
        *[_release(f"1.{n}.0", f"2026-{1 + n // 2:02}-{1 + 10 * (n % 2):02}T10:00:00Z") for n in range(20)],
        _release("2.0.0", "2026-12-01T10:00:00Z", default=True),
    ], {f"1.{n}.0": 100 + n for n in range(20 - first)})
    assert await _lines("x") == (119 - first, f"1.{19 - first}.0")
    assert deps.lookups() == first + 2  # 2.0.0, then 1.19.0 down to the counted release
    assert all(route.call_count <= 1 for route in deps.routes.values())


@pytest.mark.asyncio
@respx.mock
async def test_each_release_is_asked_about_once():
    deps = _DepsDev("x", [
        *[_release(f"1.0.{n}", f"2026-11-05T10:0{n}:00Z") for n in range(4)],
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.1": 20, "1.0.0": 10})
    assert await _lines("x") == (20, "1.0.1")
    assert all(route.call_count <= 1 for route in deps.routes.values())


@pytest.mark.asyncio
@respx.mock
async def test_the_eight_lines_with_the_newest_releases_are_read():
    # Listed as deps.dev lists versions, by their text: 1.0.0, 10.0.0, 10.0.1, 2.0.0, ...
    # The eight lines with the newest releases are 2.x (the newest of all) and 10.x down to
    # 4.x; 3.x and 1.x are not read.
    releases = [
        *[_release(f"{n}.0.0", f"2026-11-05T10:{n:02}:00Z") for n in range(1, 11)],
        _release("10.0.1", "2026-11-20T10:00:00Z", default=True),
        _release("2.0.1", "2026-11-21T10:00:00Z"),
    ]
    releases.sort(key=lambda entry: entry["versionKey"]["version"])
    counts = {f"{n}.0.0": 100 + n for n in range(1, 11)} | {"1.0.0": 9000, "3.0.0": 8000, "2.0.1": 7000}
    deps = _DepsDev("x", releases, counts)
    assert await _lines("x") == (7000, "2.0.1")
    assert "4.0.0" in deps.asked()
    assert "1.0.0" not in deps.asked() and "3.0.0" not in deps.asked()


@pytest.mark.asyncio
@respx.mock
async def test_the_lookups_stop_at_forty_keeping_what_they_found():
    # Eight lines of 60 releases each. 8.x is read at its third release; 7.x's only counted
    # release is its lowest, which the forty lookups do not reach, so 7.x lends nothing.
    releases = [_release(f"{line}.{n}.0", f"2026-{line:02}-01T10:{n:02}:00Z")
                for line in range(1, 9) for n in range(60)]
    deps = _DepsDev("x", [*releases, _release("9.0.0", "2026-12-01T10:00:00Z", default=True)],
                    {"8.57.0": 77, "7.0.0": 900})
    assert await _lines("x") == (77, "8.57.0")
    assert deps.lookups() == 40


@pytest.mark.asyncio
@respx.mock
async def test_no_counted_release_lends_nothing():
    _DepsDev("x", [*_daily("1.0", 5), _release("2.0.0", "2026-12-01T10:00:00Z", default=True)], {})
    assert await _lines("x") == (0, None)


@pytest.mark.asyncio
@respx.mock
async def test_a_counted_zero_lends_nothing():
    _DepsDev("x", [_release("1.0.0", "2026-11-01T10:00:00Z"),
                   _release("2.0.0", "2026-12-01T10:00:00Z", default=True)], {"1.0.0": 0})
    assert await _lines("x") == (0, None)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [httpx.Response(503), httpx.ReadTimeout("slow"),
                                     httpx.Response(200, content=b"not json")])
@respx.mock
async def test_a_failed_lookup_lends_nothing(failure):
    # Less adoption evidence, never more: one failure ends the lookup with nothing.
    _DepsDev("x", [
        _release("1.0.0", "2026-10-01T10:00:00Z"),
        _release("2.0.0", "2026-11-01T10:00:00Z"),
        _release("3.0.0", "2026-12-01T10:00:00Z", default=True),
    ], {"1.0.0": 5000, "2.0.0": failure})
    assert await _lines("x") == (0, None)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [httpx.Response(503), httpx.ReadTimeout("slow")])
@respx.mock
async def test_a_failed_lookup_after_a_count_was_found_lends_nothing(failure):
    _DepsDev("x", [
        _release("1.0.0", "2026-10-01T10:00:00Z"),
        _release("2.0.0", "2026-11-01T10:00:00Z"),
        _release("3.0.0", "2026-12-01T10:00:00Z", default=True),
    ], {"3.0.0": 5000, "2.0.0": 7000, "1.0.0": failure})
    assert await _lines("x") == (0, None)


def test_semver_parsing_is_not_logged_at_debug(monkeypatch):
    import logging

    from packagealert.config import LogConfig
    from packagealert.logging_setup import configure_logging

    # The root logger's handlers are left alone; only the capped loggers' levels change.
    monkeypatch.setattr(logging, "basicConfig", lambda **_kwargs: None)
    names = ("watchdog.observers.inotify_buffer", "watchdog.observers.inotify", "aiosqlite",
             "httpcore", "httpx", "nodesemver")
    levels = {name: logging.getLogger(name).level for name in names}
    try:
        configure_logging(LogConfig(file=None, level="DEBUG"), verbose=False)
        assert logging.getLogger("nodesemver").level == logging.WARNING
    finally:
        for name, level in levels.items():
            logging.getLogger(name).setLevel(level)


@pytest.mark.asyncio
@pytest.mark.parametrize("package", [httpx.Response(404), httpx.Response(503),
                                     httpx.Response(503, json={"versions": [
                                         _release("1.0.0", "2026-11-01T10:00:00Z"),
                                         _release("2.0.0", "2026-12-01T10:00:00Z", default=True)]}),
                                     httpx.Response(200, json=[]), httpx.Response(200, json={"versions": {}})])
@respx.mock
async def test_an_unusable_package_lookup_lends_nothing(package):
    respx.get(f"{_BASE}/systems/NPM/packages/x").mock(return_value=package)
    for version in ("1.0.0", "2.0.0"):
        respx.get(f"{_BASE}/systems/NPM/packages/x/versions/{version}:dependents").mock(
            return_value=httpx.Response(200, json={"dependentCount": 5000}))
    assert await _lines("x") == (0, None)


@pytest.mark.asyncio
@respx.mock
async def test_a_release_without_a_publication_time_is_left_out():
    # With no time for the default, the year runs back from the newest release, not today,
    # nor a later default that has one.
    deps = _DepsDev("x", [_release("0.9.0", "2023-05-01T10:00:00Z"), _release("1.0.0", "2024-06-01T10:00:00Z"),
                          _release("1.1.0", None, default=True),
                          _release("0.8.0", "2023-04-01T10:00:00Z", default=True)],
                    {"0.9.0": 7000, "1.0.0": 5000, "1.1.0": 9000})
    assert await _lines("x") == (5000, "1.0.0")
    assert deps.asked() == {"1.0.0"}


@pytest.mark.asyncio
@respx.mock
async def test_malformed_version_entries_are_skipped():
    respx.get(f"{_BASE}/systems/NPM/packages/x").mock(return_value=httpx.Response(200, json={"versions": [
        {"publishedAt": "2026-11-20T00:00:00Z"},
        {"versionKey": {"version": 7}, "publishedAt": "2026-11-19T00:00:00Z"},
        "not an entry",
        _release("1.5.0", "not a date"),
        _release("1.0.0", "2026-11-01T00:00:00"),  # no zone: read as UTC
        _release("3.0.0", "2026-12-01T00:00:00Z", default=True),
    ]}))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/1.0.0:dependents").mock(
        return_value=httpx.Response(200, json={"dependentCount": 120}))
    respx.get(f"{_BASE}/systems/NPM/packages/x/versions/3.0.0:dependents").mock(
        return_value=httpx.Response(404, text="dependents not found"))
    assert await _lines("x") == (120, "1.0.0")


@pytest.mark.asyncio
@respx.mock
async def test_an_unsupported_ecosystem_lends_nothing():
    deps = _DepsDev("x", [_release("1.0.0", "2026-11-01T10:00:00Z"),
                          _release("2.0.0", "2026-12-01T10:00:00Z", default=True)], {"1.0.0": 5000})
    assert await _lines("x", "cargo") == (0, None)
    assert not deps.package.called


@pytest.mark.asyncio
@respx.mock
async def test_a_completed_lookup_is_kept_for_a_day(monkeypatch):
    from packagealert.osv import popularity

    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})
    now = [1000.0]
    monkeypatch.setattr(popularity.time, "monotonic", lambda: now[0])
    client = PopularityClient({"npm": "NPM"})
    try:
        assert await client.line_dependents("npm", "x") == (900, "1.0.0")
        now[0] += 24 * 3600 - 1
        assert await client.line_dependents("npm", "x") == (900, "1.0.0")
        assert deps.package.call_count == 1
        now[0] += 1
        assert await client.line_dependents("npm", "x") == (900, "1.0.0")
        assert deps.package.call_count == 2
    finally:
        await client.aclose()


@pytest.mark.asyncio
@respx.mock
async def test_answers_past_their_day_are_let_go_when_another_is_kept(monkeypatch):
    # The daemon's client lives for weeks: it keeps only the answers still in use.
    from packagealert.osv import popularity

    for name in ("x", "y", "z"):
        _DepsDev(name, [
            _release("1.0.0", "2026-11-05T10:00:00Z"),
            _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
        ], {"1.0.0": 900})
    now = [1000.0]
    monkeypatch.setattr(popularity.time, "monotonic", lambda: now[0])
    client = PopularityClient({"npm": "NPM"})
    try:
        await client.line_dependents("npm", "x")
        now[0] += 3600
        await client.line_dependents("npm", "y")
        now[0] += 24 * 3600 - 3600
        await client.line_dependents("npm", "z")
        assert set(client._line_answers) == {("NPM", "y"), ("NPM", "z")}
    finally:
        await client.aclose()


@pytest.mark.asyncio
@respx.mock
async def test_concurrent_lookups_of_one_name_share_one_search():
    # score_packages() scores several versions of a name at once; they share the name's search.
    import asyncio

    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("1.1.0", "2026-11-10T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})
    listing = deps.package.return_value

    async def yielding(request):
        await asyncio.sleep(0)  # lets the other lookups start, as a real request would
        return listing

    deps.package.side_effect = yielding
    client = PopularityClient({"npm": "NPM"})
    try:
        answers = await asyncio.gather(*[client.line_dependents("npm", "x") for _ in range(10)])
        assert answers == [(900, "1.0.0")] * 10
        assert deps.package.call_count == 1
        assert deps.lookups() == 3
    finally:
        await client.aclose()


@pytest.mark.asyncio
@respx.mock
async def test_a_cancelled_lookup_leaves_the_shared_search_to_the_others():
    import asyncio

    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})
    started, gate = asyncio.Event(), asyncio.Event()

    async def held(request):
        started.set()
        await gate.wait()
        return httpx.Response(200, json={"dependentCount": 900})

    deps.routes["1.0.0"].side_effect = held
    client = PopularityClient({"npm": "NPM"})
    try:
        first = asyncio.create_task(client.line_dependents("npm", "x"))
        second = asyncio.create_task(client.line_dependents("npm", "x"))
        await asyncio.wait_for(started.wait(), 5)
        first.cancel()
        gate.set()
        assert await second == (900, "1.0.0")
        assert first.cancelled()
        assert deps.package.call_count == 1
    finally:
        await client.aclose()


@pytest.mark.asyncio
@respx.mock
async def test_closing_the_client_stops_a_search_no_one_waits_for():
    import asyncio

    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})
    started = asyncio.Event()

    async def held(request):
        started.set()
        await asyncio.Event().wait()

    deps.routes["1.0.0"].side_effect = held
    client = PopularityClient({"npm": "NPM"})
    caller = asyncio.create_task(client.line_dependents("npm", "x"))
    await asyncio.wait_for(started.wait(), 5)
    caller.cancel()
    await client.aclose()
    for _ in range(5):
        await asyncio.sleep(0)
    assert [task for task in asyncio.all_tasks() if task is not asyncio.current_task()] == []


@pytest.mark.asyncio
@respx.mock
async def test_closing_the_client_gives_a_waiting_lookup_nothing():
    import asyncio

    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})
    started = asyncio.Event()

    async def held(request):
        started.set()
        await asyncio.Event().wait()

    deps.routes["1.0.0"].side_effect = held
    client = PopularityClient({"npm": "NPM"})
    caller = asyncio.create_task(client.line_dependents("npm", "x"))
    cancelled = asyncio.create_task(client.line_dependents("npm", "x"))
    await asyncio.wait_for(started.wait(), 5)
    # The second caller is cancelled once the search is, before it wakes to find the search
    # cancelled: its own cancellation is not taken for the search's.
    search = next(iter(client._line_searches.values()))
    search.add_done_callback(lambda _search: cancelled.cancel())
    await client.aclose()
    assert await caller == (0, None)
    with pytest.raises(asyncio.CancelledError):
        await cancelled


@pytest.mark.asyncio
@respx.mock
async def test_a_lookup_that_failed_is_tried_again():
    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})
    deps.routes["1.0.0"].side_effect = [httpx.ConnectTimeout("slow"), httpx.Response(200, json={"dependentCount": 900})]
    client = PopularityClient({"npm": "NPM"})
    try:
        assert await client.line_dependents("npm", "x") == (0, None)
        assert await client.line_dependents("npm", "x") == (900, "1.0.0")
    finally:
        await client.aclose()


@pytest.mark.asyncio
@respx.mock
async def test_a_lookup_past_its_deadline_lends_nothing_and_is_tried_again(monkeypatch):
    import asyncio

    from packagealert.osv import popularity

    deps = _DepsDev("x", [
        _release("1.0.0", "2026-11-05T10:00:00Z"),
        _release("2.0.0", "2026-11-20T10:00:00Z", default=True),
    ], {"1.0.0": 900})

    async def slow(request):
        await asyncio.sleep(1)
        return httpx.Response(200, json={"dependentCount": 900})

    deps.routes["1.0.0"].side_effect = slow
    monkeypatch.setattr(popularity, "_DEADLINE_SECONDS", 0.05)
    client = PopularityClient({"npm": "NPM"})
    try:
        assert await client.line_dependents("npm", "x") == (0, None)
        deps.routes["1.0.0"].side_effect = None
        deps.routes["1.0.0"].return_value = httpx.Response(200, json={"dependentCount": 900})
        monkeypatch.setattr(popularity, "_DEADLINE_SECONDS", 30)
        assert await client.line_dependents("npm", "x") == (900, "1.0.0")
    finally:
        await client.aclose()
