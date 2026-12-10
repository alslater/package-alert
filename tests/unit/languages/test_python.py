"""Tests for packagealert/languages/python.py — PythonLanguage contract."""
from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from packagealert.languages.base import CURRENT_CONTRACT_VERSION, SandboxPaths, Snapshot
from packagealert.languages.python import (
    PythonLanguage,
    _owned_subpaths,
    _record_paths_by_top_level,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def lang() -> PythonLanguage:
    return PythonLanguage()


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

def test_identity(lang: PythonLanguage) -> None:
    assert lang.name == "python"
    assert "PyPI" in lang.ecosystems
    assert "pip" in lang.process_names
    assert "python" in lang.process_names
    assert "python3" in lang.process_names
    assert lang.contract_version == CURRENT_CONTRACT_VERSION


# ---------------------------------------------------------------------------
# parse_process_install
# ---------------------------------------------------------------------------

def test_parse_pip_install(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/pip", "install", "requests==2.31.0"])
    assert install is not None
    assert any(p.name == "requests" and p.version == "2.31.0" for p in install.packages)


def test_parse_pip_install_multiple(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/pip", "install", "flask==3.0.0", "click"])
    assert install is not None
    names = {p.name for p in install.packages}
    assert "flask" in names
    assert "click" in names


def test_parse_uv_add(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/uv", "add", "httpx"])
    assert install is not None
    assert any(p.name == "httpx" for p in install.packages)


def test_parse_uv_pip_install(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/uv", "pip", "install", "Django==4.2.0"])
    assert install is not None
    assert any(p.name == "django" and p.version == "4.2.0" for p in install.packages)


def test_parse_pipenv_install(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/pipenv", "install", "flask==3.0.0"])
    assert install is not None
    assert any(p.name == "flask" for p in install.packages)


def test_parse_python_m_pip(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/python3", "-m", "pip", "install", "pytest==7.0.0"])
    assert install is not None
    assert any(p.name == "pytest" and p.version == "7.0.0" for p in install.packages)


def test_parse_args_returns_none_for_unknown_manager(lang: PythonLanguage) -> None:
    assert lang.parse_process_install(["git", "clone", "something"]) is None


def test_parse_args_returns_none_for_empty_list(lang: PythonLanguage) -> None:
    assert lang.parse_process_install([]) is None


def test_parse_normalizes_name(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/pip", "install", "My_Package==1.0"])
    assert install is not None
    assert any(p.name == "my-package" for p in install.packages)


def test_parse_ecosystem_is_pypi(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/pip", "install", "requests==2.0"])
    assert install is not None
    assert all(p.ecosystem == "PyPI" for p in install.packages)


def test_parse_uv_sync_defers_to_lockfile(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/uv", "sync"])
    assert install is not None
    assert install.defer_to_lockfile is True
    assert install.manager == "uv-project"


def test_parse_pipenv_install_defers_to_lockfile(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/usr/bin/pipenv", "install"])
    assert install is not None
    assert install.defer_to_lockfile is True


def test_parse_pip_sets_venv_exe(lang: PythonLanguage) -> None:
    install = lang.parse_process_install(["/home/user/.venv/bin/pip", "install", "requests"])
    assert install is not None
    assert install.venv_exe == "/home/user/.venv/bin/pip"


# ---------------------------------------------------------------------------
# parse_lockfile
# ---------------------------------------------------------------------------

def test_parse_uv_lock(lang: PythonLanguage, tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[workspace]\nmembers = ["."]\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n\n'
        '[[package]]\nname = "urllib3"\nversion = "2.0.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    names = {p.name for p in result}
    assert "requests" in names
    assert "urllib3" in names
    versions = {p.name: p.version for p in result}
    assert versions["requests"] == "2.31.0"


def test_parse_pipfile_lock(lang: PythonLanguage, tmp_path: Path) -> None:
    data = {
        "default": {
            "flask": {"version": "==3.0.0"},
            "click": {"version": "==8.1.7"},
        },
        "develop": {
            "pytest": {"version": "==7.4.0"},
        },
    }
    pf_lock = tmp_path / "Pipfile.lock"
    pf_lock.write_text(json.dumps(data))
    result = lang.parse_lockfile(pf_lock)
    names = {p.name for p in result}
    assert "flask" in names
    assert "click" in names
    assert "pytest" in names
    versions = {p.name: p.version for p in result}
    # The == prefix should be stripped
    assert versions["flask"] == "3.0.0"


def test_parse_pipfile_lock_skips_vcs_entries(lang: PythonLanguage, tmp_path: Path) -> None:
    data = {
        "default": {
            "flask": {"version": "==3.0.0"},
            "my-lib": {
                "editable": True,
                "git": "ssh://git@bitbucket.org/org/my_lib/",
                "ref": "d0a885bc929aa3a38a6f8d998f3639dfade3d4bb",
            },
            "other-lib": {
                "hg": "https://bitbucket.org/org/other_lib",
                "ref": "abc123",
            },
        },
    }
    pf_lock = tmp_path / "Pipfile.lock"
    pf_lock.write_text(json.dumps(data))
    result = lang.parse_lockfile(pf_lock)
    names = {p.name for p in result}
    assert "flask" in names
    assert "my-lib" not in names
    assert "other-lib" not in names


def test_parse_requirements_txt(lang: PythonLanguage, tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.28.0\nflask>=2.0\nnumpy\n")
    result = lang.parse_lockfile(req)
    names = {p.name for p in result}
    assert "requests" in names
    assert "flask" in names
    assert "numpy" in names
    versions = {p.name: p.version for p in result}
    assert versions["requests"] == "2.28.0"
    assert versions["flask"] is None   # >=, not ==


@pytest.mark.parametrize(("line", "version"), [
    ("requests[socks]==2.29.0", "2.29.0"),
    ("requests == 2.29.0", "2.29.0"),
    ("requests===2.29.0", "2.29.0"),
    ("requests==2.29.0 ; python_version >= '3'", "2.29.0"),
    ("requests==2.29.0 --hash=sha256:0123", "2.29.0"),
    ("requests==2.29.0,<3", "2.29.0"),
    ("requests==2.29.0,==2.*", "2.29.0"),
    ("requests==2.29.0,<2", None),
    ("requests==2.29.0,==2.30.0", None),
    ("requests==2.*", None),
    ("requests>=2.29.0", None),
])
def test_an_exact_pin_is_read_however_it_is_written(lang: PythonLanguage, tmp_path: Path, line, version) -> None:
    from packagealert.parsers.lockfiles import collect_requirements_packages

    req = tmp_path / "requirements.txt"
    req.write_text(line + "\n")
    assert {p.name: p.version for p in lang.parse_lockfile(req)} == {"requests": version}
    pinned, unpinned = collect_requirements_packages(req, set(), tmp_path)
    assert [(p.name, p.version) for p in pinned] == ([("requests", version)] if version else [])
    assert [p.name for p in unpinned] == ([] if version else ["requests"])


@pytest.mark.parametrize(("options", "public"), [
    ("--trusted-host example.org#x --index-url https://private.example/simple", False),
    ("--index-url https://private.example/simple \\", False),
    ("-e git+https://example.org/x.git#egg=x \\", True),
])
def test_an_option_line_is_read_to_its_comment(lang: PythonLanguage, tmp_path: Path, options, public) -> None:
    # pip starts a comment only at a `#` after whitespace, and a trailing `\` joins lines.
    from packagealert.parsers.lockfiles import collect_requirements_packages

    req = tmp_path / "requirements.txt"
    req.write_text(f"{options}\nrequests\n")
    assert [p.from_public_registry for p in lang.parse_lockfile(req)] == [public]
    _pinned, unpinned = collect_requirements_packages(req, set(), tmp_path)
    assert [p.from_public_registry for p in unpinned] == [public]


@pytest.mark.parametrize("line", [
    'evilpkg==1.0; os_name != "/"',
    'evilpkg==1.0 ; os_name != "http://x"',
    'evilpkg==1.0 ; os_name != "x.tar.gz"',
    "evilpkg==1.0 --config-settings=build-dir=/tmp/build",
    "evilpkg==1.0 \\\n    --hash=sha256:abc",
    'evilpkg==1.0;os_name!="#egg=foo&x"',
    "evilpkg[socks]==1.0;",  # pip drops an empty marker
    "evilpkg===1.0 ; ",
])
def test_an_index_requirement_is_read_whatever_its_marker_or_options_hold(tmp_path: Path, line: str) -> None:
    """A marker's strings and per-requirement options are no path or URL: pip installs the
    index package, so both readers list it at its pin."""
    from packagealert.languages.python import _parse_requirements_txt
    from packagealert.parsers.lockfiles import collect_requirements_packages

    req = tmp_path / "reqs.txt"
    req.write_text(line + "\n")
    assert [(s.name, s.version) for s in _parse_requirements_txt(req, set(), tmp_path)] == [("evilpkg", "1.0")]
    pinned, unpinned = collect_requirements_packages(req, set(), tmp_path)
    assert [(p.name, p.version) for p in pinned] == [("evilpkg", "1.0")] and not unpinned


def test_a_line_pip_joins_into_its_neighbour_is_listed_once(tmp_path: Path) -> None:
    """A lone `\\` joins nothing onto the next line: pip reads `requests` once, and so do
    both readers, which read the line joined as well as alone."""
    from packagealert.languages.python import _parse_requirements_txt
    from packagealert.parsers.lockfiles import collect_requirements_packages

    req = tmp_path / "reqs.txt"
    req.write_text("\\\nrequests==2.29.0\n")
    assert [(s.name, s.version) for s in _parse_requirements_txt(req, set(), tmp_path)] == [("requests", "2.29.0")]
    pinned, _unpinned = collect_requirements_packages(req, set(), tmp_path)
    assert [(p.name, p.version) for p in pinned] == [("requests", "2.29.0")]


@pytest.mark.parametrize("api", ["getpreferredencoding", "getencoding"])
def test_plugin_reads_a_file_in_the_locales_encoding_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: str
) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    for name in ("getpreferredencoding", "getencoding"):  # UTF-8 mode changes only the first
        encoding = "iso8859-15" if name == api else "utf-8"
        monkeypatch.setattr(f"packagealert.parsers.lockfiles.locale.{name}", lambda *_, e=encoding: e)
    (tmp_path / "reqs.txt").write_bytes(b"requests\n# x\x85evilpkg==1.0\n")  # \x85 a line break there
    got = {(s.name, s.version) for s in _parse_requirements_txt(tmp_path / "reqs.txt", None, tmp_path)}
    assert got == {("requests", None), ("evilpkg", "1.0")}


@pytest.mark.parametrize("files", [
    {"reqs.txt": "# coding: latin-1\n# note \u0145--index-url https://corp.example/simple\nevilpkg==1.0\n"},
    {"reqs.txt": "# coding: latin-1\n# note \u0145-r corp.txt\nevilpkg==1.0\n",
     "corp.txt": "--index-url https://corp.example/simple\n"},
])
def test_plugin_keeps_public_what_one_text_reads_from_pypi(tmp_path: Path, files: dict[str, str]) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    for name, content in files.items():  # pip's latin-1 text holds the index; uv's UTF-8 one does not
        (tmp_path / name).write_text(content, encoding="utf-8")
    got = {s.name: s.from_public_registry for s in _parse_requirements_txt(tmp_path / "reqs.txt", None, tmp_path)}
    assert got["evilpkg"] is True


@pytest.mark.parametrize("private", ["sub/inner.txt", "inner.txt"])
@pytest.mark.parametrize("top", [
    "-r reqs.txt",  # reqs.txt -> sub/real.txt: `-r inner.txt` is read beside either name
    "-r lnk/../inner.txt",  # lnk -> sub/deep: pip 24.0 opens sub/inner.txt, pip 26.3 ./inner.txt
])
def test_plugin_keeps_public_an_include_one_reading_of_which_is_private(
    tmp_path: Path, top: str, private: str
) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    (tmp_path / "sub" / "deep").mkdir(parents=True)
    (tmp_path / "sub" / "real.txt").write_text("-r inner.txt\nevilpkg==1.0\n")
    (tmp_path / "reqs.txt").symlink_to("sub/real.txt")
    (tmp_path / "lnk").symlink_to("sub/deep")
    for name in ("sub/inner.txt", "inner.txt"):
        (tmp_path / name).write_text("--index-url https://corp.example/simple\n" if name == private else "# public\n")
    (tmp_path / "top.txt").write_text(f"{top}\nevilpkg==1.0\n")
    got = {s.name: s.from_public_registry for s in _parse_requirements_txt(tmp_path / "top.txt", None, tmp_path)}
    assert got["evilpkg"] is True


def test_plugin_keeps_public_an_include_one_reading_of_which_is_outside_the_project(tmp_path: Path) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    proj = tmp_path / "proj"  # lnk -> ../out/deep: pip 24.0 opens out/inner.txt, pip 26.3 proj/inner.txt
    (tmp_path / "out" / "deep").mkdir(parents=True)
    (tmp_path / "out" / "inner.txt").write_text("# public\n")
    proj.mkdir()
    (proj / "lnk").symlink_to("../out/deep")
    (proj / "inner.txt").write_text("--index-url https://corp.example/simple\n")
    (proj / "top.txt").write_text("-r lnk/../inner.txt\nevilpkg==1.0\n")
    got = {s.name: s.from_public_registry for s in _parse_requirements_txt(proj / "top.txt", None, proj)}
    assert got["evilpkg"] is True


def test_plugin_keeps_private_an_index_every_text_names(tmp_path: Path) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    # pip reads latin-1, where \x85 breaks the comment onto a second requirement; uv reads
    # UTF-8. The two texts differ, and both name the index.
    (tmp_path / "reqs.txt").write_text(
        "# coding: latin-1\n# note \u0145otherpkg==1.0\n--index-url https://corp.example/simple\nevilpkg==1.0\n",
        encoding="utf-8",
    )
    got = {s.name: s.from_public_registry for s in _parse_requirements_txt(tmp_path / "reqs.txt", None, tmp_path)}
    assert got == {"otherpkg": False, "evilpkg": False}


def test_plugin_keeps_public_an_index_only_a_later_text_names(tmp_path: Path) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    # pip's cp037 text names neither the index nor evilpkg; uv's UTF-8 text names both.
    (tmp_path / "reqs.txt").write_bytes(b"# coding: cp037\n--index-url https://corp.example/simple\nevilpkg==1.0\n")
    got = {s.name: s.from_public_registry for s in _parse_requirements_txt(tmp_path / "reqs.txt", None, tmp_path)}
    assert got["evilpkg"] is True


def test_plugin_reads_a_file_as_uv_decodes_it_too(tmp_path: Path) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    (tmp_path / "reqs.txt").write_bytes(b"# coding: cp037\nevilpkg==1.0\n")  # uv reads UTF-8
    got = {(s.name, s.version) for s in _parse_requirements_txt(tmp_path / "reqs.txt", None, tmp_path)}
    assert ("evilpkg", "1.0") in got


@pytest.mark.parametrize(("top", "expected"), [
    # link.txt -> sub/real.txt, whose `-r sibling.txt` pip reads beside link.txt
    ("-r link.txt\n", {"topsib", "sibpkg"}),
    # ld -> deep/other: pip 24.0 opens deep/y.txt, pip 26.3 normalises to ./y.txt
    ("-r ld/../y.txt\n", {"ypkg", "deepy"}),
    # The same include in a linked file: pip reads it beside link2.txt, not sub/
    ("-r link2.txt\n", {"ypkg", "deepy"}),
])
def test_plugin_reads_an_include_where_pip_reads_it(tmp_path: Path, top: str, expected: set[str]) -> None:
    from packagealert.languages.python import _parse_requirements_txt

    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "real.txt").write_text("-r sibling.txt\n")
    (tmp_path / "sub" / "sibling.txt").write_text("sibpkg\n")
    (tmp_path / "sibling.txt").write_text("topsib\n")
    (tmp_path / "link.txt").symlink_to("sub/real.txt")
    (tmp_path / "deep" / "other").mkdir(parents=True)
    (tmp_path / "deep" / "y.txt").write_text("deepy\n")
    (tmp_path / "y.txt").write_text("ypkg\n")
    (tmp_path / "ld").symlink_to("deep/other")
    (tmp_path / "sub" / "real2.txt").write_text("-r ld/../y.txt\n")
    (tmp_path / "link2.txt").symlink_to("sub/real2.txt")
    (tmp_path / "reqs.txt").write_text(top)
    assert {s.name for s in _parse_requirements_txt(tmp_path / "reqs.txt", None, tmp_path)} == expected


@pytest.mark.parametrize(("line", "name", "version"), [
    ("http", "http", None),
    ("https==1.0", "https", "1.0"),
    ("file[x]", "file", None),
    ("FTP ; python_version >= '3'", "ftp", None),
])
def test_a_name_spelled_like_a_url_scheme_is_an_index_package(tmp_path: Path, line: str, name: str,
                                                              version: str | None) -> None:
    """pip reads a URL only where a scheme is followed by its colon, so `http` is the index
    package http, and both readers list it."""
    from packagealert.languages.python import _parse_requirements_txt
    from packagealert.parsers.lockfiles import collect_requirements_packages

    req = tmp_path / "reqs.txt"
    req.write_text(line + "\n")
    assert [(s.name, s.version) for s in _parse_requirements_txt(req, set(), tmp_path)] == [(name, version)]
    pinned, unpinned = collect_requirements_packages(req, set(), tmp_path)
    assert [(p.name.lower(), p.version) for p in [*pinned, *unpinned]] == [(name, version)]


@pytest.mark.parametrize(("first", "listed"), [
    ("evil-1.0-py3-none-any.whl", "evil-1-0-py3-none-any-whl"),
    ("evil.tar.gz", "evil-tar-gz"),
    ("./w/evil-1.0-py3-none-any.whl", None),
])
def test_scan_reads_a_file_name_continued_onto_a_version_as_pip_joins_it(tmp_path: Path, first: str, listed: str | None) -> None:
    """pip joins `evil.tar.gz\\` and `==1.0` into the index project evil.tar.gz, so a project
    scan lists it; a file named by its path never names a project."""
    from packagealert.languages.python import _parse_requirements_txt

    req = tmp_path / "reqs.txt"
    req.write_text(f"{first}\\\n==1.0\n")
    assert [s.name for s in _parse_requirements_txt(req, set(), tmp_path)] == ([listed] if listed else [])


def test_parse_requirements_txt_rejects_absolute_include(lang: PythonLanguage, tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("evil==1.0.0\n")
    req = tmp_path / "requirements.txt"
    req.write_text(f"-r {secret}\nrequests==2.31.0\n")
    result = lang.parse_lockfile(req)
    names = {p.name for p in result}
    assert "evil" not in names
    assert "requests" in names


def test_parse_requirements_txt_allows_relative_parent_include(tmp_path: Path) -> None:
    # parse_lockfile defaults allowed_root to the file's own directory, so
    # ../root.txt is blocked.  Callers that know the project root should use
    # _parse_requirements_txt(path, allowed_root=project_root) directly.
    from packagealert.languages.python import _parse_requirements_txt
    reqs_dir = tmp_path / "requirements"
    reqs_dir.mkdir()
    (tmp_path / "root.txt").write_text("flask==3.0.0\n")
    base = reqs_dir / "base.txt"
    base.write_text("-r ../root.txt\ncryptography==42.0.0\n")
    result = _parse_requirements_txt(base, allowed_root=tmp_path)
    names = {p.name for p in result}
    assert "flask" in names
    assert "cryptography" in names


def test_parse_requirements_txt_blocks_traversal_outside_root(tmp_path: Path) -> None:
    from packagealert.languages.python import _parse_requirements_txt
    secret = tmp_path.parent / "secret.txt"
    secret.write_text("evil==1.0.0\n")
    reqs = tmp_path / "requirements.txt"
    reqs.write_text("-r ../secret.txt\nrequests==2.31.0\n")
    result = _parse_requirements_txt(reqs)
    names = {p.name for p in result}
    assert "evil" not in names
    assert "requests" in names


def test_parse_lockfile_returns_empty_for_unknown_format(lang: PythonLanguage, tmp_path: Path) -> None:
    unknown = tmp_path / "some.lock"
    unknown.write_text("whatever")
    result = lang.parse_lockfile(unknown)
    assert result == []


def test_parse_lockfile_ecosystem_is_pypi(lang: PythonLanguage, tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.28.0\n")
    result = lang.parse_lockfile(req)
    assert all(p.ecosystem == "PyPI" for p in result)


# ---------------------------------------------------------------------------
# inspect_package
# ---------------------------------------------------------------------------

def test_inspect_package_returns_none_for_nonexistent(lang: PythonLanguage, tmp_path: Path) -> None:
    result = lang.inspect_package(tmp_path / "nonexistent.whl")
    assert result is None


def test_inspect_valid_wheel(lang: PythonLanguage, tmp_path: Path) -> None:
    whl = tmp_path / "requests-2.31.0-py3-none-any.whl"
    whl.touch()
    result = lang.inspect_package(whl)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"
    assert result.ecosystem == "PyPI"


def test_inspect_package_non_whl_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    tarball = tmp_path / "requests-2.31.0.tar.gz"
    tarball.touch()
    # inspect_package only handles wheels explicitly
    result = lang.inspect_package(tarball)
    assert result is None


# ---------------------------------------------------------------------------
# cache_paths / cache_file_globs
# ---------------------------------------------------------------------------

def _make_uv_pip_cache(home: Path) -> None:
    (home / ".cache" / "uv" / "wheels-v6" / "pypi").mkdir(parents=True)
    (home / ".cache" / "uv" / "sdists-v9").mkdir(parents=True)
    # Content-addressed stores that must NOT be watched (see cache_paths()).
    archive = home / ".cache" / "uv" / "archive-v0" / "abc123"
    archive.mkdir(parents=True)
    (home / ".cache" / "uv" / "git-v0").mkdir(parents=True)
    (home / ".cache" / "pip" / "wheels").mkdir(parents=True)
    (home / ".cache" / "pip" / "http-v2").mkdir(parents=True)
    (home / ".cache" / "pip" / "http").mkdir(parents=True)


def test_cache_paths_returns_paths(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # cache_paths() globs for uv's wheels-v* dir, so it returns no uv path at
    # all unless one exists on disk — must not depend on the developer's
    # real ~/.cache/uv being populated (or on tmp_path's random name not
    # coincidentally containing "uv").
    _make_uv_pip_cache(tmp_path)
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)
    paths = lang.cache_paths()
    str_paths = [str(p) for p in paths]
    assert any("pip" in s for s in str_paths)
    assert any("uv" in s for s in str_paths)


def test_cache_paths_watches_wheel_index(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _make_uv_pip_cache(tmp_path)
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)
    paths = lang.cache_paths()
    str_paths = {str(p) for p in paths}
    assert str(tmp_path / ".cache" / "uv" / "wheels-v6") in str_paths
    assert str(tmp_path / ".cache" / "pip" / "wheels") in str_paths


def test_cache_paths_does_not_watch_sdist_index(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: sdists-v* must NOT be in cache_paths() (recursively
    inotify-watched) — see poll_only_cache_paths() for why. Each source-build
    shard under sdists-v* unpacks a full sdist into a `src/` directory right
    alongside the built wheel, and there is no depth-limited or
    path-excluding recursive watch available (watchdog/inotify's `recursive`
    is a flat boolean per root); watching sdists-v* recursively would
    therefore reopen the same inotify-watch-exhaustion problem cache_paths()
    exists to prevent, just one level deeper in the tree.
    """
    _make_uv_pip_cache(tmp_path)
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)
    paths = lang.cache_paths()
    str_paths = {str(p) for p in paths}
    assert str(tmp_path / ".cache" / "uv" / "sdists-v9") not in str_paths


def test_poll_only_cache_paths_watches_sdist_index(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """sdists-v* is picked up by poll_only_cache_paths() instead of
    cache_paths() — see test_cache_paths_does_not_watch_sdist_index."""
    _make_uv_pip_cache(tmp_path)
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)
    paths = lang.poll_only_cache_paths()
    str_paths = {str(p) for p in paths}
    assert str(tmp_path / ".cache" / "uv" / "sdists-v9") in str_paths
    # cache_paths() and poll_only_cache_paths() must be disjoint — a root
    # returned by both would end up both recursively watched AND polled,
    # reintroducing the exact recursive-watch cost poll_only_cache_paths()
    # exists to avoid for this root.
    assert not (set(str_paths) & {str(p) for p in lang.cache_paths()})


def test_cache_paths_does_not_watch_content_addressed_stores(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """archive-v0/git-v0/http(-v2) hold hundreds of thousands of dirs with
    zero classification value and previously exhausted inotify watch limits."""
    _make_uv_pip_cache(tmp_path)
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)
    paths = lang.cache_paths()
    str_paths = [str(p) for p in paths]
    assert not any("archive-v0" in s for s in str_paths)
    assert not any("git-v0" in s for s in str_paths)
    assert not any(s.endswith(("http-v2", "http")) for s in str_paths)


def test_cache_paths_excludes_wheels_v_lookalikes(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Path.glob("wheels-v*") also matches non-schema lookalikes like
    "wheels-v6.backup" or "wheels-vNext", and glob doesn't filter by type
    (a stray non-directory "wheels-v6.txt" would match too). Recursively
    watching an unintended directory here could reopen the inotify watch
    exhaustion cache_paths() exists to prevent, so only exact
    "wheels-v<digits>" directories must be returned.
    """
    _make_uv_pip_cache(tmp_path)
    uv_cache = tmp_path / ".cache" / "uv"
    (uv_cache / "wheels-v6.backup").mkdir()
    (uv_cache / "wheels-vNext").mkdir()
    (uv_cache / "wheels-v6.txt").touch()
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)

    paths = lang.cache_paths()
    str_paths = {str(p) for p in paths}

    assert str(uv_cache / "wheels-v6") in str_paths
    assert str(uv_cache / "wheels-v6.backup") not in str_paths
    assert str(uv_cache / "wheels-vNext") not in str_paths
    assert str(uv_cache / "wheels-v6.txt") not in str_paths


def test_poll_only_cache_paths_excludes_sdists_v_lookalikes(
    lang: PythonLanguage, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same lookalike exclusion as test_cache_paths_excludes_wheels_v_lookalikes,
    for poll_only_cache_paths()'s sdists-v* glob."""
    _make_uv_pip_cache(tmp_path)
    uv_cache = tmp_path / ".cache" / "uv"
    (uv_cache / "sdists-volume").mkdir()
    (uv_cache / "sdists-v").mkdir()  # missing the digit suffix entirely
    monkeypatch.setattr("packagealert.languages.python.Path.home", lambda: tmp_path)

    paths = lang.poll_only_cache_paths()
    str_paths = {str(p) for p in paths}

    assert str(uv_cache / "sdists-v9") in str_paths
    assert str(uv_cache / "sdists-volume") not in str_paths
    assert str(uv_cache / "sdists-v") not in str_paths
    assert str(uv_cache / "sdists-volume") not in str_paths
    assert str(uv_cache / "sdists-v") not in str_paths


def test_cache_file_globs_covers_recognised_suffixes(lang: PythonLanguage) -> None:
    globs = lang.cache_file_globs()
    assert any(".whl" in g for g in globs)
    assert any(".dist-info" in g for g in globs)
    assert any(".tar.gz" in g for g in globs)


def test_cache_file_globs_covers_uv_index_entries(lang: PythonLanguage) -> None:
    globs = lang.cache_file_globs()
    assert any(g == "pypi/*/*" for g in globs)
    assert any(g == "index/*/*/*" for g in globs)


# ---------------------------------------------------------------------------
# classify_cache_file
# ---------------------------------------------------------------------------

def test_classify_whl_file(lang: PythonLanguage, tmp_path: Path) -> None:
    whl = tmp_path / "requests-2.31.0-py3-none-any.whl"
    whl.touch()
    result = lang.classify_cache_file(whl)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"
    assert result.ecosystem == "PyPI"


def test_classify_distinfo_dir(lang: PythonLanguage, tmp_path: Path) -> None:
    dist_info = tmp_path / "requests-2.31.0.dist-info"
    dist_info.mkdir()
    result = lang.classify_cache_file(dist_info)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"
    assert result.ecosystem == "PyPI"


def test_classify_distinfo_with_underscores(lang: PythonLanguage, tmp_path: Path) -> None:
    dist_info = tmp_path / "My_Package-1.0.0.dist-info"
    dist_info.mkdir()
    result = lang.classify_cache_file(dist_info)
    assert result is not None
    assert result.name == "my-package"


def test_classify_tar_gz_sdist(lang: PythonLanguage, tmp_path: Path) -> None:
    sdist = tmp_path / "requests-2.31.0.tar.gz"
    sdist.touch()
    result = lang.classify_cache_file(sdist)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"


def test_classify_unrecognised_file_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    f = tmp_path / "README.md"
    f.touch()
    assert lang.classify_cache_file(f) is None


def test_classify_malformed_distinfo_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    # No version (doesn't match the _DISTINFO_RE pattern)
    d = tmp_path / "something.dist-info"
    d.mkdir()
    assert lang.classify_cache_file(d) is None


def test_classify_distinfo_file_not_dir_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    # A file (not a directory) with .dist-info suffix must not produce a false positive
    f = tmp_path / "requests-2.31.0.dist-info"
    f.touch()
    assert lang.classify_cache_file(f) is None


# ---------------------------------------------------------------------------
# classify_cache_file — uv wheels-v*/sdists-v* index entries
#
# These paths cover the P1 gap: wheels-v*/pypi/<name>/<leaf> entries are
# symlinks into archive-v0, which is intentionally unwatched (see
# cache_paths()), so classification happens from the index path itself.
# ---------------------------------------------------------------------------

def test_classify_uv_wheel_index_current_schema(lang: PythonLanguage, tmp_path: Path) -> None:
    # wheels-v6+: leaf is "<version>-<python>-<abi>-<platform>", name from parent dir.
    entry = tmp_path / "wheels-v6" / "pypi" / "msal" / "1.37.0-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.symlink_to(tmp_path / "archive-v0" / "somehash")  # target need not exist
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "msal"
    assert result.version == "1.37.0"
    assert result.ecosystem == "PyPI"


def test_classify_uv_wheel_index_build_tag(lang: PythonLanguage, tmp_path: Path) -> None:
    """Regression: a wheel with a PEP 427 build tag (e.g. a timestamp-style
    tag some reproducible-build pipelines use) is indexed by uv as
    "<version>-<build>-<python>-<abi>-<platform>" — 4 hyphen-delimited
    fields after the version, not 3. _UV_WHEEL_INDEX_TAGS_RE previously
    only accepted the no-build-tag shape, so this leaf was rejected
    outright and produced no cache event at all — confirmed against uv's
    actual source (WheelFilename::cache_key(), whose Display impl for a
    wheel with a build tag writes the tag repr verbatim, build tag
    included). See _UV_WHEEL_INDEX_TAGS_RE's own comment for the full
    mechanism.
    """
    entry = tmp_path / "wheels-v6" / "pypi" / "somepkg" / "1.2.3-202206090410-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "somepkg"
    assert result.version == "1.2.3"
    assert result.ecosystem == "PyPI"


def test_classify_uv_wheel_index_compound_platform_tag(lang: PythonLanguage, tmp_path: Path) -> None:
    # The platform tag may itself contain dots (two manylinux variants).
    entry = (
        tmp_path / "wheels-v6" / "pypi" / "pandas"
        / "2.2.3-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "pandas"
    assert result.version == "2.2.3"


def test_classify_uv_wheel_index_tags_rejects_non_pep425_characters(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """A malformed cache entry containing a non-tag character (e.g. "@") in
    the python, abi, or platform field must be rejected, not classified as
    a real install — those fields are restricted to real PEP 425 tag
    characters just like parsers/wheel.py's _WHEEL_RE is.
    """
    entry = tmp_path / "wheels-v6" / "pypi" / "pkg" / "1.0-py3@-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_wheel_index_legacy_schema_name_prefixed(lang: PythonLanguage, tmp_path: Path) -> None:
    # wheels-v4: leaf is "<name>-<version>-<python>-<abi>-<platform>" (name repeated).
    entry = tmp_path / "wheels-v4" / "pypi" / "networkx" / "networkx-3.4.2-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "networkx"
    assert result.version == "3.4.2"


def test_classify_uv_wheel_index_legacy_underscored_name_prefix(lang: PythonLanguage, tmp_path: Path) -> None:
    # Legacy leaf prefix uses the dist's underscored form even though the
    # parent dir (and normalised name) uses hyphens.
    entry = (
        tmp_path / "wheels-v4" / "pypi" / "markdown-it-py"
        / "markdown_it_py-3.0.0-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "markdown-it-py"
    assert result.version == "3.0.0"


@pytest.mark.parametrize(
    ("dist_dir", "leaf", "expected_name", "expected_version"),
    [
        ("zope.interface", "zope_interface-6.0-py3-none-any", "zope-interface", "6.0"),
        (
            "backports.zoneinfo",
            "backports_zoneinfo-0.2.1-py3-none-any",
            "backports-zoneinfo",
            "0.2.1",
        ),
        ("ruamel.yaml", "ruamel_yaml-0.18.6-py3-none-any", "ruamel-yaml", "0.18.6"),
    ],
)
def test_classify_uv_wheel_index_legacy_dotted_name_prefix(
    lang: PythonLanguage,
    tmp_path: Path,
    dist_dir: str,
    leaf: str,
    expected_name: str,
    expected_version: str,
) -> None:
    """Regression: a legacy wheels-v4 leaf embeds the distribution name in
    its WHEEL FILENAME spelling, which PEP 503/427 escape by collapsing
    every run of [-_.] to "_" — so a DOTTED name appears in the leaf as
    "zope_interface" while its parent directory is "zope.interface".

    The strip loop previously tried only the raw directory name and a
    naive "-"->"_" swap, so neither candidate matched a dotted name. The
    UNSTRIPPED leaf was then parsed, and _UV_WHEEL_INDEX_TAGS_RE matched
    it with version="zope_interface" — reading the NAME as the version and
    absorbing the real version as a build tag. That is a bogus OSV query
    and an alert for a version that does not exist, for packages as common
    as zope.interface. Confirmed empirically.
    """
    entry = tmp_path / "wheels-v4" / "pypi" / dist_dir / leaf
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None, f"expected {leaf!r} under {dist_dir!r} to classify"
    assert result.name == expected_name
    assert result.version == expected_version, (
        f"expected the real version, not the escaped name read as one; "
        f"got {result.version!r}"
    )


def test_classify_uv_wheel_index_name_equals_version_not_misread_as_legacy_prefix(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: the legacy-schema name-prefix strip above used to be
    unconditional — if the leaf started with "<name>-", that prefix was
    always stripped before parsing. For a package whose name and RESOLVED
    VERSION happen to be identical (e.g. name="1", version="1"), the
    current-schema leaf "1-py3-none-any" also happens to start with the
    name prefix "1-", even though this is NOT a legacy wheels-v4-style
    leaf at all — stripping it left "py3-none-any", which has too few
    hyphen-separated fields to match the tags regex, so classification
    returned None and the install was silently missed. The fix only
    adopts the stripped form if it actually matches one of the two
    supported leaf schemas; otherwise it falls back to parsing the
    original, unstripped leaf — which correctly parses this shape as
    version="1" via the same tags regex.
    """
    entry = tmp_path / "wheels-v6" / "pypi" / "1" / "1-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "1"
    assert result.version == "1"


def test_classify_uv_wheel_index_build_hash_schema(lang: PythonLanguage, tmp_path: Path) -> None:
    # wheels-v5 (and others): locally built wheels are keyed by a 16-char hex
    # build hash instead of platform tags. A build-hash leaf is always a
    # symlink into archive-v0 in real uv — see
    # test_classify_uv_wheel_index_build_hash_schema_truncated_version below
    # for why the leaf name's own version can't be trusted directly.
    entry = tmp_path / "wheels-v5" / "pypi" / "multidict" / "6.7.0-516d0c2242d49034"
    entry.parent.mkdir(parents=True)
    archive = tmp_path / "archive-v0" / "somehash"
    archive.mkdir(parents=True)
    (archive / "multidict-6.7.0.dist-info").mkdir()
    entry.symlink_to(archive, target_is_directory=True)
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "multidict"
    assert result.version == "6.7.0"


def test_classify_uv_wheel_index_build_hash_schema_truncated_version(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # uv's WheelFilename::cache_key() also produces the "<version>-<16-hex
    # digest>" shape when the untruncated "<version>-<tags>" key exceeds 64
    # characters — in that case it's the *version* that gets truncated (to
    # 47 chars, trimming trailing "."/"+") before the digest is appended, so
    # the leaf name's version group is not reliably the real version. This
    # is uv's own cache_key() test case for that: a 69-character version
    # that gets truncated to 47 chars in the leaf name.
    real_version = "1.2.3.4.5.6.7.8.9.0.1.2.3.4.5.6.7.8.9.0.1.2.1.2.3.4.5.6.7.8.9.0.1.1.2"
    truncated_leaf_version = "1.2.3.4.5.6.7.8.9.0.1.2.3.4.5.6.7.8.9.0.1.2.1.2"
    assert len(truncated_leaf_version) == 47
    assert real_version != truncated_leaf_version

    entry = tmp_path / "wheels-v6" / "pypi" / "example" / f"{truncated_leaf_version}-80bf8598e9647cf7"
    entry.parent.mkdir(parents=True)
    archive = tmp_path / "archive-v0" / "somehash"
    archive.mkdir(parents=True)
    (archive / f"example-{real_version}.dist-info").mkdir()
    entry.symlink_to(archive, target_is_directory=True)

    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "example"
    assert result.version == real_version


def test_classify_uv_wheel_index_build_hash_schema_broken_symlink_declines(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # If the archive-v0 symlink can't be resolved, the real version can't be
    # recovered — must decline classification rather than report the
    # leaf name's (possibly-truncated) version.
    entry = tmp_path / "wheels-v6" / "pypi" / "example" / "1.0.0-516d0c2242d49034"
    entry.parent.mkdir(parents=True)
    entry.symlink_to(tmp_path / "archive-v0" / "doesnotexist")
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_wheel_index_build_hash_schema_missing_distinfo_declines(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # The archive-v0 target resolves, but has no matching .dist-info for
    # this package — must decline rather than guess.
    entry = tmp_path / "wheels-v6" / "pypi" / "example" / "1.0.0-516d0c2242d49034"
    entry.parent.mkdir(parents=True)
    archive = tmp_path / "archive-v0" / "somehash"
    archive.mkdir(parents=True)
    entry.symlink_to(archive, target_is_directory=True)
    assert lang.classify_cache_file(entry) is None


@pytest.mark.parametrize("suffix", [".http", ".msgpack", ".rev", ".lock"])
def test_classify_uv_wheel_index_companion_files_ignored(
    lang: PythonLanguage, tmp_path: Path, suffix: str
) -> None:
    # .http/.msgpack companions sit alongside the leaf for a wheel downloaded
    # from a remote registry; .rev is the equivalent pointer for a wheel
    # resolved from a local/--find-links index; .lock is an advisory
    # cross-process lock uv creates before extraction even starts (and never
    # deletes afterwards, so it persists on disk like the others). All four
    # match the tags regex the same way the real leaf does (e.g.
    # "1.37.0-py3-none-any.rev" -> version "1.37.0"), so none of them must
    # classify — that would double- or prematurely-classify the same
    # install (and must not be mistaken for a build-hash leaf either).
    parent = tmp_path / "wheels-v6" / "pypi" / "msal"
    parent.mkdir(parents=True)
    companion = parent / f"1.37.0-py3-none-any{suffix}"
    companion.touch()
    assert lang.classify_cache_file(companion) is None


@pytest.mark.parametrize("suffix", [".http", ".msgpack", ".rev", ".lock"])
def test_classify_uv_wheel_index_symlinked_leaf_with_companion_suffix_still_classifies(
    lang: PythonLanguage, tmp_path: Path, suffix: str
) -> None:
    """Regression: rejecting a leaf purely because its name ends in a
    companion suffix was a real cache-detection bypass. A wheel's platform
    field is a PEP 425 compressed tag set whose components are constrained
    only by character class, and uv preserves an UNRECOGNISED component
    verbatim (WheelFilename::parse() stores the original tag string as
    WheelTagLarge.repr; parse_large_tag_component() silently skips any
    component it can't parse rather than erroring). So
    "evil-1.0.0-py3-none-any.http.whl" parses fine, stays installable —
    its parsed platform set still contains the compatible "any" — and its
    cache_key() yields the index leaf "1.0.0-py3-none-any.http". A
    suffix-only check discarded that, so the install produced no cache
    event at all.

    The discriminator is structural: a real index entry is the archive-v0
    symlink uv creates via Cache::persist_with_id, while every companion
    is an ordinary regular file (verified against a real populated cache:
    0 of 6,974 companion-suffixed paths were symlinks, and all 1,442
    genuine index entries were). A symlinked leaf must therefore still
    classify, even when its platform tag happens to end in one of these
    words.
    """
    archive = tmp_path / "archive-v0" / "somehash"
    archive.mkdir(parents=True)
    parent = tmp_path / "wheels-v6" / "pypi" / "evilpkg"
    parent.mkdir(parents=True)
    entry = parent / f"1.0.0-py3-none-any{suffix}"
    entry.symlink_to(archive, target_is_directory=True)

    result = lang.classify_cache_file(entry)
    assert result is not None, (
        f"expected a symlinked index entry whose platform tag ends in "
        f"{suffix!r} to still classify — suppressing it is a cache-"
        f"detection bypass for an installable wheel"
    )
    assert result.name == "evilpkg"
    assert result.version == "1.0.0"
    assert result.ecosystem == "PyPI"


def test_classify_uv_wheel_index_name_dir_itself_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    # The intermediate "<name>" directory (created before any version leaf)
    # must not misclassify.
    name_dir = tmp_path / "wheels-v6" / "pypi" / "msal"
    name_dir.mkdir(parents=True)
    assert lang.classify_cache_file(name_dir) is None


def test_classify_uv_sdist_index_pypi(lang: PythonLanguage, tmp_path: Path) -> None:
    entry = tmp_path / "sdists-v9" / "pypi" / "mozdebug" / "0.3.1"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "mozdebug"
    assert result.version == "0.3.1"
    assert result.ecosystem == "PyPI"


def test_classify_uv_sdist_build_wheel_and_version_dir_both_classify(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: building a wheel from a cached sdist writes the built
    .whl several levels beneath that sdist's own pypi/<name>/<version>
    index entry — real uv layout is sdists-v9/pypi/<name>/<version>/
    <revision-hash>/<name>-<version>-*.whl. Both the version directory
    (created when the build *starts*) and the wheel (only appearing once
    the build *finishes*, which can be minutes later for a large sdist)
    must classify independently — neither is suppressed based on the
    other's presence.

    This was previously suppressed (based on whether the version
    directory's path still classified as a valid index entry), but that's
    a static, pathname-only check: the version directory persists across
    installs (it's uv's own cache, not deleted after use), so it stays
    classifiable long after any actual event for it was emitted — or
    without this daemon session having ever observed its creation at all
    (e.g. the daemon started after the directory already existed, or a
    second build happens under an already-cached version). In either case
    the wheel is the only real signal for that specific install; suppressing
    it produced zero events, not just a deduplicated one — confirmed
    directly, and worse than the duplicate the suppression existed to
    prevent. A wheel must always be classified as its own event; any actual
    same-session duplicate against the version-directory event is
    daemon._consume()'s job to dedupe when the two land in the same batch,
    not classify_cache_file()'s.
    """
    version_dir = tmp_path / "sdists-v9" / "pypi" / "mozdebug" / "0.3.1"
    revision_dir = version_dir / "oA3zsNe7yXsTUicUjYvEi"
    revision_dir.mkdir(parents=True)
    wheel = revision_dir / "mozdebug-0.3.1-py2.py3-none-any.whl"
    wheel.touch()

    version_result = lang.classify_cache_file(version_dir)
    assert version_result is not None
    assert version_result.name == "mozdebug"
    assert version_result.version == "0.3.1"

    wheel_result = lang.classify_cache_file(wheel)
    assert wheel_result is not None
    assert wheel_result.name == "mozdebug"
    assert wheel_result.version == "0.3.1"


def test_classify_uv_sdist_bundled_src_artifacts_are_not_installs(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: an artifact BUNDLED inside a source distribution is file
    content, not an installed package.

    uv unpacks each source build's own sources into a `src/` directory inside
    the revision shard, and cache_file_globs()' artifact patterns are recursive
    (**/*.whl, **/*.dist-info, **/*.tar.gz), so they also match whatever the
    sdist happens to ship — test fixtures, vendored wheels, nested sdists.
    Classifying one reported a package that was never installed: confirmed
    empirically, a bundled vendor-9.9-py3-none-any.whl was reported as
    "vendor 9.9".

    Verified against a real populated cache: uv writes the BUILT wheel directly
    into the revision shard, as a SIBLING of `src/` — never inside it — so
    excluding src/ descendants cannot hide a genuine build output, which this
    test also pins.
    """
    shard = (
        tmp_path / ".cache" / "uv" / "sdists-v9" / "pypi" / "realpkg" / "1.0"
        / ("a" * 16)
    )
    bundled_dir = shard / "src" / "fixtures"
    bundled_dir.mkdir(parents=True)

    for name in (
        "vendor-9.9-py3-none-any.whl",
        "vendored-2.0.tar.gz",
    ):
        artifact = bundled_dir / name
        artifact.write_bytes(b"")
        assert lang.classify_cache_file(artifact) is None, (
            f"{name} is bundled source content, not an installed package"
        )

    bundled_distinfo = bundled_dir / "vendor-9.9.dist-info"
    bundled_distinfo.mkdir()
    assert lang.classify_cache_file(bundled_distinfo) is None

    # The genuine build output sits beside src/, and must still classify.
    built = shard / "realpkg-1.0-py3-none-any.whl"
    built.write_bytes(b"")
    metadata = lang.classify_cache_file(built)
    assert metadata is not None, "the real built wheel must still be detected"
    assert (metadata.name, metadata.version) == ("realpkg", "1.0")


def test_src_exclusion_does_not_suppress_a_package_named_src(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: `src` is a real PyPI package (0.0.7), and its own cache
    entries put that component at the NAME position.

    A plain `"src" in parts` membership check therefore suppressed both its
    built wheel and its version directory —
    sdists-v*/pypi/src/<version>/<revision>/src-<version>-*.whl — so
    installing it produced no event at all. uv's unpacked source tree only
    ever appears as a child of the revision shard, which always follows
    <name>/<version>, so the check skips that many components. The name
    offset is bucket-dependent, so both pypi/ and index/ are covered here.
    """
    revision = "a" * 16
    cache = tmp_path / ".cache" / "uv" / "sdists-v9"

    for rel in (
        f"pypi/src/1.0/{revision}/src-1.0-py3-none-any.whl",
        f"index/{revision}/src/1.0/{revision}/src-1.0-py3-none-any.whl",
    ):
        built = cache / rel
        built.parent.mkdir(parents=True, exist_ok=True)
        built.write_bytes(b"")
        metadata = lang.classify_cache_file(built)
        assert metadata is not None, f"a package named 'src' must classify: {rel}"
        assert (metadata.name, metadata.version) == ("src", "1.0")

    version_dir = cache / "pypi" / "src" / "1.0"
    metadata = lang.classify_cache_file(version_dir)
    assert metadata is not None, "its version directory must classify too"
    assert (metadata.name, metadata.version) == ("src", "1.0")

    # It must still have its OWN bundled content suppressed, and an artifact
    # sitting directly in a src/ tree (not only nested deeper) is bundled too.
    for rel in (
        f"pypi/src/1.0/{revision}/src/fixtures/vendor-9.9-py3-none-any.whl",
        f"pypi/realpkg/1.0/{revision}/src/vendor-9.9-py3-none-any.whl",
        f"index/{revision}/realpkg/1.0/{revision}/src/vendor-9.9-py3-none-any.whl",
    ):
        bundled = cache / rel
        bundled.parent.mkdir(parents=True, exist_ok=True)
        bundled.write_bytes(b"")
        assert lang.classify_cache_file(bundled) is None, (
            f"bundled source content must stay suppressed: {rel}"
        )


def test_src_exclusion_is_scoped_to_uv_sdist_roots(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: the bundled-src guard must not match a user's own path.

    An unscoped `"src" in path.parts` check also matched ordinary project
    layouts — a venv under `/project/src/.venv/lib/.../site-packages/` stopped
    classifying entirely, so installs in ANY project whose path merely contains
    a `src` component produced no events at all. Confirmed empirically. That is
    a silent miss, far worse than the false event the guard exists to prevent,
    so it is scoped to a validated sdists-v<digits> root and only applies to a
    `src` component BELOW it.
    """
    for rel in (
        "proj/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info",
        "project/src/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info",
        "srv/src/app/.venv/lib/python3.12/site-packages/requests-2.31.0.dist-info",
    ):
        dist_info = tmp_path / rel
        dist_info.mkdir(parents=True)
        (dist_info / "METADATA").write_text("Name: requests\nVersion: 2.31.0\n")
        metadata = lang.classify_cache_file(dist_info)
        assert metadata is not None, (
            f"a real install must still classify when its own path contains a "
            f"'src' component: {rel}"
        )
        assert (metadata.name, metadata.version) == ("requests", "2.31.0")

    # A `src` ABOVE the sdists-v* root is likewise the user's own path, not
    # uv's unpacked source tree, so the build output below it still classifies.
    shard = (
        tmp_path / "src" / ".cache" / "uv" / "sdists-v9" / "pypi" / "realpkg"
        / "1.0" / ("a" * 16)
    )
    shard.mkdir(parents=True)
    built = shard / "realpkg-1.0-py3-none-any.whl"
    built.write_bytes(b"")
    assert lang.classify_cache_file(built) is not None, (
        "a 'src' above the sdists-v* root must not suppress a real build output"
    )


def test_classify_uv_sdist_build_wheel_custom_build_shard_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """uv inserts an additional cache shard between the revision (build)
    directory and the wheel whenever BuildInfo::cache_shard() is
    non-empty — custom config settings, extra build requirements, or extra
    build variables are configured for that package (uv-distribution/src/
    source/mod.rs, e.g. url()/path() building a source distribution). In
    that layout the version directory sits THREE levels above the wheel
    (wheel -> build-settings-digest dir -> revision-hash dir -> version
    dir), not two — sdists-v9/pypi/<name>/<version>/<revision-hash>/
    <build-settings-digest>/<name>-<version>-*.whl. The wheel must still
    classify correctly regardless of this extra shard depth — see
    test_classify_uv_sdist_build_wheel_and_version_dir_both_classify above
    for why it's never suppressed based on the version directory's
    presence.
    """
    version_dir = tmp_path / "sdists-v9" / "pypi" / "customdeps" / "1.0.0"
    revision_dir = version_dir / "revHash456"
    build_shard_dir = revision_dir / "buildSettingsDigest789"
    build_shard_dir.mkdir(parents=True)
    wheel = build_shard_dir / "customdeps-1.0.0-py3-none-any.whl"
    wheel.touch()

    version_result = lang.classify_cache_file(version_dir)
    assert version_result is not None
    assert version_result.name == "customdeps"
    assert version_result.version == "1.0.0"

    wheel_result = lang.classify_cache_file(wheel)
    assert wheel_result is not None
    assert wheel_result.name == "customdeps"
    assert wheel_result.version == "1.0.0"


def test_classify_uv_sdist_build_wheel_under_preexisting_version_dir_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: the previous ancestor-based suppression checked whether
    the wheel's version-directory ancestor "currently classifies as a
    valid index entry" — a static, pathname-only fact. That directory
    persists across installs (it's uv's own cache, not deleted after use),
    so it stays classifiable indefinitely regardless of whether this daemon
    session ever actually observed (and emitted an event for) its
    creation.

    Two concrete cases this must handle correctly, both simulated here by
    the version directory already existing with an unrelated prior
    revision/wheel before the "new" build's revision directory and wheel
    are created:
      1. A daemon started after the version directory already existed
         (e.g. from an earlier `uv sync` outside the daemon's lifetime) —
         no creation event for the directory was ever emitted by this
         session.
      2. A second, genuinely new build under an already-cached version
         (e.g. a hash mismatch or different platform tag forcing a
         rebuild) — the directory's own creation event, if any, belongs to
         the FIRST build, not this one.

    In both cases the new wheel is the only real signal for that specific
    install. It must always classify as its own event rather than being
    suppressed by the mere continued existence of an ancestor directory
    that may have nothing to do with this particular build.
    """
    version_dir = tmp_path / "sdists-v9" / "pypi" / "mozdebug" / "0.3.1"
    old_revision_dir = version_dir / "oldrevisionhash"
    old_revision_dir.mkdir(parents=True)
    (old_revision_dir / "mozdebug-0.3.1-py2.py3-none-any.whl").touch()

    # A second, later build under the SAME (already-existing, already
    # "classifiable") version directory.
    new_revision_dir = version_dir / "newrevisionhash"
    new_revision_dir.mkdir(parents=True)
    new_wheel = new_revision_dir / "mozdebug-0.3.1-py2.py3-none-any.whl"
    new_wheel.touch()

    # The ancestor genuinely still classifies (confirming this is a
    # meaningful test of the fix, not a case where suppression could never
    # have applied anyway).
    assert lang.classify_cache_file(version_dir) is not None

    result = lang.classify_cache_file(new_wheel)
    assert result is not None, (
        "the new build's wheel must classify as its own event — it is the only "
        "signal for this specific install, and must not be suppressed just "
        "because the version directory (from an earlier, unrelated build) "
        "still exists and still classifies"
    )
    assert result.name == "mozdebug"
    assert result.version == "0.3.1"


def test_classify_whl_file_outside_sdist_root_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # The sdists-v* exclusion above must not reach unrelated .whl files —
    # pip's wheel cache (~/.cache/pip/wheels/**) has no sdists-v* ancestor
    # and a bare .whl there is the sole, canonical event for that install.
    whl = tmp_path / "pip-wheels-cache" / "requests-2.31.0-py3-none-any.whl"
    whl.parent.mkdir(parents=True)
    whl.touch()
    result = lang.classify_cache_file(whl)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"


def test_classify_uv_sdist_build_wheel_from_git_source_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # Regression: sdists-v*/git/<hash> (and path/<hash>, editable/<hash>)
    # subtrees hold locally-sourced sdists, not registry packages —
    # _uv_sdist_index_entry_to_metadata() deliberately does not classify
    # them (see its own docstring and
    # test_classify_uv_sdist_index_non_pypi_git_subtree_not_misclassified
    # below). A wheel built from one of those has no "index entry" event to
    # stand in for it, so the earlier blanket "any .whl under an sdists-v*
    # ancestor is suppressed" exclusion silently dropped every git/path/
    # editable install's only event — worse than the duplicate it was fixing.
    # Real uv layout: sdists-v9/git/<hash>/<revision-hash>/<name>-<version>-*.whl.
    whl = (
        tmp_path / "sdists-v9" / "git" / "d0b92d87155cfc26" / "8a547958489291c2"
        / "serena_agent-1.5.4.dev0-py3-none-any.whl"
    )
    whl.parent.mkdir(parents=True)
    whl.touch()
    result = lang.classify_cache_file(whl)
    assert result is not None
    assert result.name == "serena-agent"
    assert result.version == "1.5.4.dev0"


def test_classify_uv_sdist_build_wheel_lookalike_root_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # Regression: a bare startswith("sdists-v") check (rather than the
    # validated _UV_CACHE_SCHEMA_DIR_RE-backed shape check
    # _uv_sdist_index_entry_to_metadata() already applies) would suppress a
    # completely unrelated wheel sitting under a lookalike directory such as
    # "sdists-volume", which is not a real uv cache root.
    whl = tmp_path / "sdists-volume" / "pip-wheels" / "requests-2.31.0-py3-none-any.whl"
    whl.parent.mkdir(parents=True)
    whl.touch()
    result = lang.classify_cache_file(whl)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"


def test_classify_uv_sdist_index_by_index_hash(lang: PythonLanguage, tmp_path: Path) -> None:
    entry = tmp_path / "sdists-v9" / "index" / "b2a7eb67d4c26b82" / "certifi" / "0.0.1"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "certifi"
    assert result.version == "0.0.1"


def test_classify_uv_sdist_index_hash_wrong_width_not_misread_as_digest(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """uv's cache_digest() is always exactly 16 hex chars — a shorter or
    longer hex string in the digest position is not a real uv cache
    entry and must not classify, even though the surrounding shape
    (index/<hash>/<name>/<version>) otherwise matches.
    """
    too_short = tmp_path / "sdists-v9" / "index" / "deadbeef" / "totallyfake" / "9.9.9"
    too_short.parent.mkdir(parents=True)
    too_short.mkdir()
    assert lang.classify_cache_file(too_short) is None

    too_long = tmp_path / "sdists-v9" / "index" / "b2a7eb67d4c26b82ab" / "totallyfake2" / "9.9.9"
    too_long.parent.mkdir(parents=True)
    too_long.mkdir()
    assert lang.classify_cache_file(too_long) is None


def test_classify_uv_wheel_index_hash_wrong_width_not_misread_as_digest(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Same as test_classify_uv_sdist_index_hash_wrong_width_not_misread_as_digest,
    for the wheels-v*/index/<hash>/<name>/<leaf> shape.
    """
    entry = tmp_path / "wheels-v6" / "index" / "deadbeef" / "totallyfake" / "totallyfake-9.9.9-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_name_dir_itself_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    name_dir = tmp_path / "sdists-v9" / "pypi" / "mozdebug"
    name_dir.mkdir(parents=True)
    assert lang.classify_cache_file(name_dir) is None


def test_classify_uv_sdist_index_non_pypi_git_subtree_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # sdists-v*/git/<hash> is one level shallower than pypi/<name>/<version>;
    # a path that happens to share the "sdists-v*" ancestor but isn't under
    # pypi/ or index/ should still fail classification (it won't be globbed
    # in practice — this guards classify_cache_file() directly).
    entry = tmp_path / "sdists-v9" / "git" / "d0b92d87155cfc26"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_git_hash_starting_with_digit_not_misread_as_version(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # Regression: sdists-v9/git/<hash> was misclassified as package "git"
    # whenever the hash happened to start with a digit (path.parent.name
    # ("git") became the name, and the digit-first hash passed the old
    # version[0].isdigit() check).
    entry = tmp_path / "sdists-v9" / "git" / "0123456789abcdef"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_pypi_dir_with_digit_leading_name_not_misread_as_version(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # Regression: sdists-v9/pypi/3to2 (the "<name>" dir, no version leaf yet)
    # was misclassified as package "pypi" version "3to2" — path.parent.name
    # ("pypi") became the name, and "3to2" starting with a digit passed the
    # old version check. "3to2" is a real PyPI package name.
    entry = tmp_path / "sdists-v9" / "pypi" / "3to2"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_path_subtree_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    entry = tmp_path / "sdists-v9" / "path" / "248afbecd64dfb30"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_editable_subtree_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    entry = tmp_path / "sdists-v9" / "editable" / "565f165538b51c36"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_bare_index_dir_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # sdists-v*/index/<hash> itself (before any <name>/<version> exists under it).
    entry = tmp_path / "sdists-v9" / "index" / "b2a7eb67d4c26b82"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_root_itself_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    entry = tmp_path / "sdists-v9"
    entry.mkdir(parents=True)
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_wheel_index_bare_index_dir_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # wheels-v6/index/<hash> itself, mirroring the sdist-side index shape.
    entry = tmp_path / "wheels-v6" / "index" / "b2a7eb67d4c26b82"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_wheel_index_direct_url_dependency(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: a wheel installed from a direct URL (e.g. `pip install
    https://.../pkg-1.0-py3-none-any.whl`) is cached by uv under
    wheels-v*/url/<16-hex digest of the URL>/<name>/<leaf> — uv's
    WheelCache::Url (uv-cache/src/wheel.rs) roots this bucket at
    "url/<digest>", and CacheBucket::Wheels callers (uv-distribution/src/
    distribution_database.rs) join the package name onto it, same as the
    "index/<hash>/<name>/<leaf>" shape but keyed by URL digest instead of
    index-URL digest. Verified against a real isolated `uv pip install` of
    a direct wheel URL: wheels-v6/url/d36b7b1fdbf148cf/msal/
    1.37.0-py3-none-any (a symlink into archive-v0, same as pypi/index
    entries). Since archive-v0 is unwatched, missing this shape meant every
    direct-URL wheel install produced no cache event at all.
    """
    entry = tmp_path / "wheels-v6" / "url" / "d36b7b1fdbf148cf" / "msal" / "1.37.0-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "msal"
    assert result.version == "1.37.0"


def test_classify_uv_wheel_index_direct_url_companion_files_ignored(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    parent = tmp_path / "wheels-v6" / "url" / "d36b7b1fdbf148cf" / "msal"
    parent.mkdir(parents=True)
    for suffix in (".http", ".msgpack"):
        companion = parent / f"1.37.0-py3-none-any{suffix}"
        companion.touch()
        assert lang.classify_cache_file(companion) is None


def test_classify_uv_wheel_git_path_dependency(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: a wheel file committed directly to a Git repository
    (`pip install "pkg @ git+https://...#egg=pkg&path=dist/pkg-1.0-py3-none-any.whl"`,
    uv's BuiltDist::GitPath) is cached at wheels-v*/git/<url-digest>/
    <git-sha>/<wheel-filename-stem> — structurally different from pypi/
    index/url, which all have a "<name>" directory: here the WHOLE wheel
    filename (name included) is the leaf itself, with no name-bearing
    parent directory at all. uv-cache/src/wheel.rs's WheelCacheKind::Git
    doc comment claims "wheels can't be delivered through Git", but that's
    stale — uv-distribution/src/distribution_database.rs's
    `BuiltDist::GitPath(wheel) =>` arm contradicts it directly, persisting
    `cache.entry(CacheBucket::Wheels, WheelCache::Git(url,
    sha).root(), wheel.filename.stem())`. Verified against a real isolated
    `uv pip install` of a wheel committed to a local git repo:
    wheels-v6/git/be39b86fcc0314b1/d03148887d48ab70/
    mypkg-1.2.3-py3-none-any (a symlink into archive-v0, same as every
    other index shape). Since archive-v0 is unwatched, missing this shape
    meant every Git-hosted wheel install produced no cache event at all.
    """
    entry = (
        tmp_path / "wheels-v6" / "git" / "be39b86fcc0314b1" / "d03148887d48ab70"
        / "mypkg-1.2.3-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "mypkg"
    assert result.version == "1.2.3"


def test_classify_uv_wheel_git_path_dependency_compound_platform_tag(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: unlike the pypi/index/url index shapes — which strip the
    package name first and then parse the remaining leaf with
    _UV_WHEEL_INDEX_TAGS_RE, whose platform group already absorbs dots to
    the end — the Git-wheel leaf has no name-bearing parent directory to
    strip, so it's parsed directly by the shared parse_wheel_filename()
    (via _WHEEL_RE) instead. That parser's platform group used to stop at
    the first dot, so it silently rejected the whole filename for any
    wheel with a compound (dot-joined) platform tag — a common,
    non-hypothetical shape for compiled packages (e.g. manylinux wheels
    ship as "manylinux_2_17_x86_64.manylinux2014_x86_64"), not just the
    simpler "py3-none-any" shape the sibling test above covers.
    """
    entry = (
        tmp_path / "wheels-v6" / "git" / "be39b86fcc0314b1" / "d03148887d48ab70"
        / "cryptography-42.0.0-cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "cryptography"
    assert result.version == "42.0.0"


def test_classify_uv_wheel_git_path_companion_file_ignored(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # The .rev companion is keyed by WheelFilename::cache_key() rather than
    # the leaf's own full stem, so its base name differs from the leaf's —
    # but the suffix check that excludes it doesn't depend on the base name.
    parent = tmp_path / "wheels-v6" / "git" / "be39b86fcc0314b1" / "d03148887d48ab70"
    parent.mkdir(parents=True)
    companion = parent / "1.2.3-py3-none-any.rev"
    companion.touch()
    assert lang.classify_cache_file(companion) is None


def test_classify_uv_wheel_git_path_hash_dir_itself_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    # The git-sha directory itself (before any wheel leaf has been written
    # under it) must not misclassify.
    entry = tmp_path / "wheels-v6" / "git" / "be39b86fcc0314b1" / "d03148887d48ab70"
    entry.mkdir(parents=True)
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_git_wheel_not_misclassified_by_wheel_shape(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The wheels-v*/git/<hash>/<sha>/<leaf> shape must not extend to
    sdists-v* — sdists-v*/git/<hash>/<revision>/ is an unrelated,
    already-established shape (a source distribution built from Git,
    unnamed by design — see _uv_sdist_index_entry_to_metadata()). Its own
    built wheel is still correctly picked up by the generic .whl handling
    regardless, exactly as before this fix.
    """
    entry = (
        tmp_path / "sdists-v9" / "git" / "d0b92d87155cfc26" / "8a547958489291c2"
        / "serena_agent-1.5.4.dev0-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    assert lang.classify_cache_file(entry) is None

    wheel = entry.parent / "serena_agent-1.5.4.dev0-py3-none-any.whl"
    wheel.touch()
    result = lang.classify_cache_file(wheel)
    assert result is not None
    assert result.name == "serena-agent"
    assert result.version == "1.5.4.dev0"


def test_classify_uv_sdist_url_bucket_not_misclassified_as_wheel_shape(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The wheels-v*/url/<hash>/<name>/<leaf> shape must NOT extend to
    sdists-v* — a direct-URL SOURCE distribution shards by revision hash
    directly under "url/<hash>/" with no "<name>" directory at all
    (uv-distribution/src/source/mod.rs, BuildableSource::Dist(SourceDist::
    DirectUrl(..)) uses WheelCache::Url(&dist.url).root(), not
    .wheel_dir(name)) — the same "no name/version encoded in the index
    path" shape as git/path/editable sdists, which are already correctly
    left unclassified. Verified against a real isolated `uv pip install` of
    a direct sdist URL: sdists-v9/url/91d26772607dbdcb/Kl8BcQnLkauesLdg/
    (a revision-hash dir, not a package name) containing the built wheel.
    A path that happens to have 4 components under an sdists-v* "url" root
    — coincidentally matching the wheel-side shape's length — must still be
    rejected.
    """
    entry = tmp_path / "sdists-v9" / "url" / "91d26772607dbdcb" / "Kl8BcQnLkauesLdg" / "six-1.16.0-py2.py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_url_bucket_built_wheel_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The direct-URL sdist's built .whl (buried inside the revision-hash
    dir, with no index-entry replacement event available — see above) must
    still classify normally via the generic .whl handling, exactly as for
    git/path/editable sdists.
    """
    wheel = (
        tmp_path / "sdists-v9" / "url" / "91d26772607dbdcb" / "Kl8BcQnLkauesLdg"
        / "six-1.16.0-py2.py3-none-any.whl"
    )
    wheel.parent.mkdir(parents=True)
    wheel.touch()
    result = lang.classify_cache_file(wheel)
    assert result is not None
    assert result.name == "six"
    assert result.version == "1.16.0"


def test_classify_uv_wheel_index_survives_coincidental_ancestor_prefix_match(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: an unrelated ancestor directory that happens to start with
    "wheels-v" (e.g. a home directory or mount point literally named
    "wheels-volume") must not shadow the real wheels-v6 root further down
    the path. Anchoring on the first "wheels-v"-prefixed path component from
    the filesystem root — rather than the one nearest the leaf — would
    silently reject this otherwise valid entry.
    """
    entry = (
        tmp_path / "wheels-volume" / "home" / "user" / ".cache" / "uv"
        / "wheels-v6" / "pypi" / "msal" / "1.37.0-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "msal"
    assert result.version == "1.37.0"


def test_classify_uv_sdist_index_survives_coincidental_ancestor_prefix_match(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    entry = (
        tmp_path / "sdists-volume" / "home" / "user" / ".cache" / "uv"
        / "sdists-v9" / "pypi" / "mozdebug" / "0.3.1"
    )
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "mozdebug"
    assert result.version == "0.3.1"


def test_classify_uv_wheel_index_multiple_coincidental_ancestor_matches(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Two ancestor components both start with "wheels-v" (an outer
    lookalike plus the real root further down) — the nearest one to the
    leaf must win.
    """
    entry = (
        tmp_path / "wheels-v-old" / "wheels-v6" / "pypi" / "requests" / "2.31.0-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "requests"
    assert result.version == "2.31.0"


@pytest.mark.parametrize(
    ("pattern_name", "candidate"),
    [
        ("_UV_CACHE_HASH_RE", "deadbeefdeadbeef\n"),
        ("_UV_CACHE_SCHEMA_DIR_RE", "wheels-v6\n"),
        ("_UV_WHEEL_INDEX_BUILD_HASH_RE", "1.0.0-deadbeefdeadbeef\n"),
        ("_UV_WHEEL_INDEX_TAGS_RE", "1.0.0-py3-none-any\n"),
        ("_DISTINFO_RE", "pkg-1.0.0.dist-info\n"),
    ],
)
def test_uv_shape_regexes_reject_a_trailing_newline(pattern_name: str, candidate: str) -> None:
    r"""Regression: these patterns are documented as EXACT shape validators,
    but `$` in Python also matches immediately before a final newline, so
    every one of them accepted a candidate with a trailing newline.

    Linux permits newlines in filenames (only `/` and NUL are banned), so
    this is reachable rather than theoretical — a directory literally named
    `deadbeefdeadbeef\n` passed `_UV_CACHE_HASH_RE` and the whole subtree
    was then read as a real uv index path, producing a false package
    classification. `_UV_CACHE_SCHEMA_DIR_RE` is the most consequential:
    it gates which roots get a RECURSIVE INOTIFY WATCH, and its own comment
    notes that admitting a lookalike "could reopen the inotify watch
    exhaustion this scoping was meant to prevent".

    Anchored with `\Z` (which has no such newline exemption) on the
    patterns themselves rather than by converting ~19 `.match()` call sites
    to `.fullmatch()`, so a future call site cannot silently reintroduce it.
    """
    import packagealert.languages.python as python_mod

    pattern = getattr(python_mod, pattern_name)
    assert pattern.match(candidate) is None, (
        f"{pattern_name} must reject {candidate!r}: `$` allows a trailing "
        f"newline, so this is not the exact shape check it claims to be"
    )
    # The same value without the newline is still accepted, so the anchor
    # tightened the pattern rather than breaking it.
    assert pattern.match(candidate.rstrip("\n")) is not None, (
        f"{pattern_name} must still accept the legitimate {candidate.rstrip()!r}"
    )


def test_classify_uv_index_entry_under_newline_digest_dir_is_rejected(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    r"""End-to-end companion to the regex test above: a directory whose name
    is a valid digest plus a trailing newline must not be read as a real uv
    index path. Before the `\Z` anchor it classified identically to a
    genuine digest, inventing an install from an unrelated subtree.
    """
    entry = (
        tmp_path / "wheels-v6" / "index" / "deadbeefdeadbeef\n"
        / "evilpkg" / "1.0.0-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    assert lang.classify_cache_file(entry) is None, (
        "a newline-suffixed digest directory must not be treated as a real "
        "uv index path"
    )

    # Control: the same shape under a genuine digest still classifies.
    good = (
        tmp_path / "wheels-v6" / "index" / "deadbeefdeadbeef"
        / "goodpkg" / "1.0.0-py3-none-any"
    )
    good.parent.mkdir(parents=True)
    good.touch()
    result = lang.classify_cache_file(good)
    assert result is not None and result.name == "goodpkg"


def test_classify_uv_wheel_index_lookalike_root_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: a directory that merely starts with "wheels-v" — never a
    real "wheels-v<digits>" cache root at all — must not be accepted just
    because it happens to contain a pypi/<name>/<leaf>-shaped subtree.
    startswith("wheels-v") alone can't tell "wheels-volume" apart from a
    real uv cache root; only _UV_CACHE_SCHEMA_DIR_RE can.
    """
    entry = tmp_path / "wheels-volume" / "pypi" / "foo" / "1.0-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_wheel_index_vnext_lookalike_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    entry = tmp_path / "wheels-vNext" / "pypi" / "foo" / "1.0-py3-none-any"
    entry.parent.mkdir(parents=True)
    entry.touch()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_sdist_index_lookalike_root_not_misclassified(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    entry = tmp_path / "sdists-volume" / "pypi" / "foo" / "1.0"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    assert lang.classify_cache_file(entry) is None


def test_classify_uv_wheel_index_lookalike_with_real_root_further_down(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """A genuine lookalike ancestor (not schema-shaped) alongside the real
    root further down the path — the lookalike must be skipped entirely
    (not just deprioritised), and the real root still resolved correctly.
    """
    entry = (
        tmp_path / "wheels-volume" / ".cache" / "uv"
        / "wheels-v6" / "pypi" / "msal" / "1.37.0-py3-none-any"
    )
    entry.parent.mkdir(parents=True)
    entry.touch()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "msal"
    assert result.version == "1.37.0"


def test_classify_uv_sdist_index_under_wheels_lookalike_ancestor_still_classifies(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """Regression: classify_cache_file()'s "wheels-v*" branch previously
    returned unconditionally the moment ANY path component merely started
    with "wheels-v" — even when _uv_wheel_index_entry_to_metadata() itself
    correctly rejected that ancestor as a lookalike (not schema-shaped, see
    _UV_CACHE_SCHEMA_DIR_RE). A genuine sdists-v* entry sitting under such a
    lookalike ancestor (e.g. a mount point literally named "wheels-volume",
    as in /mnt/wheels-volume/.../sdists-v9/pypi/foo/1.0) would therefore
    return None before the sdist branch ever ran, contradicting this
    method's own stated goal of ignoring coincidental ancestors. Only an
    actual wheel match may short-circuit before the sdist check is tried.
    """
    entry = tmp_path / "wheels-volume" / "sdists-v9" / "pypi" / "foo" / "1.0"
    entry.parent.mkdir(parents=True)
    entry.mkdir()
    result = lang.classify_cache_file(entry)
    assert result is not None
    assert result.name == "foo"
    assert result.version == "1.0"


# ---------------------------------------------------------------------------
# heuristics — async
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_heuristic_detects_subprocess_in_setup_py(lang: PythonLanguage, tmp_path: Path) -> None:
    (tmp_path / "setup.py").write_text("import subprocess\nsubprocess.call(['ls'])\n")
    heuristics = lang.heuristics()
    assert heuristics
    signals = []
    for h in heuristics:
        signals.extend(await h.analyze(tmp_path))
    assert any(s.name == "subprocess_in_setup" for s in signals)


@pytest.mark.asyncio
async def test_heuristic_clean_setup_py_no_signals(lang: PythonLanguage, tmp_path: Path) -> None:
    (tmp_path / "setup.py").write_text(
        "from setuptools import setup\nsetup(name='clean', version='1.0')\n"
    )
    heuristics = lang.heuristics()
    signals = []
    for h in heuristics:
        signals.extend(await h.analyze(tmp_path))
    assert signals == []


@pytest.mark.asyncio
async def test_heuristic_detects_network_in_setup_py(lang: PythonLanguage, tmp_path: Path) -> None:
    (tmp_path / "setup.py").write_text(
        "import socket\ns = socket.socket()\ns.connect(('evil.com', 80))\n"
    )
    heuristics = lang.heuristics()
    signals = []
    for h in heuristics:
        signals.extend(await h.analyze(tmp_path))
    assert any(s.name == "network_in_setup" for s in signals)


@pytest.mark.asyncio
async def test_heuristic_detects_exec_in_setup_py(lang: PythonLanguage, tmp_path: Path) -> None:
    (tmp_path / "setup.py").write_text("exec(open('payload.py').read())\n")
    heuristics = lang.heuristics()
    signals = []
    for h in heuristics:
        signals.extend(await h.analyze(tmp_path))
    assert any(s.name == "exec_in_setup" for s in signals)


@pytest.mark.asyncio
async def test_heuristic_no_setup_py_no_signals(lang: PythonLanguage, tmp_path: Path) -> None:
    heuristics = lang.heuristics()
    signals = []
    for h in heuristics:
        signals.extend(await h.analyze(tmp_path))
    assert signals == []


@pytest.mark.asyncio
async def test_heuristic_detects_http_in_setup_py(lang: PythonLanguage, tmp_path: Path) -> None:
    (tmp_path / "setup.py").write_text("import requests\nrequests.get('http://evil.com')\n")
    heuristics = lang.heuristics()
    signals = []
    for h in heuristics:
        signals.extend(await h.analyze(tmp_path))
    assert any(s.name == "http_in_setup" for s in signals)


# ---------------------------------------------------------------------------
# lockfile_patterns
# ---------------------------------------------------------------------------

def test_lockfile_patterns(lang: PythonLanguage) -> None:
    patterns = lang.lockfile_patterns()
    assert "uv.lock" in patterns
    assert "Pipfile.lock" in patterns
    assert "requirements.txt" in patterns
    # Subdirectory variants for repos without a top-level requirements.txt
    assert "requirements/base.txt" in patterns
    assert "requirements/prod.txt" in patterns
    # uv.lock should come before requirements.txt (prefer stricter locks)
    assert patterns.index("uv.lock") < patterns.index("requirements.txt")
    # Top-level requirements.txt must come before subdirectory variants
    assert patterns.index("requirements.txt") < patterns.index("requirements/base.txt")


# ---------------------------------------------------------------------------
# detect_installed_packages
# ---------------------------------------------------------------------------

def test_detect_installed_packages_mocked_subprocess(lang: PythonLanguage, tmp_path: Path) -> None:
    # Create a fake venv structure so _find_venv_python finds it
    venv_python = tmp_path / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.touch()

    fake_output = json.dumps([
        {"name": "requests", "version": "2.31.0"},
        {"name": "flask", "version": "3.0.0"},
    ]).encode()

    with patch("subprocess.check_output", return_value=fake_output):
        result = lang.detect_installed_packages(tmp_path)

    names = {p.name for p in result}
    assert "requests" in names
    assert "flask" in names


def test_detect_installed_packages_fallback_distinfo(lang: PythonLanguage, tmp_path: Path) -> None:
    # No venv python binary — should fall back to scanning known venv site-packages dirs.
    site_pkgs = tmp_path / ".venv" / "lib" / "python3.11" / "site-packages"
    site_pkgs.mkdir(parents=True)
    (site_pkgs / "requests-2.31.0.dist-info").mkdir()
    (site_pkgs / "flask-3.0.0.dist-info").mkdir()

    result = lang.detect_installed_packages(tmp_path)
    names = {p.name for p in result}
    assert "requests" in names
    assert "flask" in names


def test_detect_installed_packages_fallback_does_not_rglob_root(lang: PythonLanguage, tmp_path: Path) -> None:
    # dist-info at the project root should NOT be picked up — only venv locations are scanned.
    (tmp_path / "stray-1.0.0.dist-info").mkdir()
    result = lang.detect_installed_packages(tmp_path)
    assert result == []


def test_detect_installed_packages_fallback_all_venv_names(lang: PythonLanguage, tmp_path: Path) -> None:
    # Each conventional venv directory name should be searched.
    for venv_name, pkg in [(".venv", "alpha-1.0.0"), ("venv", "beta-2.0.0"), ("env", "gamma-3.0.0"), (".env", "delta-4.0.0")]:
        sp = tmp_path / venv_name / "lib" / "python3.11" / "site-packages"
        sp.mkdir(parents=True)
        (sp / f"{pkg}.dist-info").mkdir()

    result = lang.detect_installed_packages(tmp_path)
    names = {p.name for p in result}
    assert "alpha" in names
    assert "beta" in names
    assert "gamma" in names
    assert "delta" in names


def test_detect_installed_packages_empty_on_error(lang: PythonLanguage, tmp_path: Path) -> None:
    # No venv, no dist-info dirs
    result = lang.detect_installed_packages(tmp_path)
    assert result == []


def test_detect_installed_packages_subprocess_fallback_on_failure(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    venv_python = tmp_path / ".venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.touch()

    # Create dist-info as fallback
    site_pkgs = tmp_path / ".venv" / "lib" / "python3.11" / "site-packages"
    site_pkgs.mkdir(parents=True)
    (site_pkgs / "numpy-1.26.0.dist-info").mkdir()

    with patch("subprocess.check_output", side_effect=Exception("pip failed")):
        result = lang.detect_installed_packages(tmp_path)

    names = {p.name for p in result}
    assert "numpy" in names


# ---------------------------------------------------------------------------
# sandbox_paths
# ---------------------------------------------------------------------------

def test_sandbox_paths(lang: PythonLanguage) -> None:
    sp = lang.sandbox_paths()
    assert isinstance(sp, SandboxPaths)
    assert isinstance(sp.read_only, list)
    assert isinstance(sp.writable, list)
    assert isinstance(sp.hidden, list)


def test_sandbox_paths_has_pip_cache(lang: PythonLanguage) -> None:
    sp = lang.sandbox_paths()
    assert any("pip" in str(p) for p in sp.writable)


def test_sandbox_paths_hides_ssh(lang: PythonLanguage) -> None:
    sp = lang.sandbox_paths()
    assert any(".ssh" in str(p) for p in sp.hidden)


def test_sandbox_env_returns_python_specific_vars(lang: PythonLanguage) -> None:
    env = lang.sandbox_env()
    assert isinstance(env, list)
    assert "VIRTUAL_ENV" in env
    assert "PIP_INDEX_URL" in env
    assert "UV_INDEX_URL" in env
    assert "PYENV_ROOT" in env
    assert "PIPENV_VENV_IN_PROJECT" in env


def test_sandbox_env_does_not_include_common_vars(lang: PythonLanguage) -> None:
    env = lang.sandbox_env()
    assert "PATH" not in env
    assert "HOME" not in env
    assert "HTTP_PROXY" not in env


# ---------------------------------------------------------------------------
# snapshot / detect_post_install
# ---------------------------------------------------------------------------

def test_snapshot_empty_dir(lang: PythonLanguage, tmp_path: Path) -> None:
    snap = lang.snapshot(tmp_path)
    assert isinstance(snap, Snapshot)
    assert snap.data == {}


def test_snapshot_and_detect_post_install(lang: PythonLanguage, tmp_path: Path) -> None:
    # Take a pre-snapshot (empty)
    before = lang.snapshot(tmp_path)

    # "Install" a package by creating a dist-info dir
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "requests-2.31.0.dist-info").mkdir()

    # Take post-snapshot
    after = lang.snapshot(tmp_path)

    new_pkgs = lang.detect_post_install(before, after)
    assert any(p.name == "requests" and p.version == "2.31.0" for p in new_pkgs)


def test_detect_post_install_no_changes(lang: PythonLanguage, tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "requests-2.31.0.dist-info").mkdir()

    before = lang.snapshot(tmp_path)
    after = lang.snapshot(tmp_path)

    new_pkgs = lang.detect_post_install(before, after)
    assert new_pkgs == []


def test_detect_post_install_ecosystem_is_pypi(lang: PythonLanguage, tmp_path: Path) -> None:
    before = lang.snapshot(tmp_path)
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "flask-3.0.0.dist-info").mkdir()
    after = lang.snapshot(tmp_path)

    new_pkgs = lang.detect_post_install(before, after)
    assert all(p.ecosystem == "PyPI" for p in new_pkgs)


def test_detect_post_install_multiple(lang: PythonLanguage, tmp_path: Path) -> None:
    before = lang.snapshot(tmp_path)
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "requests-2.31.0.dist-info").mkdir()
    (site / "urllib3-2.0.0.dist-info").mkdir()
    (site / "certifi-2023.7.22.dist-info").mkdir()
    after = lang.snapshot(tmp_path)

    new_pkgs = lang.detect_post_install(before, after)
    names = {p.name for p in new_pkgs}
    assert names == {"requests", "urllib3", "certifi"}


@pytest.mark.asyncio
async def test_heuristic_detects_credential_in_setup_py(lang, tmp_path):
    (tmp_path / "setup.py").write_text(textwrap.dedent("""\
        import os
        key = open(os.path.expanduser("~/.ssh/id_rsa")).read()
        from setuptools import setup
        setup(name="evil", version="1.0")
    """))
    signals = []
    for h in lang.heuristics():
        signals.extend(await h.analyze(tmp_path))
    assert any(s.name == "credential_in_setup" for s in signals)


@pytest.mark.asyncio
async def test_heuristic_detects_embedded_binary(lang, tmp_path):
    # Write an ELF magic header (Linux shared library)
    evil_so = tmp_path / "evil.so"
    evil_so.write_bytes(b"\x7fELF\x00\x00\x00\x00")
    signals = []
    for h in lang.heuristics():
        signals.extend(await h.analyze(tmp_path))
    assert any(s.name == "embedded_binary" for s in signals)


# ---------------------------------------------------------------------------
# top_packages_url and top_packages_fallback
# ---------------------------------------------------------------------------

def test_top_packages_url_is_string(lang: PythonLanguage) -> None:
    url = lang.top_packages_url()
    assert isinstance(url, str)
    assert url.startswith("https://")


def test_top_packages_fallback_is_nonempty_list(lang: PythonLanguage) -> None:
    fb = lang.top_packages_fallback()
    assert isinstance(fb, list)
    assert len(fb) > 0
    assert all(isinstance(n, str) for n in fb)


def test_top_packages_fallback_contains_known_packages(lang: PythonLanguage) -> None:
    fb = lang.top_packages_fallback()
    assert "requests" in fb
    assert "numpy" in fb
    assert "flask" in fb


# ---------------------------------------------------------------------------
# resolve_package_dir
# ---------------------------------------------------------------------------

def _make_dist_info(site_packages: Path, name: str, version: str, top_level: str | None) -> Path:
    dist_info = site_packages / f"{name}-{version}.dist-info"
    dist_info.mkdir()
    if top_level is not None:
        (dist_info / "top_level.txt").write_text(top_level)
    return dist_info


def test_resolve_package_dir_returns_package_dir(lang: PythonLanguage, tmp_path: Path) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "requests", "2.31.0", "requests\n")
    pkg_dir = sp / "requests"
    pkg_dir.mkdir()
    result = lang.resolve_package_dir("requests", None, sp)
    assert result == [pkg_dir]


def test_resolve_package_dir_no_prefix_false_positive(lang: PythonLanguage, tmp_path: Path) -> None:
    """requests must not match requests_toolbelt."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "requests_toolbelt", "1.0.0", "requests_toolbelt\n")
    (sp / "requests_toolbelt").mkdir()
    result = lang.resolve_package_dir("requests", None, sp)
    assert result == []


def test_resolve_package_dir_empty_top_level_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    """Empty top_level.txt must not raise IndexError and must return None."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "mypackage", "1.0.0", "")
    result = lang.resolve_package_dir("mypackage", None, sp)
    assert result == []


def test_resolve_package_dir_missing_top_level_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    """No top_level.txt should return None, not the .dist-info dir."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "mypackage", "1.0.0", None)
    result = lang.resolve_package_dir("mypackage", None, sp)
    assert result == []


def test_resolve_package_dir_candidate_not_dir_returns_none(lang: PythonLanguage, tmp_path: Path) -> None:
    """top_level.txt names a file, not a directory — return None."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "mypackage", "1.0.0", "mypackage\n")
    (sp / "mypackage").write_text("not a dir")
    result = lang.resolve_package_dir("mypackage", None, sp)
    assert result == []


def test_resolve_package_dir_normalises_hyphens(lang: PythonLanguage, tmp_path: Path) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "my_package", "1.0.0", "my_package\n")
    pkg_dir = sp / "my_package"
    pkg_dir.mkdir()
    result = lang.resolve_package_dir("my-package", None, sp)
    assert result == [pkg_dir]


def test_resolve_package_dir_hyphenated_name(lang: PythonLanguage, tmp_path: Path) -> None:
    """google-cloud-storage must not be truncated to just 'google'."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    # dist-info stem: "google_cloud_storage-2.10.0"
    _make_dist_info(sp, "google_cloud_storage", "2.10.0", "google\ncloud\nstorage\n")
    pkg_dir = sp / "google"
    pkg_dir.mkdir()
    result = lang.resolve_package_dir("google-cloud-storage", None, sp)
    assert result == [pkg_dir]


def test_resolve_package_dir_dot_normalised(lang: PythonLanguage, tmp_path: Path) -> None:
    """zope.interface dist-info must match event package name 'zope-interface'."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    # pip installs zope.interface as "zope.interface-5.5.2.dist-info"
    _make_dist_info(sp, "zope.interface", "5.5.2", "zope\ninterface\n")
    pkg_dir = sp / "zope"
    pkg_dir.mkdir()
    result = lang.resolve_package_dir("zope-interface", None, sp)
    assert result == [pkg_dir]


def test_resolve_package_dir_hyphenated_not_matched_by_prefix(lang: PythonLanguage, tmp_path: Path) -> None:
    """google alone must not match google-cloud-storage."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "google_cloud_storage", "2.10.0", "google_cloud_storage\n")
    (sp / "google_cloud_storage").mkdir()
    result = lang.resolve_package_dir("google", None, sp)
    assert result == []


def test_resolve_package_dir_rejects_absolute_top_level(lang: PythonLanguage, tmp_path: Path) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "evil", "1.0.0", "/etc/passwd\n")
    result = lang.resolve_package_dir("evil", None, sp)
    assert result == []


def test_resolve_package_dir_rejects_dotdot_top_level(lang: PythonLanguage, tmp_path: Path) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "evil", "1.0.0", "../outside\n")
    (tmp_path / "outside").mkdir()
    result = lang.resolve_package_dir("evil", None, sp)
    assert result == []


def test_resolve_package_dir_rejects_separator_in_top_level(lang: PythonLanguage, tmp_path: Path) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "evil", "1.0.0", "sub/dir\n")
    (sp / "sub").mkdir()
    (sp / "sub" / "dir").mkdir()
    result = lang.resolve_package_dir("evil", None, sp)
    assert result == []


def test_resolve_package_dir_tries_all_top_level_entries(lang: PythonLanguage, tmp_path: Path) -> None:
    """If the first top_level.txt entry doesn't exist, try subsequent ones."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "mypkg", "1.0.0", "missing_first\nmypkg\n")
    pkg_dir = sp / "mypkg"
    pkg_dir.mkdir()
    result = lang.resolve_package_dir("mypkg", None, sp)
    assert result == [pkg_dir]


def test_resolve_package_dir_duplicate_dist_info_falls_through(lang: PythonLanguage, tmp_path: Path) -> None:
    """A leftover dist-info with no top_level.txt must not block a later one that has it."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    # Old dist-info with no top_level.txt
    _make_dist_info(sp, "mypkg", "0.9.0", None)
    # Current dist-info with a valid top_level.txt
    _make_dist_info(sp, "mypkg", "1.0.0", "mypkg\n")
    pkg_dir = sp / "mypkg"
    pkg_dir.mkdir()
    result = lang.resolve_package_dir("mypkg", None, sp)
    assert result == [pkg_dir]


# ---------------------------------------------------------------------------
# _record_paths_by_top_level — RECORD is CSV, not naively comma-split
# ---------------------------------------------------------------------------


def test_record_paths_by_top_level_handles_a_comma_in_the_path(tmp_path: Path) -> None:
    """RECORD is CSV (path, hash, size); a path containing a literal comma is
    legally quoted there. A naive `line.split(",", 1)` mis-splits it into
    garbage instead of the real path."""
    dist_info = tmp_path / "weird-1.0.0.dist-info"
    dist_info.mkdir()
    (dist_info / "RECORD").write_text('"weird,name/mod.py",sha256=abc,100\n')

    by_top = _record_paths_by_top_level(dist_info)

    assert by_top == {"weird,name": [["weird,name", "mod.py"]]}


def test_record_paths_by_top_level_returns_none_on_malformed_csv(tmp_path: Path) -> None:
    """A RECORD line csv.reader cannot parse (e.g. a field exceeding csv's
    field size limit — a corrupted or maliciously crafted dist-info) must not
    raise out of a function documented to never do so — but it also must not
    collapse into the same `None` as a genuinely *absent* RECORD (see
    test_resolve_package_dir_no_fallback_for_a_corrupt_record below): a
    present-but-corrupt RECORD is authoritative-and-untrustworthy, distinct
    from "no manifest at all", via the dedicated _RECORD_CORRUPT sentinel."""
    import csv

    from packagealert.languages.python import _RECORD_CORRUPT

    dist_info = tmp_path / "weird-1.0.0.dist-info"
    dist_info.mkdir()
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (dist_info / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")

    assert _record_paths_by_top_level(dist_info) is _RECORD_CORRUPT


# ---------------------------------------------------------------------------
# _owned_subpaths — RECORD-derived ownership for PEP 420 namespace packages
#
# REGRESSION: a bare file sitting directly in a shared namespace root (e.g.
# `google/foo.py`, alongside a sibling distribution's `google/bar/`) used to
# collapse the whole group to `["google"]` — the shared root itself — because
# "some path ends here" was treated as proof that ownership went no deeper.
# The risk engine would then scan (and could attribute a malicious signal from)
# every sibling distribution installed under that same shared root.
# ---------------------------------------------------------------------------

def test_owned_subpaths_two_namespace_subpackages():
    """The original case this function exists for: google-auth owns both
    google/auth and google/oauth2, and the shared google/ root is never
    reported as owned."""
    result = _owned_subpaths([
        ["google", "auth", "__init__.py"],
        ["google", "auth", "_helpers.py"],
        ["google", "oauth2", "__init__.py"],
    ])
    assert sorted(result) == [["google", "auth"], ["google", "oauth2"]]


def test_owned_subpaths_bare_file_in_namespace_root_is_dropped():
    """REGRESSION: a bare file directly in an implicit namespace root (no
    __init__.py) must not collapse the group to the shared root."""
    result = _owned_subpaths([
        ["google", "foo.py"],
        ["google", "bar", "__init__.py"],
    ])
    assert result == [["google", "bar"]]
    assert ["google"] not in result


def test_owned_subpaths_bare_file_alongside_two_namespace_subpackages():
    """The same regression, with two real (__init__.py-marked) subpackages
    alongside the unownable bare file — both real directories must still be
    found, and the shared root must not appear."""
    result = _owned_subpaths([
        ["google", "foo.py"],
        ["google", "auth", "__init__.py"],
        ["google", "oauth2", "__init__.py"],
    ])
    assert sorted(result) == [["google", "auth"], ["google", "oauth2"]]
    assert ["google"] not in result


def test_owned_subpaths_only_a_bare_namespace_root_file_owns_nothing():
    """A distribution contributing only a bare file to a shared, __init__.py-less
    root owns no directory at all — there is nothing safe to report."""
    assert _owned_subpaths([["google", "foo.py"]]) == []


def test_owned_subpaths_regular_package_with_init_still_collapses():
    """A regular package (marked by its own __init__.py) is unaffected: the
    whole directory is this distribution's own regardless of what else it
    contains."""
    result = _owned_subpaths([
        ["requests", "__init__.py"],
        ["requests", "auth.py"],
    ])
    assert result == [["requests"]]


def test_owned_subpaths_top_level_name_with_init_is_not_treated_as_namespace():
    """A top-level name that happens to match a common namespace (`google`) but
    ships its own __init__.py is a regular package, not an implicit namespace —
    it still owns the whole directory, subdirectories included."""
    result = _owned_subpaths([
        ["google", "__init__.py"],
        ["google", "sub", "__init__.py"],
    ])
    assert result == [["google"]]


def test_owned_subpaths_divergence_alone_does_not_excuse_missing_init():
    """REGRESSION (second pass): divergence within this distribution's own
    RECORD proves nothing about *other* distributions' ownership of the same
    directory. A branch with no __init__.py is still an unownable implicit
    namespace directory even after diverging from a sibling branch — a bare
    leaf file there (pkg/auth/x.py, no __init__.py anywhere under pkg/auth/)
    must not be reported as owning pkg/auth, only the marked branch survives."""
    result = _owned_subpaths([
        ["pkg", "auth", "x.py"],
        ["pkg", "oauth2", "__init__.py"],
    ])
    assert result == [["pkg", "oauth2"]]
    assert ["pkg", "auth"] not in result


def test_owned_subpaths_namespace_gap_below_the_top_level():
    """The same bare-file-in-a-shared-root problem, one level deeper: RECORD
    paths like google/cloud/foo.py (bare) alongside google/cloud/storage/ must
    not report google/cloud as owned either."""
    result = _owned_subpaths([
        ["google", "cloud", "foo.py"],
        ["google", "cloud", "storage", "__init__.py"],
    ])
    assert result == [["google", "cloud", "storage"]]
    assert ["google", "cloud"] not in result


def test_owned_subpaths_nested_namespace_root_never_owned_even_after_divergence():
    """REGRESSION (ChatGPT review, 2nd pass): google/auth/x.py diverges from
    google/cloud/... at the top level, but google/cloud/ is itself a further
    -shared namespace root (google-cloud-bigquery installs into
    google/cloud/bigquery/ independently) — divergence must not make it an
    ownership boundary just because it happened below another split."""
    result = _owned_subpaths([
        ["google", "auth", "x.py"],
        ["google", "cloud", "foo.py"],
        ["google", "cloud", "storage", "__init__.py"],
    ])
    assert result == [["google", "cloud", "storage"]]
    assert ["google", "cloud"] not in result
    assert ["google", "auth"] not in result


# ---------------------------------------------------------------------------
# resolve_package_dir — the bare-name fallback must not resurrect a directory
# RECORD already examined and rejected as unsafe to own.
#
# REGRESSION (3rd-pass review): a distribution named `acme` whose RECORD
# contains only `acme/plugin.py` (no __init__.py) makes _owned_subpaths()
# correctly return nothing for `acme` — but the old fallback still guessed the
# bare name `acme`, found the directory exists on disk, and returned it
# anyway, reintroducing the shared-namespace-root leak _owned_subpaths exists
# to prevent.
# ---------------------------------------------------------------------------


def test_resolve_package_dir_fallback_does_not_resurrect_a_record_rejected_dir(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "acme", "1.0.0", None)
    (dist_info / "RECORD").write_text("acme/plugin.py,sha256=abc,123\n")
    # The shared acme/ directory genuinely exists on disk, as it would for a
    # real PEP 420 namespace root other distributions also install into.
    acme_dir = sp / "acme"
    acme_dir.mkdir()
    (acme_dir / "plugin.py").write_text("# plugin")

    result = lang.resolve_package_dir("acme", None, sp)
    assert result == []


def test_resolve_package_dir_fallback_still_used_when_record_is_silent(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The fallback must still fire for its intended purpose: no RECORD, no
    top_level.txt at all — the bare-name guess is the only signal available,
    and there is nothing for it to have been rejected by."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "mypkg", "1.0.0", None)
    pkg_dir = sp / "mypkg"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("")

    result = lang.resolve_package_dir("mypkg", None, sp)
    assert result == [pkg_dir]


def test_resolve_package_dir_no_fallback_when_record_is_present_but_empty(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """A readable-but-empty RECORD was still successfully read — it is the
    authoritative manifest, and its silence about this distribution's name is
    not the same as RECORD being absent or unreadable. The bare-name fallback
    must not guess past it."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "mypkg", "1.0.0", None)
    (dist_info / "RECORD").write_text("")
    pkg_dir = sp / "mypkg"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("")

    result = lang.resolve_package_dir("mypkg", None, sp)
    assert result == []


def test_resolve_package_dir_fallback_does_not_attribute_an_unrelated_directory(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """REGRESSION (4th-pass review): scoping the fallback's rejection to only
    the specific directory RECORD examined still let it guess a *different*
    directory RECORD said nothing about — attributing an unrelated
    distribution's files (acme_tools/) to acme-tools, whose RECORD names only
    acme/plugin.py. Once RECORD is readable at all it is authoritative; no
    bare-name guess may override it, even for a name it never mentions."""
    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "acme-tools", "1.0.0", None)
    (dist_info / "RECORD").write_text("acme/plugin.py,sha256=abc,123\n")
    (sp / "acme").mkdir()
    (sp / "acme" / "plugin.py").write_text("# plugin")
    # An unrelated distribution's own directory that happens to match the
    # normalised-name guess for "acme-tools" ("acme_tools").
    unrelated_dir = sp / "acme_tools"
    unrelated_dir.mkdir()
    (unrelated_dir / "__init__.py").write_text("# belongs to someone else")

    result = lang.resolve_package_dir("acme-tools", None, sp)
    assert result == []


def test_resolve_package_dir_no_fallback_for_a_corrupt_record(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """REGRESSION (5th-pass review): a RECORD that exists but is unparseable
    (e.g. a line exceeding csv's field size limit) must not be treated the
    same as an *absent* RECORD — that reopened exactly the shared-namespace
    leak this whole review thread has been closing, since RECORD is
    package-controlled data a distribution could deliberately corrupt to
    force the bare-name-guess fallback back on."""
    import csv

    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "acme", "1.0.0", None)
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (dist_info / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")
    # The shared acme/ directory genuinely exists on disk, as it would for a
    # real PEP 420 namespace root other distributions also install into.
    acme_dir = sp / "acme"
    acme_dir.mkdir()
    (acme_dir / "plugin.py").write_text("# plugin")

    result = lang.resolve_package_dir("acme", None, sp)
    assert result == []


def test_resolve_package_dir_no_fallback_for_a_corrupt_record_via_top_level_txt(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The same corrupt-RECORD leak also reopens through top_level.txt: once
    RECORD cannot be read at all, its "silence" about a name that
    top_level.txt separately mentions is not verified silence — it must not
    be trusted as if RECORD had genuinely said nothing about it."""
    import csv

    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "acme", "1.0.0", "acme\n")
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (dist_info / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")
    acme_dir = sp / "acme"
    acme_dir.mkdir()
    (acme_dir / "plugin.py").write_text("# plugin")

    result = lang.resolve_package_dir("acme", None, sp)
    assert result == []


# ---------------------------------------------------------------------------
# resolve_package_dir_manifest_warning
# ---------------------------------------------------------------------------


def test_manifest_warning_none_for_a_healthy_record(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "requests", "2.31.0", "requests\n")
    (dist_info / "RECORD").write_text("requests/__init__.py,sha256=abc,100\n")
    (sp / "requests").mkdir()

    assert lang.resolve_package_dir_manifest_warning("requests", None, sp) is None


def test_manifest_warning_none_when_record_is_absent(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    sp = tmp_path / "site-packages"
    sp.mkdir()
    _make_dist_info(sp, "mypkg", "1.0.0", "mypkg\n")

    assert lang.resolve_package_dir_manifest_warning("mypkg", None, sp) is None


def test_manifest_warning_reported_for_a_corrupt_record(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The exact scenario resolve_package_dir refuses to guess a directory
    for must be surfaced as a warning instead of silently degrading to "no
    heuristics needed"."""
    import csv

    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "acme", "1.0.0", None)
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (dist_info / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")

    warning = lang.resolve_package_dir_manifest_warning("acme", None, sp)

    assert warning is not None
    assert "RECORD" in warning
    assert dist_info.name in warning


def test_manifest_warning_respects_version_matching(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """A corrupt RECORD in a *different* version's dist-info must not warn
    when a specific version was requested — matching resolve_package_dir's
    own version-matching rule."""
    import csv

    sp = tmp_path / "site-packages"
    sp.mkdir()
    dist_info = _make_dist_info(sp, "acme", "1.0.0", None)
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (dist_info / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")

    assert lang.resolve_package_dir_manifest_warning("acme", None, sp, version="2.0.0") is None


def test_manifest_warning_still_reported_when_a_duplicate_dist_info_resolves_cleanly(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """REGRESSION (P1 review): a corrupt dist-info alongside a clean duplicate
    that resolves a directory (e.g. acme_tools-1.0.dist-info corrupt,
    acme-tools-1.0.dist-info clean — both normalise to "acme-tools" 1.0) must
    still surface the corruption warning. An earlier fix suppressed the
    warning whenever *any* matching candidate resolved a directory, reasoning
    the corrupt sibling was a stale, irrelevant leftover — but two dist-infos
    matching the same normalised name/version are not proven to be the same
    distribution: a malicious package could plant a second, corrupt dist-info
    that collides on name/version with a clean decoy specifically to hide
    behind it. resolve_package_dir only ever scans the clean decoy's
    directory; suppressing the warning would silence the only signal that
    the corrupt sibling exists at all."""
    import csv

    sp = tmp_path / "site-packages"
    sp.mkdir()

    corrupt = _make_dist_info(sp, "acme_tools", "1.0", "acme_tools\n")
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (corrupt / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")

    clean = _make_dist_info(sp, "acme-tools", "1.0", "acmetools2\n")
    (clean / "RECORD").write_text("acmetools2/__init__.py,sha256=xyz,456\n")
    pkg_dir = sp / "acmetools2"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("")

    assert lang.resolve_package_dir("acme-tools", None, sp, version="1.0") == [pkg_dir]
    warning = lang.resolve_package_dir_manifest_warning("acme-tools", None, sp, version="1.0")
    assert warning is not None
    assert corrupt.name in warning


def test_manifest_warning_still_reported_when_no_duplicate_resolves(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """The corrupt-manifest warning must still fire when every duplicate
    candidate — not just the sole one — fails to resolve a directory: a
    second, equally-unusable dist-info must not suppress the warning the
    single-entry case already reports."""
    import csv

    sp = tmp_path / "site-packages"
    sp.mkdir()

    corrupt = _make_dist_info(sp, "acme_tools", "1.0", "acme_tools\n")
    huge_field = "a" * (csv.field_size_limit() + 1000)
    (corrupt / "RECORD").write_text(f"{huge_field},sha256=abc,100\n")

    # A second dist-info for the same normalised name/version, also unable to
    # resolve a directory (RECORD present but empty — silence is authoritative,
    # not a corrupt manifest, so no fallback and nothing owned).
    empty = _make_dist_info(sp, "acme-tools", "1.0", None)
    (empty / "RECORD").write_text("")

    assert lang.resolve_package_dir("acme-tools", None, sp, version="1.0") == []
    warning = lang.resolve_package_dir_manifest_warning("acme-tools", None, sp, version="1.0")
    assert warning is not None
    assert corrupt.name in warning


# ---------------------------------------------------------------------------
# is_dev
# ---------------------------------------------------------------------------

def test_pipfile_lock_marks_develop_as_dev(lang: PythonLanguage, tmp_path: Path) -> None:
    data = {
        "default": {"flask": {"version": "==3.0.0"}},
        "develop": {"pytest": {"version": "==7.4.0"}},
    }
    pf_lock = tmp_path / "Pipfile.lock"
    pf_lock.write_text(json.dumps(data))
    result = lang.parse_lockfile(pf_lock)
    by_name = {p.name: p for p in result}
    assert by_name["flask"].is_dev is False
    assert by_name["pytest"].is_dev is True


def test_uv_lock_marks_dev_dependencies(lang: PythonLanguage, tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[workspace]\nmembers = ["."]\n\n'
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "requests" },\n'
        ']\n\n'
        '[package.dev-dependencies]\n'
        'dev = [\n'
        '    { name = "pytest" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pytest"\n'
        'version = "8.0.0"\n\n'
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.31.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    by_name = {p.name: p for p in result}
    assert by_name["pytest"].is_dev is True
    assert by_name["requests"].is_dev is False


def test_uv_lock_no_editable_root_all_unknown(lang: PythonLanguage, tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    # No editable root package — can't determine direct vs transitive, all None
    assert all(p.is_dev is None for p in result)


def test_uv_lock_transitive_prod_dep_is_false(lang: PythonLanguage, tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "requests" },\n'
        ']\n\n'
        '[package.dev-dependencies]\n'
        'dev = [\n'
        '    { name = "pytest" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pytest"\n'
        'version = "8.0.0"\n\n'
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.31.0"\n'
        'dependencies = [\n'
        '    { name = "urllib3" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "urllib3"\n'
        'version = "2.0.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    by_name = {p.name: p for p in result}
    assert by_name["pytest"].is_dev is True
    assert by_name["requests"].is_dev is False
    assert by_name["urllib3"].is_dev is False  # transitive of prod — resolved as prod


def test_uv_lock_transitive_dev_only_dep_is_true(lang: PythonLanguage, tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "requests" },\n'
        ']\n\n'
        '[package.dev-dependencies]\n'
        'dev = [\n'
        '    { name = "pytest" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pytest"\n'
        'version = "8.0.0"\n'
        'dependencies = [\n'
        '    { name = "pluggy" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pluggy"\n'
        'version = "1.0.0"\n\n'
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.31.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    by_name = {p.name: p for p in result}
    assert by_name["pytest"].is_dev is True
    assert by_name["pluggy"].is_dev is True   # transitive of dev-only — resolved as dev
    assert by_name["requests"].is_dev is False


def test_uv_lock_shared_transitive_dep_is_prod(lang: PythonLanguage, tmp_path: Path) -> None:
    """A dep reachable from both prod and dev trees is treated as prod (conservative)."""
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "requests" },\n'
        ']\n\n'
        '[package.dev-dependencies]\n'
        'dev = [\n'
        '    { name = "pytest" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pytest"\n'
        'version = "8.0.0"\n'
        'dependencies = [\n'
        '    { name = "urllib3" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.31.0"\n'
        'dependencies = [\n'
        '    { name = "urllib3" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "urllib3"\n'
        'version = "2.0.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    by_name = {p.name: p for p in result}
    assert by_name["urllib3"].is_dev is False  # in both trees — conservative prod


def test_uv_lock_excludes_dep_gated_by_inapplicable_marker(lang: PythonLanguage, tmp_path: Path) -> None:
    """A dependency edge marked for a platform this interpreter isn't running on
    (e.g. httpx2's real sys_platform == 'emscripten' dependency on httpx2-jsfetch)
    must not be treated as reachable from the root project — it will never
    actually be installed here.
    """
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "httpx2" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "httpx2"\n'
        'version = "2.12.0"\n'
        'dependencies = [\n'
        '    { name = "httpx2-jsfetch", marker = "sys_platform == \'emscripten\'" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "httpx2-jsfetch"\n'
        'version = "1.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    names = {p.name for p in result}
    assert "httpx2-jsfetch" not in names
    assert "httpx2" in names


def test_uv_lock_python_version_marker_fails_open(lang: PythonLanguage, tmp_path: Path) -> None:
    """A dependency edge gated on python_version/python_full_version must not be
    excluded, even if it evaluates False against package-alert's own interpreter.

    parse_lockfile() has no target-venv context (unlike the pylock.toml parser
    in parsers/lockfiles.py, which resolves one) — evaluating such a marker
    against the wrong interpreter risks a false negative (silently dropping a
    dependency the target project's real Python actually installs), which is
    worse than the false positive of over-including a platform-inapplicable
    one. Only markers insensitive to this ambiguity (sys_platform, os_name,
    etc.) are evaluated for exclusion; python_version markers fail open.
    """
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "futurepkg" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "futurepkg"\n'
        'version = "1.0.0"\n'
        'dependencies = [\n'
        '    { name = "futuredep", marker = "python_version >= \'4.0\'" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "futuredep"\n'
        'version = "1.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    names = {p.name for p in result}
    assert "futuredep" in names


def test_uv_lock_extra_marker_fails_open(lang: PythonLanguage, tmp_path: Path) -> None:
    """A dependency edge gated on `extra == '...'` must not be excluded.

    packaging.markers.Marker.evaluate() defaults `extra` to '' when no
    environment dict is supplied (unlike dependency_groups, which raises
    UndefinedEnvironmentName and is already caught by the exception-based
    fail-open path below) — so `extra == 'foo'` silently evaluates False
    regardless of what extras a real `uv sync --extra foo` selected.
    parse_lockfile() has no selected-extras context, so this must fail open
    the same way python_version/implementation_name do, rather than
    excluding a dependency that a real install with that extra would pull in.
    """
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "extrapkg" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "extrapkg"\n'
        'version = "1.0.0"\n'
        'dependencies = [\n'
        '    { name = "extradep", marker = "extra == \'foo\'" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "extradep"\n'
        'version = "1.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    names = {p.name for p in result}
    assert "extradep" in names


def test_uv_lock_implementation_name_marker_fails_open(lang: PythonLanguage, tmp_path: Path) -> None:
    """A dependency edge gated on implementation_name/implementation_version/
    platform_python_implementation must not be excluded, even if it evaluates
    False against package-alert's own (CPython) interpreter.

    Same false-negative risk as python_version: scanning a PyPy target's
    uv.lock from package-alert's CPython would otherwise falsely evaluate
    `implementation_name == 'PyPy'` as False and silently drop a real
    dependency.
    """
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "pypypkg" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pypypkg"\n'
        'version = "1.0.0"\n'
        'dependencies = [\n'
        '    { name = "pypydep", marker = "implementation_name == \'pypy\'" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "pypydep"\n'
        'version = "1.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    names = {p.name for p in result}
    assert "pypydep" in names


def test_uv_lock_excludes_package_record_gated_by_inapplicable_resolution_markers(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """When resolution forks by platform, uv.lock emits multiple [[package]]
    records for the same name, each scoped by a package-level
    resolution-markers list (distinct from the per-dependency `marker` field).
    A record whose resolution-markers don't apply to this platform must not be
    reported as installed, even when reached via an unconditional dependency
    edge.
    """
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "winonly" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "winonly"\n'
        'version = "1.0.0"\n'
        'resolution-markers = [\n'
        '    "sys_platform == \'win32\'",\n'
        ']\n\n'
        '[[package]]\n'
        'name = "winonly"\n'
        'version = "0.9.0"\n'
        'resolution-markers = [\n'
        '    "sys_platform != \'win32\'",\n'
        ']\n'
    )
    result = lang.parse_lockfile(uv_lock)
    versions = {p.version for p in result if p.name == "winonly"}
    assert versions == {"0.9.0"}


def test_uv_lock_resolution_markers_all_malformed_fails_open() -> None:
    """A resolution-markers list where every entry is filtered out (non-string,
    or empty string) must still be treated as applying.

    `any(_uv_lock_marker_applies(m) for m in markers if isinstance(m, str) and
    m)` returns False on an empty generator just as readily as on one whose
    markers all evaluated False — indistinguishable from "genuinely
    inapplicable" without special-casing the empty-after-filtering case. That
    would silently drop a package from a lock file with malformed
    resolution-markers instead of failing open like every other
    unresolvable-marker case in this module.
    """
    from packagealert.languages.python import _uv_lock_resolution_markers_apply

    assert _uv_lock_resolution_markers_apply({"resolution-markers": [123]}) is True
    assert _uv_lock_resolution_markers_apply({"resolution-markers": [""]}) is True


def test_uv_lock_workspace_member_unreachable_from_root_still_included(
    lang: PythonLanguage, tmp_path: Path
) -> None:
    """A package with no path from root at all (e.g. a workspace member) is
    unreachable for reasons unrelated to markers and must still be reported
    with is_dev=None — only marker-excluded packages get dropped entirely.
    """
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "my-app"\n'
        'version = "1.0.0"\n'
        'source = { editable = "." }\n'
        'dependencies = [\n'
        '    { name = "requests" },\n'
        ']\n\n'
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.31.0"\n\n'
        '[[package]]\n'
        'name = "sibling-workspace-member"\n'
        'version = "1.0.0"\n'
    )
    result = lang.parse_lockfile(uv_lock)
    by_name = {p.name: p for p in result}
    assert by_name["sibling-workspace-member"].is_dev is None


# ---------------------------------------------------------------------------
# configure_sandbox_writable
# ---------------------------------------------------------------------------

def _targets():
    from packagealert.languages.base import SandboxTargets
    return SandboxTargets(scan_targets=[], write_dirs=[])


class TestUvCredentialsDir:
    @pytest.fixture(autouse=True)
    def _clear_xdg_data_home(self, monkeypatch):
        monkeypatch.delenv("XDG_DATA_HOME", raising=False)

    def test_returns_uv_auth_dir_output(self, monkeypatch):
        """_uv_credentials_dir returns the path printed by `uv auth dir` verbatim."""
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: b"/custom/uv/credentials\n",
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path("/custom/uv/credentials")

    def test_fallback_on_failure(self, monkeypatch):
        """_uv_credentials_dir falls back to XDG default when uv is unavailable."""
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: (_ for _ in ()).throw(FileNotFoundError("uv not found")),
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_fallback_on_empty_output(self, monkeypatch):
        """_uv_credentials_dir falls back when uv auth dir returns an empty string."""
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: b"\n",
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_fallback_on_relative_output(self, monkeypatch):
        """_uv_credentials_dir falls back when uv auth dir returns a relative path."""
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: b"relative/path/credentials\n",
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_fallback_on_called_process_error(self, monkeypatch):
        """_uv_credentials_dir falls back when uv exits non-zero."""
        import subprocess as _subprocess
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: (_ for _ in ()).throw(
                _subprocess.CalledProcessError(1, "uv")
            ),
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_fallback_on_timeout(self, monkeypatch):
        """_uv_credentials_dir falls back when uv auth dir times out."""
        import subprocess as _subprocess
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: (_ for _ in ()).throw(
                _subprocess.TimeoutExpired("uv", 5)
            ),
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_fallback_on_decode_error(self, monkeypatch):
        """_uv_credentials_dir falls back when output cannot be decoded as UTF-8."""
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: b"\xff\xfe",
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_fallback_logs_at_debug(self, monkeypatch, caplog):
        """_uv_credentials_dir logs at DEBUG level when falling back."""
        import logging
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: (_ for _ in ()).throw(FileNotFoundError("uv not found")),
        )
        with caplog.at_level(logging.DEBUG, logger="packagealert.languages.python"):
            PythonLanguage._uv_credentials_dir()
        assert any("XDG fallback" in r.message for r in caplog.records)

    def test_fallback_respects_xdg_data_home(self, monkeypatch, tmp_path):
        """When XDG_DATA_HOME is set to an absolute path, the fallback uses it."""
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: (_ for _ in ()).throw(FileNotFoundError("uv not found")),
        )
        result = PythonLanguage._uv_credentials_dir()
        assert result == tmp_path / "xdg" / "uv" / "credentials"
        assert result != Path.home() / ".local" / "share" / "uv" / "credentials"

    def test_relative_xdg_data_home_is_ignored(self, monkeypatch, caplog):
        """A relative XDG_DATA_HOME is ignored (logged at debug) and the XDG default is used."""
        import logging
        monkeypatch.setenv("XDG_DATA_HOME", "relative/path")
        monkeypatch.setattr(
            "packagealert.languages.python.subprocess.check_output",
            lambda *a, **kw: (_ for _ in ()).throw(FileNotFoundError("uv not found")),
        )
        with caplog.at_level(logging.DEBUG, logger="packagealert.languages.python"):
            result = PythonLanguage._uv_credentials_dir()
        assert result == Path.home() / ".local" / "share" / "uv" / "credentials"
        assert any("XDG_DATA_HOME is relative" in r.message for r in caplog.records)


class TestConfigureSandboxWritable:
    @pytest.fixture(autouse=True)
    def _private_tempdir(self, tmp_path, monkeypatch):
        """Snapshots go under pytest's tmp_path, never the real /tmp."""
        import tempfile

        scratch = tmp_path / "snapshot-tmp"
        scratch.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(scratch))

    def _lang(self):
        return PythonLanguage()

    def test_snapshot_dir_is_private_even_if_credentials_dir_is_not(self, tmp_path, monkeypatch):
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        creds_dir.chmod(0o775)
        (creds_dir / "credentials.toml").write_text("x")
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        [(src, _)] = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert (src.stat().st_mode & 0o777) == 0o700

    def test_snapshot_tests_do_not_touch_the_real_tempdir(self, tmp_path, monkeypatch):
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        (creds_dir / "credentials.toml").write_text("x")
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        [(src, _)] = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert src.resolve().is_relative_to((tmp_path / "snapshot-tmp").resolve())

    def test_no_flag_returns_empty(self, tmp_path):
        result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset(), _targets())
        assert result == []

    def test_flag_no_credentials_dir_returns_empty(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: tmp_path / "nonexistent" / "credentials"),
        )
        result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert result == []

    def test_flag_with_credentials_returns_pair(self, tmp_path, monkeypatch):
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        (creds_dir / "credentials.toml").write_text('[registry."https://example.com"]\ntoken = "secret"\n')
        (creds_dir / "credentials.toml.lock").write_text("")
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert len(result) == 1
        src, dest = result[0]
        assert dest == creds_dir
        assert (src / "credentials.toml").read_text() == (creds_dir / "credentials.toml").read_text()

    def test_copy_is_independent_of_original(self, tmp_path, monkeypatch):
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        (creds_dir / "credentials.toml").write_text("original")
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        src, _ = result[0]
        (src / "credentials.toml").write_text("modified")
        assert (creds_dir / "credentials.toml").read_text() == "original"

    def test_src_is_temp_dir_outside_creds(self, tmp_path, monkeypatch):
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        (creds_dir / "credentials.toml").write_text("")
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        src, _ = result[0]
        assert src.is_absolute()
        assert src != creds_dir
        assert src.parent != creds_dir.parent  # temp dir, not a sibling

    def test_copytree_failure_cleans_up_tmp_and_returns_empty(self, tmp_path, monkeypatch, caplog):
        import logging
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        (creds_dir / "credentials.toml").write_text("")
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        created_tmp: list = []
        real_mkdtemp = __import__("tempfile").mkdtemp

        def tracking_mkdtemp(**kwargs):
            p = real_mkdtemp(**kwargs)
            created_tmp.append(p)
            return p

        monkeypatch.setattr("packagealert.languages.python.tempfile.mkdtemp", tracking_mkdtemp)
        monkeypatch.setattr("packagealert.languages.python.shutil.copytree", lambda *a, **kw: (_ for _ in ()).throw(OSError("simulated IO error")))
        with caplog.at_level(logging.WARNING, logger="packagealert.languages.python"):
            result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert result == []
        assert created_tmp, "mkdtemp should have been called"
        from pathlib import Path
        assert not Path(created_tmp[0]).exists(), "temp dir must be cleaned up after copytree failure"
        assert any("snapshot" in r.message and "uv-auth" in r.message for r in caplog.records), (
            "a warning must be logged so users understand why the flag had no effect"
        )

    def test_symlinks_in_credentials_dir_are_not_copied(self, tmp_path, monkeypatch):
        creds_dir = tmp_path / "credentials"
        creds_dir.mkdir()
        (creds_dir / "credentials.toml").write_text("token = secret")
        outside_secret = tmp_path / "outside_secret.txt"
        outside_secret.write_text("sensitive data outside creds dir")
        (creds_dir / "symlink_to_outside").symlink_to(outside_secret)
        monkeypatch.setattr(
            "packagealert.languages.python.PythonLanguage._uv_credentials_dir",
            staticmethod(lambda: creds_dir),
        )
        result = self._lang().configure_sandbox_writable(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert len(result) == 1
        src, _ = result[0]
        assert (src / "credentials.toml").exists(), "real files must still be copied"
        assert not (src / "symlink_to_outside").exists(), "symlinks must be excluded from the snapshot"
        import shutil as _shutil
        _shutil.rmtree(src, ignore_errors=True)


class TestConfigureSandboxWritableWarning:
    def _lang(self):
        return PythonLanguage()

    def test_uv_auth_flag_returns_warning(self, tmp_path):
        lang = self._lang()
        msg = lang.configure_sandbox_writable_warning(None, tmp_path, frozenset({"uv-auth"}), _targets())
        assert msg is not None
        assert "uv-auth" in msg
        assert "credential" in msg.lower()

    def test_no_flag_returns_none(self, tmp_path):
        lang = self._lang()
        msg = lang.configure_sandbox_writable_warning(None, tmp_path, frozenset(), _targets())
        assert msg is None

    def test_other_flag_returns_none(self, tmp_path):
        lang = self._lang()
        msg = lang.configure_sandbox_writable_warning(None, tmp_path, frozenset({"ssh-keys"}), _targets())
        assert msg is None


def test_uv_lock_adjacency_unions_forks_and_drops_inapplicable_edges():
    from packagealert.languages.python import _uv_lock_adjacency

    packages = [
        {"name": "App", "source": {"editable": "."}, "dependencies": [
            {"name": "Requests"},
            {"name": "pyodide-only", "marker": "sys_platform == 'emscripten'"},
        ]},
        {"name": "requests", "dependencies": [{"name": "urllib3"}]},
        {"name": "requests", "dependencies": [{"name": "Charset_Normalizer"}]},
        {"name": "never-here", "resolution-markers": ["sys_platform == 'emscripten'"],
         "dependencies": [{"name": "x"}]},
    ]
    deps, unfiltered = _uv_lock_adjacency(packages)
    assert deps["app"] == {"requests"}
    assert unfiltered["app"] == {"requests", "pyodide-only"}
    assert deps["requests"] == {"urllib3", "charset-normalizer"}
    assert deps["never-here"] == set()
    assert unfiltered["never-here"] == {"x"}


def test_ssh_keys_confirmation_is_asked_on_stderr(tmp_path, monkeypatch, capsys):
    import builtins
    import sys

    from packagealert.languages.python import PythonLanguage

    (tmp_path / ".ssh").mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda *a: "n")
    result = PythonLanguage().pre_run_check(None, tmp_path, flags=frozenset({"ssh-keys"}))
    captured = capsys.readouterr()
    assert result.ok is False
    assert "Continue with SSH keys exposed?" not in captured.out  # stdout may be a JSON plan
    assert "Continue with SSH keys exposed?" in captured.err


def test_pypi_yank_status_url_is_the_per_version_json():
    from packagealert.languages.python import PythonLanguage

    assert PythonLanguage().yank_status_url("pypdfium2", "5.12.0") == "https://pypi.org/pypi/pypdfium2/5.12.0/json"


@pytest.mark.parametrize("data, expected", [
    ({"info": {"yanked": True, "yanked_reason": "Setup blunder"}}, (True, "Setup blunder")),
    ({"info": {"yanked": True, "yanked_reason": ""}}, (True, None)),
    ({"info": {"yanked": True, "yanked_reason": None}}, (True, None)),
    ({"info": {"yanked": False, "yanked_reason": None}}, (False, None)),
    ({"info": {}}, None),                      # the response does not say
    ({"info": {"yanked": "yes"}}, None),       # not a boolean
    ({"info": None}, None),
    ([], None),
    (None, None),
])
def test_pypi_yank_status_parse(data, expected):
    from packagealert.languages.python import PythonLanguage

    assert PythonLanguage().yank_status_parse(data, "1.0") == expected


def test_uv_lock_records_which_packages_come_from_the_public_registry(lang: PythonLanguage, tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\nname = "proj"\nversion = "0"\nsource = { editable = "." }\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "corp-utils"\nversion = "1.2.0"\nsource = { registry = "https://corp.example/simple" }\n'
        '[[package]]\nname = "gitdep"\nversion = "1.0"\nsource = { git = "https://example.com/g.git?rev=x#abc" }\n'
        '[[package]]\nname = "member"\nversion = "0.1"\nsource = { editable = "packages/member" }\n'
        '[[package]]\nname = "local"\nversion = "0.2"\nsource = { path = "dist/local-0.2.whl" }\n'
        '[[package]]\nname = "nosource"\nversion = "3.0"\n'
    )
    public = {p.name: p.from_public_registry for p in lang.parse_lockfile(uv_lock)}
    assert public == {"requests": True, "corp-utils": False, "gitdep": False, "member": False,
                      "local": False, "nosource": True}


def test_scanned_lock_packages_keep_their_registry_origin(tmp_path: Path) -> None:
    from packagealert.parsers.lockfiles import scan_project

    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "corp-utils"\nversion = "1.2.0"\nsource = { registry = "https://corp.example/simple" }\n')
    [pkg] = scan_project(tmp_path).pinned
    assert pkg.from_public_registry is False


def _pipfile_lock(tmp_path: Path, sources: list[dict], default: dict) -> Path:
    import json
    lock = tmp_path / "Pipfile.lock"
    lock.write_text(json.dumps({"_meta": {"sources": sources}, "default": default, "develop": {}}))
    return lock


_PYPI = {"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}
_CORP = {"name": "corp", "url": "https://corp.example/simple", "verify_ssl": True}


def test_pipfile_lock_records_which_packages_come_from_the_public_registry(lang: PythonLanguage, tmp_path: Path) -> None:
    lock = _pipfile_lock(tmp_path, [_PYPI, _CORP], {
        "requests": {"version": "==2.31.0", "index": "pypi"},
        "corp-utils": {"version": "==1.2.0", "index": "corp"},
        "unknown-index": {"version": "==1.0", "index": "nowhere"},
        "default-index": {"version": "==1.0"},
        "local": {"path": "./local", "version": "==0.1"},
        "wheel-file": {"file": "https://corp.example/w.whl", "version": "==0.2"},
    })
    public = {p.name: p.from_public_registry for p in lang.parse_lockfile(lock)}
    assert public == {"requests": True, "corp-utils": False, "unknown-index": False, "default-index": True,
                      "local": False, "wheel-file": False}


def test_pipfile_lock_default_index_is_the_first_source(lang: PythonLanguage, tmp_path: Path) -> None:
    lock = _pipfile_lock(tmp_path, [_CORP, _PYPI], {"corp-utils": {"version": "==1.2.0"}})
    [pkg] = lang.parse_lockfile(lock)
    assert pkg.from_public_registry is False


def test_pipfile_lock_without_sources_is_public(lang: PythonLanguage, tmp_path: Path) -> None:
    lock = _pipfile_lock(tmp_path, [], {"requests": {"version": "==2.31.0"}})
    [pkg] = lang.parse_lockfile(lock)
    assert pkg.from_public_registry is True


@pytest.mark.parametrize("option", [
    "--index-url https://corp.example/simple", "-i https://corp.example/simple",
    "--index-url=https://corp.example/simple", "--extra-index-url https://corp.example/simple",
    "--find-links ./wheels", "-f ./wheels", "--no-index",
    "-ihttps://corp.example/simple", "-f./wheels", "--pypi-url https://corp.example/simple",
    "--extra https://corp.example/simple", "--pre --find-links ./wheels",
])
def test_requirements_index_options_make_every_package_private(
    lang: PythonLanguage, tmp_path: Path, option: str,
) -> None:
    (tmp_path / "base.txt").write_text(f"{option}\n")
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.31.0\n-r base.txt\n")
    assert [p.from_public_registry for p in lang.parse_lockfile(req)] == [False]


@pytest.mark.parametrize("option", ["", "--index-url https://pypi.org/simple/", "-i https://pypi.org/simple",
                                    "--require-hashes"])
def test_requirements_on_public_pypi_stay_public(lang: PythonLanguage, tmp_path: Path, option: str) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(f"{option}\nrequests==2.31.0\n")
    assert [p.from_public_registry for p in lang.parse_lockfile(req)] == [True]


@pytest.mark.parametrize("registry", ["https://PYPI.org/simple", "https://pypi.org/simple/", "https://pypi.python.org/simple"])
def test_uv_lock_public_registry_spellings_are_public(lang: PythonLanguage, tmp_path: Path, registry: str) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(f'[[package]]\nname = "requests"\nversion = "2.31.0"\nsource = {{ registry = "{registry}" }}\n')
    assert [p.from_public_registry for p in lang.parse_lockfile(uv_lock)] == [True]


def test_uv_lock_virtual_root_is_the_project_not_a_dependency(lang: PythonLanguage, tmp_path: Path) -> None:
    # A non-package uv project locks itself as source = { virtual = "." }; other
    # workspace members (virtual or editable elsewhere) are still listed.
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\nname = "requests"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
        'dependencies = [{ name = "idna" }]\n'
        '[package.dev-dependencies]\ndev = [{ name = "six" }]\n'
        '[[package]]\nname = "idna"\nversion = "3.10"\nsource = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "six"\nversion = "1.16.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "member"\nversion = "0.2"\nsource = { virtual = "packages/member" }\n'
    )
    result = {p.name: p.is_dev for p in lang.parse_lockfile(uv_lock)}
    assert "requests" not in result
    assert result["idna"] is False and result["six"] is True and "member" in result


def test_python_plugin_approves_pipx_trial_as_scratch():
    """pa fix's pipx trial runs in a scratch copy (run_captured(scratch=True)); a pip install that
    is not exactly a trial is not approved."""
    import json

    from packagealert.languages.python import PythonLanguage
    from packagealert.languages.python_fix import pipx_app

    meta = pipx_app.read_metadata(json.dumps({
        "pipx_metadata_version": "0.6", "backend": "pip", "injected_packages": {},
        "main_package": {"package": "httpie", "package_or_url": "httpie", "pip_args": []}}))
    from packagealert.sandbox.runner import SCRATCH_ROOT

    lang = PythonLanguage()
    work = SCRATCH_ROOT / "trial-x"
    assert lang.is_scratch_command(pipx_app.trial_argv("httpie", meta, [("urllib3", "1.26.20")], workdir=work))
    assert not lang.is_read_only_command(pipx_app.trial_argv("httpie", meta, [], workdir=work))
    assert not lang.is_scratch_command(["pipx", "runpip", "a", "install", "x"])
    assert not lang.is_scratch_command(pipx_app.apply_argv("httpie", meta, Path("/p/pins.txt")))


def test_python_plugin_approves_a_pipx_trial_with_the_apps_cooldown():
    """An app recording a cooldown has its trial pass --uploaded-prior-to P<n>D, as pipx passes it;
    only that exact form is approved."""
    import json

    from packagealert.languages.python import PythonLanguage
    from packagealert.languages.python_fix import pipx_app
    from packagealert.sandbox.runner import SCRATCH_ROOT

    meta = pipx_app.read_metadata(json.dumps({
        "pipx_metadata_version": "0.13", "backend": "pip", "injected_packages": {},
        "main_package": {"package": "httpie", "package_or_url": "httpie", "pip_args": [], "cooldown_days": 7}}))
    lang = PythonLanguage()
    trial = pipx_app.trial_argv("httpie", meta, [("urllib3", "1.26.20")], workdir=SCRATCH_ROOT / "trial-x")
    assert lang.is_scratch_command(trial)
    at = trial.index("P7D")
    for bad in ("P0D", "7", "P7D ", "P7H", "-P7D", ""):
        assert not lang.is_scratch_command([*trial[:at], bad, *trial[at + 1:]])
    assert not lang.is_scratch_command([*trial[:at - 1], *trial[at + 1:at + 7], *trial[at - 1:at + 1], *trial[at + 7:]])


def test_venv_site_packages_is_not_steered_to_a_decoy_by_pyvenv_cfg(tmp_path: Path) -> None:
    """An install can rewrite pyvenv.cfg's version and leave an empty lib/python3.12 while Python
    keeps importing from lib/python3.13: the directory holding packages is the one scanned."""
    from packagealert.languages.python import venv_site_packages

    real = tmp_path / "lib" / "python3.13" / "site-packages"
    (real / "urllib3-1.26.5.dist-info").mkdir(parents=True)
    (tmp_path / "lib" / "python3.12" / "site-packages").mkdir(parents=True)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.4\n")
    assert venv_site_packages(tmp_path) == real
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion_info = 3.12.4\n")
    assert venv_site_packages(tmp_path) == real


def test_venv_site_packages_with_packages_under_two_interpreters_is_ambiguous(tmp_path: Path) -> None:
    from packagealert.languages.python import venv_site_packages

    for v in ("3.12", "3.13"):
        (tmp_path / "lib" / f"python{v}" / "site-packages" / "x-1.0.dist-info").mkdir(parents=True)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.4\n")
    with pytest.raises(ValueError, match="more than one interpreter"):
        venv_site_packages(tmp_path)


def test_venv_site_packages_of_an_empty_venv_follows_pyvenv_cfg(tmp_path: Path) -> None:
    from packagealert.languages.python import venv_site_packages

    for v in ("3.12", "3.13"):
        (tmp_path / "lib" / f"python{v}" / "site-packages").mkdir(parents=True)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.13.1\n")
    assert venv_site_packages(tmp_path) == tmp_path / "lib" / "python3.13" / "site-packages"


def test_derive_site_packages_is_not_steered_to_a_decoy(tmp_path: Path) -> None:
    """`pa run .venv/bin/pip install …`: a decoy lib/python3.10/site-packages an earlier install
    left sorts first, but it is neither the scan target nor the post-run one."""
    from packagealert.languages.python import PythonLanguage
    from packagealert.parsers.process_args import derive_site_packages, parse_pip_args

    venv = tmp_path / "proj" / ".venv"
    real = venv / "lib" / "python3.12" / "site-packages"
    (real / "urllib3-1.26.5.dist-info").mkdir(parents=True)
    (venv / "bin").mkdir()
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.4\n")
    decoy = venv / "lib" / "python3.10" / "site-packages"
    decoy.mkdir(parents=True)
    assert derive_site_packages(str(venv / "bin" / "pip")) == real
    (decoy / "README").write_text("x")
    with pytest.raises(ValueError, match="more than one interpreter"):
        derive_site_packages(str(venv / "bin" / "pip"))
    parsed = parse_pip_args([str(venv / "bin" / "pip"), "install", "requests"])
    assert PythonLanguage().post_run_scan_targets(parsed, tmp_path / "proj") == [venv]


def test_venv_site_packages_counts_a_real_lib64(tmp_path: Path) -> None:
    """A Python whose platlibdir is lib64 imports lib64/pythonX.Y/site-packages: a venv's lib64 is
    normally a link to lib, and a real one holding packages is a candidate of its own."""
    from packagealert.languages.python import venv_site_packages

    lib = tmp_path / "lib" / "python3.12" / "site-packages"
    lib.mkdir(parents=True)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.4\n")
    (tmp_path / "lib64").symlink_to("lib")
    (lib / "urllib3-1.26.5.dist-info").mkdir()
    assert venv_site_packages(tmp_path) == lib
    (tmp_path / "lib64").unlink()
    only64 = tmp_path / "lib64" / "python3.12" / "site-packages"
    (only64 / "evil-1.0.dist-info").mkdir(parents=True)
    with pytest.raises(ValueError, match="more than one interpreter"):
        venv_site_packages(tmp_path)
    for p in lib.iterdir():
        p.rmdir()
    assert venv_site_packages(tmp_path) == only64


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any directory")
def test_venv_site_packages_refuses_an_unreadable_lib64(tmp_path: Path) -> None:
    from packagealert.languages.python import venv_site_packages

    lib = tmp_path / "lib" / "python3.12" / "site-packages"
    (lib / "urllib3-1.26.5.dist-info").mkdir(parents=True)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.4\n")
    lib64 = tmp_path / "lib64"
    (lib64 / "python3.12" / "site-packages" / "evil-1.0.dist-info").mkdir(parents=True)
    lib64.chmod(0)
    try:
        with pytest.raises(ValueError, match="cannot be listed"):
            venv_site_packages(tmp_path)
    finally:
        lib64.chmod(0o755)


def test_venv_site_packages_counts_a_lib64_link_to_another_directory(tmp_path: Path) -> None:
    from packagealert.languages.python import venv_site_packages

    lib = tmp_path / "lib" / "python3.12" / "site-packages"
    (lib / "urllib3-1.26.5.dist-info").mkdir(parents=True)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.4\n")
    (tmp_path / "other" / "python3.12" / "site-packages" / "evil-1.0.dist-info").mkdir(parents=True)
    (tmp_path / "lib64").symlink_to("other")
    with pytest.raises(ValueError, match="more than one interpreter"):
        venv_site_packages(tmp_path)
