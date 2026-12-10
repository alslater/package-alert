"""Differential tests: package-alert's argv parsers against the package
managers' OWN parsers.

Each fixture under tests/fixtures/argv_oracles/ records, for a corpus generated
from the tool's own option inventory, what the real tool parses each command
line as. A parser that disagrees can misroute an install — the worst case is
reading an install as "not an install", which the sandbox runner then executes
with no sandbox and no pre-flight. Regenerate a fixture with the generate_*.py
script beside it whenever the tool changes (see CLAUDE.md).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from packaging.version import Version

from packagealert.parsers.process_args import parse_pip_args

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "argv_oracles"
_PIP = json.loads((_FIXTURES / "pip.json").read_text())


def _ours(argv):
    r = parse_pip_args(["pip", *argv])
    if r is None:
        return None
    return {"cmd": "install", "packages": sorted(r.packages), "req_files": sorted(r.req_files)}


@pytest.mark.parametrize("pip_version", sorted(_PIP))
def test_pip_parser_matches_pip_itself(pip_version):
    mismatches = []
    for argv, truth in _PIP[pip_version]:
        expected = truth if truth["cmd"] == "install" else None
        if (ours := _ours(argv)) != expected:
            mismatches.append(f"pip {' '.join(argv)}\n    pip: {expected}\n    ours: {ours}")
    assert not mismatches, (
        f"{len(mismatches)} of {len(_PIP[pip_version])} command lines parse differently "
        f"from pip {pip_version}:\n" + "\n".join(mismatches[:20])
    )


def test_pip_fixture_covers_several_versions():
    """The tables are merged across pip versions; a fixture for one version
    only would not catch a version-specific regression."""
    assert len(_PIP) >= 3


# pipenv/pipx: which subcommands install, per each tool's own parser.
_INSTALLING = {
    "pipenv": {"install", "sync", "update"},
    "pipx": {"install", "inject", "upgrade", "reinstall", "install-all", "upgrade-all", "reinstall-all",
             "runpip", "repair", "upgrade-shared", "manifest sync", "interpreter upgrade"},
}


def _ours_argparse(tool, argv):
    from packagealert.parsers.process_args import parse_pipenv_args, parse_pipx_args

    r = (parse_pipenv_args if tool == "pipenv" else parse_pipx_args)([tool, *argv])
    if r is None:
        return None
    got: dict[str, object] = {"packages": sorted(r.packages), "req_files": sorted(r.req_files)}
    if tool == "pipx":
        got["target"] = r.target_env_name
    return got


@pytest.mark.parametrize("tool", ["pipenv", "pipx"])
def test_argparse_tool_parser_matches_the_tool_itself(tool, monkeypatch):
    """Where the tool really installs, package-alert must name exactly what it
    installs. Where it does not (`pipenv install -h x` only prints help),
    gating anyway is tolerated: over-gating is the safe direction, and
    returning None is the one that runs a command unchecked."""
    fixture = json.loads((_FIXTURES / f"{tool}.json").read_text())
    cases = fixture["cases"]
    mismatches = []
    # The home pipx's normalised --pip-args were recorded with.
    monkeypatch.setenv("HOME", "/HOME")
    for argv, truth in cases:
        if truth["cmd"] not in _INSTALLING[tool]:
            continue
        if tool == "pipx" and truth["cmd"] == "runpip":
            # runpip installs only when pip is run to `install`; its packages are pip's own.
            from packagealert.parsers.process_args import parse_pip_args

            pip = parse_pip_args(["pip", *truth["pipargs"]])
            if pip is None:
                if _ours_argparse(tool, argv) is not None:
                    mismatches.append(f"{tool} {' '.join(argv)}\n    pip runs no install, but ours gates it")
                continue
            # pipx up to 1.18.4 runs pip in the app's venv (run_dir=venv_root), pipx 1.18.16 in the
            # caller's working directory (in_working_dir), so a relative requirements file is
            # either one: both are expected (pipx's source, backends/pip.py run_dir).
            from packaging.utils import canonicalize_name

            from packagealert.parsers.process_args import _pipx_home

            venv = _pipx_home() / "venvs" / canonicalize_name(truth["target"])
            expected_runpip: dict[str, object] = {
                "packages": sorted(pip.packages), "target": truth["target"],
                "req_files": sorted(p for rf in pip.req_files for p in ([rf] if os.path.isabs(rf) else [str(venv / rf), rf])),
            }
            if (ours := _ours_argparse(tool, argv)) != expected_runpip:
                mismatches.append(f"{tool} {' '.join(argv)}\n    {tool}: {expected_runpip}\n    ours: {ours}")
            continue
        expected: dict[str, object] = {
            k: v for k, v in truth.items()
            if k not in ("cmd", "pip_args", "pip_args_normalised", "pip_args_app", "pip_args_shared", "pip_args_lock")}
        if tool == "pipx" and truth["cmd"] != "inject":
            expected["target"] = None
        if tool == "pipx" and truth.get("pip_args"):
            # pipx runs `pip install <pip args> <spec>` (or `uv pip install`, under the uv backend)
            # for each spec, so what pip and uv read there is installed too: the arguments as
            # written (pipx 1.18.4) and as pipx 1.18.16 and later normalise them, their paths made
            # absolute against the working directory (/CWD here, relative in ours). pipx 1.18.4
            # also reads a relative requirement file in the app's venv, which ours adds on top.
            from packagealert.parsers.process_args import (
                _PIPX_CWD,
                _pipx_cwd_relative,
                _pipx_home,
                _pipx_shared_libs,
                parse_pip_args,
                parse_uv_args,
            )

            # The shared libraries' pip (`pip install --upgrade <pip args> pip`) drops every
            # `--editable` token, an app's install the first one when its spec is not a local path.
            # The uv backend drops each -q/-qq/--quiet token. As written, uv reads a relative file
            # in its --directory.
            packages, req_files = list(truth["packages"]), list(truth["req_files"])
            written = truth["pip_args"]
            # pipx 1.18.16 to 1.19.2 normalise alike (pipx_normalised.json); 1.19.3 and later
            # differ, and are read from their own recorded forms below.
            legacy = [n for version, n in _pipx_normalisations(written).items()
                      if Version(version) < Version("1.19.3") and n is not None]
            normalised = legacy[0] if legacy else truth.get("pip_args_normalised") or []
            assert all(n == normalised for n in legacy), (written, legacy)

            def without_first_editable(tokens: list[str]) -> list[str]:
                i = tokens.index("--editable") if "--editable" in tokens else len(tokens)
                return tokens[:i] + tokens[i + 1:]

            specs_named = [[p] for p in truth["packages"]] or [[]]
            # upgrade-shared runs only the shared libraries' pip (commands/upgrade_shared.py).
            app_forms = [] if truth["cmd"] == "upgrade-shared" else [
                (written, specs_named, True, True),
                (normalised, specs_named, True, False),
                (without_first_editable(written), specs_named, True, True),
                (without_first_editable(normalised), specs_named, True, False)]
            # pipx 1.19.3 and later: what pipx's own functions pass to each install (the app's per
            # spec, a stand-in spec read as none, `install --lock`'s from the lock file, and the
            # shared libraries' pip), recorded by the generator.
            recorded = [
                (args, [[spec]] if spec else [[]], True, False)
                for key in ("pip_args_app", "pip_args_lock") for spec, args in truth.get(key) or [] if args is not None]
            if truth.get("pip_args_shared") is not None:
                recorded.append((truth["pip_args_shared"], [[]], False, False))
            for pip_args, specs, uv, as_written in (
                    *app_forms, *recorded,
                    ([t for t in written if t != "--editable"], [[]], False, True),
                    ([t for t in normalised if t != "--editable"], [[]], False, False)):
                uv_args = [t for t in pip_args if t not in ("-q", "-qq", "--quiet")]
                for spec in specs:
                    pip = parse_pip_args(["pip", "install", *pip_args, *spec])
                    uv_reading = parse_uv_args(["uv", "pip", "install", *uv_args, *spec]) if uv else None
                    for reading in (pip, uv_reading):
                        if reading is not None:
                            # pipx's working directory, as ours writes it relative to it (a local
                            # index's file: URL too).
                            packages += [_pipx_cwd_relative(p.replace("/CWD", _PIPX_CWD)) for p in reading.packages]
                            directory = reading.working_dir if reading is uv_reading and as_written else None
                            # Normalised, a file left relative is read where pip runs (ignored below).
                            req_files += [os.path.join(directory, rf) if directory else rf.removeprefix("/CWD/")
                                          for rf in reading.req_files
                                          if as_written or directory or rf.startswith("/")]
            expected["packages"] = sorted(set(packages))
            ours = _ours_argparse(tool, argv)
            # pipx runs pip in an app's venv, or the shared libraries' pip in their own; the
            # truth's paths are relative to the working directory, so those readings are ignored.
            # pipx 1.19.3 and later run an app's pip in pipx's home.
            run_dirs = (str(_pipx_home()) + "/", str(_pipx_shared_libs()) + "/")
            if ours is not None and isinstance(ours["req_files"], list):
                ours["req_files"] = sorted(rf for rf in ours["req_files"] if not rf.startswith(run_dirs))
            expected["req_files"] = sorted(set(req_files))
            if ours != expected:
                mismatches.append(f"{tool} {' '.join(argv)}\n    {tool}: {expected}\n    ours: {ours}")
            continue
        if (ours := _ours_argparse(tool, argv)) != expected:
            mismatches.append(f"{tool} {' '.join(argv)}\n    {tool}: {expected}\n    ours: {ours}")
    assert not mismatches, (
        f"{len(mismatches)} of {len(cases)} command lines parse differently from {tool} {fixture[tool]}:\n"
        + "\n".join(mismatches[:20])
    )


_PIPX_NORMALISED = json.loads((_FIXTURES / "pipx_normalised.json").read_text())


def _pipx_normalisations(pip_args: list[str]) -> dict[str, list[str] | None]:
    """Each recorded pipx version's normalisation of *pip_args* (pipx_normalised.json)."""
    return {version: normalised for version, cases in _PIPX_NORMALISED.items()
            for args, normalised in cases if args == pip_args}


def test_pipx_normalised_pip_args_match_pipx(monkeypatch):
    """Each --pip-args as each recorded pipx from 1.18.16 hands it to pip
    (`absolute_path_pip_args()`, recorded against /CWD with HOME=/HOME): groups split,
    abbreviations expanded where pipx's table finds them unique, and only path options' values
    made absolute; from 1.19.3, local index locations made file: URLs and the operands from a
    `--` on passed as written."""
    from packagealert.parsers.process_args import _PIPX_CWD, _pipx_normalised_pip_args

    monkeypatch.setenv("HOME", "/HOME")
    mismatches = []
    assert {"1.18.16", "1.19.2", json.loads((_FIXTURES / "pipx.json").read_text())["pipx"]} <= set(_PIPX_NORMALISED)
    for version, cases in _PIPX_NORMALISED.items():
        legacy = Version(version) < Version("1.19.3")
        for pip_args, normalised in cases:
            if normalised is None:
                continue
            ours = [t.replace(_PIPX_CWD, "/CWD") for t in _pipx_normalised_pip_args(pip_args, legacy=legacy)]
            if ours != normalised:
                mismatches.append(f"pipx {version} {pip_args}\n    pipx: {normalised}\n    ours: {ours}")
    assert not mismatches, f"{len(mismatches)} normalisations differ from pipx:\n" + "\n".join(mismatches[:20])


def test_pipx_install_forms_match_pipx(monkeypatch):
    """What pipx 1.19.3 and later pass to each install, token for token against pipx's own
    functions: an app's install with each implicit editable dropped unless its spec is a local
    path (parse_specifier_for_install()), `install --lock`'s install from the lock file with
    every editable option dropped (without_editable_pip_args()), and the shared libraries' pip
    with only the options that name no requirement, or under upgrade-shared every argument,
    less editables (without_requirements())."""
    from packagealert.parsers.process_args import (
        _PIPX_CWD,
        _pipx_normalised_pip_args,
        _pipx_without_editables,
        _pipx_without_implicit_editables,
        _pipx_without_requirements,
    )

    monkeypatch.setenv("HOME", "/HOME")
    fixture = json.loads((_FIXTURES / "pipx.json").read_text())
    mismatches = []
    checked = 0

    def check(what: str, ours: list[str], pipx: list[str] | None) -> None:
        nonlocal checked
        if pipx is None:
            return
        checked += 1
        ours = [t.replace(_PIPX_CWD, "/CWD") for t in ours]
        if ours != pipx:
            mismatches.append(f"{what}\n    pipx: {pipx}\n    ours: {ours}")

    for argv, truth in fixture["cases"]:
        if "pip_args_shared" not in truth:
            continue
        normalised = _pipx_normalised_pip_args(truth["pip_args"])
        apps = {}
        for spec, args in truth.get("pip_args_app") or []:
            apps[spec] = normalised if spec and spec.startswith("./") else _pipx_without_implicit_editables(normalised)
            check(f"app {argv}", apps[spec], args)
        for spec, args in truth.get("pip_args_lock") or []:
            check(f"lock {argv}", _pipx_without_editables(apps[spec]), args)
        shared = normalised if truth["cmd"] == "upgrade-shared" else _pipx_without_requirements(normalised)
        check(f"shared {argv}", _pipx_without_editables(shared), truth["pip_args_shared"])
    assert checked > 500
    assert not mismatches, f"{len(mismatches)} install forms differ from pipx {fixture['pipx']}:\n" + "\n".join(mismatches[:20])


_NPM = json.loads((_FIXTURES / "npm.json").read_text())


def _npm_expected(truth):
    """What package-alert should gate, from npm's own parse (None: nothing)."""
    cmd, args, is_global = truth["cmd"], truth["args"], truth["global"]
    if cmd in ("install", "update"):
        packages, lockfile = args, not args
    elif cmd in ("ci", "dedupe") or (cmd == "audit" and args[:1] == ["fix"]):
        packages, lockfile = [], True
    else:
        return None  # uninstall, a plain audit: nothing installed
    return {
        "packages": sorted(packages), "lockfile": lockfile and not is_global,
        "global": is_global, "working_dir": truth["prefix"], "gate": not truth["dry_run"],
    }


def test_npm_parser_matches_npm_itself():
    """npm's own nopt parse and deref() are the ground truth (generate_npm.js)."""
    import os

    from packagealert.parsers.process_args import parse_npm_args

    mismatches = []
    for argv, truth in _NPM["cases"]:
        expected = _npm_expected(truth)
        r = parse_npm_args(["npm", *argv])
        if expected is None:
            if r is not None and (r.packages or r.is_lockfile_install):
                mismatches.append(f"npm {' '.join(argv)}: gated, but npm installs nothing")
            continue
        ours = None if r is None else {
            "packages": sorted(r.packages), "lockfile": r.is_lockfile_install,
            "global": r.global_install,
            "working_dir": os.path.normpath(r.working_dir) if r.working_dir else None,
            "gate": r.should_gate,
        }
        if ours != expected:
            mismatches.append(f"npm {' '.join(argv)}\n    npm: {expected}\n    ours: {ours}")
    assert not mismatches, (
        f"{len(mismatches)} of {len(_NPM['cases'])} command lines parse differently from "
        f"npm {_NPM['npm']}:\n" + "\n".join(mismatches[:20])
    )


_NPA = json.loads((_FIXTURES / "npa.json").read_text())
_NPA_NON_REGISTRY = {"git", "file", "directory", "remote"}


def _npa_truth(reading: dict) -> dict:
    """What a package argument is to npm-package-arg: an alias, a source that names no
    package, a source other than the registry, and the registry package's name."""
    eff = reading.get("sub") or reading
    unnamed, non_registry = eff["name"] is None, eff["type"] in _NPA_NON_REGISTRY
    return {"alias": reading["type"] == "alias", "unnamed": unnamed, "non_registry": non_registry,
            "name": None if unnamed or non_registry else eff["name"].lower()}


def test_npm_argument_reading_matches_npm_package_arg():
    """Each npm-package-arg recorded (generate_npa.js) is the ground truth for how an
    argument of `npm install` is read: as an alias, as a source naming no package (which
    withholds the latest-version judgement), and as the registry or not (which decides
    whether it is looked up). Where the recorded versions read it differently, any of their
    readings will do, except that a source naming no package in one of them must be read
    so. Where one of them refuses the argument (npm fails), reading it as an archive, as
    the newer one does, will do too."""
    from packagealert.languages.node import (
        NodeLanguage,
        _npm_alias_target,
        _npm_explicit_spec_non_registry,
        _npm_latest_name,
        _npm_unnamed_source,
    )

    lang = NodeLanguage()
    archive = {"alias": False, "unnamed": True, "non_registry": True, "name": None}
    mismatches, checked = [], 0
    for arg in _NPA["corpus"]:
        readings = [r for r in (rs[arg] for rs in _NPA["readings"].values())]
        truths = [_npa_truth(r) for r in readings if r is not None]
        if not truths:
            continue  # every version refuses it
        checked += 1
        target = _npm_alias_target(arg)
        non_registry = _npm_explicit_spec_non_registry(target)
        unnamed = _npm_unnamed_source(target)
        name = lang.parse_package_spec(target)[0].lower() or None
        ours = {"alias": target != arg, "unnamed": unnamed, "non_registry": non_registry,
                "name": None if unnamed or non_registry else name}
        allowed = truths + ([archive] if None in readings else [])
        # Given the argument itself, an alias included, as npm-package-arg's own reading.
        raw_non_registry = {r["type"] in _NPA_NON_REGISTRY for r in readings if r is not None}
        if None in readings:
            raw_non_registry.add(True)
        if (given := _npm_explicit_spec_non_registry(arg)) not in raw_non_registry:
            mismatches.append(f"{arg!r} as given: ours non-registry {given}, npm-package-arg {sorted(raw_non_registry)}")
        for field in ("alias", "non_registry", "name"):
            if ours[field] not in {t[field] for t in allowed}:
                mismatches.append(f"{arg!r} {field}: ours {ours[field]!r}, npm-package-arg {[t[field] for t in truths]}")
        if any(t["unnamed"] for t in truths) and not unnamed:
            mismatches.append(f"{arg!r}: names no package to npm-package-arg, but ours reads it as named")
        if not any(t["unnamed"] for t in allowed) and unnamed:
            mismatches.append(f"{arg!r}: names its package to npm-package-arg, but ours reads it as unnamed")
        # The latest dist-tag: the tag `latest`, or the range `*` a bare name asks for.
        latest = {r["name"] if (r["type"], r.get("fetchSpec")) in (("tag", "latest"), ("range", "*")) else None
                  for r in readings if r is not None}
        if (got := _npm_latest_name(arg)) not in latest:
            mismatches.append(f"{arg!r} latest: ours {got!r}, npm-package-arg {sorted(latest, key=str)}")
    assert checked > 200
    assert not mismatches, f"{len(mismatches)} arguments read differently:\n" + "\n".join(mismatches[:30])


def test_npa_fixture_records_a_released_and_the_upstream_reading():
    assert len(_NPA["readings"]) >= 2 and any(label.startswith("npm-") for label in _NPA["readings"])


_PIP_REQ_LINE = json.loads((_FIXTURES / "pip_req_line.json").read_text())


def _pip_line_readings(reading: dict) -> set[tuple]:
    """Every reading of a requirements line that pip's reading of it permits: a copy from a
    link under the name pip knows without a build, or one it does not know (which holds the
    command); else the index package, unpinned unless pip pins exactly one version, or pinned
    at an exact version that every specifier allows (`==2.29.0,<3`)."""
    from packaging.specifiers import InvalidSpecifier, SpecifierSet

    if reading["link"]:
        return {("direct", reading["name"]), ("held",)} if reading["name"] else {("held",)}
    specs, name = reading["specifier"], reading["name"]
    exact = [v for o, v in specs if o in ("==", "===") and not v.endswith("*")]
    out = set() if len(specs) == 1 and exact else {("unpinned", name)}
    try:
        allowed = SpecifierSet(",".join(o + v for o, v in specs))
        out |= {("pinned", name, v) for v in exact if allowed.contains(v, prereleases=True)}
    except InvalidSpecifier:
        pass
    return out


def _pip_line_cases(tmp_path):
    for line in _PIP_REQ_LINE["corpus"]:
        readings = [r for r in (rs[line] for rs in _PIP_REQ_LINE["readings"].values()) if r is not None]
        if readings:
            path = tmp_path / f"reqs{len(line)}-{abs(hash(line))}.txt"
            path.write_text(line + "\n")
            yield line, path, readings


def _pip_recorded(line: str) -> list[set[tuple]]:
    return [_pip_line_readings(r) for r in (rs.get(line) for rs in _PIP_REQ_LINE["readings"].values()) if r]


def _continued_readings(line: str, readings: list[dict]) -> tuple[set[tuple], set[tuple]]:
    """For a line continued onto the next (`fork.tar.gz\\` then `==1.0`), which pip joins
    into one requirement while pipx inject reads each line alone, as package-alert does
    besides reading pip's join: every reading allowed, and the index projects that must be
    read. Allowed are pip's joined reading, at no version (the version may be on the next
    line), each line's reading alone, and the project pip makes of the first line when a
    version follows it. Every index project pip installs must be read, at the version pip
    pins when it pins one."""
    first, *rest = line.split("\n")
    allowed: set[tuple] = {("held",)}
    for reading in [*(_pip_line_readings(r) for r in readings), *_pip_recorded(first.removesuffix("\\").strip()),
                    *_pip_recorded(first + "\n==1.0"), *(r for n in rest for r in _pip_recorded(n.strip()))]:
        allowed |= reading | {("unpinned", t[1]) for t in reading if t[0] == "pinned"}
    required: set[tuple] = set()
    for r in readings:
        if not r["link"]:
            exact = [v for o, v in r["specifier"] if o in ("==", "===") and not v.endswith("*")]
            single = len(r["specifier"]) == 1 and exact
            required.add(("pinned", r["name"], exact[0]) if single else ("name", r["name"]))
    return allowed, required


def _reads_required(got: set[tuple], required: set[tuple]) -> bool:
    """Whether *got* reads every project in *required* (_continued_readings()), each pin as it is."""
    names = {t[1] for t in got if t[0] in ("pinned", "unpinned")}
    return all(req in got if req[0] == "pinned" else req[1] in names for req in required)


def test_requirements_lines_are_read_as_pip_reads_them(tmp_path):
    """pip's own parse of each line (generate_pip_req_line.py) is the ground truth for what
    collect_requirements_packages() reads from it: a pin, a name without one, a copy whose
    name pip knows, or a source naming no project (held). Holding the command is accepted
    wherever pip reads a link, since it withholds more, never less, and required wherever pip
    keeps a per-requirement option that applies to the whole command. A continued line is
    judged by _continued_readings()."""
    from packaging.utils import canonicalize_name

    from packagealert.parsers.lockfiles import collect_requirements_packages

    mismatches, checked = [], 0
    for line, path, readings in _pip_line_cases(tmp_path):
        checked += 1
        holds: list[bool] = []
        direct: list[str] = []
        pinned, unpinned = collect_requirements_packages(path, set(), tmp_path, holds=holds, direct=direct)
        got: set[tuple] = ({("pinned", canonicalize_name(p.name), p.version) for p in pinned}
               | {("unpinned", canonicalize_name(p.name)) for p in unpinned}
               | {("direct", canonicalize_name(n)) for n in direct}) or ({("held",)} if holds else set())
        if "\\\n" in line:
            allowed, required = _continued_readings(line, readings)
            if not (got and got <= allowed and _reads_required(got, required)):
                mismatches.append(f"{line!r}: ours {sorted(got)}, allowed {sorted(allowed)}, must read {required}")
        elif not any(got and got <= _pip_line_readings(r) for r in readings):
            mismatches.append(f"{line!r}: ours {sorted(got)}, pip {[sorted(_pip_line_readings(r)) for r in readings]}")
        # pip applies a requirement's options other than these to the whole command (pip
        # 24.0 installs no wheel once one carries --global-option), so they hold it.
        if not holds and any(r and set(r["options"]) - {"hashes", "config_settings"} for r in readings):
            mismatches.append(f"{line!r}: pip keeps {[r and r['options'] for r in readings]}, ours holds nothing")
    assert checked > 400
    assert not mismatches, f"{len(mismatches)} lines read differently from pip:\n" + "\n".join(mismatches[:30])


def test_plugin_requirements_lines_are_read_as_pip_reads_them(tmp_path):
    """The Python plugin's own requirements reader (the scan path) lists only index packages,
    each as pip reads it; a line pip reads as a link lists nothing. A continued line is read
    as test_requirements_lines_are_read_as_pip_reads_them() reads it."""
    from packaging.utils import canonicalize_name

    from packagealert.languages.python import _parse_requirements_txt

    mismatches = []
    for line, path, readings in _pip_line_cases(tmp_path):
        got = {("pinned", canonicalize_name(s.name), s.version) if s.version else ("unpinned", canonicalize_name(s.name))
               for s in _parse_requirements_txt(path, set(), tmp_path)}
        if "\\\n" in line:
            allowed, required = _continued_readings(line, readings)
            if not (got <= allowed and _reads_required(got, required)):
                mismatches.append(f"{line!r}: ours {sorted(got)}, allowed {sorted(allowed)}, must read {required}")
        elif not any(got <= _pip_line_readings(r) and bool(got) == (not r["link"]) for r in readings):
            mismatches.append(f"{line!r}: ours {sorted(got)}, pip {[sorted(_pip_line_readings(r)) for r in readings]}")
    assert not mismatches, f"{len(mismatches)} lines read differently from pip:\n" + "\n".join(mismatches[:30])


def test_pip_req_line_fixture_covers_several_pips():
    assert len(_PIP_REQ_LINE["readings"]) >= 2


_COMPOSER = json.loads((_FIXTURES / "composer.json").read_text())


def test_composer_parser_matches_composer_itself():
    """Symfony Console's find() and ArgvInput::bind() are the ground truth
    (generate_composer.php) — including command aliases and abbreviations."""
    from packagealert.parsers.process_args import parse_composer_args

    mismatches = []
    for argv, t in _COMPOSER["cases"]:
        r = parse_composer_args(["composer", *argv])
        got = None if r is None else (sorted(r.packages), r.is_lockfile_install, r.global_install,
                                      r.working_dir, r.should_gate)
        if t["cmd"] == "global":
            if t["nested"] not in ("require", "install", "update"):
                continue
            named = sorted(p for p in t["packages"] if not p.startswith("-"))
            ok = got is not None and got[1:3] == (False, True) and got[0] == (named if t["nested"] != "install" else [])
        elif t["cmd"] in ("require", "update"):
            # `update <pkg>` installs NEWER versions of the named packages
            # (UpdateCommand::setUpdateAllowList), so they must be checked; a
            # bare update re-resolves the whole lock file.
            named = sorted(t["packages"])
            lockfile = t["cmd"] == "update" and not named
            ok = got == (named, lockfile, False, t["working_dir"], not t["dry_run"])
        else:
            # `install` rejects package arguments ("Invalid argument ... Use
            # composer require") and returns 1, so it only ever installs the
            # lock file; discarding them is composer's behaviour, not a shortcut.
            ok = got == ([], True, False, t["working_dir"], not t["dry_run"])
        if not ok:
            mismatches.append(f"composer {' '.join(argv)}\n    composer: {t}\n    ours: {got}")
    assert not mismatches, (
        f"{len(mismatches)} of {len(_COMPOSER['cases'])} command lines parse differently from "
        f"composer {_COMPOSER['composer']}:\n" + "\n".join(mismatches[:20])
    )


_PIP_REQ_FILE = json.loads((_FIXTURES / "pip_req_file.json").read_text())


def test_requirements_option_table_is_pips():
    """The option table the requirements-file parser resolves prefixes against
    is pip's own; regenerate the fixture and the table together."""
    from packagealert.parsers.lockfiles import _REQ_LONG_OPTIONS, _REQ_SHORT_OPTIONS

    assert _REQ_LONG_OPTIONS == _PIP_REQ_FILE["long_options"]
    assert _REQ_SHORT_OPTIONS == _PIP_REQ_FILE["short_options"]


def test_requirements_source_options_match_pip_itself():
    """Whether a requirements-file option line sends pip somewhere other than
    public PyPI, as pip itself parses it. Saying "public" for a private source
    would look an unrelated public package up for yanks."""
    from packagealert.parsers.lockfiles import _requirements_option_is_private

    wrong = [(line, private) for line, private in _PIP_REQ_FILE["cases"]
             if _requirements_option_is_private(line) != private]
    assert wrong == [], f"{len(wrong)} of {len(_PIP_REQ_FILE['cases'])} lines differ from pip {_PIP_REQ_FILE['pip']}"


_PNPM = json.loads((_FIXTURES / "pnpm.json").read_text())
_PNPM_INSTALLING = frozenset({"add", "install", "update", "dedupe", "fetch", "deploy", "ci", "install-test",
                              "unlink", "remove", "import", "self-update", "recursive", "with"})
_PNPM_KEEP = ("global", "dir", "lockfile-dir", "registry", "check", "recursive", "workspace-root")


def _pnpm_truths(by_version: dict) -> dict[str, list]:
    return {v: t for vs, t in by_version.items() for v in vs.split(",")}


def _pnpm_norm(t: list | None) -> list | None:
    import os

    if t is None:
        return None
    cmd, params, opts = t
    # With --workspace-root pnpm installs in the workspace root it finds, which the
    # fixture does not record (it depends on the machine).
    workspace_root = bool(opts.get("workspace-root"))
    return [cmd, params, {k: (os.path.normpath(v or ".") if k in ("dir", "lockfile-dir") and isinstance(v, str) else v)
                          for k, v in opts.items() if not (workspace_root and k == "dir")}]


def test_pnpm_fixture_records_lines_no_version_installs():
    """A line every version runs as a script or refuses must still be in the fixture,
    or the exact per-version test cannot catch a parser that starts gating it."""
    cases = {tuple(argv): by_version for argv, by_version in _PNPM["cases"]}
    assert cases[("run", "install")] == {}
    assert cases[("exec", "install", "x")] == {}


def test_pnpm_table_serialiser_keeps_string_contents():
    import ast
    import importlib.util

    spec = importlib.util.spec_from_file_location("generate_pnpm", _FIXTURES / "generate_pnpm.py")
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    data = {"legacy": ["--config.force-legacy-deploy=true", "false", "null"], "on": True, "off": None}
    assert ast.literal_eval(gen._py(data)) == data


def test_pnpm_port_matches_each_pnpm_version():
    """Each pnpm 8-11 version's own parseCliArgs() is the ground truth (generate_pnpm.py),
    including where it installs nothing (an unknown option, a script, help)."""
    from packagealert.parsers import pnpm_argv

    mismatches = []
    total = 0
    for argv, by_version in _PNPM["cases"]:
        truths = _pnpm_truths(by_version)
        for version in _PNPM["pnpm"]:
            total += 1
            r = pnpm_argv.parse_cli_args(version, argv)
            ours = None if r is None or r.fallback or r.rejected or r.cmd not in _PNPM_INSTALLING else [
                r.cmd, r.params,
                {k: v for k, v in r.options.items() if k in _PNPM_KEEP or (k.startswith("@") and k.endswith(":registry"))},
            ]
            if _pnpm_norm(ours) != _pnpm_norm(truths.get(version)):
                mismatches.append(f"pnpm {version} {' '.join(argv)}\n    pnpm: {truths.get(version)}\n    ours: {ours}")
    assert not mismatches, (
        f"{len(mismatches)} of {total} command lines parse differently from pnpm:\n" + "\n".join(mismatches[:20])
    )


def _pnpm_expected(t: list) -> tuple[list[str], bool, bool]:
    """(packages, lock-file install, global) of one version's parse."""
    cmd, params, opts = t
    is_global = opts.get("global") is True
    if cmd in ("add", "update") or (cmd == "install" and params):
        return params, not params and not is_global, is_global
    if cmd in ("install", "install-test", "ci", "dedupe", "fetch", "deploy", "unlink", "recursive"):
        return [], not (is_global and cmd == "install"), is_global and cmd == "install"
    if cmd == "self-update":
        return [f"pnpm@{params[0]}" if params else "pnpm"], False, True
    return [], False, False


def test_pnpm_merged_parse_fails_closed():
    """Which pnpm runs is unknown, so parse_pnpm_args() merges every version's reading:
    a command any version installs is gated with all its packages, the lock file is
    scanned if any version installs it, and it is global only if every one agrees."""
    from packagealert.parsers.process_args import parse_pnpm_args

    failures = []
    for argv, by_version in _PNPM["cases"]:
        expected = [_pnpm_expected(t) for t in _pnpm_truths(by_version).values() if t[0] != "with"]
        if not expected:
            continue
        r = parse_pnpm_args(["pnpm", *argv])
        problems = []
        if r is None:
            problems.append("not gated")
        else:
            missing = {p for pkgs, _l, _g in expected for p in pkgs} - set(r.packages)
            if missing:
                problems.append(f"packages missing {sorted(missing)}")
            if any(lock for _p, lock, _g in expected) and not r.is_lockfile_install:
                problems.append("lock file not scanned")
            if r.global_install and not all(g for _p, _l, g in expected):
                problems.append("global although a version installs locally")
        if problems:
            failures.append(f"pnpm {' '.join(argv)}: {', '.join(problems)}")
    assert not failures, f"{len(failures)} command lines:\n" + "\n".join(failures[:20])
