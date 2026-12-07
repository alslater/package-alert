# pyright: reportMissingImports=false
# (Run with the tool's own interpreter, not this project's venv.)
"""Regenerate pipenv.json / pipx.json: package-alert's pipenv and pipx parsers
are checked against each tool's OWN argparse parser, on a corpus generated from
that parser's own actions. Nothing is executed — this only parses.

    /path/to/pipenv/venv/bin/python tests/fixtures/argv_oracles/generate_argparse.py pipenv
    /path/to/pipx/venv/bin/python   tests/fixtures/argv_oracles/generate_argparse.py pipx
    /path/to/older/pipx/python      tests/fixtures/argv_oracles/generate_argparse.py pipx --normalised-only

(`head -1 "$(readlink -f "$(which pipenv)")"` shows pipenv's interpreter.)
Only command lines the tool ACCEPTS are recorded.
"""
import argparse
import contextlib
import importlib.metadata
import io
import json
import os
import sys
from pathlib import Path

_VALUES = ("VAL", "3.12", "1", "x")


def _subparsers(parser):
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            return a.choices
    return {}


def _options(parser):
    return [a for a in parser._actions if a.option_strings and not isinstance(a, argparse._HelpAction)
            and not isinstance(a, argparse._VersionAction)]


def _takes_value(action):
    return action.nargs != 0 and not isinstance(
        action, (argparse._StoreTrueAction, argparse._StoreFalseAction, argparse._CountAction,
                 argparse._StoreConstAction, argparse._AppendConstAction))


def _spellings(action, all_longs):
    out = list(action.option_strings)
    for lo in (s for s in action.option_strings if s.startswith("--")):
        for n in range(3, len(lo)):
            if [x for x in all_longs if x.startswith(lo[:n])] == [lo]:
                out.append(lo[:n])
    return out


def _pipx_parser():
    """pipx's root parser: get_command_parser() returns it alone from pipx 1.18.16, and as the
    first item of a tuple before that."""
    from pipx.main import get_command_parser
    parser = get_command_parser()
    return parser[0] if isinstance(parser, tuple) else parser


def _parse(tool, argv):
    """argparse's verdict, or None if it rejects the command line."""
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if tool == "pipenv":
                from pipenv.cli.command import build_parser
                ns, remaining = build_parser().parse_known_args(list(argv))
                if remaining and ns.command != "run":
                    return None
            else:
                ns = _pipx_parser().parse_args(list(argv))
    except (SystemExit, Exception):  # noqa: BLE001 — rejected
        return None
    return ns


def _value_for(tool, action, context):
    if action.choices:
        return str(next(iter(action.choices)))
    for v in _VALUES:
        if _parse(tool, [*context[:-1], action.option_strings[0], v, context[-1]] if context else [action.option_strings[0], v]) is not None:
            return v
    return "VAL"


def _split_runpip_inline(pipargs):
    """pipx 1.19's _cmd_runpip(): a lone argument holding whitespace is a quoted command line."""
    import shlex
    if len(pipargs) == 1 and any(char.isspace() for char in pipargs[0]):
        return shlex.split(pipargs[0]) or pipargs
    return pipargs


def _truth(tool, ns):
    """What the tool then DOES, which is not always what the subcommand says:
    pipx's setup() exits after printing `--version` before any subcommand runs,
    and pipenv's `-h`/`--help` prints help even alongside a subcommand. Other
    root-level pipenv flags (`--where`, `--venv`, ...) are honoured only with
    no subcommand, so with one the subcommand still runs."""
    cmd = getattr(ns, "command", None)
    if tool == "pipx" and getattr(ns, "version", False):
        cmd = None
    if tool == "pipenv" and getattr(ns, "help", False):
        cmd = None
    if tool == "pipenv":
        return {"cmd": cmd,
                "packages": sorted([*(getattr(ns, "packages", None) or []), *(getattr(ns, "editables", None) or [])]),
                "req_files": sorted(r for r in [getattr(ns, "requirementstxt", None)] if r)}
    if cmd == "runpip":
        # Everything after APP is pip's (argparse REMAINDER); a lone quoted string is split.
        import pipx.main
        # pipx's own splitter: _split_runpip_args() at 1.18.16, get_runpip_args() before; from
        # 1.19 it is inline in _cmd_runpip(), copied here.
        split = (getattr(pipx.main, "_split_runpip_args", None) or getattr(pipx.main, "get_runpip_args", None)
                 or _split_runpip_inline)
        return {"cmd": cmd, "packages": [], "req_files": [], "target": ns.package,
                "pipargs": split(ns.pipargs)}
    # A nested command (`manifest sync`, `interpreter upgrade`) is named by both words.
    nested = getattr(ns, f"{cmd}_command", None) if cmd in ("manifest", "interpreter") else None
    if nested:
        cmd = f"{cmd} {nested}"
    packages = {"install": getattr(ns, "package_spec", None), "upgrade": getattr(ns, "packages", None),
                "inject": getattr(ns, "dependencies", None),
                "reinstall": [ns.package] if getattr(ns, "package", None) and cmd == "reinstall" else None,
                # repair reinstalls the environments it names (commands/health.py repair()).
                "repair": getattr(ns, "packages", None),
                # upgrade-shared installs pip into the shared libraries (shared_libs._install_pip()).
                "upgrade-shared": ["pip"]}.get(str(cmd)) or []
    # inject's -r files, and install's --lock pylock.toml: both name packages pipx installs.
    reqs = {"inject": getattr(ns, "requirements", None), "install": getattr(ns, "lock", None)}.get(str(cmd))
    reqs = str(reqs) if reqs and not isinstance(reqs, list) else reqs
    if cmd == "install" and reqs:
        # With --lock, pipx installs a named spec from the lock file unless
        # valid_pypi_name() rejects it (a URL or archive), which it installs
        # separately (Venv._install_locked_package).
        from pipx.package_specifier import valid_pypi_name
        packages = [p for p in packages if valid_pypi_name(p) is None]
    out = {"cmd": cmd, "packages": sorted(packages),
           "req_files": sorted(reqs if isinstance(reqs, list) else [reqs] if reqs else []),
           "target": getattr(ns, "package", None) if cmd == "inject" else None}
    if value := getattr(ns, "pip_args", None):
        # pipx's own split (_split_pip_args(), the same from 1.18.4 to 1.19.2); pipx puts these
        # arguments ahead of each spec in the pip (or uv pip) install it runs, so the test reads
        # them with pip's and uv's parsers. A value pipx cannot split makes it run nothing.
        from pipx.main import _split_pip_args
        from pipx.util import PipxError
        try:
            out["pip_args"] = _split_pip_args(value)
        except PipxError:
            out["cmd"] = None
            return out
        # pipx 1.18.16 and later normalise them before pip sees them: grouped short options split,
        # paths made absolute against the working directory with ~ expanded. Recorded against a
        # fixed /CWD and HOME=/HOME, so the fixture does not depend on where it was generated.
        import pipx.package_specifier
        if normalise := getattr(pipx.package_specifier, "absolute_path_pip_args", None):
            home = os.environ.get("HOME")
            os.environ["HOME"] = "/HOME"
            try:
                out["pip_args_normalised"] = normalise(out["pip_args"], Path("/CWD"))
            except PipxError:
                out["cmd"] = None
            finally:
                if home is None:
                    del os.environ["HOME"]
                else:
                    os.environ["HOME"] = home
        if out["cmd"] is not None and hasattr(pipx.package_specifier, "without_editable_pip_args"):
            out.update(_pipx_install_forms(out["pip_args"], cmd, packages, locked=cmd == "install" and bool(reqs)))
    return out


def _pipx_install_forms(pip_args, cmd, packages, *, locked):
    """What pipx 1.19.3 and later pass to each install they run, from pipx's own functions,
    recorded against /CWD and HOME=/HOME:
    - pip_args_app: per spec (None for a stand-in PyPI name, when the command names none), the
      arguments of the app's install (parse_specifier_for_install()); None where pipx refuses;
    - pip_args_shared: the shared libraries' pip (`pip install --upgrade <these> pip`): their
      maintenance drops requirement options, editables and positionals (without_requirements()),
      except under upgrade-shared, which passes the arguments on with only editables dropped;
    - pip_args_lock: `install --lock`'s install from the lock file (without_editable_pip_args()).
    """
    import tempfile

    from pipx import package_specifier as ps
    from pipx.util import PipxError

    home, cwd = os.environ.get("HOME"), os.getcwd()
    os.environ["HOME"] = "/HOME"
    with tempfile.TemporaryDirectory() as scratch:
        base = os.path.realpath(scratch)
        os.mkdir(os.path.join(base, "localpkg"))
        os.chdir(base)

        def fixed(tokens):
            return None if tokens is None else [t.replace(base, "/CWD") for t in tokens]

        def attempt(make):
            try:
                return make()
            except PipxError:
                return None

        try:
            out = {}
            if cmd != "upgrade-shared":
                out["pip_args_app"] = [
                    [spec, fixed(attempt(lambda s=spec: ps.parse_specifier_for_install(s or "standinpkg", list(pip_args))[1]))]
                    for spec in (packages or [None])]
            shared = list(pip_args) if cmd == "upgrade-shared" else ps.without_requirements(list(pip_args))
            out["pip_args_shared"] = fixed(attempt(
                lambda: ps.absolute_path_pip_args(ps.without_editable_pip_args(shared), Path(base))))
            if locked:
                out["pip_args_lock"] = [
                    [spec, fixed(attempt(lambda a=args: ps.without_editable_pip_args(
                        [t.replace("/CWD", base) for t in a])) if args is not None else None)]
                    for spec, args in out["pip_args_app"]]
            return out
        finally:
            os.chdir(cwd)
            if home is None:
                del os.environ["HOME"]
            else:
                os.environ["HOME"] = home


def _corpus(tool):
    # Each command: the words that name it, the parser that takes its options, and a tail of
    # positionals.
    if tool == "pipenv":
        from pipenv.cli.command import build_parser
        root = build_parser()
        tails = {"install": ["evilpkg"], "sync": [], "update": ["evilpkg"]}
        subs = {k: ([k], v, tails[k]) for k, v in _subparsers(root).items() if k in tails}
    else:
        root = _pipx_parser()
        tails = {"install": ["evilpkg"], "inject": ["target", "evilpkg"], "upgrade": ["evilpkg"],
                 "reinstall": ["evilpkg"], "install-all": ["spec.json"], "upgrade-all": [], "reinstall-all": [],
                 "runpip": ["app", "install", "evilpkg"], "repair": ["evilpkg"], "upgrade-shared": [],
                 "manifest sync": ["manifest.toml"], "interpreter upgrade": []}
        subs = {}
        for name, tail in tails.items():
            words = name.split()
            parser = _subparsers(root)[words[0]]
            if len(words) > 1:
                parser = _subparsers(parser)[words[1]]
            subs[name] = (words, parser, tail)
    out = []
    root_longs = [s for a in _options(root) for s in a.option_strings if s.startswith("--")]
    for action in _options(root):
        for sp in _spellings(action, root_longs):
            for words, _parser, tail in subs.values():
                v = [_value_for(tool, action, words[:1])] if _takes_value(action) else []
                out.append([sp, *v, *words, *tail])
    for words, sp_parser, tail in subs.values():
        longs = [s for a in _options(sp_parser) for s in a.option_strings if s.startswith("--")]
        out.append([*words, *tail])
        out.append([*words, *tail, "second"])  # several positionals
        for action in _options(sp_parser):
            for spelling in _spellings(action, longs):
                v = [_value_for(tool, action, [*words, *tail])] if _takes_value(action) else []
                out.append([*words, spelling, *v, *tail])
                out.append([*words, *tail, spelling, *v])
                if v and spelling.startswith("--"):
                    out.append([*words, *tail, f"{spelling}={v[0]}"])
    if tool == "pipx":
        # Which named specs pipx takes from a --lock file and which it installs on top.
        for spec in ("evilpkg==1.0", "evilpkg[extra]>=1", "git+https://example.com/evilpkg",
                     "./evilpkg", "evilpkg-1.0-py3-none-any.whl", "https://example.com/evilpkg-1.0.tar.gz"):
            out.append(["install", spec, "--lock", "pylock.toml"])
        # --pip-args: packages, requirement files and index options, a quoted and a commented
        # value, an option left without its value, one pipx cannot split, and the last of two.
        pip_args = ("evilpkg==1.0", "-r reqs.txt", "-r /abs/reqs.txt", "--requirement=reqs.txt other",
                    "--index-url https://example.com/simple evilpkg", "'evilpkg other'", "evilpkg #note",
                    "--no-deps", "-c c.txt", "-e git+https://example.com/evilpkg#egg=evilpkg",
                    '"unterminated', "-p 3.12 evilpkg", "--dry-run evilpkg",
                    "-qr reqs.txt", "-qrreqs.txt evilpkg", "-Ir=reqs.txt", "-r=reqs.txt", "-r ~/reqs.txt",
                    "--editable evilpkg==1.0", "--directory sub -r reqs.txt",
                    "-r-q", "-r-qq", "-r--quiet", "-qr-q", "-r -q reqs.txt", "-q -r reqs.txt",
                    "--editable -r reqs.txt", "--edit -r reqs.txt", "--edit=evilpkg -r reqs.txt",
                    "--ind https://example.com/simple evilpkg", "--index https://example.com/simple evilpkg",
                    "--req reqs.txt", "--requirem reqs.txt", "--requirem -qrx", "--requirem -r x", "--requirements reqs.txt",
                    # pipx 1.19.3 drops an --editable whose value is missing or option-like, value
                    # and all, and keeps one with a value; operands after `--` pass through.
                    "--editable --index-url evilpkg", "--editable --no-deps evilpkg", "--edit --index-url evilpkg",
                    "--editable --find-links x evilpkg", "--editable ./localpkg", "--editable=evilpkg",
                    "-e --index-url evilpkg", "--editable", "--e evilpkg", "-r reqs.txt -- evilpkg", "-- -r evilpkg",
                    "--editable -- evilpkg", "--index-url ./simple evilpkg", "-i simple evilpkg",
                    "--extra-index-url ~/idx evilpkg", "--index-url=file:simple evilpkg", "-r ''", "--target t evilpkg",
                    "--prefix p -r reqs.txt", "--group g evilpkg", "--requirements-from-script s.py",
                    "--editable --editable --index-url evilpkg", "--requirement -- evilpkg", "-r -- evilpkg",
                    "--index-url -- evilpkg",
                    # pipx 1.19.3 percent-encodes a local index location (Path.as_uri()).
                    "--index-url './idx#one' evilpkg", "--extra-index-url 'my idx' evilpkg",
                    "--index-url a%20b evilpkg", "--index 'name=./x?y z' evilpkg",
                    "--default-index ./sub/../idx evilpkg", "-i caf\u00e9 evilpkg")
        for name in ("install", "inject", "upgrade", "upgrade-all", "install-all", "upgrade-shared"):
            words, _parser, tail = subs[name]
            for value in pip_args:
                out.append([*words, *tail, "--pip-args", value])
                out.append([*words, *tail, f"--pip-args={value}"])
            out.append([*words, *tail, "--pip-args=-r"])
            out.append([*words, *tail, "--pip-args", "first", "--pip-args", "second"])
        # A local path spec keeps its --editable (parse_specifier_for_install()).
        for value in ("--editable", "--editable --index-url evilpkg", "--editable -r reqs.txt", "-r reqs.txt"):
            out.append(["install", "./localpkg", "--pip-args", value])
            out.append(["install", "./localpkg", "--lock", "pylock.toml", "--pip-args", value])
        # runpip: pip's own arguments after APP, and the quoted-string form.
        for tail in (["list"], ["show", "x"], ["freeze"], ["install", "--dry-run", "evilpkg"],
                     ["install", "-r", "r.txt", "evilpkg"], ["install --dry-run evilpkg"],
                     ["install", "--glo", "x", "evilpkg"], [], ["install", "--", "-evil"]):
            out.append(["runpip", "app", *tail])
            out.append(["runpip", "-q", "-v", "app", *tail])
            out.append(["runpip", "--", "app", *tail])
    return out


def _record_normalised(cases):
    """Add this pipx's normalisation of every --pip-args in *cases* to pipx_normalised.json,
    beside the other versions recorded there (absolute_path_pip_args() changed in 1.19.3)."""
    path = Path(__file__).with_name("pipx_normalised.json")
    recorded = json.loads(path.read_text()) if path.exists() else {}
    version = importlib.metadata.version("pipx")
    seen = {json.dumps(truth["pip_args"]): truth.get("pip_args_normalised")
            for _argv, truth in cases if truth.get("pip_args") and truth["cmd"] is not None}
    recorded[version] = [[json.loads(k), v] for k, v in sorted(seen.items())]
    path.write_text(json.dumps(dict(sorted(recorded.items())), indent=0) + "\n")
    print(f"pipx {version}: {len(seen)} normalisations recorded in {path}")


if __name__ == "__main__":
    tool = sys.argv[1]
    cases = [[argv, _truth(tool, ns)] for argv in _corpus(tool) if (ns := _parse(tool, argv)) is not None]
    if tool == "pipx":
        _record_normalised(cases)
    # --normalised-only: an older pipx, recorded only for its normalisation.
    if "--normalised-only" not in sys.argv[2:]:
        path = Path(__file__).with_name(f"{tool}.json")
        path.write_text(json.dumps({tool: importlib.metadata.version(tool), "cases": cases}, indent=0) + "\n")
        print(f"{tool}: {len(cases)} accepted cases recorded in {path}")
