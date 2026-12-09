# pyright: reportMissingImports=false
# (Run with a pip's interpreter, not this project's venv.)
"""Add this pip's readings to pip_req_line.json: how pip itself reads each line of a
requirements file.

package-alert reads a requirements file line by line to decide which packages a
command installs and at what version (collect_requirements_packages() in
packagealert/parsers/lockfiles.py): an exact pin, a name without one, a copy
installed from a URL or path whose name pip knows without building it (``name @
url``, ``#egg=``, a wheel's file name), and one it does not. This records, for a
corpus of lines built from those forms (spellings of pins, extras, markers,
``#egg=`` fragments, wheels, archives, comments, encodings, continued lines), what pip's own
parse_requirements() and install_req_from_parsed_requirement() make of each: the
name, whether it comes from a link, the specifier, whether it is editable and the
per-requirement options pip keeps for it. A line
pip rejects is recorded as null. Nothing is installed or fetched. The lines are read in
a scratch directory holding the project directories in _PROJECTS. Run in an empty
directory, once per pip, e.g.:

    cd "$(mktemp -d)" && UV_CACHE_DIR=<scratch> uv run --isolated --with pip==26.3 \\
        python <repo>/tests/fixtures/argv_oracles/generate_pip_req_line.py
"""
import json
import os
import tempfile
from pathlib import Path

import pip
from pip._internal.network.session import PipSession
from pip._internal.req.constructors import install_req_from_parsed_requirement
from pip._internal.req.req_file import parse_requirements
from pip._vendor.packaging.utils import canonicalize_name

_NAMES = ["requests", "Requests", "zope.interface"]
_SPECS = ["", "==2.29.0", "===2.29.0", " == 2.29.0", "==2.29.0,<3", "==2.29.0, <2", "==2.*", ">=2",
          "==2.29.0,==2.30.0", "~=2.29.0", "==2.29.0+local", "==v2.29.0"]
_EXTRAS = ["", "[socks]", " [socks]"]
_MARKERS = ["", ' ; python_version >= "3"', ';python_version>="3"', ";", " ; "]  # pip drops an empty marker
_URLS = [
    "git+https://e.org/f.git", "git+https://e.org/f.git#egg=requests", "git+https://e.org/f.git#egg=Requests",
    "git+https://e.org/f.git#egg=requests&egg=flask", "git+https://e.org/f.git#subdirectory=x&egg=requests",
    "git+https://e.org/f.git#egg=requests-", "git+https://e.org/f.git#egg=requests[socks]",
    "https://e.org/x.tar.gz?a&egg=foo", "https://e.org/x.tar.gz#sha256=abc&egg=requests",
    "git+ssh://git@e.org/f.git#egg=requests", "git+git@github.com:org/f.git#egg=requests",
    "requests-2.29.0-py3-none-any.whl", "./w/requests-2.29.0-1-py3-none-any.whl",
    "https://files.e.org/Requests-2.29.0-py3-none-any.whl#sha256=0123", "file:requests-2.29.0-py3-none-any.whl",
    "fork.tar.gz", "https://e.org/fork.tar.gz", "file:fork", "./fork", "w#1/requests-1.0-py3-none-any.whl",
    "requests @ git+https://e.org/r.git", "requests @ file:///w/other-1.0-py3-none-any.whl",
    "requests[socks] @ https://e.org/r.tar.gz ; python_version >= '3'",
]
_TAILS = ["", "  # note", " #egg=other", "\t# x"]
# Markers whose strings look like a path, URL, archive or repository, which pip reads as
# part of the marker, not of the requirement.
_PATHLIKE_MARKERS = [' ; os_name != "/"', ';os_name!="/x"', ' ; os_name != "a\\b"', ' ; os_name != "http://x"',
                     ' ; os_name != "x.tar.gz"', ' ; os_name != "~"', ' ; os_name != "git@e.org:x"',
                     ' ; os_name != ".x"']
# Per-requirement options, and a continuation onto an option line.
_OPTIONS = [" --config-settings=build-dir=/tmp/build", " --hash=sha256:abc", " \\\n    --hash=sha256:abc",
            " --config-settings=a=b\\c", " \\", " --global-option=--quiet", " --hash=sha256:abc --global-option x",
            " --hash=sha256:abc \\"]


def _corpus() -> list[str]:
    lines = [n + e + s + m for n in _NAMES for e in _EXTRAS for s in _SPECS for m in _MARKERS]
    lines += [u + t for u in _URLS for t in _TAILS]
    lines += ["-e " + u for u in _URLS if not u.startswith(("requests", "fork.tar", "https://e.org/fork"))]
    lines += [n + "==2.29.0" + t for n in _NAMES for t in _TAILS]
    lines += [r + m + o for r in ("requests", "requests==2.29.0", "requests[socks]>=2") for m in ["", *_PATHLIKE_MARKERS]
              for o in ["", *_OPTIONS]]
    lines += [u + m for u in ("./fork.tar.gz", "requests @ https://e.org/r.tar.gz", "https://e.org/fork.tar.gz",
                              "requests-2.29.0-py3-none-any.whl") for m in _PATHLIKE_MARKERS]
    # A marker holding an `#egg=` fragment, and a URL with a `;` before its fragment (pip ends
    # a URL's requirement part at `; `, not at `;`).
    lines += [r + m for r in ("requests", "requests==2.29.0") for m in
              (';os_name!="#egg=flask&x"', ' ; os_name != "#egg=flask"', ';os_name!="x#egg=flask"')]
    lines += [u + m for u in ("requests @ https://e.org/r.tar.gz", "fork.tar.gz", "requests-2.29.0-py3-none-any.whl",
                              "git+https://e.org/f.git#egg=requests") for m in (";", " ;", "; ")]
    lines += ["git+https://e.org/f.git;x#egg=requests", "https://e.org/x;y.tar.gz#egg=requests",
              "https://e.org/x.tar.gz;x=1#egg=requests ; python_version >= '3'"]
    # A line continued onto the next: pip joins the two, so what the first names depends on
    # the second (`fork.tar.gz\` then `==1.0` is the index project fork.tar.gz).
    lines += [f + j + n for f in ("fork.tar.gz", "requests-2.29.0-py3-none-any.whl", "./w/requests-2.29.0-py3-none-any.whl",
                                  "requests", "git+https://e.org/f.git#egg=requests", "requests @ https://e.org/r.tar.gz")
              for j in ("\\\n", " \\\n") for n in ("==1.0", "    --hash=sha256:abc", "[socks]==1.0")]
    # A bare name spelled like a URL scheme: pip's is_url() needs the colon. And a scheme
    # pip fetches from without `//`.
    lines += [n + s for n in ("http", "HTTPS", "file", "ftp", "git", "git+file")
              for s in ("", "==1.0", "[x]", " ; python_version >= '3'")]
    lines += [e + u for e in ("", "-e ") for u in ("git+file:fork#egg=requests", "svn+file:fork#egg=requests",
                                                    "http:fork.tar.gz#egg=requests")]
    # A local path's `#` is part of the path: pip makes the directory (one exists, see
    # _PROJECTS) a file: URL, escaping it, and refuses a path that names nothing.
    lines += [e + p + m for e in ("", "-e ") for p in ("./fork#egg=requests", "./missing#egg=requests")
              for m in ("", " ; python_version >= '3'")]
    # A URL pip does not read as one (a path holding `://`, an unknown scheme), and a file:
    # URL holding `../`, which pip rebuilds from its path, dropping the fragment.
    lines += [e + u for e in ("", "-e ") for u in (
        "./a://b#egg=requests", "foo://h/x#egg=requests", "file:../fork#egg=requests", "file:sub/../fork#egg=requests",
        "file:fork#egg=requests&subdirectory=../x", "file:///tmp/../fork.tar.gz#egg=requests")]
    # An editable pip names otherwise: `name @ url` (pip 26.3), a `git:`/`svn:` prefix.
    lines += ['-e "requests @ git+https://e.org/f.git#egg=flask"', "-e git:fork#egg=requests",
              "-e svn:fork#egg=requests", "-e hg:fork#egg=requests"]
    # A `.tar` joined to another suffix is no archive's extension to pip: an index project.
    lines += ["fork.tar.zip", "fork.tar.tar", "fork.TAR.tgz", "fork.tar.whl"]
    # A direct reference to a URL without `//` or a path (pip 26.3 reads the last two so).
    lines += ["requests @ file:fork", "requests @ ./fork", "requests@1.0.tar.gz"]
    # A file in another encoding: a byte-order mark, a PEP 263 declaration.
    lines += ["\ufeffrequests==2.29.0", "\ufeffrequests", "# -*- coding: utf-7 -*-\n+AHI-equests==2.29.0"]
    # A URL after control characters or holding a tab, which pip 26.3's urlsplit() drops.
    lines += [e + u for e in ("", "-e ") for u in (
        "\x01git+file:fork#egg=requests", "gi\tt+file:fork#egg=requests", "\x01http://e.org/fork.tar.gz")]
    # Lines pip joins into another requirement, and every trailing `\\` it strips; and each
    # line alone, which pipx inject reads so.
    lines += ["foo\\\nbar", "evil\\\npkg==1.0", "requests==2.2\\\n9", "requests==2.29.0\\\\",
              "requests\\\\\n==1.0", "foo", "bar", "evil", "pkg==1.0", "requests==2.2", "9"]
    return list(dict.fromkeys(lines))


# Project directories made in the working directory, so a line naming one reads it.
_PROJECTS = ("fork", "fork#egg=requests", "a:/b#egg=requests", "foo:/h/x#egg=requests")


def _read(line: str, directory: Path) -> dict | None:
    path = directory / "reqs.txt"
    path.write_text(line + "\n")
    try:
        parsed = list(parse_requirements(str(path), session=PipSession()))
        if len(parsed) != 1:
            return None
        ireq = install_req_from_parsed_requirement(parsed[0])
    except Exception:  # noqa: BLE001 - pip rejects the line
        return None
    return {
        "name": canonicalize_name(ireq.name) if ireq.name else None,
        "link": ireq.link is not None,
        "specifier": sorted([s.operator, s.version] for s in ireq.req.specifier) if ireq.req else [],
        "editable": bool(ireq.editable),
        # The per-requirement options pip keeps for it (its own destination names).
        "options": sorted(k for k, v in (parsed[0].options or {}).items() if v),
    }


def main() -> None:
    out = Path(__file__).with_name("pip_req_line.json")
    data = json.loads(out.read_text()) if out.exists() else {"corpus": [], "readings": {}}
    corpus = _corpus()
    with tempfile.TemporaryDirectory() as tmp:
        cwd = os.getcwd()
        os.chdir(tmp)
        for project in _PROJECTS:
            (Path(tmp) / project).mkdir(parents=True)
            (Path(tmp) / project / "pyproject.toml").write_text('[project]\nname = "fork"\nversion = "1.0"\n')
        try:
            data["readings"][pip.__version__] = {line: _read(line, Path(tmp)) for line in corpus}
        finally:
            os.chdir(cwd)
    data["corpus"] = corpus
    out.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
