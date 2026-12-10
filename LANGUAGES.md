# Language Module Guide

package-alert supports multiple package ecosystems through **language modules** — self-contained Python classes that implement the `LanguageBase` contract. This guide covers the contract, how to write an in-tree module, and how to publish an external plugin.

---

## The `LanguageBase` Contract

All language modules must satisfy the `LanguageBase` protocol defined in [`packagealert/languages/base.py`](packagealert/languages/base.py).

### Ecosystems are registry-driven

Whatever a module declares in `ecosystems` becomes a first-class ecosystem across the whole pipeline — events, risk scoring, typosquat detection and the `pa run` gates. `normalise_ecosystem()` and `PackageEvent.ecosystem` resolve their vocabulary from the registry, so a plugin does **not** need to be added to any core list.

Two rules apply:

- **Matching is case-insensitive; the declared spelling is canonical.** Declaring `["crates.io"]` means `"Crates.IO"` and `"crates.io"` both resolve to `crates.io`, and that is the form stored on events and used as a cache key. Cache keys are canonicalised inside `OsvCache` rather than by its callers — there are a dozen readers and writers across the daemon, scheduler, sandbox runner and CLI, and `parsers/lockfiles.py` lowercases every ecosystem it parses, so a caller-side rule would leave `scan-project` writing `nuget` rows that `clear-cache --ecosystem NuGet` could not find.
- **Built-ins cannot be redefined.** `pypi`, `npm` and `packagist` keep their canonical lowercase form even if a plugin declares a different casing.

An ecosystem that *no* registered module claims is still rejected — that indicates a typo or a plugin that failed to load, not a supported state.

> Before this was registry-driven, `PackageEvent.ecosystem` was a closed `Literal["pypi", "npm", "packagist"]`. A plugin's ecosystem parsed and scanned correctly but could never be risk-scored: every scoring entry point funnels through `normalise_ecosystem` into a `PackageEvent`, so those packages were counted as scoring failures.

### Contract Version

Each module declares `contract_version: int` — a **fixed declaration of the highest contract version this module fully implements**, checked by the registry at registration time. The current value lives in [`base.py`](packagealert/languages/base.py); the [changelog](#contract-version-changelog) at the bottom of this file records what each version added.

In-tree modules ([`python.py`](packagealert/languages/python.py), [`node.py`](packagealert/languages/node.py), [`php.py`](packagealert/languages/php.py)) import `CURRENT_CONTRACT_VERSION` and assign it directly, because they are released in lockstep with the same version of package-alert that defines the constant — a contract bump and the work to implement it land in the same PR. **External plugins must not do this.** They are packaged, versioned and released independently, so an external plugin's `contract_version` must be a hardcoded integer literal matching the highest version it has actually implemented and verified — not an import of `CURRENT_CONTRACT_VERSION`. If it auto-tracks the constant, upgrading package-alert alone (without also upgrading the plugin) silently re-evaluates the plugin's declared version upward, falsely claiming compliance with hooks the plugin was never updated to implement — bypassing both the deprecation warning and the shim/adapter safety net a correctly-lower declaration would otherwise trigger, since the registry only shims/adapts a plugin declaring a version *below* the one that changed (see the table below: "Equal to current" gets no adaptation at all). When a module is registered the registry checks this value:

| Declared version | Behaviour |
|-----------------|-----------|
| Equal to current | Registered normally. |
| Older than current | Warning logged. Call sites use `getattr`/`callable` guards before invoking optional methods, so plugins that don't implement them continue to work. For methods that require a non-trivial default (not just "skip if absent"), a shim entry should be added to `_VERSION_SHIMS` in `registry.py` — the shim is injected onto the plugin instance at registration time. Note: `LanguageBase` is a `Protocol`, so its method bodies are **not** automatically inherited by plugins that duck-type it rather than subclassing it. |
| Newer than current | Warning logged; registered, but newer methods will not be called by this version of package-alert. |
| Absent | Treated as version 1; warning logged. |

When you add a new method to the contract: increment `CURRENT_CONTRACT_VERSION`, add a safe-default entry to `_VERSION_SHIMS` in [`registry.py`](packagealert/languages/registry.py), and document the change in the changelog at the bottom of this file.

---

### Supporting Types

All types are defined in [`packagealert/languages/base.py`](packagealert/languages/base.py).

```python
@dataclass
class PackageSpec:
    name: str
    version: str | None   # None = unpinned or unknown
    ecosystem: str        # OSV ecosystem string: "PyPI", "npm", "Packagist"
    # (optional flags: is_dev, from_public_registry, source_unknown, bare — see base.py)

@dataclass
class PackageMetadata:
    name: str
    version: str | None
    ecosystem: str
    extras: dict[str, str] = field(default_factory=dict)

@dataclass
class ProcessInstall:
    manager: str                  # canonical name used for lockfile lookup
    packages: list[PackageSpec]   # packages named on the command line
    defer_to_lockfile: bool = False   # monitor re-reads the lock file after the process exits
    venv_exe: str | None = None   # absolute path to interpreter, for site-packages discovery
    lockfile_hint: str | None = None  # preferred lock file basename (e.g. "Cargo.lock")
    req_files: list[str] = field(default_factory=list)  # requirement files to scan (-r FILE)
    req_file_readings: list[list[str]] = field(default_factory=list)  # alternative readings of req_files, each scanned on its own (empty: one reading)
    global_install: bool = False  # installs outside any project (npm -g): pre-flight only, not sandboxed
    suggested_env: dict[str, str] = field(default_factory=dict)
    extra_write_home_dirs: list[Path] = field(default_factory=list)
    target_env_name: str | None = None  # env receiving the packages, when not packages[0]
    is_lockfile_install: bool = False   # installs the EXISTING lock file in full (npm ci)
    should_gate: bool = True            # False for report-only runs (--dry-run)
    is_system_python_target: bool = False
    # Where the command acts, when its own options move it: each exactly as
    # given (unresolved), None when not moved. The BASE differs per field —
    # resolve them as the tool does (see "Parsing process arguments" below):
    working_dir: str | None = None   # chdir-style (uv --directory, npm --prefix, cargo -C); relative to the process cwd
    project_dir: str | None = None   # project discovery only (uv --project); relative to the effective working dir
    lockfile_dir: str | None = None  # lock file alone (pnpm --lockfile-dir); relative to the process cwd
    install_dirs: list[str] = field(default_factory=list)  # installed into besides the project (pnpm deploy <dir>); relative to the effective working dir
    ambiguous_dirs: bool = False     # the directories depend on which tool version runs; the sandbox refuses the command
    writable_tool_home: Path | None = None  # a tool home bound writable whole, not snapshotted (pipx reinstall renames into PIPX_HOME/.trash)
    rebuilds_recorded_envs: bool = False    # rebuilds tool envs from their recorded specs (pipx reinstall/upgrade)
    pipx_venvs: list[str] | None = []       # pipx venv names the command writes, named as pipx names them; None: known only after a build, so every venv counts
    pipx_writes: list[str] = []             # pipx directories its other commands only read that this one writes: "shared" (upgrade-shared), "py" (interpreter upgrade)
    pipx_prune_manifest: str | None = None  # pipx manifest sync --prune: the manifest, whose undeclared venvs pipx uninstalls

@dataclass
class SandboxPaths:
    read_only: list[Path] = field(default_factory=list)  # bind-mounted read-only
    writable: list[Path]  = field(default_factory=list)  # package manager writes here
    hidden:   list[Path]  = field(default_factory=list)  # shadowed by a tmpfs

@dataclass
class Snapshot:
    data: dict[str, str]   # path → fingerprint; format is opaque and language-defined

@dataclass
class PreRunResult:
    ok: bool               # True = allow the run; False = block it
    message: str = ""      # user-visible error message (printed in bold red when ok=False)
    required_flag: str = "" # the flag the user should pass to unblock (e.g. "python:ssh-keys");
                            # informational only — the runner does not re-prompt automatically
```

---

### Contract Methods

#### Method Reference

| Signature | Required | Description |
|-----------|----------|-------------|
| `popularity_ecosystem() -> str | None` | Optional | Return the deps.dev system name for this ecosystem (e.g. `"PYPI"`, `"NPM"`), or `None` if unsupported. Used by `PopularityClient` to look up adoption metrics for risk score dampening. Third-party plugins implement this to participate in popularity dampening without patching core. Defaults to `None`. |

#### Full Protocol Definition

```python
class LanguageBase(Protocol):
    # ── Identity ──────────────────────────────────────────────────────────
    name: str                  # unique slug, e.g. "python", "node", "php"
    ecosystems: list[str]      # OSV ecosystem strings, e.g. ["PyPI"]
    process_names: list[str]   # process basenames to watch, e.g. ["pip", "pip3", "uv"]
    contract_version: int

    # ── Process monitoring ─────────────────────────────────────────────────
    def parse_process_install(self, args: list[str]) -> ProcessInstall | None:
        """Parse a process argv.  Return None if the command is not recognised.

        Set defer_to_lockfile=True when the package manager writes a lock file
        (e.g. npm install, composer require, pipenv install) — the monitor will
        wait for the process to exit and then call parse_lockfile() instead of
        acting on packages immediately.

        Set venv_exe to the absolute interpreter path when the invocation is
        inside a venv so the monitor can derive the correct site-packages dir.

        Returning None means "not an install": the sandbox runner then executes
        the command DIRECTLY — no sandbox, no pre-flight. Read "Parsing process
        arguments" below before implementing this; the rules there are
        security requirements, not style.
        """

    # ── Lock file parsing ──────────────────────────────────────────────────
    def parse_lockfile(self, path: Path) -> list[PackageSpec]:
        """Parse a lock file and return all pinned packages.  Return [] on error."""

    def lockfile_patterns(self) -> list[str]:
        """Lock file basenames to look for under a project root, in priority order."""

    # ── Artifact inspection ────────────────────────────────────────────────
    def inspect_package(self, path: Path) -> PackageMetadata | None:
        """Inspect a downloaded package artifact (wheel, tarball, etc.).
        Return None if the format is not supported by this language module."""

    # ── Cache monitoring ───────────────────────────────────────────────────
    def cache_paths(self) -> list[Path]:
        """Filesystem paths that watchdog should monitor for new package artifacts."""

    def classify_cache_file(self, path: Path) -> PackageMetadata | None:
        """Classify a file/directory created in a watched path.
        Return None if it is not a recognisable package artifact."""

    # ── Heuristic risk scoring ─────────────────────────────────────────────
    def heuristics(self) -> list[AbstractHeuristic]:
        """Heuristic instances to run against downloaded package directories.
        Return [] if this language module has no heuristics."""

    def resolve_package_dir(
        self,
        package_name: str,
        project_path: Path | None,
        site_packages_dir: Path | None,
        version: str | None = None,
    ) -> list[Path]:
        """Return every on-disk directory this distribution owns, or [] if none resolvable.

        Called by the daemon after a process-monitor event, and by
        ``--scan-installed``, to locate the extracted package directory(ies) so
        file-content heuristics can be run against them. Only called for
        ``source="process"`` events — cache-monitor events fire while the tarball
        is still in the download cache, before extraction.

        Returns a *list* — plural — because a single directory is not always a
        distribution's whole footprint. A PEP 420 implicit namespace package
        distribution (``google-auth``) installs into more than one subdirectory
        (``google/auth/``, ``google/oauth2/``) of a top-level directory
        (``google/``) it does not exclusively own — sibling distributions
        (``google-cloud-storage``) install into other subdirectories of the same
        shared root, with no file at the shared level to mark it as shared.
        Returning that shared root hands source-code heuristics every sibling
        distribution's files too, misattributing one distribution's signals to
        another. Every directory in the returned list must therefore actually
        belong to *this* distribution and no other's.

        *project_path* is the project the install acted on — the install
        process's cwd, or the directory its own options moved it to (see
        ProcessInstall.working_dir/project_dir) — or None if unknown. *site_packages_dir* is the
        active venv's site-packages directory (set for PyPI events when detectable,
        None otherwise).

        *version*, when given, must be matched as well as the name — return ``[]``
        rather than a name-only match if that version is not present. A caller may
        search several environments (``scan-project --scan-installed`` aggregates
        every venv it finds) and two of them can hold different versions of one
        package; matching on name alone returns whichever was searched first, so
        heuristics inspect the wrong source tree and a malicious version can be
        scored against a benign one. Accept the parameter even where your layout
        cannot hold two versions at one path, so the signature matches the contract
        version you declare.

        The directories are scored together, as one distribution's footprint. If
        yours are instead independent *copies* of the package (pnpm's store can hold
        one version in several peer contexts, or as a ``file:`` tarball beside the
        registry copy), set the class attribute
        ``resolve_package_dir_returns_copies = True``: each directory is then scored
        on its own and the highest report kept, since summing signals across copies
        flags a package none of whose copies reaches the threshold. Copies can also
        differ in source, so also implement the optional
        ``copy_from_public_registry(package_name, package_dir) -> bool | None``:
        ``True`` for a registry copy (or one whose provenance is the event's own),
        ``False`` for a file:, git or other non-registry copy, ``None`` when it
        cannot tell. A copy is scored with the public package's popularity and age
        only when it returns ``True``; without the hook every copy keeps the
        event's provenance.

        Typical implementations:
        - npm: ``node_modules/<name>`` holds one version, but npm and yarn 1 nest
          any other beneath its dependent (``node_modules/a/node_modules/<name>``),
          and pnpm's isolated layout keeps copies in ``node_modules/.pnpm``. So the
          in-tree Node module matches *version* against every contained copy and
          returns each one, falling back to ``node_modules/<name>`` when none matches.
        - PyPI: find the ``.dist-info`` dir whose name **and version** match, read
          ``RECORD``/``top_level.txt``, return every importable directory this
          distribution's own files occupy — never a shared namespace root another
          distribution also installs into
        - Packagist: ``return [project_path / "vendor" / Path(package_name)]`` (one
          version per path)

        Return ``[]`` if no directory can be determined. Default returns ``[]``."""

    def resolve_package_dir_manifest_warning(
        self,
        package_name: str,
        project_path: Path | None,
        site_packages_dir: Path | None,
        version: str | None = None,
    ) -> str | None:
        """Return a risk-signal warning if this distribution's install manifest
        could not be fully trusted while resolving its package directory.

        Called with the same arguments as ``resolve_package_dir``, immediately
        after it, on the matched distribution. Exists because
        ``resolve_package_dir`` correctly refusing to guess a directory for an
        unverifiable manifest (e.g. PyPI's RECORD present but unparseable) is,
        on its own, indistinguishable from an ordinary "nothing to scan here" —
        silently downgrading a manifest a legitimate build tool essentially
        never produces to a clean scan. Implement this whenever your
        ``resolve_package_dir`` consults a manifest file that could plausibly be
        corrupted or crafted — most in-tree implementations have no such file
        (npm/Composer resolve a direct, unambiguous path with nothing to parse)
        and correctly return ``None`` unconditionally.

        Return ``None`` when the manifest was absent, empty, or fully trusted —
        including when this hook is simply not overridden. Default returns
        ``None``."""

    # ── Installed-package scanning ─────────────────────────────────────────
    def detect_installed_packages(self, root: Path) -> list[PackageMetadata]:
        """Enumerate packages installed in the environment rooted at root: every one,
        transitive dependencies included (the in-tree Node module walks node_modules,
        nested copies and pnpm's store), once per name and version. May call
        subprocesses or walk the filesystem. Set ``from_public_registry=False`` on a
        package that did not come from the public registry (a private registry, git or
        a local path): scan-project then does not look its name up. Must return [] on
        any error."""

    # ── Sandbox ────────────────────────────────────────────────────────────
    def sandbox_paths(self) -> SandboxPaths:
        """Bubblewrap mount configuration for this language's package manager."""

    def sandbox_env(self) -> list[str]:
        """Environment variable *names* to forward into the sandbox for this language.

        Return names only — the sandbox runner reads their values from the live
        environment at run time.  Names absent from the environment are silently
        ignored.  The runner merges results from all loaded language modules with
        a common allowlist (PATH, HOME, proxy vars, SSL vars, etc.).

        Include all variables your package manager may read, e.g. registry URLs,
        cache directories, version manager roots, and auth tokens."""

    # ── Top packages ───────────────────────────────────────────────────────
    def top_packages_url(self) -> str | None:
        """URL to fetch a ranked list of top packages for this ecosystem.

        Return a URL to a JSON file containing top-N packages by download count
        (or similar metric). Used by TopPackagesCache to refresh weekly.
        Return None if no dynamic source is available for this language."""

    async def fetch_top_packages(self, client: httpx.AsyncClient, url: str) -> list[str] | None:
        """Fetch and parse top packages from url using the provided HTTP client.

        Called by TopPackagesCache with the URL returned by top_packages_url().
        Implement your registry's pagination and response format here.
        Return a list of normalised names (use normalise_package_name()), or None on failure.

        Use MAX_TOP_PACKAGES as the cap. Both helpers are exported from
        packagealert.languages.base."""

    def top_packages_fallback(self) -> list[str]:
        """Static baseline list of well-known packages used as a fallback.

        Used when the cache is empty and the live fetch has failed. Names must
        be pre-normalised: lowercase, hyphens only (no underscores or dots)."""

    # ── Publication date & latest version (cooldown policy) ──────────────
    def publication_date_url(self, name: str, version: str) -> str | None:
        """Registry API URL to fetch when this package version was first published.

        Return None to opt out of cooldown enforcement for this ecosystem.
        Default implementation returns None."""

    def publication_date_parse(self, data: object, version: str | None) -> float | None:
        """Extract a Unix publication timestamp from the publication_date_url() reply.

        *data* is typed ``object``, not ``dict``: a JSON document's root is not
        always an object — RubyGems' versions.json, for one, returns a JSON
        array. Narrow with ``isinstance`` before indexing/iterating.

        Implement this whenever you implement publication_date_url: without it the
        cooldown policy cannot determine a package's age, so it fails open and never
        blocks or prompts however recently the package was published.
        Default implementation returns None."""

    # ── Yank status (pa scan-project, pa fix) ────────────────────────────
    # Both optional, found with getattr; a plugin without them is not checked.
    # Not called for a package whose PackageSpec.from_public_registry is False:
    # set that in parse_lockfile() for anything locked from a private index, git
    # or a local path, since a public package of the same name is a different one.
    def yank_status_url(self, name: str, version: str) -> str | None:
        """Registry URL that says whether this version is yanked (withdrawn by its
        maintainer). Return None when the package cannot be checked; it is then not
        counted as unchecked."""

    def yank_status_parse(self, data: object, version: str | None) -> tuple[bool, str | None] | None:
        """(yanked, reason) from the yank_status_url() reply, reason None if not given.

        Return None when the reply does not say: the package is then reported as
        unchecked, never as "not yanked". A 404 from the URL counts as not yanked."""

    def osv_ecosystem(self) -> str | None:
        """The ecosystem name OSV.dev uses, e.g. "PyPI", "npm", "Packagist".

        Used to match advisory entries when extracting fixed versions. Without it
        the raw ecosystem string is used as a best-effort fallback, so upgrade
        advice may be missing. Default implementation returns None."""

    def normalise_name(self, name: str) -> str:
        """Normalise a package name for equality comparison against advisories.

        The registry's own casing and separator rules decide whether two names are
        the same package. PyPI collapses runs of ``[-_.]`` per PEP 503; most
        ecosystems only lowercase, which is the default.

        Implement this if your registry treats separators as interchangeable. When
        this hook is missing or raises, core falls back to lowercase-only for every
        ecosystem except PyPI — deliberately, because folding two distinct names
        together would make a typosquat an exact corpus match and report it as clean.
        A missing equivalence is visible (a distance-1 finding for two spellings of one
        package); a wrongly-merged pair is silent."""

    def latest_version_url(self, name: str) -> str | None:
        """Registry API URL that resolves the latest published version of a package.

        Used for unpinned installs (e.g. `pip install requests`) to determine the
        version that will be installed, by the cooldown check and by the OSV pre-flight
        (which judges a bare package's ordinary advisories at it). Return None to skip
        version resolution for unpinned installs in this ecosystem.
        Default implementation returns None."""

    def latest_version_parse(self, data: object, name: str) -> str | None:
        """Extract the latest version string from the response of latest_version_url():
        the one the package manager installs for a bare name by default (a stable
        release, where the manager skips pre-releases, as Composer does).

        *data* is typed ``object``, not ``dict``, for the same reason as
        publication_date_parse: a JSON document's root is not always an
        object. Narrow with ``isinstance`` before indexing/iterating.

        Return None if the version cannot be determined. Called with the parsed JSON
        body and the package name. Default implementation returns None."""

    # ── Sandbox argv preprocessing ─────────────────────────────────────────
    def prepare_sandbox_argv(self, argv: list[str], cwd: Path) -> list[str]:
        """Pre-process argv before it is passed to the sandbox.

        Override to canonicalise arguments the sandbox requires in a specific form,
        e.g. resolving relative paths to absolute (pip editable installs).
        Default returns argv unchanged."""

    def sandbox_extra_ro_paths(self, argv: list[str], cwd: Path) -> list[Path]:
        """Additional paths to expose read-only inside the sandbox.

        Called with the prepared argv (after prepare_sandbox_argv). Override to expose
        paths referenced by argv that lie outside the project root and would otherwise
        be hidden by the home tmpfs.
        Default returns []."""

    def sandbox_extra_write_paths(self, argv: list[str], cwd: Path) -> list[Path]:
        """Additional paths to bind writable inside the sandbox.

        Called with the prepared argv (after prepare_sandbox_argv). Override to expose
        paths the install process must write to, e.g. editable install source directories
        where egg-info or build artifacts are written. The runner keeps every repository
        in each returned path read-only (``runner.checkout_git_dirs()``), and fails the run
        when one appears or changes there (``runner.repository_changes()``).
        Default returns []."""

    def post_run_scan_targets(self, parsed: Any, cwd: Path) -> list[Path]:
        """Install targets that may have been created during the sandbox run.

        Called after the sandbox exits, but only when no scan targets were detected
        before the run (i.e. the install directory did not exist yet). Use this to
        handle package managers that create their install directory from scratch
        (e.g. uv creating .venv on first sync).

        *parsed* is a ``ParsedInstall`` from ``packagealert.parsers.process_args``
        (not ``ProcessInstall``). Useful fields: ``manager`` (str), ``ecosystem``
        (str), ``packages`` (list[str]), ``venv_exe`` (str | None),
        ``req_files`` (list[str]), ``lockfile_hint`` (str | None),
        ``global_install`` (bool), ``working_dir``/``project_dir``/
        ``lockfile_dir`` (str | None — already applied to the *cwd* argument
        this hook receives; see "Which directory each hook receives").

        Return a list of paths ordered from outermost to innermost:
        - The first path is the **rollback root** — removed entirely on rollback.
        - The last path is the **scan target** — diffed for new packages.

        If the rollback root and scan target are the same, return a single-element list.
        Return [] if no targets were created (the default). Raise ``SandboxScanError``
        (``packagealert.languages.base``) when the environment the run left cannot be
        scanned safely: the runner then fails the run and rolls it back. A scan target that
        resolves outside its rollback root fails the run the same way.

        Example for a fresh Python venv:
            return [Path(cwd / ".venv"), Path(cwd / ".venv/lib/python3.12/site-packages")]
        """
        return []

    def pre_run_check(
        self,
        parsed: Any | None,
        cwd: Path,
        flags: frozenset[str] = frozenset(),
    ) -> PreRunResult:
        """Return a PreRunResult indicating whether to allow or block the run.

        Called before the sandbox runs. When ok=False the runner prints
        message with markup=False and exits 1. Use embedded newlines in
        message for multi-line output (e.g. to include a remediation hint).
        Default returns PreRunResult(ok=True).

        *flags* is the set of capability names for this module, with the
        namespace prefix already stripped by the runner (e.g. if the user
        passes ``--flags python:ssh-keys``, the Python module receives
        ``frozenset({"ssh-keys"})``).

        *parsed* is a ``ParsedInstall`` when this is the primary ecosystem
        language, or ``None`` when invoked for a cross-namespace flag (e.g.
        ``--flags python:ssh-keys`` during ``npm install``). Always guard
        access with ``if parsed is not None``.

        **Legacy plugins:** if your plugin still declares ``expose_ssh_keys``
        as a positional parameter, the runner detects this via
        ``inspect.signature`` and passes ``False``. This is safe because
        ``expose_ssh_keys`` was only ever declared by plugins because the old
        ``LanguageBase`` had it — no third-party plugin ever read or acted on
        the value. The runner emits a ``DeprecationWarning`` on load. Remove
        ``expose_ssh_keys`` from your signature and use ``flags`` instead."""

    def configure_sandbox(
        self,
        parsed: Any | None,
        cwd: Path,
        flags: frozenset[str],
        targets: SandboxTargets,
        home_ro: list[Path],
        sandbox_env: dict[str, str],
    ) -> None:
        """Mutate sandbox configuration in-place based on active flags.

        Called after pre_run_check passes, before the sandbox is built.
        Override to expose additional paths or inject environment variables
        when specific capability flags are active. *flags* contains only the
        stripped capability names for this module (e.g. ``"ssh-keys"``, not
        ``"python:ssh-keys"``).

        *parsed* is ``None`` in two situations: shell mode
        (``package-alert shell`` / ``package-alert run bash``), and when this
        plugin's namespace has active flags but its ecosystem is not the primary
        one for the current install (e.g. ``--flags python:ssh-keys`` during
        ``npm install`` invokes the Python plugin with ``parsed=None``). Always
        guard access with ``if parsed is not None``.

        *targets* — read-only context: the SandboxTargets already resolved and
        snapshotted by resolve_sandbox_targets. Mutations are ignored.
        *home_ro* — list of home-directory paths to expose read-only; append
        to this list to re-expose paths hidden by the home tmpfs.
        *sandbox_env* — environment dict forwarded into the sandbox; mutate
        in-place to inject variables.

        Default is a no-op."""

    def configure_sandbox_writable(
        self,
        parsed: ParsedCommand | None,
        cwd: Path,
        flags: frozenset[str],
        targets: SandboxTargets,
    ) -> list[tuple[Path, Path]]:
        """Return `(src, dest)` pairs for writable bind mounts.

        Each *src* is a temporary directory you create; *dest* is where it is
        mounted inside the sandbox at the real path of the resource you are
        snapshotting. The runner owns cleanup of *src* after the sandbox exits
        — do not delete it yourself.

        Use this when a flag needs a resource to be writable inside the sandbox
        but the real resource must not be modified (e.g. a credential store that
        requires a write lock to read). Create a temp dir with
        ``tempfile.mkdtemp()``, copy the resource into it with
        ``shutil.copytree``, and return the pair.

        *parsed* is ``None`` in shell mode and for cross-namespace flags —
        guard with ``if parsed is not None`` if you need it.

        **Example (uv credentials snapshot):**

        ```python
        def configure_sandbox_writable(self, parsed, cwd, flags, targets):
            if "uv-auth" not in flags:
                return []
            creds_dir = self._uv_credentials_dir()
            if not creds_dir.exists():
                return []
            tmp = Path(tempfile.mkdtemp(prefix="pa-uv-auth-"))
            shutil.copytree(creds_dir, tmp, dirs_exist_ok=True)
            return [(tmp, creds_dir)]
        ```

        Default returns ``[]``."""

    def resolve_sandbox_targets(self, parsed: Any, cwd: Path) -> SandboxTargets:
        """Return scan targets and extra writable dirs for this install.

        Replaces the per-ecosystem if/elif branches that previously lived in the
        runner. scan_targets are diffed for new packages; write_dirs are bound
        writable inside the sandbox; snapshot_only_dirs are snapshotted for
        rollback; read_only_over_write are bound read-only over the writable
        mounts (only narrowing them: a path no writable mount shows is left
        alone); owner_checked are the paths the command refuses unless only
        root and the user can change them, which decide whether it runs as the
        overflow uid (SANDBOX.md, "Who the command runs as"), and
        owner_checks_incomplete says the plugin could not list them all (the
        command then never does); transient_dirs
        are replaced by private writable directories, with their existing
        entries read-only, and only what the command leaves of the records in
        transient_keep reaches them after the run.
        Default returns empty SandboxTargets.

        *parsed* is a ``ParsedInstall`` — see ``post_run_scan_targets`` for
        the available fields.

        **Surfacing warnings to the user:** if something goes wrong that degrades
        scan coverage or rollback completeness (e.g. a configuration file cannot
        be parsed, an expected directory is missing), add a human-readable message
        to ``SandboxTargets.warnings``. The runner prints each entry to the
        terminal in bold yellow immediately after calling this hook, regardless of
        log level. Always combine with ``log.warning()`` so the message also
        appears in the log file."""
        return SandboxTargets()

    def prepare_sandbox_env(self, parsed: Any, cwd: Path, env: dict[str, str]) -> list[Path]:
        """Mutate *env* in-place and return additional write dirs.

        Called just before build_cmd. Use to inject language-specific variables
        (e.g. VIRTUAL_ENV, PATH prepends). Returned paths are bound writable
        inside the sandbox. Default returns [].

        *parsed* is a ``ParsedInstall`` — see ``post_run_scan_targets`` for
        the available fields.

        **Blocking the run:** raise ``SandboxEnvError`` with a user-visible message
        to abort the run (e.g. no virtualenv found). The runner prints the message
        and exits 1. Do not use ``pre_run_check`` for conditions that are only
        detectable after env setup."""
        return []

    def shell_environment(self, cwd: Path) -> ShellEnvironment:
        """Return the shell session environment for this language.

        Called at the start of an interactive shell session. Results from all
        registered language modules are merged by the runner. Default returns
        empty ShellEnvironment.

        **Surfacing warnings to the user:** add messages to
        ``ShellEnvironment.warnings`` for conditions that degrade scan or rollback
        coverage. The runner prints them to the terminal in bold yellow. See
        ``resolve_sandbox_targets`` for the same pattern."""
        return ShellEnvironment()

    def package_manager_names(self) -> list[str]:
        """Pure package manager binary names (pip, npm, uv, composer, …).

        Used by `setup shell` to generate shell functions and by `setup project`
        to write plain pass-through shims. Must NOT include runtime interpreters
        (python, node, php) — those are handled by interpreter_names().
        Default implementation returns []."""

    def interpreter_names(self) -> list[str]:
        """Runtime interpreter names (python, python3, node, php, …).

        `setup project` installs a shim for each name returned here. The shim
        script is provided by interpreter_shim_script() — if that returns None
        a plain passthrough shim is used instead.
        Default implementation returns []."""

    def interpreter_shim_script(self, real: Path, pa: Path) -> str | None:
        """Return a complete sh(1) shim script for a runtime interpreter, or None.

        Called by `setup project` when writing an interpreter shim. *real* is
        the Path to the renamed original binary (e.g. ``python3.__pa_real``).
        *pa* is the Path to the package-alert executable.

        The script must either exec *pa* (to route through package-alert), exec
        *real* (to bypass it), or exit with a non-zero status for guard failures
        (e.g. *real* is missing or the install is in an inconsistent state). It
        must not return silently without taking one of these three actions.

        The script must also include the package-alert fingerprint and version
        marker so staleness detection works:

            from packagealert.cli.setup_cmd import PA_FINGERPRINT, PA_SHIM_VERSION_MARKER

        Return None to use the default plain passthrough shim, which routes all
        invocations through `pa run`. Only override when the interpreter supports
        a sub-command style that needs selective routing — e.g. Python's `-m pip`,
        or a future Ruby plugin intercepting `-S gem`.
        Default implementation returns None."""

    # ── Snapshots ──────────────────────────────────────────────────────────
    def snapshot(self, install_root: Path) -> Snapshot:
        """Capture installed-package state before an install runs."""

    def detect_post_install(self, before: Snapshot, after: Snapshot) -> list[PackageSpec]:
        """Diff two snapshots and return packages that appeared in after but not before."""
```

#### Parsing process arguments

`parse_process_install()` decides whether a command is gated at all, so its
mistakes are security holes rather than cosmetic ones. Each rule below was a
real bypass in a built-in parser:

1. **Find the subcommand behind any options that precede it.** Every package
   manager accepts global options before the subcommand (`cargo -q install x`,
   `npm --silent install x`, `uv --directory backend sync`). A parser that reads
   `args[1]` as the subcommand returns None for these — and None means the
   command runs with no sandbox and no pre-flight. Skip leading options using
   the tool's own list of options that take a value, and apply the same rule
   between nested command levels if the tool has them (`uv pip -q install`).
2. **Never read an option's value as a package.** `[a for a in args if not
   a.startswith("-")]` turns `cargo add serde --features derive` into a crate
   called `derive`, and — worse — a non-empty package list can switch off the
   lock-file scan, so the real lock file is never checked. Collect positionals
   with the same value-flag list.
3. **Build the value-flag list from the tool itself, not from memory**: its
   `--help`, and its source for aliases that help does not show (cargo's
   `--vers`, uv's `--constraint`). Options with an *optional* value
   (`[<VALUE>]` in clap/commander help) usually consume the next argument when
   it does not start with `-`. Many parsers also accept any UNIQUE PREFIX of
   a long option (Python's argparse and optparse by default, npm): expand
   those against the full list of long options — Boolean ones included —
   before consulting your value-flag list, or `--pyth 3.12` reads `3.12` as a
   package. Record the tool version you audited against.
4. **Report where the command acts** when its options move it: `working_dir`
   for a chdir-style option, `project_dir` for one that only moves project
   discovery, `lockfile_dir` for one that moves the lock file alone. Relative
   paths are resolved exactly as the tool resolves them — measure it; pnpm
   resolves `--lockfile-dir` against the process cwd even under `-C`. A
   command that installs into a directory besides the project (`pnpm deploy
   <dir>`) lists it in `install_dirs`. `resolve_sandbox_targets()` should then
   add that directory's install target to `scan_targets`, so it is scanned
   after the run and snapshotted for rollback. If the directories depend on
   which version of the tool runs (pnpm 8-9 install `-C a --prefix b` into
   `b`, 10+ into `a`), set `ambiguous_dirs`: the sandbox then refuses the
   command rather than scan one directory while the tool uses another.
5. **Mark global installs** (`global_install=True`, and `defer_to_lockfile`
   False): their lock file is not the current project's.
6. **Mark a named package that does not come from the public registry**
   (`PackageSpec.from_public_registry=False`): a git, URL or local-path spec
   is not the registry package of that name, and is not looked up there.
   Registry settings given on the command line (npm's `--registry`) go in
   `ProcessInstall.registries`. When where an installed copy came from cannot
   be told (`detect_new_packages()` reading a pnpm store id shortened past its
   source), set `PackageSpec.source_unknown=True` and leave
   `from_public_registry` True: it is still looked up by name, but risk-scored
   on its source alone, since the public package's popularity and age may not
   be that copy's.
7. **Say whether the command installs the newest version, and mark a named
   package whose spec has no version constraint.** Set
   `ProcessInstall.installs_newest=True` for a command that installs an
   unconstrained name at the newest version its registry publishes: a fresh
   install or add (`pip install`, `npm install -g`, `composer require`), not an
   update within an existing constraint (`npm update`, `pipx upgrade`, a
   project `npm install` that follows package.json and the lock file), nor a
   command with an option that can pick another version (a constraints file, a
   release cut-off, another index, an offline cache, a binary preference,
   pre-releases, a lowest resolution: `-c`, `--exclude-newer`, `--before`,
   `--min-release-age`, `--index-url`, `--offline`, `--prefer-binary`, `--pre`,
   `--prefer-lowest`). Where a tool has many such
   options, list the ones known to leave the choice alone and treat every other
   option as one that may not, as the pip, uv and pipx parsers do. In such a
   command, set `PackageSpec.bare=True` on a package named with no constraint
   (`pip install requests`, not `requests<2`). The OSV pre-flight queries an
   unpinned package without a version, which returns every advisory it ever
   had, so it judges a bare one's ordinary advisories at the registry's latest
   version (`latest_version_url()`), and an unconstrained line of a
   requirements file the same way when `installs_newest` is set. The runner
   withholds that judgement from every package of the command, named or listed,
   when a requirements file it reads has such an option line, or includes a
   file pre-flight does not read. Any other unpinned package with advisories is
   reported as "not checked against a version", never as vulnerable or clean; a
   malicious advisory blocks it either way. A name the same command also
   installs from elsewhere (a git URL, a wheel) must not be judged at the
   latest version, since the installer may install that copy instead: mark
   such a copy `from_public_registry=False` in `packages`, or, when it is not
   among them (pip's `name @ url`), list its name in
   `ProcessInstall.installed_elsewhere`, and the runner judges no requirement
   of that name at the latest version, on the command line or in a
   requirements file. Do not mark bare a name an alias installs another
   package under (npm's `x@npm:y`). Set `installs_newest=False` when the command installs a
   local directory, archive, URL or repository that does not say which project
   it is (`-e ./fork`, `fork.tar.gz`, npm's `user/repo`), which may be any of
   them. The runner also withholds the judgement for a name with another
   requirement that is not bare (a pin or a range), and reports a pin of a name
   the command also installs unpinned (however either spells it) as "not
   checked against a version" too. Requirements compete by the name they are
   installed under: for one installed under a name other than its package's
   (npm's `legacy@npm:lodash@4.17.20`), set `PackageSpec.installed_as` to that
   name, and it is judged beside the other requirements of that name, not of its
   package. Leave both False when unsure.

See the example plugin's `parse_process_install()` for the first five applied
to cargo.

**Optional `explicit_package_public(raw, parsed, project_dir) -> bool`.** Whether
a package named on the command line comes from the public registry, judged
from the registry the tool is configured with (its config files under
*project_dir*, the environment and `parsed.registries`). A package it answers
False for is not sent to the public advisory lookups or risk checks, as for a
lock-file entry with `from_public_registry=False`. Without the hook, or if it
raises, every named package is looked up.

#### Which directory each hook receives

Several hooks take a `cwd: Path` argument. When the command's own options
move it (rule 4 above), the runner passes the directory that hook needs rather
than the literal process cwd:

| Hook | Receives |
|------|----------|
| `prepare_sandbox_argv` | the effective **working** directory — relative argv paths (`-e ./pkg`) resolve against it, as the tool resolves them |
| `resolve_sandbox_targets`, `prepare_sandbox_env`, `post_run_scan_targets` | the **project** directory — where the command's environment lives |
| `sandbox_extra_ro_paths`, `sandbox_extra_write_paths`, `pre_run_check`, `configure_sandbox*` | the real process **cwd** — they reason about the sandbox's writable bind, which is always the cwd |

Moving the directory never widens what is writable: a path under a moved
project that lies outside the cwd stays read-only, so such an install fails
closed. The runner enforces this on canonical paths — `..` and symlinks are
resolved first — so a directory option such as `../elsewhere` or a symlinked
directory cannot pass as "inside the cwd".

#### `configure_sandbox_writable` (optional, contract v4)

```python
def configure_sandbox_writable(
    self,
    parsed: ParsedCommand | None,
    cwd: Path,
    flags: frozenset[str],
    targets: SandboxTargets,
) -> list[tuple[Path, Path]]:
```

Return `(src, dest)` pairs for writable bind mounts. Each *src* is a temporary directory you create; *dest* is where it is mounted inside the sandbox at the real path of the resource you are snapshotting. The runner owns cleanup of *src* after the sandbox exits — do not delete it yourself.

Use this when a flag needs a resource to be writable inside the sandbox but the real resource must not be modified (e.g. a credential store that requires a write lock to read). Create a temp dir with `tempfile.mkdtemp()`, copy the resource into it with `shutil.copytree`, and return the pair.

*parsed* is `None` in shell mode and for cross-namespace flags — guard with `if parsed is not None` if you need it.

Default returns `[]`.

**Example (uv credentials snapshot):**

```python
def configure_sandbox_writable(self, parsed, cwd, flags, targets):
    if "uv-auth" not in flags:
        return []
    creds_dir = Path.home() / ".local" / "share" / "uv" / "credentials"
    if not creds_dir.exists():
        return []
    tmp = Path(tempfile.mkdtemp(prefix="pa-uv-auth-"))
    shutil.copytree(creds_dir, tmp, dirs_exist_ok=True)
    return [(tmp, creds_dir)]
```

#### `post_run_new_env_targets` (optional)

```python
def post_run_new_env_targets(self, parsed: Any, parent: Path, names: list[str]) -> list[tuple[Path, Path | None]]:
```

An optional capability, not a `LanguageBase` member (same reasoning as `poll_only_cache_paths`). *parent* is one of the `SandboxTargets.env_parents` directories `resolve_sandbox_targets()` returned (pipx's venvs directory, where a venv whose name only the build tells can appear); *names* are the entries created there during the run. Return `(environment, scan target)` for each entry that is an environment, with `None` as the scan target for one that cannot be scanned safely (a link, say). The runner accepts only an environment directly under *parent* and a scan target inside it, scans each one after a successful run whatever else was scanned, and names everything it could not scan, along with `SandboxTargets.unscanned`, instead of reporting a clean post-install scan. A scan target whose whole environment is gone after the run fails it, unless that environment is one of `SandboxTargets.removable_envs` (the venvs `pipx manifest sync --prune` does not find in its manifest, read before the run) and every directory the run added beside it is scanned. Callers use `getattr` + `callable`; without it a directory where the run created entries is reported as not scanned.

#### `sandbox_hidden_home_paths` (optional)

```python
def sandbox_hidden_home_paths(self) -> list[Path]:
```

An optional capability, not a `LanguageBase` member (same reasoning as `poll_only_cache_paths`; adding one would break every plugin's structural check). Return paths (normally under `$HOME`) that a sandboxed command must not see unless a flag's writable bind (`configure_sandbox_writable`) provides them: credentials inside a directory that `home_ro_paths()` or the runtime allowlist exposes, such as uv's credential store inside `~/.local/share/uv` (#83). Callers use `getattr` + `callable`; a plugin without it hides nothing. Any iterable of `Path` or `str` is accepted (a `str` is coerced to a `Path`). Because the hook's job is hiding credentials, a failing hook refuses rather than hiding nothing: one that raises, returns something other than an iterable of paths (a bare `str` or `Path` included) or yields a non-path item makes the sandbox refuse the command, naming the plugin (`pa run` exits 1; `run_captured()` raises `CapturedRunError`).

Both isolations honour it. bwrap overlays each existing directory with an empty tmpfs after every read-only and writable directory bind, at its resolved path and at its place inside any bound entry whose target contains it, so a symlinked parent cannot show it under another name; an entry that resolves to or into it (a subdirectory or a single file of the store) is left out, with a warning; a writable bind whose destination is that directory is mounted at each of those names. Container isolation leaves it out of the fresh home.

#### `pa fix` adapters (optional): `fix_adapters`, `is_read_only_command`, `is_scratch_command`

`pa fix` plans upgrades through package-manager **adapters** that a plugin
supplies. Three optional hooks, all found with `getattr` + `callable` (they are
not `LanguageBase` members and need no contract-version bump):

```python
def fix_adapters(self) -> list[FixAdapter]:
    """The plugin's pa fix adapters (one per package manager). Import them
    inside the method, so loading the plugin does not load pa fix."""

def is_read_only_command(self, argv: list[str]) -> bool:
    """True only for commands that change nothing (trial resolves, exports).
    SandboxRunner.run_captured() runs a command in the project directory only
    when the plugin that owns argv[0] (via process_names()) answers True."""

def is_scratch_command(self, argv: list[str]) -> bool:
    """True only for trial commands that write, and are therefore safe only in
    a disposable copy of the project's files. run_captured(scratch=True) runs
    them with the copy as the only writable path, and only on True."""

def scratch_write_files(self, argv: list[str], cwd: Path) -> list[Path]:
    """Files outside the copy a scratch command opens read-write in place
    (a pipx app's trial: its lock). Raising refuses the command."""

def scratch_transient_dirs(self, argv: list[str], cwd: Path) -> list[Path]:
    """Directories a scratch command keeps records of its own in while it
    runs (pipx 1.19.3's runpip: its venvs directory, even for a dry run).
    The command writes a private copy of each, with every entry the real
    directory holds bound read-only over it; nothing is carried back.
    Raising refuses the command."""
```

Both command hooks must accept an exact, closed form (subcommand, every
option, every argument's shape) and reject everything else — including options
the tool adds later. A hook that raises is treated as False. The uv adapter
uses only `is_read_only_command` (`uv lock --dry-run …`, `uv export --frozen …`);
the npm adapter uses only `is_scratch_command` (`npm install [name@x.y.z …]` or
`npm update <name …>`, each with exactly `--package-lock-only --ignore-scripts
--no-audit --no-fund`).

`pa fix --tools --uv` does not discover its adapter through `fix_adapters()`:
it builds one `UvToolFixAdapter` (`packagealert/languages/python_fix/uv_tool.py`)
per uv tool environment `pa scan-tools` finds, whose "lock file" is the tool's
`uv-receipt.toml`, and hands it to the same planning and verification. Its
trial is `uv pip install --dry-run --upgrade --python <tool venv>/bin/python`
followed only by the receipt's carried-over options, requirements and `-e REQ`,
which the Python plugin's `is_read_only_command` accepts in that exact form. A
local requirement's directory (`-e /src/app`, `name @ file:///src/lib`, a `git+file://`
repository), and a local `--find-links`, `--index-url` or `--extra-index-url` directory, is bound
read-only for that trial, and for the `uv tool install --force` reinstall, through
`sandbox_extra_ro_paths`, subject to `sandbox.editable_roots` like any other
extra path; `sandbox_extra_write_paths` makes a `--with-editable` source writable,
as it does an `--editable` one. `--apply` does not use the file-writing members
below: the adapter's `apply_argv(plan)` reinstalls the tool through `pa run`
(see `cli/fix_tools.py`).

`pa fix --tools --pipx` likewise builds one `PipxAppFixAdapter`
(`packagealert/languages/python_fix/pipx_app.py`) per pipx app, whose "lock
file" is the app's `pipx_metadata.json`. Its trial is `pipx runpip <app> install
--dry-run --no-input` (not `--quiet`: pip prints a conflict's cause on stdout only at
its default verbosity), the app's carried-over index options, then `-r
reqs.txt -c cons.txt --report report.json` in one directory of the scratch root,
then only `name==version` pins: the Python plugin's `is_scratch_command` accepts
that exact form (`pipx_app.is_trial_command()`), and only when the files are in
the trial's own scratch copy. The main package reaches pip only through those
files, since `runpip` rewrites `pipx_metadata.json` when a positional argument
names it. A dry run writes no record, so the pins stay positional there; under
pipx 1.19.3 it still writes a `.txn` record in `venvs/`, of which
`scratch_transient_dirs()` gives it a private, discarded copy. A local or editable app's checkout, and a local injected package, is
built in place by pip, so `sandbox_extra_write_paths` binds it writable (under
`sandbox.editable_roots`, and only a directory with a `pyproject.toml`, `setup.py` or
`setup.cfg`: `pipx_app.checkout_problem()`) with its repositories read-only. The adapter sets
`drift_pinned_by`: its command pins what the app's own requirements move with nothing pinned,
so a major or too-young version there holds the fix rather than only being reported. An app
installed from a lock file (metadata 0.13's `lock_file`) is held, and the longest recorded
`cooldown_days` reaches the trial and the fix as `--uploaded-prior-to P<n>D`.
pipx 1.19.3's `runpip` also rewrites the record of each package a positional spec
names, so the fix reads its pins from a file with `-r`, the main package never
named: `apply_argv(plan)` prints `pipx runpip <app> install -r <pins file>` naming
a file pa keeps (`~/.local/share/package-alert/fix-pins/`), and `--apply` runs
`run_argv(plan, cwd)`, the same command reading a copy written into its empty
working directory (the only one the sandbox shows), through `pa run`, sharing `apply_tool()` with the uv tool adapter through
the `ToolApplyTarget` protocol in `cli/fix_tools.py`.

| Adapter | Lock file | Trial | `--apply` |
|---------|-----------|-------|-----------|
| uv | `uv.lock` | `uv lock --dry-run`, read-only in the project | the lock update in a scratch copy, then `uv sync --locked` |
| npm | `package-lock.json` | `npm install --package-lock-only …` in a scratch copy | the same in a scratch copy, then `npm install` |
| uv tool | the tool's `uv-receipt.toml` | `uv pip install --dry-run --upgrade --python <tool venv>`, read-only | `uv tool install --force …` (or `uv tool upgrade`) through `pa run`, with the whole tool backed up and restored on failure |
| pipx app | the app's `pipx_metadata.json` | `pipx runpip <app> install --dry-run --report …` with the app's requirements in files in a scratch copy, the venv read-only | `pipx runpip <app> install -r <pins file>` through `pa run` (shared libraries read-only), with the app's venv backed up and restored on failure |

An adapter (`packagealert/remediate/adapter.py`, `FixAdapter`) holds no
policy: planning, verification and output are shared. It provides:

| Member | Purpose |
|--------|---------|
| `name`, `ecosystem`, `lockfile_name` | non-empty strings; `ecosystem` is the OSV/registry ecosystem (`"PyPI"`, `"npm"`) and selects the name normalisation for `--allow-major` |
| `find_lockfile(root) -> Path \| None` | the lock file this manager uses in *root*, or None |
| `load_graph(lockfile) -> DependencyGraph` | members, direct dependencies, edges, every locked version, non-registry names (and `local_source`: names installed from a local checkout, held as `local source`); raise `LockfileError` (with the reason) for an unusable lock — `pa fix` exits 2 |
| `locked_packages(lockfile) -> list[PackageSpec]` | the versioned packages to check against OSV, **named exactly as the graph names them** (the planner compares the two directly) |
| `commands(plan, project_dir=None, sync_flags=()) -> list[list[str]]` | the printed commands; with *project_dir* they must work from any directory; with `plan.separate`, only the first item's |
| `probe_argv() -> list[str]` | the command a trial runs, used to authorise the sandbox before any trial |
| `async trial(pins, floats, run, *, force=(), lowest=None) -> TrialResult` | resolve with *pins* (`(name, version)`) held exactly, *floats* free to move and *force* the pins (`(name, target)`, not names: a package may be pinned once per major line) to pin past their parents; *lowest* maps a pin, `(name, target)`, to the lowest vulnerable locked version it is meant to move (accept it; an adapter whose pins move one copy can ignore it); status `resolved` (with `changes`), `blocked` (with a `Blocker(parent, constraint, parent_version=None)` when known; the hold reads "<parent> [<version>] requires <constraint>") or `inconclusive` — anything unreadable must be `inconclusive`, never `resolved` |

Optional members:

- `can_force: bool = False` — `trial()` honours `force`. When a transitive pin
  is blocked and no parent upgrade passes, verification tries one forced trial
  and plans it labelled `overrides <pkg> to <version> under <parent>` only if
  it passes every check.
- `pins_every_copy: bool = False` — a pin moves every locked copy of the
  package, so a package locked at several versions is planned as one item
  (otherwise it is held as `multiple versions`). `trial()` must then report a
  copy left below the target as `blocked` by the parent holding it (or
  `inconclusive` for a forced pin). Verification passes such an adapter
  `lowest` (each planned item's `(package, target)` mapped to its lowest
  vulnerable copy, parents not included); only copies from that copy's major
  line up to the target are the pin's to move, and a forced pin that moves a
  copy from a major line no pin of that package covers must be `inconclusive`.
  A transitive package locked on several major lines is planned once per
  line, so a trial can pin one package at several targets. A transitive pin
  with no `lowest` entry is a parent upgrade. `force` and `lowest` are passed only when
  non-empty, and `lowest` only to a `pins_every_copy` adapter.
- `transitive_majors_ok: bool = False` — the manager moves a transitive
  package only within its dependents' declared ranges, so a major bump of one
  is what the upgraded package asks for: only a major bump of a direct
  dependency holds a fix.
- `yanks_from_registry: bool = False` — the manager reports no yanks, so
  `pa fix` looks up each version a resolved trial installs through the
  plugin's yank hooks. The trial must then list in `TrialResult.non_public`
  every `(name, version)` it installs of which no copy comes from the public
  registry; those are not looked up (one public copy is enough for the lookup).
- `TrialResult.companions` — `(name, version)` pins a trial added to the ones
  it was asked for because the printed commands need them too (npm: a direct
  dependency the trial moved whose peer range rejected a pin, named so npm does
  not warn that it overrode that range). Verification
  records them as upgrades the fix needs, so they are printed, combined and
  checked like a parent upgrade.
- `async baseline(run) -> TrialResult | None` — what re-locking the
  project changes with nothing pinned (an out-of-date lock file: an unmet
  peer dependency, say), as a `resolved` result (with `yanked` and
  `non_public` as for a trial; a `yanks_from_registry` adapter's drift gets
  the same registry lookup), or None when that cannot be checked. Every printed
  command makes these changes too, so trials are judged against this
  baseline rather than the lock as committed; the plan reports them as lock
  drift, and one that downgrades, adds an advisory or installs a yanked
  version holds every item whose trial leaves it in place (a fix that moves
  the package off that version is not held for it). A trial judged against the baseline may leave a
  dependent on the version the project already has instead of the
  baseline's upgrade: that is not a downgrade, so it goes in
  `TrialResult.declined` rather than `changes`, and holds the item only when
  the kept version has an advisory the baseline's version does not. Only an
  unchanged version is exempt: one between the project's version and the
  baseline's is newly installed, so it is also an `update` in `changes`
  (from the project's version), where the cooldown and yank checks see it.
- `async parent_upgrade(parent, package, target, run) -> tuple[str, str] | None` —
  the lowest release of *parent* above its locked one whose declared range
  for *package* admits *target*, with that range; None when there is none or
  it cannot be found out. When a blocked item's parent cannot move within its
  own declared range and no forced pin passes, verification pins the parent
  at that release (forcing the item too when the parent alone leaves it
  behind). A new major release of the parent is held unless allowed, naming
  the parent for `--allow-major`.
- `parallel_trials: int = 1` — how many items `pa fix` may verify at once
  (capped at 8). Set it above 1 only when concurrent `trial()` calls cannot
  interfere: each must resolve in its own scratch copy, and the manager's
  cache must be safe for concurrent processes. An item's own trials still
  run in sequence, and the plan keeps its order.
- `async cadences(names) -> dict[str, str | None]` — label held major upgrades
  (`"every-release"`, `"calendar"`).
- `async sync_selection(project_dir, run) -> SyncSelection` — flags for the
  printed sync command, so it keeps what the environment has installed.

`trial()` runs commands only through its `TrialRunner`:

- `run.project_dir` — the project; read it, never write it.
- `await run.read_only(argv) -> CommandResult` — a read-only command in the
  project directory (approved by `is_read_only_command`).
- `await run.in_copy(files, argvs, edit=None) -> CopyResult` — copies the named
  project-relative *files* (missing ones and symlinks are skipped) into a fresh
  directory under `~/.cache/package-alert/fix-scratch/`, calls `edit(copy_dir)`
  in Python, runs each argv there (approved by `is_scratch_command`), stopping
  after the first that fails or times out, and returns each result plus every
  copied file's content afterwards (None if gone). The copy is always removed.

Both run in the sandbox with the project's `.pa-run.toml` flags and
environment allowlist. Read the outcome from files, not from the tool's
printed summary, unless that summary is a documented interface: re-record the
adapter's fixtures on every tool upgrade (see `tests/fixtures/uv_trial/`,
`tests/fixtures/npm_trial/` and `tests/fixtures/pip_trial/`).

---

## Writing an In-Tree Module

In-tree modules live in [`packagealert/languages/`](packagealert/languages/). Use [`python.py`](packagealert/languages/python.py) as the reference implementation.

1. Create `packagealert/languages/<name>.py` implementing all contract methods.
2. Set `contract_version = CURRENT_CONTRACT_VERSION`.
3. Register it in `registry.load()` in [`registry.py`](packagealert/languages/registry.py).
4. Write tests in `tests/unit/languages/test_<name>.py` covering every method.

### Reading files an install controls

Lock files, a package's own manifests and source, cache entries and environment metadata (`pyvenv.cfg`, `RECORD`, `installed.json`) can all be rewritten by the install or the code it runs, and a FIFO left at such a path blocks a plain `read_text()` / `open()` forever: the daemon, `pa run`'s post-install stage or `scan-project` would hang. Read them through `packagealert.safe_read` (`read_bytes()`, `read_text()`, `open_regular()`), which opens with `O_NONBLOCK` and reads only a regular file, raising `NotARegularFile` (an `OSError`) for anything else, so a handler that already treats `OSError` as "unreadable" needs no change. Pass `follow_symlinks=False` for a path inside an install tree that must not lead elsewhere. In-tree, `tests/unit/test_safe_read.py` fails on any raw read in the language modules, the lock and archive parsers, the cache monitor and the sandbox runner.

---

## Writing an External Plugin

External plugins are auto-discovered at startup via Python entry points.

See [Contract Version](#contract-version) above: unlike in-tree modules, an external
plugin must declare `contract_version` as a fixed integer literal matching what it has
actually implemented, not `CURRENT_CONTRACT_VERSION`.

### 1. Implement the contract

```python
# my_ruby_plugin.py
from pathlib import Path
from typing import Any
import httpx
from packagealert.languages.base import (
    MAX_TOP_PACKAGES,
    PackageMetadata,
    PackageSpec,
    PreRunResult,
    SandboxPaths,
    SandboxTargets,
    ShellEnvironment,
    Snapshot,
    normalise_package_name,
)


class RubyLanguage:
    name = "ruby"
    ecosystems = ["RubyGems"]
    process_names = ["gem", "bundle", "bundler"]
    # A hardcoded literal — the highest contract version this plugin has
    # actually implemented and verified, NOT an import of
    # CURRENT_CONTRACT_VERSION. This plugin is released independently of
    # package-alert, so nothing keeps its declared version in sync with a
    # future contract bump; only bump this by hand once you've implemented
    # whatever that version adds.
    contract_version = 5

    def parse_process_install(self, args: list[str]) -> ProcessInstall | None:
        # Implement per "Parsing process arguments" — returning None for an
        # install means it runs with no sandbox and no pre-flight.
        return None

    def parse_lockfile(self, path: Path) -> list[PackageSpec]:
        return []

    def inspect_package(self, path: Path) -> PackageMetadata | None:
        return None

    def cache_paths(self) -> list[Path]:
        return []

    def classify_cache_file(self, path: Path) -> PackageMetadata | None:
        return None

    def heuristics(self):
        return []

    def lockfile_patterns(self) -> list[str]:
        return ["Gemfile.lock"]

    def detect_installed_packages(self, root: Path) -> list[PackageMetadata]:
        return []

    def sandbox_paths(self) -> SandboxPaths:
        return SandboxPaths()

    def sandbox_env(self) -> list[str]:
        return [
            "GEM_HOME", "GEM_PATH",
            "BUNDLE_PATH", "BUNDLE_WITHOUT",
            "RUBYGEMS_HOST",
        ]

    def top_packages_url(self) -> str | None:
        return "https://rubygems.org/api/v1/downloads.json"  # implement me

    async def fetch_top_packages(self, client: httpx.AsyncClient, url: str) -> list[str] | None:
        resp = await client.get(url)
        resp.raise_for_status()
        # Adapt to your registry's actual response shape:
        gems = resp.json()  # e.g. [{"name": "rails", ...}, ...]
        return [normalise_package_name(g["name"]) for g in gems[:MAX_TOP_PACKAGES]]

    def top_packages_fallback(self) -> list[str]:
        return ["rails", "sinatra", "devise", "pundit", "rspec"]

    def publication_date_url(self, name: str, version: str) -> str | None:
        # Return the registry API URL for the publication date of this version.
        # Used by the cooldown policy. Return None to opt out.
        return f"https://rubygems.org/api/v1/versions/{name}.json"  # implement me

    def publication_date_parse(self, data: object, version: str | None) -> float | None:
        # Parse the response from publication_date_url() into a Unix timestamp.
        # RubyGems' versions.json returns a JSON array at the root (not an
        # object), which is exactly why this hook is typed `object` rather
        # than `dict` — narrow with isinstance before use, as here.
        for entry in data if isinstance(data, list) else []:
            if entry.get("number") == version:
                created_at = entry.get("created_at")
                if created_at:
                    from datetime import datetime
                    return datetime.fromisoformat(created_at).timestamp()
        return None

    def osv_ecosystem(self) -> str | None:
        return "RubyGems"

    def normalise_name(self, name: str) -> str:
        return name.lower()

    def package_manager_names(self) -> list[str]:
        # Binaries to wrap as shell functions and shim in project bin dirs.
        return ["gem", "bundle", "bundler"]

    def project_shim_names(self) -> list[str]:
        # Subset of package_manager_names() to shim in project bin dirs.
        # Exclude tools that manage global state or self-update.
        return ["bundle", "bundler"]

    def interpreter_names(self) -> list[str]:
        # Runtime interpreter names that may invoke package managers indirectly.
        # Ruby has no standard -m style invocation, so this is empty.
        return []

    def project_bin_dirs(self, root: Path) -> list[Path]:
        # Return bin/ directories within root that contain this language's tools.
        p = root / "vendor" / "bundle" / "bin"
        return [p] if p.is_dir() else []

    def latest_version_url(self, name: str) -> str | None:
        return f"https://rubygems.org/api/v2/rubygems/{name}/versions/latest.json"

    def latest_version_parse(self, data: object, name: str) -> str | None:
        # Adapt to your registry's actual response shape. Narrow first: data
        # is `object`, not `dict` — this endpoint happens to return a JSON
        # object, but the contract does not guarantee that for every registry.
        if not isinstance(data, dict):
            return None
        return data.get("version") or None

    def prepare_sandbox_argv(self, argv: list[str], cwd: Path) -> list[str]:
        # Override if any arguments need canonicalisation before entering the sandbox.
        return argv

    def sandbox_extra_ro_paths(self, argv: list[str], cwd: Path) -> list[Path]:
        return []

    def sandbox_extra_write_paths(self, argv: list[str], cwd: Path) -> list[Path]:
        return []

    def pre_run_check(self, parsed: Any, cwd: Path, flags: frozenset[str] = frozenset()) -> PreRunResult:
        # parsed is a ParsedInstall (not ProcessInstall) — see contract docs for fields.
        # Return PreRunResult(ok=False, message=...) to block, or PreRunResult(ok=True) to allow.
        # flags contains namespace-stripped capability names (e.g. "ssh-keys", not "ruby:ssh-keys").
        return PreRunResult(ok=True)

    def resolve_sandbox_targets(self, parsed: Any, cwd: Path) -> SandboxTargets:
        # parsed is a ParsedInstall — see contract docs for fields.
        # Return scan targets and writable dirs for this ecosystem's install.
        return SandboxTargets()

    def prepare_sandbox_env(self, parsed: Any, cwd: Path, env: dict[str, str]) -> list[Path]:
        # parsed is a ParsedInstall — see contract docs for fields.
        # Mutate env in-place; return extra paths to bind writable.
        return []

    def shell_environment(self, cwd: Path) -> ShellEnvironment:
        # Return shell session environment for interactive shells.
        return ShellEnvironment()

    def post_run_scan_targets(self, parsed: Any, cwd: Path) -> list[Path]:
        # parsed is a ParsedInstall — see contract docs for fields.
        # Override if the package manager creates its install directory during the run.
        # Return [install_root, scan_target] so rollback removes the whole tree and
        # new-package detection diffs the right subdirectory.
        return []

    def resolve_package_dir(
        self,
        package_name: str,
        project_path: Path | None,
        site_packages_dir: Path | None,
        version: str | None = None,
    ) -> list[Path]:
        # Return every directory where package_name was extracted after install,
        # so the daemon can run file-content heuristics against them.
        # Return [] if no directory can be determined for this ecosystem.
        #
        # Accept `version` even if you do not use it, so the signature matches the
        # contract version you declare. Bundler installs one version per gem at a
        # given path, so the name alone identifies the tree here — but a layout
        # where two environments can hold different versions of one package must
        # match it, or heuristics inspect the wrong source.
        if project_path is None:
            return []
        return [project_path / "vendor" / "bundle" / "ruby" / package_name]  # example

    def resolve_package_dir_manifest_warning(
        self,
        package_name: str,
        project_path: Path | None,
        site_packages_dir: Path | None,
        version: str | None = None,
    ) -> str | None:
        # Bundler resolves a direct, unambiguous path above with no manifest
        # file to parse — nothing here can be corrupted the way PyPI's RECORD
        # can, so there is nothing to warn about. Override this only if your
        # resolve_package_dir consults a manifest that could plausibly be
        # crafted or corrupted to evade heuristics.
        return None

    def snapshot(self, install_root: Path) -> Snapshot:
        return Snapshot({})

    def detect_post_install(self, before: Snapshot, after: Snapshot) -> list[PackageSpec]:
        return []
```

### 2. Declare the entry point

In your package's `pyproject.toml`:

```toml
[project.entry-points."package_alert.languages"]
ruby = "my_ruby_plugin:RubyLanguage"
```

### 3. Install and verify

```bash
uv add my-ruby-plugin      # or: pip install my-ruby-plugin
package-alert config-show     # "ruby" should appear in loaded languages
```

---

## Example plugin: Rust / Cargo *(incomplete)*

[`examples/package-alert-rust/`](examples/package-alert-rust/) is a working but
incomplete language plugin for the Rust ecosystem (Cargo / crates.io). It is
provided as a reference implementation and a starting point — not for production use.

### What works

| Mechanism | Status |
|-----------|--------|
| Entry-point wiring | ✅ loads correctly; visible in `package-alert languages list` |
| `scan-project` | ✅ parses `Cargo.lock` and returns all crates with versions |
| Process detection | ✅ recognises `cargo add` (defers to lockfile) and `cargo install` (a global install), behind leading options (`-q`, `--color`, `+toolchain`), without mistaking option values for crates; reports `-C` / `--manifest-path` |
| `scan-cache` | ✅ walks `~/.cargo/registry/src` via `Cargo.toml` pattern |
| Typosquatting baseline | ✅ fetches top-100 crates from crates.io API; has static fallback |
| Snapshot diffing | ✅ diffs `Cargo.lock` before and after an install |

### Known gaps

- **`detect_installed_packages()`** returns nothing — needs to parse `~/.cargo/.crates.toml`
- **`classify_cache_file()` can false-positive** on workspace members and path-dependency `Cargo.toml` files that are not registry crates
- **No heuristics** — `build.rs` (Rust build scripts) are the primary supply-chain attack surface and are not yet flagged
- **Version requirements are only approximated** — an exact `cargo install ripgrep@14.1.0` / `--version 14.1.0` is pinned and an operator form (`^14.0`, `~1.2`, a partial `1.0`) is treated as unpinned, but `cargo add serde@1.0.38` is pinned too, although `cargo add` reads a bare version as the caret requirement `^1.0.38` (only `serde@=1.0.38` is exact there); and the exact-version check matches a prefix, so a compound requirement such as `1.2.3,<2` is taken as exact
- **Workspace lock files** — `cargo add` in a workspace member updates the workspace root's `Cargo.lock`, which is not discovered
- Parser coverage lives in `tests/unit/test_example_rust_plugin.py`

### Install and test manually

```bash
# Install into the package-alert dev environment
pip install -e examples/package-alert-rust
# or with uv:
uv pip install -e examples/package-alert-rust
```

**Verify it loaded:**

```bash
package-alert languages list        # should include a "rust" row
package-alert languages info rust   # shows ecosystems, process names, lockfile patterns
```

**Test `scan-project`:**

```bash
cd /path/to/a/rust/project   # must have Cargo.lock
package-alert scan-project
```

Expected: crates listed under `cargo (Cargo.lock)`.

**Test process monitoring** (daemon must be running):

```bash
package-alert daemon &
cd /path/to/a/rust/project
cargo add serde
```

Expected: daemon log shows `Tracking cargo install pid=<N>`, then scans `Cargo.lock` on exit.

**Test typosquatting detection:**

```bash
package-alert query serd --ecosystem crates.io
```

Expected: `typosquat` signal in the risk report (close match to `serde`).

**Uninstall:**

```bash
pip uninstall package-alert-rust
```

---

## Surfacing Errors and Warnings to the User

package-alert routes plugin output to the terminal in three ways. Choose the right one based on severity and timing.

### 1. Block the run with an error — `pre_run_check`

Return a `PreRunResult(ok=False, message=...)` from `pre_run_check()`. The runner prints `message` in **bold red** and exits 1 before the sandbox starts. Use for hard pre-conditions that cannot be satisfied (e.g. wrong virtualenv active, a required capability flag is missing).

If blocking because a specific flag is needed, populate `required_flag` with the flag name (e.g. `"python:ssh-keys"`) — this is included in diagnostics.

```python
from packagealert.languages.base import PreRunResult

def pre_run_check(self, parsed, cwd, flags=frozenset()):
    if "ssh-keys" not in flags:
        return PreRunResult(
            ok=False,
            message="✗ Cannot proceed: SSH keys required.\nFix: re-run with --flags python:ssh-keys.",
            required_flag="python:ssh-keys",
        )
    return PreRunResult(ok=True)
```

> **Legacy plugins**: older contract v1/v2 plugins may declare `expose_ssh_keys` as a positional parameter. The runner detects this via `inspect.signature` and passes it accordingly, but emits a `DeprecationWarning` on load. Remove `expose_ssh_keys` from your signature and use `flags` instead.

### 2. Block sandbox env setup — `SandboxEnvError`

Raise `SandboxEnvError` from `prepare_sandbox_env()` when a condition is only detectable after env setup (e.g. no virtualenv found for bare `pip install`). The runner prints the message in **bold red** and exits 1.

```python
from packagealert.languages.base import SandboxEnvError

def prepare_sandbox_env(self, parsed, cwd, env):
    if not can_proceed:
        raise SandboxEnvError("✗ <reason>.\n<how to fix>.")
    return []
```

### 3. Warn about degraded coverage — `warnings` field

Add strings to `SandboxTargets.warnings` (from `resolve_sandbox_targets`) or `ShellEnvironment.warnings` (from `shell_environment`) when something goes wrong that reduces scan or rollback coverage but should not abort the run. The runner prints each message in **bold yellow** immediately after the hook returns, regardless of log level.

Always pair with `log.warning()` so the message also appears in the log file.

```python
def resolve_sandbox_targets(self, parsed, cwd):
    targets = SandboxTargets()
    if problem_detected:
        msg = "⚠ <what failed> — <what won't work as a result>."
        log.warning(msg)
        targets.warnings.append(msg)
    return targets
```

### What NOT to use

- `log.warning()` alone — only visible if the user sets an appropriate log level with `-v`.
- `log.debug()` — invisible to users entirely; reserve for internal diagnostic detail.
- Printing to stdout directly — bypasses Rich formatting and may not flush correctly.

---

## Contract Version Changelog

| Version | What changed |
|---------|-------------|
| 1 | Initial contract. All methods listed above. `publication_date_url`, `package_manager_names`, `interpreter_names`, `latest_version_url`, `latest_version_parse`, `prepare_sandbox_argv`, `sandbox_extra_ro_paths`, `sandbox_extra_write_paths`, and `post_run_scan_targets` added as optional methods with default no-op implementations (no version bump required). |
| 2 | `SandboxTargets` and `ShellEnvironment` dataclasses added. `pre_run_check`, `resolve_sandbox_targets`, `prepare_sandbox_env`, `shell_environment`, `resolve_package_dir`, and `interpreter_shim_script` added as optional hooks with default no-op implementations (no version bump required for existing plugins). `interpreter_shim_script(real, pa)` lets language modules supply their own interpreter shim script; the default returns None (plain passthrough shim). |
| 3 | Added `popularity_ecosystem() -> str | None` optional hook. Plugins returning `None` (the default) are unaffected; implement to enable popularity dampening for your ecosystem. Added `PreRunResult` dataclass (`ok`, `message`, `required_flag`). `pre_run_check` now accepts a `flags: frozenset[str]` parameter and returns `PreRunResult` instead of `str | None`; the `expose_ssh_keys: bool` parameter is deprecated. Added `configure_sandbox(parsed, cwd, flags, targets, home_ro, sandbox_env) -> None` hook for flag-driven sandbox configuration; default is a no-op. |
| 4 | Added optional `configure_sandbox_writable(parsed, cwd, flags, targets) -> list[tuple[Path, Path]]` hook. Default returns `[]`. Runner collects `(src, dest)` pairs from all active language modules, binds them writably into the sandbox, and deletes *src* in a `finally` block after the sandbox exits. Use for resources that require write access inside the sandbox but must not be modified on the host (snapshot pattern). |
| 5 | Moved ecosystem-specific registry-response parsing out of core modules and onto the contract, so adding a language no longer requires editing core code. Added three optional hooks: `publication_date_parse(data, version) -> float \| None` (parses the reply from `publication_date_url()`; **without it the cooldown policy cannot determine package age and fails open, never blocking or prompting**), `osv_ecosystem() -> str \| None` (the name OSV.dev uses, e.g. `"PyPI"`; without it advisory matching falls back to the raw ecosystem string and upgrade advice may be empty), and `normalise_name(name) -> str` (name-equality rules for advisory matching; defaults to lowercasing, PyPI overrides with PEP 503 collapsing). Plugins declaring v4 or earlier receive shims reproducing their previous behaviour exactly, so no plugin breaks — but implementing `publication_date_parse` is strongly recommended if you implement `publication_date_url`. Also added an optional 4th parameter to `resolve_package_dir`: `version: str \| None = None`. Declare it however you like — `version=None`, `*, version=None`, or absorb it with `**kwargs`; callers inspect the signature and pass it by keyword unless only positional passing is possible (positional-only parameters or a bare `*args`). Whether you *use* it depends on your install layout: one directory per package name (npm's `node_modules`, Composer's `vendor/`) needs no version check, since a second version cannot occupy the same path; layouts where several environments under one project can each hold a different version (Python venvs) must match it. Accept the parameter either way, so the signature matches the contract you declare. When given it **must** be matched as well as the name: a caller may search several environments — `scan-project --scan-installed` aggregates packages across every venv it finds — and two of them can hold different versions of the same package. Matching on name alone returned whichever environment was searched first, so heuristics inspected the wrong source tree and a malicious version was scored against a benign one. Return `[]` rather than a name-only match when the requested version is absent. No shim is required for the `version` parameter itself: callers inspect the signature and omit the argument for plugins that predate it, preserving the previous name-only behaviour. **`resolve_package_dir`'s return type is `list[Path]`, not `Path \| None`** — `[]` replaces `None` as the "not resolvable" case. A single directory is not always a distribution's whole footprint: a PEP 420 namespace package (`google-auth`) can own more than one subdirectory (`google/auth/`, `google/oauth2/`) of a shared root it does not exclusively own, and returning that shared root hands heuristics every sibling distribution's files too. Every directory returned must belong to *this* distribution and no other's. Unlike the parameter addition, this **does** require a shim: a plugin declaring contract version 4 or earlier whose `resolve_package_dir` still returns a bare `Path` or `None` is adapted automatically — its return value is wrapped (`None` → `[]`, `Path` → `[Path]`) by calling through to the plugin's real implementation, so the plugin's own resolution logic still runs and only the return shape changes. A plugin declaring `contract_version = 5` (or a later value, once one exists) must implement `list[Path]`/`[]` itself; the adapter only covers plugins declaring a version below the one at which this changed. Also added an optional fourth hook, `resolve_package_dir_manifest_warning(package_name, project_path, site_packages_dir, version=None) -> str \| None`, called alongside `resolve_package_dir` on the matched distribution: without it, `resolve_package_dir` correctly refusing to guess a directory for a manifest it cannot trust (e.g. PyPI's RECORD present but unparseable — a shape a legitimate build tool essentially never produces) is indistinguishable from an ordinary clean scan, silently downgrading a probable evasion attempt to "nothing to report." A non-`None` return becomes an undampened `unverifiable_manifest` risk signal. Plugins declaring v4 or earlier are shimmed to return `None` unconditionally; most in-tree implementations (npm, Composer) have no manifest file to distrust and also return `None` unconditionally by design, not merely by the shim. |
