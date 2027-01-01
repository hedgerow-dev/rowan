"""Dependency CVEs: v1's SCA pass behind the v2 schema, with v2's call resolver for
reachability and v2's walks for exploitability.

v1's SCA pass, vendored as rowan2.sca.SCAPass, parses the manifests and lockfiles,
asks osv.dev about each package and matches versions; its CVE findings are mapped onto
v2 findings here. Its EPSS, typosquat, install-hook and phantom-dependency checks were
not vendored.

Checking sends package names and versions to osv.dev, so it runs only when asked
(`rowan scan --sca`). Without it the `dependencies` coverage entry records
`skipped_reason="offline_network_disabled"` with zero parsed or failed files:
nothing is parsed and nothing touches the network. With it, a manifest that cannot
be parsed is a coverage gap.

An advisory's vulnerable functions come from rowan2.vulndata when it is installed,
else from what the OSV record holds (`_symbols`): the symbols it lists for the package
(confidence high) and the qualified names in its text (confidence low). A call site
counts only when v2's resolver resolved its callee to one of them, or to a method or
the constructor of a class one of them names, and only a symbol from structured data
may name a class: a class named in prose matches nothing but its `__init__`.
The pack also lists, per advisory, the package's public functions that reach one of
them through the package's own calls (source "callgraph", with `via`, the calls down to
it): a call to one counts the same way, and the finding's note gives that path.

Evidence tier, per advisory, best first:

* taint-flow: a real source (http_input, tool_param, llm_output, file, or, for
  Python, a store some tainted write fills) reaches an argument of such a call, in
  the file or across files (rowan2.crossfile.dep_flows, the walks the class rules
  use, in the call's own language), and no guard on the value stops it. Rule
  `dep-taint.<advisory>.<source kind>`, the advisory's CWE and severity. Which
  argument is the dangerous one is not known (assumption vulnerable-argument-unknown),
  and a function named only by the advisory's text is vulnerable-function-inferred.
* artifact-verified: such a call exists but no untrusted input was found reaching
  it. Called is not exploitable, so the rule's base is the advisory's severity capped
  at high, less one level for untrusted-input-not-shown: medium at most, which is
  never below pattern-only for a high or critical advisory. A known-malicious package
  (OSV's MAL- feed) pinned to a version the advisory lists is artifact-verified too.
* pattern-only, which the schema caps at medium: no resolved call reaches the
  function, only v1's per-package map of risky APIs matched (the package is in use,
  but that says nothing about this CVE), no function is known, the package is not
  PyPI, Go or npm, or the version is not pinned (version-unpinned: the installed version may
  not be affected, so a call to the function is no proof). A taint flow into the
  function keeps its tier with an unpinned version, since the flow is computed, but
  version-unpinned costs it a level: medium at most. Only the repo's calls are
  resolved: when a lockfile shows other packages depend on the vulnerable one
  (uv.lock, poetry.lock), the note says they may call it, since no call from the
  repo is not no call at all.

The canonical advisory id (its first CVE alias, else its own id) is in the rule, so a
finding's id names the vulnerability and does not change with the rest of OSV's data.

With --sca a manifest is also compared with the lockfile beside it (_lock_drift): a
direct dependency the lockfile does not list installs unpinned, and one it pins outside
the declared range shows the lockfile is stale. That reads local files only, but stays
under --sca with the rest: without it nothing in the manifests is parsed.

With --sca the output also depends on osv.dev's data at scan time, so the manifests
are hashed into input_hash (input_hash below), but advisories can still change.
"""

import ast
import hashlib
import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path, PurePosixPath

from rowan2 import opengrep, summaries
from rowan2.crossfile import DepFlow, Stats
from rowan2.guards import filter_guarded
from rowan2.resolve_py import CallEdge, LangserverError, Resolver
from rowan2.rules import RuleSet
from rowan2.sca import SCAPass, affected_for, is_dependency_manifest
from rowan2.schema import (
    Assumption,
    EvidenceTier,
    Finding,
    FlowStep,
    LanguageCoverage,
    Severity,
    StepKind,
    hash_inputs,
)
from rowan2.versions import (
    extract_vulnerable_symbols,
    get_vulnerable_functions,
    import_roots_for_distribution,
    is_exact_version,
    normalize_name,
    range_could_include,
    spec_overlaps_vulnerable_intervals,
)

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

# CWE-1395: Dependency on Vulnerable Third-Party Component.
DEFAULT_CWE = "CWE-1395"
_CWE = re.compile(r"^CWE-[0-9]+$")
_MAX_SNIPPET = 200
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
# A Go symbol: the package's import path, then a function or Type.Method.
_GO_SYMBOL = re.compile(r"^[\w.~-]+(/[\w.~-]+)*\.[A-Za-z_]\w*(\.[A-Za-z_]\w*)?$")
# What an npm symbol names after its package: a function or Class.method.
_NPM_SYMBOL = re.compile(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)?$")

# CWE-829: Inclusion of Functionality from Untrusted Control Sphere, the CWE used for
# third-party code that is not pinned (a CI action by tag, say): what gets installed is
# whatever the index serves at install time, not what was locked.
DRIFT_CWE = "CWE-829"
# The lockfiles a manifest's direct dependencies are compared with.
_DRIFT_LOCKFILES = {
    "pyproject.toml": SCAPass.MANIFEST_LOCKFILES["pyproject.toml"],
    "package.json": SCAPass.MANIFEST_LOCKFILES["package.json"],
}
# Operator-and-version constraints only, which range_could_include reads exactly.
# Wildcards (1.x, 1.2.*), bare or partial versions and `||` are not compared.
_PLAIN_RANGE = re.compile(
    r"^\s*(?:(?:>=|<=|==|!=|~=|\^|~|>|<)\s*\d+(?:\.\d+)*"
    r"(?:\.(?:post|dev)\d*|[-+]?[A-Za-z][0-9A-Za-z.+-]*)?[\s,]*)+$"
)

try:  # per-CVE vulnerable functions from several sources, when it has landed
    from rowan2.vulndata import VulnSymbol
    from rowan2.vulndata import snapshot as vulndata_snapshot
    from rowan2.vulndata import symbols as vulndata_symbols
except ImportError:
    vulndata_symbols = None

    @dataclass(frozen=True)
    class VulnSymbol:
        """One vulnerable function of an advisory, in rowan2.vulndata's shape."""

        advisory_id: str
        qualname: str  # an importable dotted name
        source: str  # "osv" | "fix-commit" | "curated" | "callgraph"
        confidence: str  # "high" | "low"
        via: tuple[str, ...] = ()  # callgraph: the calls down to the vulnerable function


# What answers whether untrusted input reaches the calls: (all resolved edges, library
# function -> its resolved calls) -> (function -> flows, what the walks could not
# follow). scan.py binds rowan2.crossfile.dep_flows to the scan's ruleset and search.
Flows = Callable[
    [list[CallEdge], dict[str, list[CallEdge]]], tuple[dict[str, list[DepFlow]], Stats]
]


def discover(target: Path) -> tuple[Path, list[str]]:
    """The scan root and the sorted repo-relative manifests and lockfiles under it,
    skipped by the same rules as rowan2.opengrep.discover. A file named directly is
    its own list when it is a manifest."""
    target = Path(target).resolve()
    if target.is_file():
        return target.parent, [target.name] if is_dependency_manifest(target) else []
    root_skip = opengrep.root_skip_dirs(target)
    files = []
    for dirpath, dirnames, filenames in os.walk(target):  # does not follow symlinks
        here = Path(dirpath)
        skip = opengrep.SKIP_DIRS | root_skip if here == target else opengrep.SKIP_DIRS
        dirnames[:] = [
            d
            for d in dirnames
            # os.path.exists: Path.exists raises on a directory it may not search
            if not (
                d.startswith(".")
                or d in skip
                or os.path.exists(here / d / "pyvenv.cfg")
                or opengrep.is_excluded((here / d).relative_to(target).as_posix())
            )
        ]
        for name in filenames:
            path = here / name
            if opengrep.is_excluded(path.relative_to(target).as_posix()):
                continue
            if is_dependency_manifest(path) and opengrep.regular_file(path, target):
                files.append(path.relative_to(target).as_posix())
    return target, sorted(files)


def scan_deps(
    target: Path,
    resolver: Resolver | None,
    network: bool,
    flows: Flows | None = None,
    go_edges: list[CallEdge] | None = None,
    ts_edges: list[CallEdge] | None = None,
    go_flows: Flows | None = None,
    ts_flows: Flows | None = None,
) -> tuple[list[Finding], LanguageCoverage | None]:
    """Findings and the `dependencies` coverage entry (None when there are no
    manifests). `network=False` reads nothing: returns `files_parsed=0`,
    `files_failed=0`, `failed_files=[]`, and `skipped_reason="offline_network_disabled"`.
    `resolver` answers the reachability questions for Python packages, and
    `go_edges` (rowan2.resolve_go) for Go modules, and `ts_edges` (rowan2.resolve_ts)
    for npm packages; None means no call is resolved. `flows` answers the
    exploitability question for Python, `go_flows` for Go and `ts_flows` for npm; None
    means it is not asked."""
    root, files = discover(target)
    if not files:
        return [], None
    if not network:
        return [], LanguageCoverage(
            files_parsed=0,
            files_failed=0,
            calls_unresolved=0,
            bounds_hit=0,
            failed_files=[],
            skipped_reason="offline_network_disabled",
        )
    sca = SCAPass(scan_root=root)  # bounds v1's gradle.properties walk
    kept = _prefer_lockfiles(sca, root, files)

    failed: set[str] = set()
    raw = []  # (manifest, v1 finding)
    for rel in kept:
        try:
            got = sca.check_manifest(root / rel)
        except Exception:  # OSV answers and the files are untrusted input to v1 code
            got = None
        if got is None:
            failed.add(rel)
            continue
        found, complete = got
        if not complete:
            failed.add(rel)
        raw += [(rel, f) for f in found if _affected(f, sca.advisory(f.metadata.get("cve_id")))]

    raw = _one_per_vulnerability(raw)
    symbols = [_symbols(f.metadata, sca.advisory(f.metadata.get("cve_id"))) for _, f in raw]
    # The installed libraries' functions that reach them count as calls into them.
    through, summaries_cut = _through_libraries(resolver, raw, symbols)
    symbols = [syms + extra for syms, (extra, _) in zip(symbols, through, strict=True)]
    # v1's per-package map of risky APIs: curated, but not about any one CVE
    package = [
        [VulnSymbol("", fn, "curated", "high") for fn in _pypi(f, get_vulnerable_functions)]
        for _, f in raw
    ]
    wanted: dict[str, set[str]] = {}  # name a call is written with -> import roots
    classes = set()  # classes named by structured data: their methods count
    for (_, f), syms in zip(
        raw, [a + b for a, b in zip(symbols, package, strict=True)], strict=True
    ):
        if _is_go(f) or _is_npm(f):
            continue  # its calls are resolve_go's or resolve_ts's, already resolved
        for sym in syms:
            name, roots = _called_as(sym.qualname), _roots(sym.qualname, str(f.metadata["package"]))
            wanted.setdefault(name, set()).update(roots)
            last = sym.qualname.rsplit(".", 1)[-1]
            if "." in sym.qualname and last[:1].isupper() and sym.confidence == "high":
                classes.add(sym.qualname)
    edges = _reaching_edges(resolver, wanted, classes)

    # Each package's calls are its own language's, and so are the walks to them.
    langs = ["go" if _is_go(f) else "npm" if _is_npm(f) else "" for _, f in raw]
    by_lang = {"": (edges, flows), "go": (go_edges, go_flows), "npm": (ts_edges, ts_flows)}
    hits = [
        _hits(by_lang[lang][0], syms, str(f.metadata["package"]), lang == "npm")
        for (_, f), syms, lang in zip(raw, symbols, langs, strict=True)
    ]
    taint: dict[str, dict[str, list[DepFlow]] | None] = {}
    partial: dict[str, bool] = {}
    stats = Stats()
    for lang, (lang_edges, walk) in by_lang.items():
        taint[lang], partial[lang] = None, False
        if walk is None or lang_edges is None:
            continue
        targets: dict[str, set[CallEdge]] = {}
        for found in (h for h, other in zip(hits, langs, strict=True) if other == lang):
            for e in found:
                targets.setdefault(str(e.callee), set()).add(e)
        taint[lang], got = {}, Stats()
        if targets:
            taint[lang], got = walk(
                lang_edges, {c: sorted(es, key=_at) for c, es in sorted(targets.items())}
            )
        partial[lang] = bool(got.calls_unresolved or got.bounds_hit)
        stats = Stats(
            stats.calls_unresolved + got.calls_unresolved, stats.bounds_hit + got.bounds_hit
        )
    findings = [
        _finding(
            root, rel, f, sca, by_lang[lang][0], syms, pkg, found, taint[lang], partial[lang], done
        )
        for (rel, f), syms, pkg, found, lang, (_, done) in zip(
            raw, symbols, package, hits, langs, through, strict=True
        )
    ]
    findings += _lock_drift(sca, root, files)
    # Packages the summary budget left not fully walked are a bound like any other.
    stats = Stats(stats.calls_unresolved, stats.bounds_hit + summaries_cut)
    return findings, _coverage(kept, failed, stats)


def input_hash(base: str, target: Path) -> str:
    """`base`, the hash of the scanned source files, combined with the hash of the
    manifests and lockfiles, so an --sca result's input_hash changes when they do.
    `base` itself when there are none."""
    root, files = discover(target)
    if not files:
        return base
    pairs = []
    cap = SCAPass.MAX_DEP_FILE_BYTES  # v1 reads no file past it, so neither does this
    for rel in files:
        try:
            with open(root / rel, "rb") as handle:
                data = handle.read(cap + 1)
        except OSError:
            data = b"unreadable"
        digest = hashlib.sha256(data if len(data) <= cap else b"too large")
        pairs.append((rel, digest.digest()))
    return hashlib.sha256(f"{base}\0{hash_inputs(pairs)}".encode()).hexdigest()


def _one_per_vulnerability(raw: list) -> list:
    """One advisory per vulnerability: OSV lists one CVE under several databases
    (GHSA, PYSEC), linked by aliases. The most severe is kept, then the lowest id."""
    best = {}
    for rel, f in raw:
        meta = f.metadata
        ids = {str(meta.get("cve_id", "")), *_aliases(meta)}
        cves = sorted(i for i in ids if i.startswith("CVE-"))
        key = (rel, meta["package"], meta.get("version"), cves[0] if cves else min(ids))
        rank = (-Severity(f.severity.value).rank, str(meta.get("cve_id", "")))
        if key not in best or rank < best[key][0]:
            best[key] = (rank, rel, f)
    return [(rel, f) for _, (_, rel, f) in sorted(best.items(), key=lambda kv: str(kv[0]))]


def _coverage(kept: list[str], failed: set[str], stats: Stats | None = None) -> LanguageCoverage:
    """The manifests, and the calls and bounds the walks to the vulnerable calls could
    not follow."""
    stats = stats or Stats()
    return LanguageCoverage(
        files_parsed=len(kept) - len(failed),
        files_failed=len(failed),
        calls_unresolved=stats.calls_unresolved,
        bounds_hit=stats.bounds_hit,
        failed_files=sorted(failed),
    )


def _prefer_lockfiles(sca: SCAPass, root: Path, files: list[str]) -> list[str]:
    """The manifests to check: one beside a lockfile that pins its packages is
    covered by the lockfile (v1's rule), and so is a workspace member that a
    lockfile in a folder above it lists. A lockfile that does not parse covers
    nothing, and is checked, and fails, on its own."""
    present = set(files)
    members: dict[str, set[str]] = {}  # workspace lockfile -> the members it lists
    kept = []
    for rel in files:
        here = PurePosixPath(rel)
        names = sca.MANIFEST_LOCKFILES.get(here.name, ())
        locks = [(here.parent / n).as_posix() for n in names]
        if any(lock in present and _parses(sca, root / lock) for lock in locks):
            continue
        if _in_workspace_lock(sca, root, here, names, present, members):
            continue
        kept.append(rel)
    return kept


def _in_workspace_lock(
    sca: SCAPass,
    root: Path,
    manifest: PurePosixPath,
    names: tuple[str, ...],
    present: set[str],
    members: dict[str, set[str]],
) -> bool:
    """Is `manifest` a member that the nearest workspace lockfile above it pins?
    Cargo, pnpm and npm keep one lockfile at the workspace root, listing each member:
    Cargo by crate name, pnpm and npm by the member's folder. A lockfile that yields
    no packages covers nothing, as beside the manifest."""
    crate = sca.crate_name(root / manifest) if manifest.name == "Cargo.toml" else None
    for folder in manifest.parent.parents:
        locks = [(folder / n).as_posix() for n in names if (folder / n).as_posix() in present]
        if not locks:
            continue
        for lock in locks:
            if lock not in members:
                parses = _parses(sca, root / lock)
                members[lock] = sca.workspace_members(root / lock) if parses else set()
            if manifest.name == "Cargo.toml":
                member = crate
            else:
                member = manifest.parent.relative_to(folder).as_posix()
            if member in members[lock]:
                return True
        return False  # the nearest workspace root decides
    return False


def _parses(sca: SCAPass, path: Path) -> bool:
    return bool(_packages(sca, path))


def _packages(sca: SCAPass, path: Path) -> list[dict]:
    try:
        return sca.extract_packages(path)
    except Exception:  # a hostile lockfile (`[]`, nesting past the recursion limit)
        return []


def _lock_drift(sca: SCAPass, root: Path, files: list[str]) -> list[Finding]:
    """Findings for the direct dependencies a manifest declares that a lockfile beside
    it does not list (rule dep-<ecosystem>-unlocked.<package>), or pins only outside the
    declared range (dep-<ecosystem>-lock-mismatch.<package>): one per package and
    manifest, at the manifest line naming it, pattern-only and low. Low: the files show
    the drift, not harm; it takes a bad release of that package to hurt.

    Compared are the dependencies v1's manifest parser reads, which every lockfile here
    lists too: pyproject.toml's project.dependencies and tool.poetry.dependencies (not
    optional-dependencies, dependency groups or Poetry groups) and package.json's
    dependencies and devDependencies. Names compare after normalize_name. Left out: an
    npm dependency that is no registry range (workspace:, file:, link:, npm: aliases,
    git and URL specs), which a lockfile lists under another name or not at all, and, as
    missing, a Python dependency with an environment marker, which uv leaves out when
    requires-python rules it out, and a Python dependency that is no registry range (a
    PEP 508 URL, or a Poetry one from a path, git or a URL, _poetry_spec_flags).
    Poetry optional dependencies are compared against poetry.lock (which locks them)
    and skipped against other lockfiles. Only a _PLAIN_RANGE range is compared with the
    locked versions, and it is a mismatch only when none of them is in it. pdm.lock is
    not compared: v1 does not parse it. Files are read through v1, with its file safety
    (no symlinks or special files, a size cap), and only those discover() listed."""
    present = set(files)
    findings = []
    for rel in files:
        here = PurePosixPath(rel)
        locks: dict[str, dict[str, list[str]]] = {}  # lockfile -> name -> versions
        for lock_name in _DRIFT_LOCKFILES.get(here.name, ()):
            lock = (here.parent / lock_name).as_posix()
            versions: dict[str, list[str]] = {}
            for pkg in _packages(sca, root / lock) if lock in present else []:
                key = normalize_name(str(pkg.get("name", "")))
                versions.setdefault(key, []).append(str(pkg.get("version", "*")))
            if versions:
                locks[lock] = versions
        reported, declared = set(), {}
        poetry_locks = {
            lock: versions
            for lock, versions in locks.items()
            if PurePosixPath(lock).name == "poetry.lock"
        }
        non_registry, optional = (
            _poetry_spec_flags(root, rel)
            if locks and here.name == "pyproject.toml"
            else (set(), set())
        )
        for dep in _packages(sca, root / rel) if locks else []:
            name, spec = str(dep.get("name", "")), str(dep.get("version", "*"))
            ecosystem, key = str(dep.get("ecosystem", "")), normalize_name(name)
            if key in reported or (ecosystem == "npm" and re.search(r"[:/]", spec)):
                continue
            if ecosystem == "PyPI" and (
                key in non_registry or re.match(r"(\[[^\]]*\])?\s*@", spec)
            ):
                continue
            dep_locks = poetry_locks if ecosystem == "PyPI" and key in optional else locks
            if not dep_locks:
                continue
            missing = [lock for lock, versions in dep_locks.items() if key not in versions]
            if missing:
                if ecosystem == "PyPI" and ";" in spec:
                    continue
                kind = "unlocked"
                note = (
                    f"{name} is declared in {rel} but {', '.join(missing)} does not list it:"
                    " it installs unpinned, as the index resolves it at install time"
                )
                message = f"{name} is a direct dependency the lockfile does not pin"
            else:
                wanted = spec.split(";", 1)[0]  # no marker
                wanted = re.sub(r"^\s*\[[^\]]*\]", "", wanted).strip().strip("()")  # no extras
                outside = [
                    (lock, versions[key])
                    for lock, versions in dep_locks.items()
                    if _PLAIN_RANGE.match(wanted)
                    and all(range_could_include(wanted, v) is False for v in versions[key])
                ]
                if not outside:
                    continue
                kind = "lock-mismatch"
                lock, pinned = outside[0]
                note = (
                    f"{lock} pins {name} {', '.join(sorted(set(pinned)))}, outside {wanted}"
                    f" declared in {rel}: the lockfile is stale"
                )
                message = f"The lockfile pins {name} outside the range the manifest declares"
            reported.add(key)
            declared = declared or _words(root, root / rel)
            line, text = declared.get(name.lower(), (1, ""))
            eco = re.sub(r"[^a-z0-9]+", "-", ecosystem.lower()).strip("-") or "unknown"
            step = FlowStep(
                file=rel, line=line, snippet=text or f"{name} {spec}", kind=StepKind.sink, note=note
            )
            findings.append(
                Finding(
                    rule=f"dep-{eco}-{kind}.{re.sub(r'[^A-Za-z0-9@/._-]+', '-', name)}",
                    cwe=DRIFT_CWE,
                    base_severity=Severity.low,
                    evidence_tier=EvidenceTier.pattern_only,
                    flow=[step],
                    message=message,
                )
            )
    return findings


def _poetry_spec_flags(root: Path, rel: str) -> tuple[set[str], set[str]]:
    """Normalized names in a pyproject.toml's tool.poetry.dependencies split into
    (non_registry, optional): non_registry covers path, git or URL specs (always
    skipped, even when also optional); optional covers registry specs whose
    entries all have optional = true and that are not also required in
    project.dependencies (compared against poetry.lock only)."""
    raw = opengrep.read_source(root / rel, root) or b""
    try:
        data = tomllib.loads(raw.decode("utf-8", errors="replace"))
    except (tomllib.TOMLDecodeError, RecursionError):
        return set(), set()
    project = data.get("project")
    project_raw = project.get("dependencies", []) if isinstance(project, dict) else []
    project_deps = {
        normalize_name(m.group(1))
        for dep in (project_raw if isinstance(project_raw, list) else [])
        if isinstance(dep, str) and (m := re.match(r"^([a-zA-Z0-9_.-]+)", dep))
    }
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    table = poetry.get("dependencies") if isinstance(poetry, dict) else None
    non_registry: set[str] = set()
    optional: set[str] = set()
    for name, spec in table.items() if isinstance(table, dict) else ():
        key = normalize_name(name)
        items = spec if isinstance(spec, list) else [spec]
        if any(isinstance(one, dict) and ({"path", "git", "url"} & set(one)) for one in items):
            non_registry.add(key)
        elif (
            items
            and key not in project_deps
            and all(isinstance(one, dict) and one.get("optional") is True for one in items)
        ):
            optional.add(key)
    return non_registry, optional


def _aliases(meta: dict) -> list[str]:
    aliases = meta.get("aliases")
    return [a for a in aliases if isinstance(a, str)] if isinstance(aliases, list) else []


def _canonical(meta: dict) -> str:
    """The advisory's first CVE alias, else its own id, in rule-id characters."""
    advisory = str(meta.get("cve_id", ""))
    cves = sorted(a for a in {advisory, *_aliases(meta)} if a.startswith("CVE-"))
    return re.sub(r"[^A-Za-z0-9_-]+", "-", cves[0] if cves else advisory) or "unknown"


def _affected(v1, record) -> bool:
    """False for a known-malicious advisory whose versions leave out the pinned one,
    given its OSV record. OSV is asked about pinned versions, but the answer is not
    trusted to have checked."""
    meta = v1.metadata
    version = str(meta.get("version", ""))
    if not meta.get("malicious") or not is_exact_version(version):
        return True
    affected = record.get("affected") if isinstance(record, dict) else None
    entries = [a for a in affected if isinstance(a, dict)] if isinstance(affected, list) else []
    pkg = {"name": str(meta.get("package", "")), "ecosystem": str(meta.get("ecosystem", ""))}
    entries = affected_for(pkg, entries) if entries else []
    exact = version.removeprefix("==").strip().removeprefix("v")
    listed = [
        str(v).removeprefix("v")
        for e in entries
        if isinstance(e.get("versions"), list)
        for v in e["versions"]
    ]
    if exact in listed:
        return True
    try:
        overlap = spec_overlaps_vulnerable_intervals(f"=={exact}", entries)
    except (AttributeError, KeyError, TypeError, ValueError):  # malformed ranges
        overlap = None
    # With no version data the advisory covers the package as a whole.
    return bool(overlap) or (overlap is None and not listed)


def _is_go(v1) -> bool:
    return str(v1.metadata.get("ecosystem", "")).lower() == "go"


def _is_npm(v1) -> bool:
    return str(v1.metadata.get("ecosystem", "")).lower() == "npm"


def _npm_hits(edges: list[CallEdge] | None, package: str) -> list[CallEdge]:
    """The calls that land in this npm package's declarations, in order: its own
    (`pkg/index.render`, `@scope/pkg/...`) or DefinitelyTyped's (`@types/pkg/...`,
    `@types/scope__pkg/...`). Library targets only."""
    prefixes = (f"{package}/", f"@types/{package.removeprefix('@').replace('/', '__')}/")
    return sorted(
        (
            e
            for e in edges or []
            if e.how == "type-resolved"
            and e.callee_file is None
            and str(e.callee).startswith(prefixes)
        ),
        key=_at,
    )


def _pypi(v1, functions) -> list[str]:
    """functions(package name) for a Python package, else nothing: the resolver is
    Python's."""
    meta = v1.metadata
    if str(meta.get("ecosystem", "")).lower() != "pypi":
        return []
    return functions(str(meta.get("package", "")))


def _symbols(meta: dict, record) -> list[VulnSymbol]:
    """This advisory's own vulnerable functions, for a Python, Go or npm package, one per
    name: the symbols its OSV record lists for the package (affected[].ecosystem_specific
    or database_specific, as `symbols` or `imports: [{path, symbols}]`) with confidence
    high, the qualified names in its text (v1's advisory_functions) with confidence
    low, and rowan2.vulndata's offline pack, which knows only the advisories it was
    built from. Where two name one function, high confidence wins. Go and npm take
    the structured data only. An npm symbol is the package's name, a dot and what it
    names (`vulnlib.render`, `@scope/pkg.Parser.parse`), whatever subpath it was listed
    under: a call is matched by its package and its trailing names (_matching)."""
    ecosystem = str(meta.get("ecosystem", ""))
    if ecosystem.lower() not in ("pypi", "go", "npm"):
        return []
    go, npm = ecosystem.lower() == "go", ecosystem.lower() == "npm"
    name = str(meta.get("package", ""))
    advisory = str(meta.get("cve_id", ""))
    # The advisory text's names are Python's dotted ones (v1's advisory_functions).
    found = {
        q: VulnSymbol(advisory, q, "osv", "low")
        for q in (
            [] if go or npm else extract_vulnerable_symbols(str(meta.get("details", "")), name)
        )
        if _SYMBOL.match(q)
    }
    affected = record.get("affected") if isinstance(record, dict) else None
    entries = [a for a in affected if isinstance(a, dict)] if isinstance(affected, list) else []
    pkg = {"name": name, "ecosystem": "Go" if go else "npm" if npm else "PyPI"}
    for entry in affected_for(pkg, entries) if entries else []:
        for key in ("ecosystem_specific", "database_specific"):
            spec = entry.get(key)
            if not isinstance(spec, dict):
                continue
            groups = [("", spec.get("symbols"))]
            imports = spec.get("imports")
            # Two shapes are in use: {path, symbols} and PyPA's {modules, attribute}.
            for imp in imports if isinstance(imports, list) else []:
                if not isinstance(imp, dict):
                    continue
                groups.append((str(imp.get("path", "")), imp.get("symbols")))
                modules = imp.get("modules")
                for module in modules if isinstance(modules, list) else []:
                    groups.append((str(module), [imp.get("attribute")]))
            for path, symbols in groups:
                for symbol in symbols if isinstance(symbols, list) else []:
                    if npm:
                        own = path in ("", name) or path.startswith(f"{name}/")
                        ok = own and bool(_NPM_SYMBOL.match(str(symbol)))
                        full = f"{name}.{symbol}"
                    else:
                        full = f"{path}.{symbol}" if path else str(symbol)
                        ok = bool((_GO_SYMBOL if go else _SYMBOL).match(full))
                    if ok:
                        found[full] = VulnSymbol(advisory, full, "osv", "high")
    for sym in [] if go or npm else _packed(name, sorted({advisory, *_aliases(meta)} - {""})):
        if _SYMBOL.match(sym.qualname) and (
            sym.qualname not in found or found[sym.qualname].confidence != "high"
        ):
            found[sym.qualname] = sym
    return [found[q] for q in sorted(found)]


def _packed(package: str, ids: list[str]) -> list[VulnSymbol]:
    """rowan2.vulndata's symbols, or none when it is not installed or its pack does not
    load."""
    if vulndata_symbols is None:
        return []
    try:
        return vulndata_symbols("PyPI", package, ids)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return []


def _newer_than_pack(record) -> str:
    """ "; the advisory is newer than ..." when OSV says it was published after the
    pack's snapshot, so the pack cannot know its functions; "" otherwise, or when
    either date is missing or malformed. Rebuilding the pack closes this gap."""
    if vulndata_symbols is None or not isinstance(record, dict):
        return ""
    try:  # by day: both are RFC 3339, and a day is precise enough to say why
        published = date.fromisoformat(str(record["published"])[:10])
        taken = date.fromisoformat(vulndata_snapshot()[:10])
    except (KeyError, ValueError, OSError, TypeError, AttributeError):
        return ""
    if published <= taken:
        return ""
    return f"; the advisory is newer than Rowan's vulnerable-function data ({taken})"


def _called_as(qualname: str) -> str:
    """The name a call to this function is written with: a constructor's class name."""
    parts = qualname.split(".")
    return parts[-2] if parts[-1] == "__init__" and len(parts) > 1 else parts[-1]


def _roots(qualname: str, package: str) -> set[str]:
    """The import roots a file must import from to call this function of the package."""
    if "." in qualname:
        return {normalize_name(qualname.split(".")[0])}
    return import_roots_for_distribution(package)


def _imported(root: Path, rel: str) -> set[str]:
    """The normalized top-level modules a file imports from, in any scope."""
    return {normalize_name(name) for name in _import_roots(root, rel)}


def _import_roots(root: Path, rel: str) -> set[str]:
    """The top-level modules a file imports from, in any scope, as written."""
    data = opengrep.read_source(root / rel, root)
    tree = None if data is None else opengrep.parse_python(data)
    out = set()
    for node in ast.walk(tree) if tree is not None else ():
        if isinstance(node, ast.Import):
            out.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            out.add(node.module.split(".")[0])
    return out


# Third-party packages that hold no source, sink or sanitizer worth modelling.
_IRRELEVANT = frozenset({"annotated_types", "attr", "attrs", "pytest", "tqdm", "typing_extensions"})


def unmodelled_packages(root: Path, files: list[str], ruleset: RuleSet) -> dict[str, int]:
    """The third-party packages the Python `files` import that no spec names, each with
    the number of files importing it. Left out: the standard library, the repo's own
    modules (a directory or module whose parent is not a package, so it can be a
    top-level import) and _IRRELEVANT. A package counts as named when a Python spec's
    pattern names something in it (werkzeug.utils.secure_filename names werkzeug)."""
    packages = {os.path.dirname(f) for f in files if os.path.basename(f) == "__init__.py"}
    local = set()
    for rel in files:
        parts = PurePosixPath(rel).with_suffix("").parts
        for i, name in enumerate(parts):
            # A top-level name is importable even when the scan root is a package.
            if i == 0 or "/".join(parts[:i]) not in packages:
                local.add(name)
    known = _spec_packages(ruleset) | local | _IRRELEVANT | set(sys.stdlib_module_names)
    counts: dict[str, int] = {}
    for rel in files:
        for name in _import_roots(root, rel) - known:
            counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def _spec_packages(ruleset: RuleSet) -> set[str]:
    """The first name of every dotted name in a Python spec's patterns, plus each word
    of a plain `^(a|b)$` regex, which is how a spec matches a module by name."""
    specs = [s.opengrep for s in (*ruleset.sources, *ruleset.sanitizers) if s.language == "python"]
    specs += [s.opengrep for c in ruleset.classes if c.language == "python" for s in c.sinks]
    # Stores are Python only; a regex there escapes its dots, and `imports` names a module.
    specs += [s.shapes for s in ruleset.stores]
    out = {name for s in ruleset.stores for name in s.shapes.get("imports", [])}
    todo: list = list(specs)
    while todo:
        item = todo.pop()
        if isinstance(item, dict):
            todo.extend(item.values())
        elif isinstance(item, list):
            todo.extend(item)
        elif isinstance(item, str):
            out.update(re.findall(r"(?<![\w$.\\])([A-Za-z_]\w*)\\?\.[\w$]", item))
            plain = re.fullmatch(r"\^\(([\w|]+)\)\$", item)
            if plain:
                out.update(plain.group(1).split("|"))
    return out


def _through_libraries(
    resolver: Resolver | None, raw: list, symbols: list[list[VulnSymbol]]
) -> tuple[list[tuple[list[VulnSymbol], bool | None]], int]:
    """Per advisory, the functions of installed libraries that reach its vulnerable
    functions (rowan2.summaries.reach), as symbols with source "dependency" and `via`,
    and whether those are all of them (None when not known: no interpreter given, no
    installed libraries, not PyPI, no qualified function); and how many packages the
    scan's summary budget (summaries.MAX_SUMMARIES) left not fully walked. Packages are
    walked cheapest first (summaries.cost), then most severe advisory first. Only with
    the project's own interpreter (--python): Rowan's would describe Rowan's
    environment."""
    none: tuple[list[VulnSymbol], bool | None] = ([], None)
    python = getattr(resolver, "python", None)
    if python is None:
        return [none for _ in raw], 0
    libs = summaries.libraries(summaries.site_dirs(Path(python)))
    index = summaries.import_index(libs) if libs else {}
    wanted: list[dict[str, bool] | None] = []
    by_package: dict[str, dict[str, bool]] = {}  # all advisories of a package: one walk
    worst: dict[str, int] = {}  # package -> its most severe advisory's rank
    for (_, f), syms in zip(raw, symbols, strict=True):
        targets = {s.qualname: s.confidence == "high" for s in syms if "." in s.qualname}
        if not libs or not targets or _is_go(f) or _is_npm(f):
            wanted.append(None)
            continue
        wanted.append(targets)
        name = normalize_name(str(f.metadata["package"]))
        rank = _SEVERITY_RANK.get(str(getattr(f.severity, "value", f.severity)).lower(), 0)
        worst[name] = max(worst.get(name, 0), rank)
        merged = by_package.setdefault(name, {})
        for q, high in targets.items():
            merged[q] = merged.get(q, False) or high
    budget = summaries.Budget(summaries.MAX_SUMMARIES)
    reached, cut = {}, 0
    # Cheapest first, so walks finish within the budget (a walk cut short settles
    # nothing); the most severe advisory breaks ties.
    costs = {p: summaries.cost(libs, p, by_package[p], index) for p in by_package}
    for pkg in sorted(by_package, key=lambda p: (costs[p], -worst[p], p)):
        refused = budget.refused
        reached[pkg] = summaries.reach(libs, pkg, by_package[pkg], Path(python), index, budget)
        cut += budget.refused > refused  # this package's walk was stopped by the budget
    out = []
    for (_, f), syms, targets in zip(raw, symbols, wanted, strict=True):
        if targets is None:
            out.append(none)
            continue
        found, complete = reached[normalize_name(str(f.metadata["package"]))]
        extra = [
            VulnSymbol(syms[0].advisory_id, q, "dependency", "high" if good else "low", path[1:])
            for q, (good, path) in sorted(found.items())
            if path[-1] in targets  # this advisory's functions only
        ]
        out.append((extra, complete))
    return out, cut


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _at(e: CallEdge) -> tuple:
    return (e.file, e.line, e.col, e.callee or "")


def _reaching_edges(
    resolver: Resolver | None, wanted: dict[str, set[str]], classes: set[str]
) -> list[CallEdge] | None:
    """Every resolved call edge once the calls that may land on one of the vulnerable
    functions are asked about, or None when calls could not be resolved.

    `wanted` maps the name a call to one is written with to the import roots of its
    package. Only calls by such a name in a file that imports from one of those roots
    are asked about, so a repo's every `.get(` is not resolved for `requests.get`; a
    function reached only through a repo module that re-exports it is missed. Then,
    for a class in `classes`, every call in the functions that construct it, so the
    calls of its methods on the new object are resolved too. The match itself is made
    on every edge resolved: a library function is often defined in a submodule of the
    name it is imported by (requests.get is requests.api.get)."""
    if resolver is None:
        return None
    if not wanted:
        return []
    try:
        imports: dict[str, set[str]] = {}  # by file

        def imports_root(rel: str, name: str) -> bool:
            if rel not in imports:
                imports[rel] = _imported(resolver.root, rel)
            return bool(imports[rel] & wanted[name])

        resolver.calls_named(sorted(wanted), imports_root)
        made = {
            (e.file, e.caller)
            for e in resolver.edges()
            if e.callee
            and e.callee_file is None
            and e.callee.endswith(".__init__")
            and any(_matches(e.callee, c, "") for c in classes)
        }
        if made:
            resolver.calls_in(made)
    except LangserverError:
        return None
    return resolver.edges()


def _matches(callee: str, entry: str, package: str, classes: bool = True) -> bool:
    """Whether a resolved callee is the vulnerable function `entry` of `package`.

    A bare entry ("from_pretrained") matches a callee in the package's import
    namespace whose last name it is (v1's scoped suffix rule). A qualified entry
    ("requests.get") matches itself, or the same names re-exported from a submodule
    ("requests.api.get"): same head, same tail, and only module names (lowercase)
    between, so a method of a class ("yaml.loader.Loader.load") does not match.

    With `classes`, an entry may name a class: its constructor ("Template" matches
    "jinja2.environment.Template.__init__") and, for a qualified entry, its methods
    ("fakevuln.Parser" matches "fakevuln.core.Parser.feed"). Without it a constructor
    matches only an entry that names `__init__` itself.
    """
    ctor = callee.endswith(".__init__") and not entry.endswith(".__init__")
    if ctor and not classes:
        return False
    parts = callee.removesuffix(".__init__").split(".") if ctor else callee.split(".")
    if "." not in entry:
        return (
            len(parts) > 1
            and parts[-1] == entry
            and (normalize_name(parts[0]) in import_roots_for_distribution(package))
        )
    if _qualified(parts, entry.split(".")):
        return True
    method = classes and not ctor and entry.rsplit(".", 1)[-1][:1].isupper()
    return method and len(parts) > 2 and _qualified(parts[:-1], entry.split("."))


def _qualified(parts: list[str], want: list[str]) -> bool:
    if parts[0] != want[0] or len(parts) < len(want):
        return False
    tail = len(parts) - (len(want) - 1)
    middle = parts[1:tail]
    return parts[tail:] == want[1:] and all(m[:1].islower() or m[:1] == "_" for m in middle)


def _matching(
    callee: str, symbols: list[VulnSymbol], package: str, npm: bool = False
) -> list[VulnSymbol]:
    """The symbols a resolved callee is. Only structured data may name a class. For
    npm, a callee in the package (_npm_hits) is the symbol whose names follow its
    declaration file's (`vulnlib/index.render` is `vulnlib.render`); a file named
    with a dot (`index.esm`) matches nothing."""
    if npm:
        names = callee.rsplit("/", 1)[-1].partition(".")[2]
        return [s for s in symbols if s.qualname == f"{package}.{names}"]
    return [s for s in symbols if _matches(callee, s.qualname, package, s.confidence == "high")]


def _hits(
    edges: list[CallEdge] | None, symbols: list[VulnSymbol], package: str, npm: bool = False
) -> list[CallEdge]:
    """The calls that land on one of these functions of the package, in order. Library
    targets only: a repo module that shadows the package's name is not it."""
    if npm:
        return [
            e for e in _npm_hits(edges, package) if _matching(str(e.callee), symbols, package, True)
        ]
    return sorted(
        (
            e
            for e in edges or []
            if e.callee and e.callee_file is None and _matching(e.callee, symbols, package)
        ),
        key=_at,
    )


def _finding(
    root: Path,
    rel: str,
    v1,
    sca: SCAPass,
    edges: list[CallEdge] | None,
    symbols: list[VulnSymbol],
    package_symbols: list[VulnSymbol],
    hits: list[CallEdge],
    taint: dict[str, list[DepFlow]] | None,
    partial: bool = False,
    through: bool | None = None,
) -> Finding:
    meta = v1.metadata
    name, version = str(meta["package"]), str(meta.get("version", "*"))
    ecosystem = str(meta.get("ecosystem", ""))
    npm = ecosystem.lower() == "npm"
    canonical = _canonical(meta)
    advisory = str(meta.get("cve_id", "")) or "unknown advisory"
    cves = sorted(a for a in _aliases(meta) if a.startswith("CVE-"))
    if cves and cves[0] != advisory:
        advisory += f" ({cves[0]})"
    line, text = _declared_at(root, root / rel, name)
    declared = FlowStep(
        file=rel, line=line, snippet=text or f"{name} {version}", kind=StepKind.sink
    )
    base = Severity(v1.severity.value)
    pinned = bool(version and is_exact_version(version))
    assumptions = []
    if not pinned:
        assumptions.append(
            Assumption(
                kind="version-unpinned",
                file=rel,
                line=line,
                detail=f"{name} {version} is not pinned; the installed version may not be affected",
            )
        )

    if hits and taint and not meta.get("malicious"):
        where = f"{name} {version}, {rel}:{line}"
        found = _taint_finding(
            root, v1, sca, advisory, canonical, where, hits, symbols, taint, assumptions
        )
        if found is not None:
            return found

    tier = EvidenceTier.pattern_only
    if meta.get("malicious"):
        # The pin to a known-malicious version is the evidence; no call is needed.
        tier = EvidenceTier.artifact_verified if pinned else tier
        flow = [declared.model_copy(update={"note": f"{advisory}: known malicious package"})]
    elif hits:
        call = hits[0]
        matched = _matching(str(call.callee), symbols, name, npm)
        note = f"{advisory}: calls {call.callee}, {_described(matched)} of {name}"
        if pinned:
            # Called is not exploitable: at most medium (module docstring).
            tier = EvidenceTier.artifact_verified
            base = min(base, Severity.high)
            checked = taint is not None
            note += (
                "; called, no untrusted input found" if checked else "; untrusted input not checked"
            )
            if checked and partial:
                note += " (some calls could not be followed: see the dependencies coverage)"
            note += f"; advisory severity {v1.severity.value.lower()}"
            assumptions.append(
                Assumption(
                    kind="untrusted-input-not-shown",
                    file=call.file,
                    line=call.line,
                    detail=f"no untrusted input was {'found reaching' if checked else 'looked for at'}"
                    f" this call to {call.callee}",
                )
            )
            if all(s.confidence != "high" for s in matched):
                assumptions.append(_inferred(call.file, call.line, str(call.callee), matched))
        else:
            note += "; the version is not pinned"
        if len(hits) > 1:
            note += f"; {len(hits) - 1} more call sites"
        sink = FlowStep(
            file=call.file,
            line=call.line,
            column=call.col + 1,
            snippet=_line(root, root / call.file, call.line) or str(call.callee),
            kind=StepKind.sink,
            note=note,
        )
        flow = [
            declared.model_copy(update={"kind": StepKind.propagate, "note": f"{name} {version}"}),
            sink,
        ]
    else:
        package_hits = _npm_hits(edges, name) if npm else _hits(edges, package_symbols, name)
        cve_functions = [s.qualname for s in symbols if s.source != "dependency"]
        # npm is checked only for calls into the package, so without them it is not.
        checked = ecosystem.lower() in ("pypi", "go") or (npm and edges is not None)
        if not checked:
            why = f"reachability is not checked for {ecosystem} packages"
        elif edges is None:
            why = "calls were not resolved, so reachability was not checked"
        elif cve_functions and through:
            # Every installed library that imports it was followed (rowan2.summaries).
            why = (
                f"no resolved call reaches {', '.join(cve_functions)}, in the repo or through"
                f" the installed libraries that use {name}"
            )
        elif cve_functions and through is False:
            why = (
                f"no resolved call in the repo reaches {', '.join(cve_functions)}, but"
                f" installed libraries use {name} and not every call in them could be followed"
            )
        elif cve_functions and meta.get("required_by"):
            # Rowan resolves the repo's calls, not those of the packages it installs.
            users = list(meta["required_by"])
            more = f" and {len(users) - 3} more" if len(users) > 3 else ""
            why = (
                f"no resolved call in the repo reaches {', '.join(cve_functions)}, but"
                f" {', '.join(users[:3])}{more} {'depend' if len(users) > 1 else 'depends'}"
                f" on {name} and may call it"
            )
        elif cve_functions:
            why = f"no resolved call reaches {', '.join(cve_functions)}"
        elif package_hits:
            call = package_hits[0]
            why = (
                f"package API in use ({call.callee}, {call.file}:{call.line});"
                " CVE-specific function unknown"
            )
        else:
            why = "CVE-specific function unknown"
        # The pack holds PyPI functions only, so it explains no other ecosystem's gap.
        if ecosystem.lower() == "pypi" and why.endswith("CVE-specific function unknown"):
            why += _newer_than_pack(sca.advisory(str(meta.get("cve_id", ""))))
        flow = [declared.model_copy(update={"note": f"{advisory}; {why}"})]

    return Finding(
        rule=f"dep-{re.sub(r'[^a-z0-9]+', '-', ecosystem.lower()).strip('-') or 'unknown'}"
        f"-vulnerable.{canonical}",
        cwe=_cwe(sca, str(meta.get("cve_id", ""))),
        base_severity=base,
        evidence_tier=tier,
        source_kind=None,
        flow=flow,
        assumptions=assumptions,
        message=v1.message,
    )


def _described(matched: list[VulnSymbol]) -> str:
    """What a callee matching these symbols is: a vulnerable function, or for a public
    function known only as an entry point (source callgraph), the calls it makes down
    to one, the shortest high-confidence path first."""
    if not matched or any(not s.via for s in matched):
        return "a vulnerable function"
    best = min(matched, key=lambda s: (s.confidence != "high", len(s.via), s.via))
    return f"which calls {' -> '.join(best.via)}, a vulnerable function"


def _inferred(
    file: str, line: int, callee: str, matched: list[VulnSymbol] | None = None
) -> Assumption:
    detail = f"{callee} is named only in the advisory's text, not in its structured data"
    if matched and all(s.via for s in matched):
        detail = (
            f"{callee} reaches the vulnerable function only through calls not all "
            "type-resolved, or that function is not known with high confidence"
        )
    return Assumption(kind="vulnerable-function-inferred", file=file, line=line, detail=detail)


def _taint_finding(
    root: Path,
    v1,
    sca: SCAPass,
    advisory: str,
    canonical: str,
    where: str,
    hits: list[CallEdge],
    symbols: list[VulnSymbol],
    taint: dict[str, list[DepFlow]],
    assumptions: list[Assumption],
) -> Finding | None:
    """The advisory's taint-flow finding: the most severe flow from a source to one of
    its vulnerable calls that no guard on the value stops, or None when there is none.
    `assumptions` are the advisory's own (an unpinned version)."""
    meta = v1.metadata
    name = str(meta["package"])
    npm = str(meta.get("ecosystem", "")).lower() == "npm"
    candidates = []
    for callee in sorted({str(e.callee) for e in hits}):
        matched = _matching(callee, symbols, name, npm)
        inferred = all(s.confidence != "high" for s in matched)
        for kind, steps, chain_assumptions in taint.get(callee, []):
            sink = steps[-1]
            extra = [
                Assumption(
                    kind="vulnerable-argument-unknown",
                    file=sink.file,
                    line=sink.line,
                    detail=f"which argument of {callee} is dangerous is not known",
                )
            ]
            if inferred:
                extra.append(_inferred(sink.file, sink.line, callee, matched))
            note = f"{advisory}: untrusted input reaches {callee}, {_described(matched)} of {where}"
            candidates.append(
                Finding(
                    rule=f"dep-taint.{canonical}.{kind.value}",
                    cwe=_cwe(sca, str(meta.get("cve_id", ""))),
                    base_severity=Severity(v1.severity.value),
                    evidence_tier=EvidenceTier.taint_flow,
                    source_kind=kind,
                    flow=[*steps[:-1], sink.model_copy(update={"note": note})],
                    assumptions=[*assumptions, *chain_assumptions, *extra],
                    message=v1.message,
                )
            )
    kept = filter_guarded(root, candidates)[0]
    if not kept:
        return None
    kept.sort(
        key=lambda f: (
            -f.severity.rank,
            f.sink.file,
            f.sink.line,
            f.sink.column or 0,
            f.flow[0].file,
            f.flow[0].line,
            f.flow[0].column or 0,
            f.rule,
        )
    )
    best = kept[0]
    if len(kept) > 1:
        note = f"{best.sink.note}; {len(kept) - 1} more flows"
        best = best.model_copy(
            update={"flow": [*best.flow[:-1], best.sink.model_copy(update={"note": note})]}
        )
    return best


def _cwe(sca: SCAPass, vuln_id: str) -> str:
    """The advisory's first CWE (GHSA records list them), else CWE-1395."""
    record = sca.advisory(vuln_id)
    specific = record.get("database_specific") if isinstance(record, dict) else None
    ids = specific.get("cwe_ids") if isinstance(specific, dict) else None
    for cwe in ids if isinstance(ids, list) else []:
        if isinstance(cwe, str) and _CWE.match(cwe):
            return cwe
    return DEFAULT_CWE


def _lines(root: Path, path: Path) -> list[str]:
    """The lines of a repo file: nothing for one read_source would not read from root
    (a symlink, or a path through a symlinked directory)."""
    data = opengrep.read_source(path, root) or b""
    text = data.decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _line(root: Path, path: Path, line: int) -> str:
    lines = _lines(root, path)
    return lines[line - 1].strip()[:_MAX_SNIPPET] if line <= len(lines) else ""


def _words(root: Path, path: Path) -> dict[str, tuple[int, str]]:
    """Each name-like word in a file, lowercased, with the first line it is on and that
    line's text: one pass for a manifest's many packages, where _declared_at per
    package costs lines times packages."""
    found: dict[str, tuple[int, str]] = {}
    for i, text in enumerate(_lines(root, path), 1):
        for word in re.findall(r"[\w.@/-]+", text.lower()):
            found.setdefault(word, (i, text.strip()[:_MAX_SNIPPET]))
    return found


def _declared_at(root: Path, path: Path, name: str) -> tuple[int, str]:
    """The first line naming the package, and its text; (1, "") when none does."""
    body = re.sub(r"[-_.]+", r"[-_.]", re.escape(name))
    pattern = re.compile(rf"(?<![\w.-]){body}(?![\w-])", re.IGNORECASE)
    for i, text in enumerate(_lines(root, path), 1):
        if pattern.search(text):
            return i, text.strip()[:_MAX_SNIPPET]
    return 1, ""
