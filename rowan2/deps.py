"""Dependency CVEs: v1's SCA pass behind the v2 schema, with v2's call resolver for
reachability.

v1 (rowan.passes.sca.SCAPass) parses the manifests and lockfiles, asks osv.dev about
each package and matches versions; its CVE findings are mapped onto v2 findings here,
and its EPSS, typosquat, install-hook and phantom-dependency checks are not used.

Checking sends package names and versions to osv.dev, so it runs only when asked
(`rowan2 scan --sca`). Without it the manifests are found and listed in the
`dependencies` coverage entry as not analyzed, and nothing touches the network.

Evidence tier, per advisory: artifact-verified when the advisory's own vulnerable
function (symbols OSV lists for the package, or qualified names in the advisory
text) is the target of a call v2's resolver resolved; the call site is the sink. A
known-malicious package (OSV's MAL- feed) is artifact-verified by the manifest pin
alone. Every other advisory is pattern-only, which the schema caps at medium: no
resolved call reaches the function, only v1's per-package map of risky APIs matched
(the package is in use, but that says nothing about this CVE), no function is known,
or the package is not Python.

With --sca the output also depends on osv.dev's data at scan time, so the manifests
are hashed into input_hash (input_hash below), but advisories can still change.
"""

import hashlib
import os
import re
from pathlib import Path

from rowan.artifacts import is_dependency_manifest
from rowan.core.advisory_functions import extract_vulnerable_symbols
from rowan.core.phantom_deps import _normalize, import_roots_for_distribution
from rowan.core.version_ranges import is_exact_version
from rowan.core.vuln_functions import get_vulnerable_functions
from rowan.passes.sca import SCAPass, _affected_for
from rowan2 import opengrep
from rowan2.resolve_py import CallEdge, LangserverError, Resolver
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

# CWE-1395: Dependency on Vulnerable Third-Party Component.
DEFAULT_CWE = "CWE-1395"
_CWE = re.compile(r"^CWE-[0-9]+$")
_MAX_SNIPPET = 200
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


def discover(target: Path) -> tuple[Path, list[str]]:
    """The scan root and the sorted repo-relative manifests and lockfiles under it,
    skipped by the same rules as rowan2.opengrep.discover. A file named directly is
    its own list when it is a manifest."""
    target = Path(target).resolve()
    if target.is_file():
        return target.parent, [target.name] if is_dependency_manifest(target) else []
    files = []
    for dirpath, dirnames, filenames in os.walk(target):  # does not follow symlinks
        here = Path(dirpath)
        skip = (
            opengrep.SKIP_DIRS | opengrep.ROOT_SKIP_DIRS if here == target else opengrep.SKIP_DIRS
        )
        dirnames[:] = [
            d
            for d in dirnames
            if not (d.startswith(".") or d in skip or (here / d / "pyvenv.cfg").exists())
        ]
        for name in filenames:
            path = here / name
            if is_dependency_manifest(path) and opengrep.regular_file(path, target):
                files.append(path.relative_to(target).as_posix())
    return target, sorted(files)


def scan_deps(
    target: Path, resolver: Resolver | None, network: bool
) -> tuple[list[Finding], LanguageCoverage | None]:
    """Findings and the `dependencies` coverage entry (None when there are no
    manifests). `network=False` checks nothing: every manifest is listed as not
    analyzed. `resolver` answers the reachability questions; None means no call is
    resolved."""
    root, files = discover(target)
    if not files:
        return [], None
    sca = SCAPass()
    sca._scan_root = root  # bounds v1's gradle.properties walk
    # A manifest beside a lockfile that pins its packages is covered by the lockfile.
    kept = sorted(
        p.relative_to(root).as_posix() for p in sca._prefer_lockfiles([root / f for f in files])
    )
    if not network:
        return [], _coverage(kept, set(kept))

    failed: set[str] = set()
    raw = []  # (manifest, v1 finding)
    for rel in kept:
        try:
            got = _check(sca, root / rel)
        except Exception:  # OSV answers are untrusted input to v1 code: a gap, not a crash
            got = None
        if got is None:
            failed.add(rel)
            continue
        found, complete = got
        if not complete:
            failed.add(rel)
        raw += [(rel, f) for f in found]

    raw = _one_per_vulnerability(raw)
    # (this advisory's functions, v1's per-package functions) for each finding
    functions = [
        (
            _cve_functions(f.metadata, sca._vuln_cache.get(f.metadata.get("cve_id"))),
            _pypi(f, get_vulnerable_functions),
        )
        for _, f in raw
    ]
    edges = _reaching_edges(resolver, {fn for pair in functions for fns in pair for fn in fns})
    findings = [
        _finding(root, rel, f, sca, edges, *fns)
        for (rel, f), fns in zip(raw, functions, strict=True)
    ]
    return findings, _coverage(kept, failed)


def input_hash(base: str, target: Path) -> str:
    """`base`, the hash of the scanned source files, combined with the hash of the
    manifests and lockfiles, so an --sca result's input_hash changes when they do.
    `base` itself when there are none."""
    root, files = discover(target)
    if not files:
        return base
    pairs = []
    for rel in files:
        digest = hashlib.sha256()
        try:
            with open(root / rel, "rb") as handle:  # lockfiles can be large: in chunks
                for chunk in iter(lambda h=handle: h.read(1 << 20), b""):
                    digest.update(chunk)
        except OSError:
            digest = hashlib.sha256(b"unreadable")
        pairs.append((rel, digest.digest()))
    return hashlib.sha256(f"{base}\0{hash_inputs(pairs)}".encode()).hexdigest()


def _one_per_vulnerability(raw: list) -> list:
    """One advisory per vulnerability: OSV lists one CVE under several databases
    (GHSA, PYSEC), linked by aliases. The most severe is kept, then the lowest id."""
    best = {}
    for rel, f in raw:
        meta = f.metadata
        ids = {str(meta.get("cve_id", "")), *map(str, meta.get("aliases", []))}
        cves = sorted(i for i in ids if i.startswith("CVE-"))
        key = (rel, meta["package"], meta.get("version"), cves[0] if cves else min(ids))
        rank = (-Severity(f.severity.value).rank, str(meta.get("cve_id", "")))
        if key not in best or rank < best[key][0]:
            best[key] = (rank, rel, f)
    return [(rel, f) for _, (_, rel, f) in sorted(best.items(), key=lambda kv: str(kv[0]))]


def _coverage(kept: list[str], failed: set[str]) -> LanguageCoverage:
    return LanguageCoverage(
        files_parsed=len(kept) - len(failed),
        files_failed=len(failed),
        calls_unresolved=0,
        bounds_hit=0,
        failed_files=sorted(failed),
    )


def _check(sca: SCAPass, path: Path) -> tuple[list, bool] | None:
    """v1's findings for one manifest and whether every package and advisory was
    checked, or None when the manifest could not be parsed."""
    packages = sca._extract_packages(path)
    if not packages:
        content = sca._read_text(path)
        if content is not None and (
            not content.strip() or sca._declares_no_dependencies(path, content)
        ):
            return [], True
        return None
    for pkg in packages:
        pkg["source_file"] = str(path)
    found, dropped = sca._check_vulnerabilities(packages)
    # Advisories whose full record did not load keep their finding, with less detail.
    return found, not dropped and not sca._hydration_failures


def _pypi(v1, functions) -> list[str]:
    """functions(package name) for a Python package, else nothing: the resolver is
    Python's."""
    meta = v1.metadata
    if str(meta.get("ecosystem", "")).lower() != "pypi":
        return []
    return functions(str(meta.get("package", "")))


def _cve_functions(meta: dict, record) -> list[str]:
    """This advisory's own vulnerable functions, for a Python package: the symbols
    its OSV record lists for the package (affected[].ecosystem_specific or
    database_specific, as `symbols` or `imports: [{path, symbols}]`), and the
    qualified names in its text (v1's advisory_functions)."""
    if str(meta.get("ecosystem", "")).lower() != "pypi":
        return []
    name = str(meta.get("package", ""))
    found = set(extract_vulnerable_symbols(str(meta.get("details", "")), name))
    affected = record.get("affected") if isinstance(record, dict) else None
    entries = [a for a in affected if isinstance(a, dict)] if isinstance(affected, list) else []
    pkg = {"name": name, "ecosystem": "PyPI"}
    for entry in _affected_for(pkg, entries) if entries else []:
        for key in ("ecosystem_specific", "database_specific"):
            spec = entry.get(key)
            if not isinstance(spec, dict):
                continue
            groups = [("", spec.get("symbols"))]
            imports = spec.get("imports")
            for imp in imports if isinstance(imports, list) else []:
                if isinstance(imp, dict):
                    groups.append((str(imp.get("path", "")), imp.get("symbols")))
            for path, symbols in groups:
                for symbol in symbols if isinstance(symbols, list) else []:
                    full = f"{path}.{symbol}" if path else str(symbol)
                    if _SYMBOL.match(full):
                        found.add(full)
    return sorted(found)


def _reaching_edges(resolver: Resolver | None, entries: set[str]) -> list[CallEdge] | None:
    """Every resolved call edge once the calls that may land on one of these
    functions are asked about, or None when calls could not be resolved."""
    if resolver is None:
        return None
    if not entries:
        return []
    try:
        # calls_to asks every call written with one of these names. Its own result
        # keeps exact (file, qualname) matches only, while a library function is
        # often defined in a submodule of the name it is imported by (requests.get
        # is requests.api.get), so the match is made on every edge resolved.
        resolver.calls_to({(None, fn) for fn in entries})
    except LangserverError:
        return None
    return resolver.edges()


def _matches(callee: str, entry: str, package: str) -> bool:
    """Whether a resolved callee is the vulnerable function `entry` of `package`.

    A bare entry ("from_pretrained") matches a callee in the package's import
    namespace whose last name it is (v1's scoped suffix rule). A qualified entry
    ("requests.get") matches itself, or the same names re-exported from a submodule
    ("requests.api.get"): same head, same tail, and only module names (lowercase)
    between, so a method of a class ("yaml.loader.Loader.load") does not match.
    """
    parts = callee.removesuffix(".__init__").split(".")  # a constructor names its class
    if "." not in entry:
        return (
            len(parts) > 1
            and parts[-1] == entry
            and (_normalize(parts[0]) in import_roots_for_distribution(package))
        )
    want = entry.split(".")
    if parts[0] != want[0] or len(parts) < len(want):
        return False
    tail = len(parts) - (len(want) - 1)
    middle = parts[1:tail]
    return parts[tail:] == want[1:] and all(m[:1].islower() or m[:1] == "_" for m in middle)


def _hits(edges: list[CallEdge] | None, functions: list[str], package: str) -> list[CallEdge]:
    """The calls that land on one of these functions of the package, in order. Library
    targets only: a repo module that shadows the package's name is not it."""
    return sorted(
        (
            e
            for e in edges or []
            if e.callee
            and e.callee_file is None
            and any(_matches(e.callee, fn, package) for fn in functions)
        ),
        key=lambda e: (e.file, e.line, e.col, e.callee),
    )


def _finding(
    root: Path,
    rel: str,
    v1,
    sca: SCAPass,
    edges: list[CallEdge] | None,
    cve_functions: list[str],
    package_functions: list[str],
) -> Finding:
    meta = v1.metadata
    name, version = str(meta["package"]), str(meta.get("version", "*"))
    ecosystem = str(meta.get("ecosystem", ""))
    advisory = str(meta.get("cve_id", "")) or "unknown advisory"
    cves = sorted(a for a in meta.get("aliases", []) if str(a).startswith("CVE-"))
    if cves and cves[0] != advisory:
        advisory += f" ({cves[0]})"
    line, text = _declared_at(root / rel, name)
    declared = FlowStep(
        file=rel, line=line, snippet=text or f"{name} {version}", kind=StepKind.sink
    )
    assumptions = []
    if not (version and is_exact_version(version)):
        assumptions.append(
            Assumption(
                kind="version-range",
                file=rel,
                line=line,
                detail=f"{name} {version} is a range; it may resolve to an affected version",
            )
        )

    hits = _hits(edges, cve_functions, name)
    tier = EvidenceTier.pattern_only
    if meta.get("malicious"):
        # The pin to a known-malicious version is the evidence; no call is needed.
        tier = EvidenceTier.artifact_verified
        flow = [declared.model_copy(update={"note": f"{advisory}: known malicious package"})]
    elif hits:
        tier = EvidenceTier.artifact_verified
        call = hits[0]
        note = f"{advisory}: calls {call.callee}, a vulnerable function of {name}"
        if len(hits) > 1:
            note += f"; {len(hits) - 1} more call sites"
        sink = FlowStep(
            file=call.file,
            line=call.line,
            column=call.col + 1,
            snippet=_line(root / call.file, call.line) or call.callee,
            kind=StepKind.sink,
            note=note,
        )
        flow = [
            declared.model_copy(update={"kind": StepKind.propagate, "note": f"{name} {version}"}),
            sink,
        ]
    else:
        package_hits = _hits(edges, package_functions, name)
        if ecosystem.lower() != "pypi":
            why = f"reachability is not checked for {ecosystem} packages"
        elif edges is None:
            why = "calls were not resolved, so reachability was not checked"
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
        flow = [declared.model_copy(update={"note": f"{advisory}; {why}"})]

    return Finding(
        rule=f"dep-{re.sub(r'[^a-z0-9]+', '-', ecosystem.lower()).strip('-') or 'unknown'}-vulnerable",
        cwe=_cwe(sca, str(meta.get("cve_id", ""))),
        base_severity=Severity(v1.severity.value),
        evidence_tier=tier,
        source_kind=None,
        flow=flow,
        assumptions=assumptions,
        message=v1.message,
    )


def _cwe(sca: SCAPass, vuln_id: str) -> str:
    """The advisory's first CWE (GHSA records list them), else CWE-1395."""
    record = sca._vuln_cache.get(vuln_id)
    specific = record.get("database_specific") if isinstance(record, dict) else None
    ids = specific.get("cwe_ids") if isinstance(specific, dict) else None
    for cwe in ids if isinstance(ids, list) else []:
        if isinstance(cwe, str) and _CWE.match(cwe):
            return cwe
    return DEFAULT_CWE


def _lines(path: Path) -> list[str]:
    data = opengrep.read_source(path) or b""
    text = data.decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _line(path: Path, line: int) -> str:
    lines = _lines(path)
    return lines[line - 1].strip()[:_MAX_SNIPPET] if line <= len(lines) else ""


def _declared_at(path: Path, name: str) -> tuple[int, str]:
    """The first line naming the package, and its text; (1, "") when none does."""
    pattern = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", re.IGNORECASE)
    for i, text in enumerate(_lines(path), 1):
        if pattern.search(text):
            return i, text.strip()[:_MAX_SNIPPET]
    return 1, ""
