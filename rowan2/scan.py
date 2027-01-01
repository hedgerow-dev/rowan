"""One scan: Opengrep's in-file findings, then the cross-file layer for each language
whose call resolver can run (Python on basedpyright, TypeScript and JavaScript on the
TypeScript compiler, Go on its syntax tree), merged into one ScanResult."""

import functools
import importlib.metadata
import os
import re
import subprocess
import time
from pathlib import Path

from rowan2 import (
    agents,
    crossfile,
    deps,
    entries,
    models,
    opengrep,
    resolve_go,
    resolve_jvm,
    resolve_ts,
    secret_log,
    stores,
)
from rowan2.authz import scan_go as scan_authz
from rowan2.authz import scan_py as scan_authz_py
from rowan2.authz import scan_ts as scan_authz_ts
from rowan2.guards import filter_guarded, with_near_misses
from rowan2.resolve_py import LangserverError, Resolver
from rowan2.rules import OPENGREP_LANGUAGES, RuleSet, Sink
from rowan2.schema import Finding, GuardedSink, LanguageCoverage, ScanResult, SourceKind

TS_LANGUAGES = OPENGREP_LANGUAGES["typescript"]


def _python_crossfile_budget(timeout: int) -> float | None:
    """Wall-clock cap for basedpyright so cross-file resolution never starves Opengrep."""
    raw = os.environ.get("ROWAN_CROSSFILE_TIMEOUT", "").strip()
    if raw:
        try:
            parsed = float(raw)
        except ValueError:
            parsed = 0.0
        else:
            return None if parsed <= 0 else parsed
    if timeout <= 0:
        return None
    return float(min(240, max(30, timeout // 2)))


def scan(
    path: Path,
    ruleset: RuleSet,
    python: Path | None = None,
    timeout: int = 600,
    cache: bool = True,
    sca: bool = False,
    authz: bool = True,
    jobs: int | None = None,
    suppressed: list[Finding] | None = None,
    exclude: tuple[str, ...] = (),
    use_crossfile: bool = True,
    file_timeout: int | None = None,
) -> ScanResult:
    """Scan a file or directory. `python` is the project's interpreter, so the resolver
    sees its installed dependencies. A single file has no other files to follow calls
    into, so it gets the in-file scan only. `sca` checks dependencies against osv.dev
    (rowan2.deps); without it nothing goes over the network. `authz` (on by default) adds
    the Go gin and Python FastAPI and Flask route check (rowan2.authz), on directories
    only, since it needs the route table. `jobs` sets the parallel Opengrep runs when given. A
    `suppressed` list gets the findings the guard check dropped (rowan2.mcp_server
    re-checks them when only a guard changed). `exclude` globs leave paths out of the
    scan (opengrep.is_excluded), as if they were not there. `use_crossfile` turns off
    cross-file call resolution when False. `file_timeout` sets Opengrep's per-file
    timeout in seconds when given."""
    with opengrep.excluding(exclude):
        return _scan(
            path,
            ruleset,
            python,
            timeout,
            cache,
            sca,
            authz,
            jobs,
            suppressed,
            use_crossfile,
            file_timeout,
        )


def _build_guarded_sinks(
    attached: list[Finding], records: list[tuple[Finding, str, str, int]]
) -> list[GuardedSink]:
    """Build canonical GuardedSink records from findings with entries already attached."""
    return [
        GuardedSink(
            rule=f.rule,
            cwe=f.cwe,
            source_kind=f.source_kind,
            sink=f.sink,
            guard_file=gfile,
            guard_line=gline,
            guard_kind=gkind,
            entries=f.entries,
        )
        for f, (_, gkind, gfile, gline) in zip(attached, records, strict=True)
    ]


def _scan(
    path,
    ruleset,
    python,
    timeout,
    cache,
    sca,
    authz,
    jobs,
    suppressed,
    use_crossfile=True,
    file_timeout=None,
) -> ScanResult:
    if jobs is not None:
        crossfile.set_parallel_runs(jobs)
    if file_timeout is not None:
        opengrep.set_file_timeout(file_timeout)
    target = Path(path).resolve()
    if target.is_file():
        result = opengrep.scan(path, ruleset, timeout, jobs=crossfile.PARALLEL_RUNS)
        guarded_records: list[tuple[Finding, str, str, int]] = []
        kept, dropped = filter_guarded(
            target.parent,
            result.findings,
            scanned=[target.name],
            guarded_out=guarded_records,
        )
        if suppressed is not None:
            suppressed += dropped
        with crossfile.counting_timeouts(target.parent) as timed:
            kept, bounds = agents.link(
                target.parent, ruleset, kept, [target.name], [], set(), timeout
            )
        kept = with_near_misses(target.parent, kept)
        kept = opengrep.with_source_assumptions(target.parent, ruleset, kept, timeout)
        # Rebuilt, not copied, so finding ids are renumbered if a duplicate drops out.
        coverage = _with_bounds(dict(result.coverage), bounds)
        dep_findings, dep_coverage = deps.scan_deps(target, None, sca)
        if dep_coverage is not None:
            coverage["dependencies"] = dep_coverage
        secret_log_findings = secret_log.scan_py(target.parent, [target.name], skip_unshipped=False)
        single = ScanResult(
            **{
                **dict(result),
                "findings": [*kept, *secret_log_findings, *dep_findings],
                "coverage": coverage,
                "guarded_sinks": _build_guarded_sinks(
                    [r[0] for r in guarded_records], guarded_records
                ),
                "input_hash": deps.input_hash(result.input_hash, target)
                if sca
                else result.input_hash,
            }
        )
        return _with_timeouts(single, timed)

    ruleset = _with_template_sinks(target, ruleset)
    # The cross-file layer's Opengrep runs reuse an earlier scan's answers when nothing
    # they depend on changed (crossfile.Answers).
    with crossfile.saved_answers(target, cache), crossfile.counting_timeouts(target) as timed:
        result = _scan_dir(
            path,
            target,
            ruleset,
            python,
            timeout,
            cache,
            sca,
            authz,
            suppressed,
            use_crossfile=use_crossfile,
        )
    return _with_timeouts(result, timed)


def _with_timeouts(result: ScanResult, timed: dict[str, int]) -> ScanResult:
    """Each language's cross-file runs that timed out or failed (crossfile.counting_timeouts).
    One walk covers TypeScript and JavaScript; its count goes to the first of them the
    scan has files in, so the counts add up to the runs that timed out."""
    coverage = dict(result.coverage)
    for walk, n in timed.items():
        langs = TS_LANGUAGES if walk == "typescript" else (walk,)
        for lang in langs:
            cov = coverage.get(lang)
            if cov is not None and (cov.files_parsed or cov.files_failed):
                coverage[lang] = cov.model_copy(update={"runs_timed_out": n})
                break
    return result.model_copy(update={"coverage": coverage})


# Template sinks. Flask, Starlette and Django escape every value a template prints,
# except one passed through the |safe filter or printed inside {% autoescape false %}.
# Rowan reads the repo's .html and .htm templates for those names, and a value handed
# to a render call under one of them, for a template of that name, is a py-xss sink.
# A loop variable counts as the list it walks (`{% for h in hits %}{{ h|safe }}` makes
# hits raw), and a template gets the raw names of the templates it extends, includes or
# imports, which render with its context. A render names its template relative to a
# templates folder the scan cannot know, so a name matches every file whose path ends
# with it. Names built at run time, `**context` and {% set %} aliases are not followed.
# Every value in a |safe expression is raw, as q is in `{{ highlight(row.name, q)|safe }}`
# (_raw_names).
_RAW = re.compile(r"\{\{-?([^{}]*?)\|\s*safe\b")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_WORD = re.compile(r"[A-Za-z_]\w*")
_JINJA_WORDS = frozenset(
    ("and", "or", "not", "in", "is", "if", "else", "true", "false", "none", "True", "False", "None")
)
_UNESCAPED = re.compile(r"\{%-?\s*autoescape\s+false\s*-?%\}")
_PRINTED = re.compile(r"\{\{-?\s*([A-Za-z_]\w*)")
_LOOP = re.compile(r"\{%-?\s*for\s+([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)*\s+in\s+([A-Za-z_]\w*)")
_USES = re.compile(r"\{%-?\s*(?:extends|include|import|from)\s+[\"']([^\"']+)[\"']")
_RENDERS = [
    'flask.render_template("$T", ..., $K=$V, ...)',
    '$X.TemplateResponse("$T", {..., "$K": $V, ...}, ...)',
    '$X.TemplateResponse($R, "$T", {..., "$K": $V, ...}, ...)',
    'django.shortcuts.render($R, "$T", {..., "$K": $V, ...}, ...)',
    'django.template.loader.render_to_string("$T", {..., "$K": $V, ...}, ...)',
]


def _raw_names(expr: str) -> set[str]:
    """The context names a template expression reads: every word that is not an
    attribute (`.name`), a filter (`|default`), a function called (`highlight(`), a
    keyword argument's name (`boolean=`), a Jinja keyword or inside quotes."""
    expr = _QUOTED.sub("", expr)
    out = set()
    for m in _WORD.finditer(expr):
        before, after = expr[: m.start()].rstrip(), expr[m.end() :].lstrip()
        if before.endswith((".", "|")) or after.startswith("("):
            continue
        if after.startswith("=") and not after.startswith("=="):
            continue
        if m.group() not in _JINJA_WORDS:
            out.add(m.group())
    return out


def _with_template_sinks(root: Path, ruleset: RuleSet) -> RuleSet:
    """The ruleset with a sink in each Python XSS class for the repo's raw template names."""
    raw: dict[str, set[str]] = {}  # template file -> names it prints raw
    uses: dict[str, list[str]] = {}  # template file -> template names it pulls in
    for rel in opengrep.walk(root, (".html", ".htm")):
        data = opengrep.read_source(root / rel, root)
        if data is None:
            continue
        text = data.decode("utf-8", "replace")
        loops = dict(_LOOP.findall(text))
        names = set().union(*map(_raw_names, _RAW.findall(text)))
        at = 0
        while (m := _UNESCAPED.search(text, at)) is not None:
            end = text.find("endautoescape", m.end())
            end = len(text) if end < 0 else end
            names |= set(_PRINTED.findall(text, m.end(), end))
            at = end
        for _ in range(len(loops)):  # a loop over another loop's variable
            names = {loops.get(n, n) for n in names}
        raw[rel], uses[rel] = names, _USES.findall(text)
    by_name: dict[str, list[str]] = {}  # every path suffix -> the files it may mean
    for rel in raw:
        parts = rel.split("/")
        for i in range(len(parts)):
            by_name.setdefault("/".join(parts[i:]), []).append(rel)

    def closure(rel: str) -> set[str]:
        out, seen, todo = set(), {rel}, [rel]
        while todo:
            cur = todo.pop()
            out |= raw[cur]
            for other in (o for name in uses[cur] for o in by_name.get(name, [])):
                if other not in seen:
                    seen.add(other)
                    todo.append(other)
        return out

    names_of = {rel: closure(rel) for rel in raw}
    groups: dict[frozenset[str], set[str]] = {}  # raw names -> template names
    for name, rels in by_name.items():
        found = frozenset().union(*(names_of[r] for r in rels))
        if found:
            groups.setdefault(found, set()).add(name)
    if not groups:
        return ruleset
    patterns = []
    for keys, names in sorted(groups.items(), key=lambda g: sorted(g[1])):
        key_regex = "^(" + "|".join(sorted(re.escape(k) for k in keys)) + ")$"
        for name_regex in stores._names_regexes(names):
            patterns.append(
                {
                    "patterns": [
                        {"pattern-either": [{"pattern": p} for p in _RENDERS]},
                        {"metavariable-regex": {"metavariable": "$T", "regex": name_regex}},
                        {"metavariable-regex": {"metavariable": "$K", "regex": key_regex}},
                        {"focus-metavariable": "$V"},
                    ]
                }
            )
    sink = Sink(
        id="template-safe",
        reason="A template prints this name with |safe or with autoescaping off.",
        opengrep={"pattern-either": patterns},
    )
    classes = [
        c.model_copy(update={"sinks": [*c.sinks, sink]})
        if c.language == "python" and c.sink_class == "xss"
        else c
        for c in ruleset.classes
    ]
    return ruleset.model_copy(update={"classes": classes})


def _scan_dir(
    path: Path,
    target: Path,
    ruleset: RuleSet,
    python: Path | None,
    timeout: int,
    cache: bool,
    sca: bool,
    authz: bool,
    suppressed: list[Finding] | None,
    use_crossfile: bool = True,
) -> ScanResult:
    # Each language's resolver, or the gap it leaves. The schema has no field for a
    # note, so a resolver that cannot run shows as every call in its files counted
    # unresolved and no call followed.
    scan_deadline: float | None = (time.monotonic() + timeout) if timeout > 0 else None

    def _remaining(floor: int = 1) -> int:
        if scan_deadline is None:
            return timeout
        return max(floor, int(scan_deadline - time.monotonic()))

    versions = []
    gaps: dict[str, int] = {}  # language -> calls unresolved
    files = opengrep.sources(target, {"python", *TS_LANGUAGES})
    by_lang = {
        lang: [f for f in files if f.endswith(opengrep.EXTENSIONS[lang])]
        for lang in ("python", *TS_LANGUAGES)
    }
    ts_tables: dict[str, dict] = {}
    ts_edges = None
    resolver = search = None
    py_edges = None
    go_edges: list = []
    go_tables: dict[str, dict] = {}
    jvm_edges: list = []
    jvm_tables: dict[str, dict] = {}
    if use_crossfile:
        if any(by_lang[lang] for lang in TS_LANGUAGES):
            try:
                ts_edges, ts_tables = resolve_ts.resolve_calls(target, cache=cache)
            except resolve_ts.ResolverError:
                for lang in TS_LANGUAGES:
                    gaps[lang] = crossfile.count_calls(target, by_lang[lang])
        # Only the calls the walks can follow are resolved (crossfile.demand). TypeScript
        # goes first: Python reads back what its clients send (crossfile._second_order).
        try:
            resolver = Resolver(
                target,
                python,
                cache,
                budget_s=_python_crossfile_budget(timeout),
            )
            try:
                py_edges, search = crossfile.demand(target, ruleset, resolver, timeout, ts_tables)
            finally:
                resolver.close()  # its server is not needed while Opengrep runs
        except LangserverError:
            py_edges = None
            gaps["python"] = crossfile.count_calls(target, by_lang["python"])
        else:
            if by_lang["python"]:
                versions.append(_resolver_version(python))
        if ts_edges is not None:
            versions.append(f"typescript {resolve_ts.version()}")
        go_edges, go_tables = resolve_go.resolve_calls(target, cache=cache)
        if go_edges:
            versions.append(f"tree-sitter-go {resolve_go.version()}")
        jvm_files = opengrep.sources(target, {"java", "kotlin"})
        if jvm_files:
            try:
                jvm_edges, jvm_tables = resolve_jvm.resolve_calls(target, cache=cache)
            except resolve_jvm.ResolverError:
                for lang in ("java", "kotlin"):
                    gaps[lang] = crossfile.count_calls(target, opengrep.sources(target, {lang}))
            else:
                versions.append(resolve_jvm.version())

    # Calls into repo code are followed by the cross-file layer, in-file scan included.
    # Each language's rules get that language's opaque calls as sanitizers.
    java_exts = opengrep.EXTENSIONS["java"]
    kt_exts = opengrep.EXTENSIONS["kotlin"]
    java_edges = [e for e in jvm_edges if e.file.endswith(java_exts)]
    kt_edges = [e for e in jvm_edges if e.file.endswith(kt_exts)]
    py_opaque = crossfile.opaque_calls(target, py_edges, ruleset) if py_edges is not None else set()
    ts_opaque = set()
    if ts_edges is not None:
        ts_opaque = crossfile.opaque_calls(target, ts_edges, ruleset, "typescript")
    go_opaque = crossfile.opaque_calls(target, go_edges, ruleset, "go") if go_edges else set()
    java_opaque = (
        crossfile.opaque_calls(target, java_edges, ruleset, "java") if java_edges else set()
    )
    kt_opaque = crossfile.opaque_calls(target, kt_edges, ruleset, "kotlin") if kt_edges else set()
    sanitizers = {
        "python": crossfile.opaque_sanitizers(py_opaque) if use_crossfile else [],
        "typescript": crossfile.opaque_sanitizers(ts_opaque, "typescript") if use_crossfile else [],
        "go": crossfile.opaque_sanitizers(go_opaque, "go") if use_crossfile else [],
        "java": crossfile.opaque_sanitizers(java_opaque, "java") if use_crossfile else [],
        "kotlin": crossfile.opaque_sanitizers(kt_opaque, "kotlin") if use_crossfile else [],
    }
    py_source_files: dict[SourceKind, set[str]] | None = None
    if search is not None and ("source search",) not in search.bounded:
        py_source_files = {}
        for (src_path, _, _), src_kinds in search.kinds.items():
            for sk in src_kinds:
                py_source_files.setdefault(sk, set()).add(src_path)
    og_budget = (
        max(60, _remaining() - min(60, timeout // 6))
        if scan_deadline is not None and timeout >= 120
        else _remaining()
    )
    result = opengrep.scan(
        path,
        ruleset,
        og_budget,
        sanitizers,
        cache=cache,
        jobs=crossfile.PARALLEL_RUNS,
        py_source_files=py_source_files,
    )
    version = "; ".join([result.engine_version, *versions, models.RULES_VERSION])

    new = []
    stats: dict[str, crossfile.Stats] = {}
    if py_edges is not None:
        ts = (ts_edges, ts_opaque, ts_tables) if ts_edges is not None else None
        found, stats["python"] = crossfile.analyze(
            target,
            ruleset,
            py_edges,
            result.findings,
            py_opaque,
            _remaining(),
            search=search,
            ts=ts,
        )
        new += found
    if ts_edges is not None:
        found, ts_stats = crossfile.analyze(
            target,
            ruleset,
            ts_edges,
            result.findings,
            ts_opaque,
            _remaining(),
            "typescript",
            ts_tables,
        )
        new += found
        # One walk covers both languages; each count goes to its file's language. A
        # bound tied to no file (a timed-out source search or round) counts in each
        # language the scan has files in, as Python counts all of its bounds.
        tied = {
            lang: sum(file.endswith(opengrep.EXTENSIONS[lang]) for file in ts_stats.bounded)
            for lang in TS_LANGUAGES
        }
        whole = ts_stats.bounds_hit - sum(tied.values())
        for lang in TS_LANGUAGES:
            exts = opengrep.EXTENSIONS[lang]
            stats[lang] = crossfile.Stats(
                sum(file.endswith(exts) for file, _, _ in ts_stats.unresolved),
                tied[lang] + (whole if by_lang[lang] else 0),
            )
    if go_edges:
        found, stats["go"] = crossfile.analyze(
            target, ruleset, go_edges, result.findings, go_opaque, _remaining(), "go", go_tables
        )
        new += found
    if jvm_edges:
        found, jvm_stats = crossfile.analyze(
            target,
            ruleset,
            jvm_edges,
            result.findings,
            java_opaque | kt_opaque,
            _remaining(),
            "jvm",
            jvm_tables,
            opaque_by_lang={"java": java_opaque, "kotlin": kt_opaque},
        )
        new += found
        tied = {
            lang: sum(file.endswith(opengrep.EXTENSIONS[lang]) for file in jvm_stats.bounded)
            for lang in ("java", "kotlin")
        }
        whole = jvm_stats.bounds_hit - sum(tied.values())
        for lang in ("java", "kotlin"):
            exts = opengrep.EXTENSIONS[lang]
            has_lang = any(f.endswith(exts) for f in jvm_tables)
            stats[lang] = crossfile.Stats(
                sum(file.endswith(exts) for file, _, _ in jvm_stats.unresolved),
                tied[lang] + (whole if has_lang else 0),
            )

    # A go.mod with a replace directive left out is noted as not read whole.
    go_skipped = resolve_go.skipped_modules(target)
    coverage = {}
    for lang, cov in result.coverage.items():
        data = cov.model_dump()
        data["calls_unresolved"] += gaps.get(lang, 0)
        if lang == "go" and go_skipped:
            data["files_failed"] += len(go_skipped)
            data["failed_files"] = [*data["failed_files"], *go_skipped]
        if lang in stats:
            data["calls_unresolved"] += stats[lang].calls_unresolved
            data["bounds_hit"] += stats[lang].bounds_hit
        if lang == "python" and (use_crossfile or sca):
            data["unmodelled_packages"] = deps.unmodelled_packages(
                target, by_lang["python"], ruleset
            )
        coverage[lang] = LanguageCoverage(**data)
    # Model files carry no dataflow, so they skip the cross-file layer and guard check.
    model_findings, model_coverage = models.scan_models(target, deadline=scan_deadline)
    if model_coverage.files_parsed or model_coverage.files_failed:
        coverage["models"] = model_coverage
    # A check made by a TypeScript, JavaScript, Go, Java or Kotlin helper is found through the edges.
    helper_edges = [*(ts_edges or []), *go_edges, *(jvm_edges or [])]
    # A TypeScript client's call to a route shows as the route's own finding.
    findings = crossfile.fold_routes(ruleset, [*result.findings, *new])
    guarded_records: list[tuple[Finding, str, str, int]] = []
    findings, dropped = filter_guarded(
        target,
        findings,
        edges=helper_edges,
        guarded_out=guarded_records,
        deadline=scan_deadline,
    )
    if suppressed is not None:
        suppressed += dropped
    # Prompt flows become findings only when joined to what the model can do.
    try:
        ts = (ts_edges, ts_opaque, ts_tables) if ts_edges is not None else None
        if scan_deadline is not None and time.monotonic() >= scan_deadline - 5:
            bounds = 1
        else:
            findings, bounds = agents.link(
                target,
                ruleset,
                findings,
                by_lang["python"],
                py_edges or [],
                py_opaque,
                _remaining(),
                ts,
            )
        # Dependency CVEs, reachable through the same resolver and exploitable through
        # the same walks (rowan2.deps).
        reach = resolver if py_edges is not None else None
        flows = None
        if reach is not None and search is not None:
            flows = functools.partial(crossfile.dep_flows, target, ruleset, _remaining(), search)
        # TypeScript's and Go's walks run their own source search.
        go_flows = (
            functools.partial(
                crossfile.dep_flows,
                target,
                ruleset,
                _remaining(),
                None,
                language="go",
                tables=go_tables,
            )
            if use_crossfile
            else None
        )
        ts_flows = (
            functools.partial(
                crossfile.dep_flows,
                target,
                ruleset,
                _remaining(),
                None,
                language="typescript",
                tables=ts_tables,
            )
            if use_crossfile
            else None
        )
        dep_findings, dep_coverage = deps.scan_deps(
            target, reach, sca, flows, go_edges, ts_edges, go_flows, ts_flows
        )
        if dep_coverage is not None:
            coverage["dependencies"] = dep_coverage
    finally:
        if resolver is not None:
            resolver.close()  # the tools' walk may have resolved more
    if scan_deadline is not None and time.monotonic() >= scan_deadline:
        bounds += 1
    findings = with_near_misses(target, findings, deadline=scan_deadline)
    if scan_deadline is not None and time.monotonic() >= scan_deadline:
        bounds += 1
    else:
        findings = [*findings, *secret_log.scan_py(target, by_lang["python"])]
        if scan_deadline is not None and time.monotonic() >= scan_deadline:
            bounds += 1
    if authz:
        if scan_deadline is not None and time.monotonic() >= scan_deadline:
            bounds += 1
        else:
            findings = [
                *findings,
                *scan_authz(target, go_edges, deadline=scan_deadline),
                *scan_authz_py(target, deadline=scan_deadline),
                *scan_authz_ts(target, deadline=scan_deadline),
            ]
            if scan_deadline is not None and time.monotonic() >= scan_deadline:
                bounds += 1
    if scan_deadline is not None and time.monotonic() >= scan_deadline - 5:
        bounds += 1
    else:
        findings = opengrep.with_source_assumptions(target, ruleset, findings, _remaining())
    # How an attacker reaches each web finding's source, for validators (rowan2.entries).
    # Attach findings and guarded sinks in one pass so authz/MCP indexing runs once.
    if scan_deadline is not None and time.monotonic() >= scan_deadline:
        bounds += 1
        guarded_sinks = _build_guarded_sinks([r[0] for r in guarded_records], guarded_records)
    else:
        n_findings = len(findings)
        attached = entries.attach(
            target, [*findings, *(r[0] for r in guarded_records)], deadline=scan_deadline
        )
        findings = attached[:n_findings]
        guarded_sinks = _build_guarded_sinks(attached[n_findings:], guarded_records)
        if scan_deadline is not None and time.monotonic() >= scan_deadline:
            bounds += 1
    skipped = 0
    if py_edges is not None and resolver is not None:
        skipped = resolver.unresolved()
        bounds += resolver.bounded()
    return ScanResult(
        engine_version=version,
        rules_version=result.rules_version,
        input_hash=deps.input_hash(result.input_hash, target) if sca else result.input_hash,
        coverage=_with_bounds(coverage, bounds, skipped),
        findings=[*findings, *model_findings, *dep_findings],
        guarded_sinks=guarded_sinks,
    )


def _with_bounds(coverage: dict, bounds: int, unresolved: int = 0) -> dict:
    """Python's coverage with the bounds the tools' privilege walk hit added, and the
    calls a repo resolved on demand was asked about but did not resolve."""
    if (bounds or unresolved) and "python" in coverage:
        data = coverage["python"].model_dump()
        data["bounds_hit"] += bounds
        data["calls_unresolved"] += unresolved
        coverage = {**coverage, "python": LanguageCoverage(**data)}
    return coverage


def _resolver_version(python: Path | None) -> str:
    """basedpyright's version and the project interpreter's: both change which calls
    resolve, so equal engine versions must mean equal cross-file output."""
    try:
        pyright = importlib.metadata.version("basedpyright")
    except importlib.metadata.PackageNotFoundError:
        pyright = "unknown"
    interpreter = "none"
    if python is not None:
        try:
            # The user's own interpreter, list-form argv, no shell.
            proc = subprocess.run(  # noqa: S603
                [str(python), "--version"], capture_output=True, text=True, timeout=30
            )
            interpreter = " ".join((proc.stdout + proc.stderr).split()) or "unknown"
        except (OSError, subprocess.TimeoutExpired):
            interpreter = "unknown"
    return f"basedpyright {pyright}; python {interpreter}"
